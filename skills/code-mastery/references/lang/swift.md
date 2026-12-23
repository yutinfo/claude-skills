# Swift — secure and fast

Read this when writing or reviewing Swift: iOS / macOS apps (SwiftUI, UIKit) or server-side Swift (Vapor, Hummingbird, SwiftNIO).
It maps S1–S19 and P1–P16 to exact Swift and Apple-framework APIs; the concepts live in `references/security.md` and `references/performance.md`.

**Contents:** [Baseline](#baseline) · [Orient](#orient) · [Security rules](#security-rules-in-swift) · [Performance rules](#performance-rules-in-swift) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks and architecture fit](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

## Baseline

| Item | Current (checked 2026-12) | Notes |
|---|---|---|
| Swift | 6.4.4 (6.4 released 2026-09) | No LTS: patch releases stop when the next minor ships (6.3.3 was the last 6.3). One compiler serves language modes 5 and 6; mode 6 makes data-race diagnostics errors. |
| Xcode | 27.3 (Swift 6.4.4, iOS 27.3 SDK) | App Store uploads require Xcode 26+ with the iOS 26 SDK or later. |
| 6.0 – 6.2 | 6.0: Swift 6 mode, typed throws `throws(E)`, Swift Testing, `Mutex`. 6.2: `-default-isolation MainActor`, `NonisolatedNonsendingByDefault` + `@concurrent`, `Span`, `InlineArray`, opt-in `-strict-memory-safety`, `Observations` | 6.2 changes what unannotated code means: see Orient. |
| 6.3 – 6.4 | 6.3: `@c`, module selectors `Module::name`. 6.4: Swift Build is SwiftPM's default engine, Subprocess 1.0, `withTaskCancellationShield`, `await` inside `defer`, `UniqueArray`, SBOM generation | On Apple platforms `InlineArray`, `Observations` and the `.span` properties need the OS 26 runtimes; `UniqueArray` and `withTaskCancellationShield` need OS 27. |
| Package manager | SwiftPM (`Package.swift` + `Package.resolved`) | CocoaPods trunk is read-only: add no new pods. |
| Format · lint · types | `swift format` (bundled swift-format) · SwiftLint 0.65.1 · the compiler in Swift 6 mode | |
| Tests | Swift Testing (`import Testing`, bundled) · XCTest for UI tests and `measure` | Both run under `swift test`. |
| Dependency audit | No built-in command: Dependabot alerts on a committed `Package.resolved`; `swift build --sbom-spec cyclonedx` for a scanner | |
| Profiler · benchmark | Instruments via `xcrun xctrace` (templates Time Profiler, Allocations, Leaks, SwiftUI, App Launch) · package-benchmark 1.44.1 | |
| Server | Vapor 4.122.4 (5.0 is beta: needs Swift 6.4 and macOS 27) · Hummingbird 2.29.0 · swift-nio 2.106.1 · gRPC Swift 2.4.4 (`grpc/grpc-swift-2`) · swift-openapi-generator 1.14.4 | |
| Libraries | GRDB 7.12.1 · SQLite.swift 0.18.0 · TCA 1.27.1 · swift-crypto 5.4.0 · JWTKit 5.9.2 · swift-subprocess 1.0.3 | |

The project's manifest decides; this table only tells you what is current.

## Orient

| File | Tells you |
|---|---|
| `Package.swift`, `Package.resolved` | Line 1 `// swift-tools-version: X.Y` = minimum toolchain; `platforms:`; per-target `swiftSettings` (`.swiftLanguageMode(.v6)`, `.defaultIsolation(MainActor.self)`, `.enableUpcomingFeature("NonisolatedNonsendingByDefault")`, `.strictMemorySafety()`); pins (Xcode: `*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`) |
| `*.xcodeproj/project.pbxproj` | `SWIFT_VERSION`, `IPHONEOS_DEPLOYMENT_TARGET`, `SWIFT_DEFAULT_ACTOR_ISOLATION`, `SWIFT_APPROACHABLE_CONCURRENCY`, `SWIFT_STRICT_CONCURRENCY` |
| `Info.plist`, `*.entitlements` | `NSAppTransportSecurity`, URL schemes, associated domains, keychain groups |
| `.swiftlint.yml`, `.swift-format` | House style: follow it. Commands: `swift build`, `swift test`, `swift format lint --strict -r Sources Tests`, `swiftlint lint --strict`, `xcodebuild -scheme <S> -destination '<D>' test` |

Read the isolation settings before writing `async` code, because they change what the same source means:

- Default isolation `MainActor`: every unannotated type and function in that target is `@MainActor`.
- `NonisolatedNonsendingByDefault` on (part of Xcode's Approachable Concurrency setting): a `nonisolated async` function runs on its caller's actor, and only `@concurrent` moves it to the concurrent pool. Off: every `nonisolated async` function runs on the concurrent pool.
- The deployment target decides availability: `@Observable` and SwiftData need iOS 17, `Mutex` iOS 18.

## Security rules in Swift

| ID | Use | Never |
|---|---|---|
| S1 | GRDB `fetchAll(db, sql: "… WHERE id = ?", arguments: [id])`, `db.execute(literal:)`, `SQLRequest(literal:)` (`literal:` binds interpolations); SQLite.swift `db.prepare(sql, bindings)`; Fluent `.filter(\.$email == email)`; SQLKit `\(bind: v)`, `\(ident: column)`; PostgresNIO `PostgresQuery` interpolation (binds); `NSPredicate(format: "name == %@", name)`; SwiftData `#Predicate`; `Subprocess.run(.path(…), arguments: […])` | `sql:` with `\(value)` in a `String`; `\(unsafeRaw:)`, PostgresNIO `\(unescaped:)`, Fluent `.sql(raw:)` or `.custom` with request data; `NSPredicate(format: "name == '\(name)'")`; `/bin/sh -c`; `evaluateJavaScript("f('\(x)')")` |
| S2 | `Decodable` with range checks in `init(from:)`; byte-size check before decoding; Vapor `try T.validate(content: req)` (`Validatable`) before `req.content.decode`; Hummingbird `request.decode(as:context:)` plus checks; deep links parsed into a closed `enum` | Trusting decoded ranges; `JSONSerialization` + `as!`; acting on raw `URL.query` |
| S3 | SwiftUI `Text(verbatim: value)`; Leaf `#(value)` (escapes); WKWebView values through `callAsyncJavaScript(_:arguments:in:contentWorld:)` | Leaf `#unsafeHTML(userValue)`; `loadHTMLString` built by interpolation; `NSAttributedString` HTML import (`.documentType: .html`) on untrusted input |
| S4 | `JSONDecoder` / `PropertyListDecoder` into concrete types; `NSKeyedUnarchiver.unarchivedObject(ofClass:from:)` with `NSSecureCoding` classes; `XMLParser` with `shouldResolveExternalEntities` left `false` | `unarchiveTopLevelObjectWithData` (deprecated), `requiresSecureCoding = false`, `NSObject.self` among the allowed classes; `PropertyListSerialization` result cast with `as!` |
| S5 | App-generated names (`UUID().uuidString`); component-wise resolve (below); `data.write(to:options: [.atomic, .completeFileProtection])`; `url.startAccessingSecurityScopedResource()` + `defer { url.stopAccessingSecurityScopedResource() }`; keep access across launches as `url.bookmarkData()`, not as a path string | `base.appending(path: clientName)` unchecked; `hasPrefix` on path strings; entry names from archives, share extensions or document pickers used as-is |
| S6 | Server: allowlist scheme and host, client with `redirectConfiguration: .disallow`, `response.body.collect(upTo:)` (below); URLSession: return `nil` from `urlSession(_:task:willPerformHTTPRedirection:newRequest:)` to refuse a redirect; app: require `url.scheme == "https"` before opening or loading a URL that came from outside | `HTTPClient.shared` (follows 20 redirects) or a default `req.client` (follows 5) on a URL from a request; `session.data(from: userURL)` with no size cap |
| S7 | Vapor `try req.auth.require(User.self)` behind `User.guardMiddleware()`; `try await req.jwt.verify(as: P.self)` where `P.verify(using:)` calls `exp.verifyNotExpired()`, `aud.verifyIntendedAudience(includes:)` and compares `iss.value`; app OAuth through `ASWebAuthenticationSession` with `callback: .https(host:path:)` (iOS 17.4+) and PKCE | `LAContext.evaluatePolicy` result as the only gate; OAuth redirects on a custom URL scheme without PKCE (any app can register the same scheme); client-side `isLoggedIn` flags |
| S8 | Owner filter in every query: `.filter(\.$owner.$id == user.requireID())`; entitlements decided on the server from StoreKit 2 signed data (`VerificationResult.jwsRepresentation` → App Store Server Library `SignedDataVerifier`) | Trusting ids from deep links or push payloads; purchase flags in `UserDefaults`; jailbreak detection as a control (a speed bump only; for attestation use `DCAppAttestService` verified by the server) |
| S9 | Vapor `try await req.password.async.hash(pw)` / `.async.verify(pw, created: digest)` (bcrypt); tokens: `SymmetricKey(size: .bits256)`, 32 bytes from `SystemRandomNumberGenerator` (`arc4random_buf` on Apple, `getrandom` on Linux) or `SecRandomCopyBytes`; store `SHA256.hash(data:)` of the token | Synchronous `req.password.hash` in a handler (bcrypt is slow by design and blocks the thread); `.plaintext` hasher outside tests; `SHA256` of a password; `==` on tokens |
| S10 | CryptoKit (`import Crypto` from swift-crypto on Linux): `AES.GCM.seal` / `ChaChaPoly.seal` without a `nonce:` argument, `HMAC<SHA256>.isValidAuthenticationCode`, `HKDF<SHA256>.deriveKey`, `Curve25519`, `P256`, `SecureEnclave.P256.Signing.PrivateKey`; default URLSession trust evaluation; pin with `NSPinnedDomains` | A nonce you manage; `Insecure.MD5`, `Insecure.SHA1`; CommonCrypto `CCCrypt`; `==` on MACs; a delegate that returns `.useCredential` for any `serverTrust` |
| S11 | Keychain `kSecClassGenericPassword` with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (background access: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`); server `Environment.get("KEY")` | `UserDefaults`, `Info.plist`, `.xcconfig`, string constants (the binary is readable); `kSecAttrAccessibleAlways` (deprecated); third-party API secrets inside the app at all (proxy through your server) |
| S12 | `Logger` with `privacy: .private(mask: .hash)` (dynamic strings are redacted by default, numbers are not); `.completeFileProtection` (the default class is only "until first unlock"); `URLResourceValues.isExcludedFromBackup`; `UIPasteboard.general.setItems(_:options: [.localOnly: true, .expirationDate: date])`; `.privacySensitive()`; cover the UI when `scenePhase != .active` (app-switcher snapshot); `isSecureTextEntry`; DTOs out of the API | `print` / `NSLog` of tokens or personal data; `privacy: .public` on user data; secrets in analytics or crash metadata; returning a Fluent `Model` that has `passwordHash` |
| S13 | Vapor `app.routes.defaultMaxBodySize` (default 16 KB), `body: .collect(maxSize: "1mb")`; Hummingbird `maxUploadSize` (default 2 MB); `guard let`, `indices.contains(i)`, `multipliedReportingOverflow(by:)`, `Int(exactly:)`; bounded task groups; rate limiting at the proxy or in your own middleware (neither Vapor nor Hummingbird ships one) | `!`, `try!`, `as!`, `array[i]`, `a * b`, `Int(double)` on external data: each traps, so each is a remote crash; `fatalError` on a request path |
| S14 | Fluent `req.db.transaction { tx in … }`; GRDB `dbQueue.write { db in … }` (one transaction); unique constraints; `Decimal` or integer cents | Check, `await`, then write on an actor (reentrancy); `Double` for money; prices taken from the client |
| S15 | Vapor `CORSMiddleware` with `allowedOrigin: .any(["https://app.example.com"])`, registered before `ErrorMiddleware`; `app.sessions.configuration.cookieFactory` returning `HTTPCookies.Value(string: id.string, isSecure: true, isHTTPOnly: true, sameSite: .lax)` (Vapor's default cookie is neither `Secure` nor `HttpOnly`); compare the `Origin` header on cookie-authenticated writes (Vapor ships no CSRF check); WKWebView `limitsNavigationsToAppBoundDomains = true` for untrusted pages | `allowedOrigin: .all` or `.originBased` with credentials; `loadFileURL(_:allowingReadAccessTo:)` with a broad directory for remote or user content |
| S16 | `do` / `catch` at the boundary; Vapor `Abort(.notFound)`; typed `throws(E)` for closed error sets; a failed Keychain, crypto or validation call means deny | `try?` on a security check; empty `catch {}`; server error text shown raw; stack traces or SQL in responses |
| S17 | `Package.resolved` committed; CI `swift build --force-resolved-versions` or `xcodebuild -onlyUsePackageVersionsFromResolvedFile`; `.binaryTarget(name:url:checksum:)` with `swift package compute-checksum`; read a plugin or macro package before approving its trust prompt | `.package(url: …, branch: "main")` in a release; `-skipPackagePluginValidation` or `-skipMacroValidation` for unreviewed packages; binary frameworks without a checksum |
| S18 | `Span`, `RawSpan`, `InlineArray`; `withUnsafeBytes { }` only after a `count` check (`load` is not bounds-checked in release builds) and with the value copied out; `.strictMemorySafety()` plus an `unsafe` marker and a written invariant on each use; `Unmanaged.passRetained` paired with exactly one `takeRetainedValue()` | A pointer that leaves its `withUnsafe…` closure (use after free); `unsafeBitCast`; `-Ounchecked`; `unowned(unsafe)`; `@unchecked Sendable` or `nonisolated(unsafe)` added to silence the compiler |
| S19 | ATS defaults (HTTPS, TLS 1.2+); only narrow `NSExceptionDomains`, each justified; App Sandbox on and minimal entitlements; `kSecUseDataProtectionKeychain: true` on macOS; `#if DEBUG` around developer tools | `NSAllowsArbitraryLoads`; `webView.isInspectable = true` in release; debug menus or verbose logs shipped |

### S1 — SQL, predicates and commands built from strings

GRDB's `sql:` takes a `String` (interpolation is injection); `literal:` takes `SQL` (interpolation binds). `NSPredicate(format:)` works the same way: `%@` binds, `\( )` splices.

```swift
// BAD: request data becomes SQL text, predicate text and a shell command line
let rows = try Player.fetchAll(db, sql: "SELECT * FROM player WHERE team = '\(team)' ORDER BY \(sort)")
request.predicate = NSPredicate(format: "name == '\(name)'")
process.arguments = ["-c", "git log \(path)"]            // executableURL is /bin/sh
// GOOD: values are bound; the sort column comes from a fixed map; no shell, and `--` ends the options
guard let column = ["score": "score", "name": "name"][sortKey] else { throw QueryError.unknownSort }
let players = try Player.fetchAll(
    db, sql: "SELECT * FROM player WHERE team = ? ORDER BY \(column) DESC LIMIT ?", arguments: [team, limit])
request.predicate = NSPredicate(format: "name == %@", name)
let log = try await Subprocess.run(
    .path("/usr/bin/git"), arguments: ["log", "-n", "20", "--", path], output: .string(limit: 64 * 1024))
```

### S11 · S7 — Tokens in the Keychain, biometrics bound to the item

`LAContext.evaluatePolicy` returns a `Bool` that a hooked process can flip. Bind the secret itself: the Keychain releases an item created with `SecAccessControl` only after the prompt (pass `kSecUseAuthenticationContext` when reading). `SecItem…` calls block, so call them off the main actor. Without biometrics, replace `kSecAttrAccessControl` with `kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.

```swift
// BAD: plaintext in a plist that is backed up; the biometric check guards nothing
UserDefaults.standard.set(refreshToken, forKey: "refreshToken")
if try await LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock") { unlock() }
// GOOD: device-only item, never synced or restored elsewhere, readable only with the currently enrolled biometry
func saveRefreshToken(_ token: Data, account: String) throws(KeychainError) {
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil) else { throw .accessControl }
    let key: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword, kSecUseDataProtectionKeychain as String: true,
        kSecAttrService as String: "com.example.app.auth", kSecAttrAccount as String: account]
    SecItemDelete(key as CFDictionary)
    let item = key.merging([kSecAttrAccessControl as String: access, kSecValueData as String: token]) { $1 }
    let status = SecItemAdd(item as CFDictionary, nil)
    guard status == errSecSuccess else { throw .status(status) }
}
```

### S10 — Server trust and CryptoKit

Write no trust delegate: default evaluation is correct. Pin only when the threat model demands it, and then ship two pins (current and backup key) and a rotation plan, or a certificate change locks every installed app out. Pin declaratively (iOS 14+): `Info.plist` → `NSAppTransportSecurity` → `NSPinnedDomains` → `<host>` → `NSPinnedLeafIdentities` / `NSPinnedCAIdentities` with `SPKI-SHA256-BASE64` entries, each the base64 SHA-256 of the DER SubjectPublicKeyInfo (hashing `SecKeyCopyExternalRepresentation` gives a different value that never matches). `AES.GCM.seal` has the same shape as `ChaChaPoly.seal` below. Create keys with `SymmetricKey(size: .bits256)` and keep them in the Keychain or the Secure Enclave.

```swift
// BAD: trusts any certificate; a fixed nonce breaks AES-GCM on the second message; == on a MAC leaks timing
completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: Data(repeating: 0, count: 12)))
if Data(HMAC<SHA256>.authenticationCode(for: body, using: key)) == receivedMAC { accept() }
// GOOD: seal() draws a fresh random nonce (`combined` = nonce + ciphertext + tag); the MAC check is constant-time
let sealed = try ChaChaPoly.seal(plaintext, using: key, authenticating: context).combined
let valid = HMAC<SHA256>.isValidAuthenticationCode(receivedMAC, authenticating: body, using: key)
```

### S2 · S3 · S8 — Deep links and web views

Any app or web page can open your URL, and any page in a web view can post messages. Both may only navigate: they never perform an action, and the destination screen still loads its data through the authenticated API. Prefer universal links (`applinks:` associated domain) to custom schemes. In a web view, cancel navigation to hosts outside an allowlist in `webView(_:decidePolicyFor:)`, and in `userContentController(_:didReceive:)` check `message.frameInfo.isMainFrame`, `message.frameInfo.securityOrigin.host` and the type of `message.body` before use.

```swift
// BAD: acts on whatever the URL says and crashes on a malformed one; user text is compiled as JavaScript
let items = URLComponents(url: url, resolvingAgainstBaseURL: false)!.queryItems!
api.transfer(to: items[0].value!, amountCents: Int(items[1].value!)!)
webView.evaluateJavaScript("showName('\(name)')")
// GOOD: scheme and host allowlisted; every parameter parsed into a closed type; anything else is nil and ignored
enum DeepLink: Equatable { case order(UUID), profile }
func parseDeepLink(_ url: URL) -> DeepLink? {
    guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
          c.scheme == "https", c.host == "app.example.com" else { return nil }
    let parts = c.path.split(separator: "/")
    switch (parts.first, parts.count) {
    case ("orders", 2): return UUID(uuidString: String(parts[1])).map(DeepLink.order)
    case ("profile", 1): return .profile
    default: return nil
    }
}
// GOOD: the value travels as an argument, never as source text
_ = try await webView.callAsyncJavaScript("showName(name)", arguments: ["name": name], in: nil, contentWorld: .page)
```

### S2 · S13 — Decoding external data without crashing

`Codable` checks types, not ranges. A force unwrap, an out-of-range index or an integer overflow on decoded data terminates the process: on a server that is a denial of service for every user.

```swift
// BAD: one malformed or huge body crashes the process
let order = try! JSONDecoder().decode(Order.self, from: body)
let total = order.lines[0].quantity * priceCents[order.lines[0].sku]!
// GOOD: ranges checked inside init(from:), which also bounds later arithmetic; size cap before decoding
struct Order: Decodable {
    struct Line: Decodable { let sku: String; let quantity: Int }   // the price comes from the server, never the body
    let lines: [Line]
    private enum CodingKeys: String, CodingKey { case lines }
    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        lines = try c.decode([Line].self, forKey: .lines)
        guard (1...100).contains(lines.count),
              lines.allSatisfy({ (1...999).contains($0.quantity) && (1...64).contains($0.sku.utf8.count) })
        else { throw DecodingError.dataCorruptedError(forKey: .lines, in: c, debugDescription: "out of range") }
    }
}
guard body.count <= 64 * 1024 else { throw APIError.tooLarge }
let order = try JSONDecoder().decode(Order.self, from: body)
```

### S6 — Fetching a URL that came from a request

An allowlisted host can still redirect the server to `http://169.254.169.254/`, so turn redirects off. `execute(_:timeout:)` stops counting when the response head arrives; only `timeout.read` limits a stalled body. If the feature must reach arbitrary hosts (customer webhooks), send it through an egress proxy that blocks private addresses.

```swift
// BAD: any host, redirects followed, no deadline
let page = try await req.client.get(URI(string: input.url))
// GOOD: in configure.swift, before the client is first used
app.http.client.configuration.redirectConfiguration = .disallow
app.http.client.configuration.timeout.read = .seconds(5)
// GOOD: exact host allowlist, deadline, size cap
func fetchImage(_ raw: String, on app: Application) async throws -> ByteBuffer {
    guard let parts = URLComponents(string: raw), parts.scheme == "https", parts.port == nil,
          let host = parts.host, allowedHosts.contains(host), let url = parts.string else { throw Abort(.badRequest) }
    let response = try await app.http.client.shared.execute(HTTPClientRequest(url: url), timeout: .seconds(5))
    guard response.status == .ok else { throw Abort(.badGateway) }
    return try await response.body.collect(upTo: 5 * 1024 * 1024)
}
```

### S5 — Paths from outside

`resolvingSymlinksInPath()` leaves a link unresolved when its target, or the last path component, does not exist yet, so a containment check on the resolved path passes and the later write follows the link out of the directory. Refuse symlinks component by component, or better, store under a name you generate and keep the client's name as metadata.

```swift
// BAD: "../../Library/Preferences/x.plist", or an archive entry that is a symlink, escapes the base
let target = base.appending(path: clientName)
// GOOD: no empty, "." or ".." component, and nothing below `base` is a symlink, dangling ones included
func resolve(_ relative: String, in base: URL) throws(PathError) -> URL {
    var url = base
    for part in relative.split(separator: "/", omittingEmptySubsequences: false) {
        guard !part.isEmpty, part != ".", part != "..", !part.utf8.contains(0) else { throw .invalidComponent }
        url = url.appending(path: part)
        guard (try? FileManager.default.destinationOfSymbolicLink(atPath: url.path)) == nil else { throw .symbolicLink }
    }
    return url
}
```

### S8 · S16 — Server handlers (Vapor)

```swift
// BAD: no owner check (any user reads any note), spliced SQL, three crashes, and the model leaks every column
app.get("notes", ":id") { req async throws -> Note in
    let id = req.parameters.get("id")!
    return try await (req.db as! any SQLDatabase).raw("SELECT * FROM notes WHERE id = '\(unsafeRaw: id)'").first(decoding: Note.self)!
}
// GOOD: authenticated group, typed parameter, owner-scoped query, 404 for "not yours", DTO out
protected.get("notes", ":id") { req async throws -> NoteDTO in
    let user = try req.auth.require(User.self)
    guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.badRequest) }
    guard let note = try await Note.query(on: req.db)
        .filter(\.$id == id).filter(\.$owner.$id == user.requireID()).first()
    else { throw Abort(.notFound) }
    return NoteDTO(id: id, title: note.title)
}
```

Writes add `try CreateNote.validate(content: req)` before `req.content.decode(CreateNote.self)` and a body limit (`app.on(.POST, "notes", body: .collect(maxSize: "16kb"))`). Raw SQL uses `\(bind:)` for values and `\(ident:)` for names.

## Performance rules in Swift

| ID | Do | Avoid |
|---|---|---|
| P1 | Profile a Release build on a real device with Instruments; `OSSignposter` intervals around the suspect code; MetricKit for hangs and launch times from the field (`MetricManager` on iOS 27+; `MXMetricManager`, deprecated in 27.3, below that); templates App Launch (launch time), Animation Hitches (scrolling), Leaks or Xcode's memory graph (retain cycles); package-benchmark for libraries and servers | Conclusions from Debug builds or the Simulator |
| P2 | `Set` / `Dictionary` for membership and lookup; `Dictionary(grouping:by:)`; sort once | `array.contains` or `firstIndex(of:)` inside a loop; `removeFirst()` in a loop (O(n) each); `String.count` or `index(_:offsetBy:)` in a loop (`String` is not random-access) |
| P3 | `struct` values; `reserveCapacity(_:)`; `ContiguousArray` for class elements; `InlineArray<N, T>` for small fixed sizes; `final class` and `private` (static dispatch); generics or `some P`; `~Copyable` types and `UniqueArray` for unique ownership | `any P` existentials on hot paths (boxing, dynamic dispatch); structs with many reference fields copied in loops (one retain per field); strong `self` in a stored closure or a long-running `Task` (retain cycle, leak): capture `[weak self]` (`unowned` only when the closure cannot outlive `self`), declare `weak var delegate`, cancel stored tasks in `deinit` |
| P4 | Mutate in place: `dict[k, default: []].append(x)`, `inout` parameters; `isKnownUniquelyReferenced(&storage)` before mutating your own copy-on-write storage; `lazy` chains; `String.utf8` for ASCII scanning; `autoreleasepool { }` around each pass of a loop that calls Objective-C or Foundation APIs | Copy out, mutate, write back; `array = array + [x]`; `map` / `filter` chains over large arrays; a long-lived `Substring` (keeps the whole base string alive: store `String(sub)`) |
| P5 | `URLSession.bytes(for:)` or `download(for:)`; `url.lines`; `AsyncStream` with `.bufferingNewest(n)`; Vapor `body: .stream`; Fluent `.chunk(max:)` | `Data(contentsOf:)` or `String(contentsOf:)` on large or remote content (also synchronous I/O); `AsyncStream` with the default `.unbounded` policy |
| P6 | Fluent `.with(\.$items)` (eager load) and `models.create(on: db)`; Core Data `relationshipKeyPathsForPrefetching`, `NSBatchInsertRequest`, `fetchBatchSize`; SwiftData `FetchDescriptor.relationshipKeyPathsForPrefetching`, `propertiesToFetch`; GRDB: all inserts inside one `write` | Fluent `$items.get(on:)` in a loop; touching a relationship per row in a loop or `ForEach` (one fault = one query); one `save()` per row |
| P7 | `fetchLimit`, `.limit(n)`, `.range(..<50)`; indexes for filter and sort columns; GRDB `DatabasePool` for concurrent reads; Fluent `maxConnectionsPerEventLoop`, `connectionPoolTimeout`; writes in `performBackgroundTask` or a `@ModelActor` | Unbounded fetches; `@Query` without a predicate on a large table; fetch all then `filter` in Swift; long write transactions on the main actor |
| P8 | One long-lived `URLSession` built from a `URLSessionConfiguration` with timeouts and a `URLCache`; server `ETag` / `Cache-Control`; `URLSessionConfiguration.background(withIdentifier:)` for large transfers; one `HTTPClient` per server process | A `URLSession` per request (no connection reuse; leaks until invalidated); `.reloadIgnoringLocalCacheData` everywhere; polling |
| P9 | `async` / `await`; CPU work in a `@concurrent` function or `Task.detached`; bounded task groups; SwiftNIO `try await NIOThreadPool.singleton.runIfActive { blocking() }` | `DispatchSemaphore.wait`, `DispatchGroup.wait`, `Thread.sleep` or synchronous I/O in async code; `.wait()` on an `EventLoopFuture` on an event loop; one child task per element of an unbounded input |
| P10 | `actor` for shared mutable state; `Mutex` or `OSAllocatedUnfairLock` (iOS 16+) for short synchronous sections; re-check state after every `await` | A lock held across `await`; heavy work on `@MainActor` |
| P11 | `timeoutIntervalForRequest` (default 60 s) and `timeoutIntervalForResource` (default 7 days: set it); AsyncHTTPClient `execute(_:timeout:)` plus `configuration.timeout.read` for the body; `try Task.checkCancellation()` in loops; `withTaskCancellationHandler`; SwiftUI `.task { }` (cancelled when the view disappears); `withTaskCancellationShield` only for cleanup | `Task { }` that nothing stores or cancels; catching and ignoring `CancellationError`; retrying non-idempotent requests |
| P12 | `NSCache` with `totalCostLimit` and `countLimit`; key includes the user id; clear on logout and on `UIApplication.didReceiveMemoryWarningNotification` | `[URL: UIImage]` as a cache (never evicts); caching full-size decoded images |
| P13 | Launch: only what the first frame needs; SDK setup and prefetching after it; `BGTaskScheduler` or a server job for slow work | Synchronous Keychain, disk or network work in `App.init` or `application(_:didFinishLaunchingWithOptions:)` |
| P14 | Release = `-O` with whole-module optimization (`swift build -c release` passes both; Xcode `SWIFT_COMPILATION_MODE = wholemodule`); `-Osize` only when binary size is the measured goal | Measuring `-Onone`; `-Ounchecked` (removes overflow and bounds traps: S18) |
| P15 | `@Observable` models; stable `Identifiable` ids; `List` or `LazyVStack`; `.task(id:)`; downsample off the main actor with `CGImageSourceCreateThumbnailAtIndex` + `kCGImageSourceThumbnailMaxPixelSize` or `UIImage.preparingThumbnail(of:)`; UIKit `UICollectionView.CellRegistration`, `dequeueConfiguredReusableCell(using:for:item:)`, `UICollectionViewDataSourcePrefetching`, diffable data sources | `ObservableObject` with many `@Published`; `id: \.self` on non-unique values or `UUID()` made in `body`; `AnyView`; `VStack` + `ForEach` for long content; sorting, filtering or formatter creation in `body`; full-size images in small cells; `reloadData()` for one change |
| P16 | `OSSignposter` + `Logger`; MetricKit; `swift package benchmark baseline compare <name>`; XCTest `measure(metrics:)` | Removing validation or authorization to save time |

### P9 · P11 — Blocking and unbounded fan-out

Tools report a hang once the main run loop is unresponsive for 250 ms. A blocked cooperative-pool thread is worse: the pool has about one thread per core, so a few `semaphore.wait()` calls stall every task in the process. On SwiftNIO the same rule protects the event loop.

```swift
// BAD: decoding runs on the main actor (hang); the semaphore parks a thread while it waits for async work
@MainActor func show(_ data: Data) throws {
    let done = DispatchSemaphore(value: 0)
    Task { await upload(data); done.signal() }
    done.wait()
    items = try JSONDecoder().decode([Item].self, from: data)
}
// GOOD: CPU work in a @concurrent function (before 6.2: `nonisolated func … async`); only the assignment is on the main actor
@concurrent func decodeItems(_ data: Data) async throws -> [Item] {
    try JSONDecoder().decode([Item].self, from: data)
}
@MainActor func show(_ data: Data) async throws { items = try await decodeItems(data) }
// BAD: one child task per input: 10 000 inputs are 10 000 concurrent requests
for input in inputs { group.addTask { try await work(input) } }
// GOOD: at most `limit` in flight; the group cancels the rest when one throws or the caller is cancelled
func mapBounded<T: Sendable, R: Sendable>(_ inputs: [T], limit: Int,
                                          _ work: @escaping @Sendable (T) async throws -> R) async throws -> [R] {
    try await withThrowingTaskGroup(of: R.self) { group in
        var results: [R] = []
        for (index, input) in inputs.enumerated() {
            if index >= limit, let done = try await group.next() { results.append(done) }
            group.addTask { try await work(input) }
        }
        for try await done in group { results.append(done) }
        return results
    }
}
```

Results arrive in completion order. For a deadline on arbitrary async work, race it against `Task.sleep(for:)` in a task group, take `group.next()`, then call `group.cancelAll()`; this works only if the work reacts to cancellation.

### P5 · P11 — Continuations and streams

A continuation must resume exactly once on every path: twice is a crash, never is a task that hangs forever and leaks. `onCancel` can run before `start`, so `cancel()` must make the callback fire in that case too.

```swift
// BAD: resumes twice when the callback delivers data and an error, never when it delivers neither
operation.start { data, error in
    if let error { continuation.resume(throwing: error) }
    if let data { continuation.resume(returning: data) }
}
// GOOD: one resume per path; cancelling the task cancels the underlying operation
func fetch(_ operation: LegacyOperation) async throws -> Data {
    try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
            operation.start { data, error in
                if let data, error == nil { continuation.resume(returning: data) } else {
                    continuation.resume(throwing: error ?? URLError(.badServerResponse))
                }
            }
        }
    } onCancel: { operation.cancel() }
}
// GOOD: bounded buffer (the default policy is .unbounded); the producer stops when the consumer goes away
let (stream, continuation) = AsyncStream.makeStream(of: Sample.self, bufferingPolicy: .bufferingNewest(64))
continuation.onTermination = { _ in sensor.stop() }
```

### P2 · P4 — Collections, copy-on-write and strings

An array is copied when it is mutated while a second reference exists: copying a value out of a dictionary, changing it and writing it back copies it on every pass (measured: 63 ms against 0.3 ms for 20 000 appends, `-O`, arm64). `String` indexes grapheme clusters, so `count` and `index(_:offsetBy:)` are O(n): scan ASCII formats with `line.utf8`.

```swift
// BAD: O(n²) twice: `contains` and `+` per pass; the grouped array is copied per pass
for id in ids where !unique.contains(id) { unique = unique + [id] }
for (key, value) in pairs { var list = byKey[key] ?? []; list.append(value); byKey[key] = list }
// GOOD: O(n): Set membership and presized storage; in-place mutation through the subscript
var seen = Set<String>(minimumCapacity: ids.count)
var unique: [String] = []
unique.reserveCapacity(ids.count)
for id in ids where seen.insert(id).inserted { unique.append(id) }
for (key, value) in pairs { byKey[key, default: []].append(value) }
```

### P15 — SwiftUI invalidation and identity

With `ObservableObject`, any `@Published` change re-evaluates every observing view; with `@Observable`, a view re-evaluates only when a property it read changes. Keep `body` free of I/O, sorting and formatter creation; debug with `let _ = Self._printChanges()` and the SwiftUI Instruments template.

```swift
// BAD: whole-object invalidation; index ids and AnyView defeat diffing; VStack builds every row at once
final class Store: ObservableObject { @Published var rows: [Row] = []; @Published var query = "" }
ScrollView { VStack { ForEach(store.rows.indices, id: \.self) { i in AnyView(RowView(row: store.rows[i])) } } }
// GOOD: per-property observation, ids from the data (Row: Identifiable), lazy rows, work tied to the view's lifetime
@MainActor @Observable final class FeedModel {
    var rows: [Row] = []
    var query = ""
    func search() async {
        let found = await service.search(query, limit: 50)
        if !Task.isCancelled { rows = found }                 // a superseded search must not overwrite newer rows
    }
}
struct FeedView: View {
    @State private var model = FeedModel()
    var body: some View {
        List(model.rows) { row in RowView(row: row) }
            .task(id: model.query) { await model.search() }   // cancelled and restarted when query changes
    }
}
```

## Concurrency model

- Tasks run on a cooperative pool with about one thread per core; `await` is the only point where a task gives its thread up. Parallelism comes from child tasks (`async let`, task groups) and from different actors running at once.
- Only `Sendable` values, or values the sender gives up (`sending`), cross isolation boundaries. Mutable shared state lives in an `actor`, on `@MainActor`, or behind `Mutex`. Fix a Swift 6 data-race error by changing ownership, not with `@unchecked Sendable` or `nonisolated(unsafe)`.
- `Task { }` inherits the current actor and priority but is unstructured: nothing cancels or awaits it unless you keep the handle, and an error it throws is dropped unless you read `.value`. `Task.detached` inherits nothing. Prefer `async let` and task groups: children are cancelled and awaited with their parent.
- Cancellation is cooperative: nothing stops until code calls `try Task.checkCancellation()`, reads `Task.isCancelled`, or awaits something that does.
- Classic deadlocks: `DispatchQueue.main.sync` from the main thread; `semaphore.wait()` for async work; a continuation that is never resumed.
- Server: Hummingbird 2 and Vapor `async` handlers run as tasks on the cooperative pool; `EventLoopFuture` callbacks run on SwiftNIO event loops. Neither may block.

The classic race is actor reentrancy. An actor serializes access, not your logic: every `await` inside an actor method lets other calls run, so state read before the `await` is stale after it.

```swift
// BAD: two callers both miss the cache before either download finishes: duplicate work, and a check-then-act race
if let hit = cache[url] { return hit }
cache[url] = try await download(url)
// GOOD: the in-flight task is recorded before the first await, so concurrent callers share one download
actor Downloader {
    private var inFlight: [URL: Task<Data, any Error>] = [:]
    func data(for url: URL) async throws -> Data {
        if let running = inFlight[url] { return try await running.value }
        let task = Task { try await download(url) }
        inFlight[url] = task
        defer { inFlight[url] = nil }
        return try await task.value
    }
}
```

## Errors and resources

- `throws` with `do` / `catch` at the boundary (view model, route handler); typed `throws(E)` when callers must handle a closed set; `Result` only at callback boundaries.
- `try?` only where `nil` is a correct outcome. Never on Keychain writes, crypto, validation or database writes: handle the error or deny (S16).
- Cleanup goes in `defer`, right after the acquisition: file handles, security-scoped access, signpost intervals. From 6.4 a `defer` may `await`; `deinit` cannot, so cancel stored tasks there and call `finishTasksAndInvalidate()` on a `URLSession` that has a delegate.

## Frameworks and architecture fit

| Style | Framework | Pick when |
|---|---|---|
| App UI, declarative | SwiftUI + Observation (`@Observable`, iOS 17+) | Default for new apps |
| App UI, imperative | UIKit (compositional layout, diffable data sources) | Existing UIKit code; fine control of scrolling, text or camera; mix through `UIHostingController` / `UIViewRepresentable` |
| App architecture, light | MVVM: one `@MainActor @Observable` model per screen, services injected as protocols | Most apps |
| App architecture, unidirectional | The Composable Architecture 1.x (`@Reducer`, `@ObservableState`, `TestStore`, `@Dependency`) | A large team that wants exhaustive state tests and already knows it; costs macros and build time |
| Full-stack server | Vapor 4 with Fluent, Leaf, JWT, Queues | Largest ecosystem. Vapor 5 is beta: start no production service on it yet |
| Minimal server | Hummingbird 2 (`HummingbirdAuth`, `HummingbirdFluent`, swift-jobs) | Small services and functions; structured concurrency throughout; few dependencies |
| Contract-first | swift-openapi-generator (transports for URLSession, AsyncHTTPClient, Vapor, Hummingbird); gRPC Swift 2 | The API is defined in OpenAPI or protobuf |

Companions: persistence SwiftData (simple models, iOS 17+), Core Data (mature, batch operations), GRDB (SQL control, WAL, migrations); server data Fluent or PostgresNIO `PostgresClient`; HTTP client `URLSession` (apps), AsyncHTTPClient (servers); tests Swift Testing, XCTest for UI tests, `VaporTesting`, `HummingbirdTesting`; event streams `AsyncSequence`, `AsyncStream`, `Observations` and swift-async-algorithms (`debounce`, `merge`) in new code, Combine where the project already uses it.

- **SwiftUI**: `@State` owns an `@Observable` model, `@Bindable` edits it, `@Environment` injects it. `@StateObject` and `@Published` belong to the older `ObservableObject` model: never mix both on one type.
- **Vapor**: register `CORSMiddleware` before `ErrorMiddleware`; set `app.routes.defaultMaxBodySize`; group routes under an authenticator plus `User.guardMiddleware()`; return DTOs, never `Model`s.
- **Hummingbird**: it has no validation layer, so validate in `init(from:)`; lower `maxUploadSize` in your `RequestContext` when 2 MB is too much; authenticate with `HummingbirdAuth` middleware.

Feature-modular app: features depend on Domain protocols, and only the app target knows Data. Each target's `dependencies:` list is the boundary; `swift build --explicit-target-dependency-import-check error` rejects an undeclared import.

```text
App/                        # app target = composition root: builds the object graph, owns Info.plist and entitlements
Packages/
  Domain/                   # entities, use cases, repository protocols; imports Foundation only
  Data/                     # depends on Domain: API client, GRDB / SwiftData stores, KeychainStore
  DesignSystem/             # reusable SwiftUI components
  Features/Sources/FeedFeature/  CheckoutFeature/    # depend on Domain + DesignSystem; never on Data or each other
```

Layered Vapor or Hummingbird service:

```text
Sources/App/
  entrypoint.swift  configure.swift  routes.swift    # composition: middleware order, database, limits
  Controllers/  DTOs/                                # HTTP only: authenticate, validate, DTO in and out
  Services/NoteService.swift                         # business rules and transactions
  Repositories/  Models/  Migrations/                # repository protocol + Fluent implementation: the only place with queries
Tests/AppTests/NoteControllerTests.swift
```

## Verify

```bash
swift format lint --strict --recursive Sources Tests     # pass: no output, exit 0
swiftlint lint --strict                                  # pass: 0 violations; force_try and force_cast are on by default, add force_unwrapping to opt_in_rules
swift build                                              # targets in language mode 6: data-race diagnostics are errors
swift test --parallel --enable-code-coverage             # Swift Testing and XCTest; --show-codecov-path prints the report path
swift test --sanitize thread                             # also: address, undefined
swift build --force-resolved-versions                    # fails when Package.resolved does not match the manifest
swift package show-dependencies                          # review every new package and its origin (S17)
swift build -c release -Xswiftc -strict-memory-safety    # lists every unsafe construct as a warning
xcodebuild test -scheme App -destination 'platform=iOS Simulator,name=<device>' -onlyUsePackageVersionsFromResolvedFile
swift package benchmark                                  # package-benchmark; targets live in Benchmarks/
swift package benchmark baseline compare main            # after `swift package --allow-writing-to-package-directory benchmark baseline update main`
xcrun xctrace record --template 'Time Profiler' --time-limit 30s --output run.trace --launch -- .build/release/App
```

`xcrun xctrace list templates` names the other templates. Make warnings fail one target with `.treatAllWarnings(as: .error)` in its `swiftSettings` (tools version 6.2+). Static security analysis: CodeQL `codeql/swift-queries` where the repository uses it (it supported Swift 5.4–6.3 when checked). Hostile-input tests are parameterized in Swift Testing: `@Test(arguments: ["../x", "", "a/../b"]) func rejects(_ name: String) { #expect(throws: PathError.self) { try resolve(name, in: base) } }`.

## Checklist

1. No secret, token or key is in `UserDefaults`, a plist, source or logs; Keychain items use a `…ThisDeviceOnly` class, and biometric gates use `SecAccessControl`.
2. No trust delegate accepts every certificate; `NSAllowsArbitraryLoads` is absent; any pinning has a backup pin; server-side fetches of outside URLs use a host allowlist with redirects off; encryption is `AES.GCM` or `ChaChaPoly` without a caller-supplied nonce; MACs are checked with `isValidAuthenticationCode`.
3. Every SQL statement, predicate, subprocess call and `callAsyncJavaScript` receives data as arguments; sort columns come from a fixed map.
4. No `!`, `try!`, `as!`, unchecked index or unchecked arithmetic touches data from a request, file, deep link, push payload or web view.
5. Every decoded external type checks sizes and ranges; request bodies have a byte limit.
6. Deep links and web-view messages are parsed into closed types, only navigate, and never carry authority.
7. Every server route authenticates and filters by the caller's id; responses are DTOs; purchases and entitlements are verified on the server.
8. No semaphore, `Thread.sleep` or synchronous I/O runs in async code, on the main actor or on an event loop; CPU work leaves the main actor.
9. Fan-out is bounded; stored tasks are cancelled; every continuation resumes exactly once; every `AsyncStream` has a buffering policy.
10. Fetches have a limit; relationships are prefetched; lists use `List` / `LazyVStack` with stable ids; images are downsampled off the main actor.
11. `Package.resolved` is committed; the build, tests and linters above ran, and their results are in the report.
