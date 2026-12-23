# Dart and Flutter — secure and fast

Read this whenever you write or review Dart: a Flutter app (mobile, desktop, web), a Dart package, or a Dart server (Shelf, Dart Frog, Serverpod).
If a dedicated Flutter skill is installed, use it together with this file for depth: this file sets the bar and gives the exact APIs for the 36 rules.

**Contents:** [Orient](#orient) · [Security rules](#security-rules-in-dart-and-flutter) · [Performance rules](#performance-rules-in-dart-and-flutter) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks and architecture fit](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

**Baseline** (checked 2026-12)

| Item | Current |
|---|---|
| Flutter | 3.50.4 stable (3.50 released 2026-11-11; previous stables 3.47 Aug, 3.44 May, 3.41 Feb 2026). Security fixes go only to the current stable: stay on it |
| Dart | 3.14.4 (bundled with Flutter 3.50). Language by version: null-aware collection elements 3.8, dot shorthands 3.10, private named parameters 3.12, primary constructors 3.13 (and `final` / `var` on ordinary parameters became an error), no new syntax in 3.14 (`dart migrate` added). A feature works only when `environment: sdk:` in `pubspec.yaml` allows that version |
| Macros / augmentations | Macros were cancelled (January 2025). Augmentations are still an experiment flag. Code generation with `build_runner` is the supported path |
| Design libraries | Flutter 3.50 deprecates `package:flutter/material.dart` and `cupertino.dart` in favour of `package:material_ui/material_ui.dart` (1.14.0) and `package:cupertino_ui/cupertino_ui.dart` (1.1.8). Keep the import style the project already uses; migrate with `dart fix --apply --code=migrate_design_widgets` only when asked. `package:flutter/widgets.dart` is unaffected |
| Renderer | Impeller: iOS (only renderer); Android API 29+ (default; older or non-Vulkan devices fall back to the legacy OpenGL renderer); macOS, Linux, Windows (default since 3.47). Web: Skia through CanvasKit or Skwasm. Impeller precompiles its shaders at engine-build time, so it has no runtime shader compilation; when a first-run animation janks on mobile, confirm the app has not been switched off Impeller (`io.flutter.embedding.android.EnableImpeller` = `false` in `AndroidManifest.xml`, or `--no-enable-impeller`) |
| Threads | UI and platform threads are merged by default: Android and iOS since 3.29, macOS and Windows 3.35, Linux 3.41. Dart code on the root isolate now runs on the platform main thread: a blocked isolate also blocks native input handling |
| Web | `flutter build web --wasm` (since 3.24; a JavaScript build is emitted as the fallback). Wasm deferred loading: `--enable-wasm-deferred-loading` (3.50+) |
| Native dependencies | Swift Package Manager is on by default since 3.44 (CocoaPods is in maintenance mode and its registry has been read-only since 2026-12-02, so a CocoaPods-only plugin gets no new versions there; Flutter still falls back to it per plugin). Build hooks (`hook/build.dart`, formerly "native assets") are stable since Dart 3.10 |
| Package manager | `pub` (`flutter pub …` in apps, `dart pub …` in pure Dart); pub workspaces since Dart 3.6 (`workspace:` in the root, `resolution: workspace` in members); `melos` 8.x builds on them |
| Formatter, fixes, lints | `dart format`, `dart fix`, `dart analyze` / `flutter analyze` with `flutter_lints` 6.0.0 (apps), `lints` 6.1.0 (pure Dart) or the stricter `very_good_analysis` 11.1.0 |
| Tests | `flutter_test` (unit, widget, golden), `integration_test` (both from the SDK: `sdk: flutter`), `patrol` 4.12 (native UI), `mocktail` 1.0.5 |
| Dependency audit | `dart pub get` prints GitHub Advisory Database advisories for resolved packages; `osv-scanner scan -L pubspec.lock`; `dart pub outdated` |
| Profiler, benchmark | Flutter DevTools: Performance (frame chart, "Track widget builds"), CPU profiler, Memory (Profile Memory, Diff Snapshots, Trace Instances), Network, App size. Benchmarks: `integration_test` `traceAction` + `flutter drive --profile`; `benchmark_harness` 2.4 for pure Dart |

The project's manifest decides; this table only tells you what is current.

## Orient

| File | Tells you |
|---|---|
| `pubspec.yaml`, `pubspec.lock` | `environment: sdk:` / `flutter:` constraints (they set the language version), dependencies, `hooks:`; `workspace:` (or a `melos.yaml`) marks a monorepo: run commands from its root. The lockfile holds the exact resolved versions and is the truth for "which dio / go_router / riverpod" |
| `analysis_options.yaml` | Lint set (`include: package:flutter_lints/flutter.yaml`), strict modes, formatter page width |
| `.fvmrc`, `.tool-versions` | Pinned Flutter SDK (run `fvm flutter …` when `.fvmrc` exists) |
| `android/app/src/main/AndroidManifest.xml`, `ios/Runner/Info.plist`, `ios/Runner/*.entitlements` | Permissions, exported components, backup rules, cleartext / App Transport Security settings, URL schemes, associated domains |
| `build.yaml`, `*.g.dart`, `*.freezed.dart` | Code generation is in use: never edit generated files, rerun the generator |

```bash
flutter --version && flutter pub get      # dart pub get in a pure Dart package
dart run build_runner build               # only when the project generates code (--delete-conflicting-outputs is obsolete)
flutter analyze && flutter test
```

## Security rules in Dart and Flutter

The app binary is in the attacker's hands: every string, key, endpoint and check compiled into it can be read or patched out. **The only real control is the backend** (S7, S8, S14). Everything on the device is defence in depth.

| ID | Use | Never |
|---|---|---|
| S1 | sqflite `db.query(t, where: 'id = ?', whereArgs: [id])`, `db.rawQuery(sql, [args])`; drift typed queries or `customSelect(sql, variables: [Variable.withInt(id)], readsFrom: {t})`; server `conn.execute(Sql.named('… WHERE id = @id'), parameters: {'id': id})` (`package:postgres`); `Process.run('git', ['log', '--', path])` | `'$value'` inside SQL; a sort column taken from input; `Process.run(cmd, args, runInShell: true)`; `sh -c` |
| S2 | Decode into typed models: `@JsonSerializable(checked: true)` (a wrong type throws `CheckedFromJsonException`), `@JsonKey(unknownEnumValue: Status.unknown)` on enums, or `freezed`; then check ranges and lengths in `factory X.fromJson` before returning (`throw const FormatException(…)`). Validate every route / deep-link parameter and every platform-channel argument on both sides. Server-side request DTOs add `disallowUnrecognizedKeys: true` | `TextFormField.validator` as a control (it is user experience; the server validates again); `json['a']['b']` chains on `dynamic`; `int.parse` on a route parameter that no pattern has checked (it throws; validate in `redirect` or use `int.tryParse`) |
| S3 | `Text` / `SelectableText` never interpret markup. HTML and markdown renderers (`flutter_widget_from_html`, `flutter_html`, `flutter_markdown_plus`) and WebViews do: sanitize on the server and route link taps (`onTapUrl`, `onLinkTap`, `onTapLink` respectively) through an https allowlist. Server-rendered HTML: `const HtmlEscape().convert(s)` (`dart:convert`) | Remote or user HTML in `loadHtmlString`; `runJavaScript('f("$userValue")')`; `launchUrl(Uri.parse(untrusted))` without a scheme check |
| S4 | `jsonDecode` (data only) into a typed model; reject a body above your size cap before decoding | Building objects by a type name from input; `dart:mirrors` (deprecated in 3.14); loading downloaded code (`Isolate.spawnUri`, remote JavaScript in a WebView) |
| S5 | `path_provider`: `getApplicationSupportDirectory()` for private data, `getTemporaryDirectory()` for cache. Name files yourself; if a name must be honoured: `p.basename(name)` then `p.isWithin(base, p.canonicalize(p.join(base, name)))` (`package:path`), also for every archive entry (skip symlink entries) | A server- or user-supplied filename joined into a path; sensitive files on shared / external storage |
| S6 | When the app loads a user-supplied URL (link preview, avatar): https only, host allowlist, timeouts, a client without the auth interceptor. Server-side Dart: resolve with `InternetAddress.lookup`; reject `isLoopback`, `isLinkLocal`, `isMulticast` and, by comparing `rawAddress`, the private, unique-local and unspecified ranges (there is no `isPrivate`); connect to the checked address through `HttpClient.connectionFactory` (for https it must return a `SecureSocket.secure(socket, host: uri.host)`: a plain socket is not upgraded to TLS); `request.followRedirects = false` and re-check each hop | The API client (with its `Authorization` header) fetching an arbitrary URL; checking the DNS answer and then connecting by hostname (it resolves again) |
| S7 | OAuth 2 / OIDC authorization code + PKCE in the system browser (`flutter_appauth`); short-lived access token in memory, refresh token in `flutter_secure_storage`, rotated on every refresh; logout = server revoke + `deleteAll()` | Login for a third-party provider inside a WebView; decoding a JWT in the app as an authorization decision; roles read from local storage |
| S8 | The server checks this user's right to this object on every request. `GoRouter.redirect` guards and hidden buttons are user experience | Trusting an id from a deep link, a push payload or `state.extra`; an "is admin" flag evaluated only in Dart |
| S9 | The app sends the password once over TLS and stores nothing. Server-side Dart: `Argon2id(parallelism: …, memory: …, iterations: …, hashLength: 32)` from `package:cryptography` (parameters: `references/auth-identity.md`) or an identity provider; compare secrets with `constantTimeBytesEquality.equals(a, b)` (`package:cryptography/helpers.dart`) | A password or PIN in preferences; `sha256.convert(utf8.encode(password))`; `==` on MACs or tokens; reset codes from `Random()` |
| S10 | `Random.secure()` for anything unguessable. `package:cryptography` 2.9.0 (last release 2025-11): `AesGcm.with256bits()` or `Chacha20.poly1305Aead()`; `encrypt()` creates a fresh nonce when none is passed. `package:crypto` 3.0.8 (dart-lang) for SHA-2 / HMAC. Keys live in Keystore / Keychain. `pointycastle` 4.0.0 (last release 2025-02) only for an algorithm missing elsewhere | `badCertificateCallback` returning `true`; `Random()` for tokens, ids or nonces; a key or IV constant in Dart; `package:encrypt` (last release 2023-09) with a fixed IV; MD5 / SHA-1 |
| S11 | Secrets stay on the backend; the app holds only per-user tokens, in `flutter_secure_storage`. Public configuration (base URL, public keys) through `--dart-define-from-file=config/prod.json` | API secrets or signing keys in Dart source, assets, `--dart-define`, `.env` files bundled by `flutter_dotenv`, or `envied` (obfuscated is not secret); tokens in `SharedPreferences`, Hive or plain files; `--obfuscate` as protection for a secret |
| S12 | Ask the API only for the fields a screen shows. Encrypt a sensitive local database: `sqflite_sqlcipher` `openDatabase(path, password: key)`, or drift on `package:sqlite3` 3.x with `hooks: user_defines: sqlite3: source: sqlite3mc` in `pubspec.yaml`: in `NativeDatabase.createInBackground(file, setup: (db) { … })` throw unless `db.select('PRAGMA cipher;').isNotEmpty` (a failed hook falls back to the system SQLite and the file is plaintext), then run `PRAGMA key = '…'` with the key as a hex string (hex cannot break out of the quotes). The key is 32 bytes from `Random.secure()` and lives in secure storage with `AndroidOptions(resetOnError: false)`. Scrub events in the crash reporter (`beforeSend` in `sentry_flutter`) | Tokens or personal data in `print`, `debugPrint`, `log`, analytics events, crash breadcrumbs or URLs; a secret put on the clipboard (`Clipboard.setData`) without a user tap; one user's cache readable after another logs in |
| S13 | Debounce and cancel searches; paginate; cap what stays in memory. Server-side Dart: count the bytes of Shelf `request.read()` / Dart Frog `request.bytes()` and abort above the cap before decoding (Serverpod: `maxRequestSize`); rate-limit authentication routes | PIN / OTP attempt counters only in the app; unbounded `StreamController` buffers; nested-quantifier `RegExp` on user input (Dart's engine backtracks) |
| S14 | The server computes price, total and stock. Payment / order POSTs carry an `Idempotency-Key` created once and reused on retry; the button is disabled while pending; money is `int` minor units. Local multi-step writes: `db.transaction((txn) async { … })` using only `txn` | Retrying a POST without a key (dio retry interceptors, `RetryClient`, Riverpod 3 provider auto-retry); an amount from the client or a link; `double` for money |
| S15 | Flutter web is a web app: the XSS, CSP, CORS and token-storage rules of `references/client-side.md` apply. Prefer HttpOnly cookies set by the backend | Assuming Keychain-grade storage on the web: `flutter_secure_storage` there is WebCrypto over `localStorage` and labelled experimental |
| S16 | `FlutterError.onError` and `PlatformDispatcher.instance.onError` (returns `true` = handled) report to the crash reporter; repositories return typed failures; the user sees a generic message | `catch (_) {}`; `e.toString()`, a stack trace or a server body in a `SnackBar`; a check that returns "allowed" when it throws |
| S17 | Commit `pubspec.lock` for apps; CI runs `flutter pub get --enforce-lockfile`; caret constraints on released versions (`dio: ^5.11.0`). Before adding a package open pub.dev: exact name, verified publisher, last release date, "discontinued" badge. Read the advisories `dart pub get` prints. Dependencies' build hooks and `build_runner` builders execute on the build machine | `any` constraints; git / path dependencies on a moving branch; unexplained `dependency_overrides` or `ignored_advisories`; abandoned originals: `isar` (3.1.0+1, 2023), `hive` (2.2.3, 2022), discontinued `flutter_markdown` and `golden_toolkit` |
| S18 | Platform channels: a fixed set of method names, each argument type- and range-checked again in Kotlin / Swift, `result.notImplemented()` for the rest; prefer `pigeon` (typed). FFI: check lengths before `asTypedList`, free in `finally` or with `using((arena) { … })` (`package:ffi`), `NativeFinalizer` for owned memory | A generic `invokeMethod('run', {'cmd': …})`, a path / SQL / URL passed straight to native code, reflection by name; a pointer built from an input integer |
| S19 | Ship only `--release` builds. `android:exported="false"` on every component except the launcher / deep-link activity; `android:usesCleartextTraffic="false"`; no `NSAllowsArbitraryLoads` (both bind only the native stacks: WebViews, `cronet_http`, `cupertino_http`, SDKs. `dart:io` ignores them, so dio and `package:http` still send `http://`: every base URL in Dart is `https`); the minimum `<uses-permission>` set and usage strings | Debug menus, test endpoints, `debugLogDiagnostics: true` or `AndroidWebViewController.enableDebugging(true)` reachable in release; root / jailbreak detection or obfuscation treated as a control |
| S20 | The LLM provider key stays on your backend, which proxies and rate-limits. Show model output with `Text`; see `references/llm-apps.md` | A provider key in the app; model output rendered as HTML / markdown with live links, or used as a route or channel argument |

### S11 / S7 — secrets, tokens and biometric gates on the device

Anything passed with `--dart-define` or kept in an asset is a string inside the binary. A biometric prompt that returns a boolean protects nothing: make the OS hold the key.

```dart
// BAD: the secret ships in the app; the token sits in a plain file; "unlocked" is a boolean in Dart memory
const paymentSecret = String.fromEnvironment('PAYMENT_SECRET');
Future<void> saveBad(SharedPreferencesAsync prefs, String token) => prefs.setString('refresh_token', token);
Future<bool> unlockBad() => LocalAuthentication().authenticate(localizedReason: 'Unlock');
// GOOD: Keystore / Keychain (the Android defaults are right), readable only while unlocked, never synced or migrated
const tokenStore = FlutterSecureStorage(
    iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device, synchronizable: false));
Future<void> saveRefreshToken(String token) => tokenStore.write(key: 'refresh_token', value: token);
// GOOD: biometrics release a key held by the OS; the vault has its own namespace, apart from tokenStore
const vault = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(storageNamespace: 'vault', enforceBiometrics: true, requireBiometricsPerOperation: true),
  iOptions: IOSOptions(accountName: 'vault', accessibility: KeychainAccessibility.passcode, accessControlFlags: [AccessControlFlag.biometryCurrentSet]),
);
Future<String?> unlockSessionKey() => vault.read(key: 'session_key');
Future<void> clearOnLogout() async { await tokenStore.deleteAll(); await vault.deleteAll(); }
```

Option names are those of flutter_secure_storage 11.2+ (check `pubspec.lock`; `storageNamespace` exists since 10.1; go from 9.x to 10.x before 11 or old data is unreadable). **Never let two instances with different `AndroidOptions` ciphers share a namespace:** the default instance then migrates the vault's data to a key without biometrics. Without `requireBiometricsPerOperation` only the first read after app start prompts. The default `resetOnError: true` erases the store on a key error: fine for tokens (the user signs in again), wrong for a database key. `enforceBiometrics: true` is effective from Android 9 (API 28), needs `<uses-permission android:name="android.permission.USE_BIOMETRIC"/>`, throws when the device has no screen lock (`deleteAll()` too: `clearOnLogout` empties `tokenStore` first; catch and report the `PlatformException`), and by default also accepts the device PIN / pattern: add `biometricType: AndroidBiometricType.strongBiometricOnly` when only biometrics may unlock. `KeychainAccessibility.passcode` is the this-device-only class that requires a passcode. Use `KeychainAccessibility.first_unlock_this_device` only when a background task must read the token. Keychain items survive an uninstall: on the first launch after install (a flag in `SharedPreferencesAsync`, which an uninstall does clear) call `clearOnLogout()`. Exclude the store from backups (see the hardening table): a restored Keystore-wrapped value cannot be decrypted. `local_auth` 3.x (`authenticate(localizedReason:, biometricOnly:)`, throws `LocalAuthException`) alone is acceptable only for a convenience lock.

### S10 — TLS verification and pinning

```dart
// BAD: accepts any certificate, so any network attacker can read and change the traffic
HttpClient insecureClient() => HttpClient()..badCertificateCallback = (cert, host, port) => true;
// GOOD: verification stays on; pinning trusts only the CA certificates bundled with the app
HttpClient pinnedClient(List<int> pinnedCaPem) {
  final context = SecurityContext(withTrustedRoots: false)..setTrustedCertificatesBytes(pinnedCaPem);
  return HttpClient(context: context)..connectionTimeout = const Duration(seconds: 10);
}
```

Give it to dio with `dio.httpClientAdapter = IOHttpClientAdapter(createHttpClient: () => pinnedClient(pem))` (`package:dio/io.dart`). Pin only when the threat model names a mis-issued or user-installed CA (banking, health, payments); it has an operating cost: bundle the current and the next CA, rotate before expiry, and keep a forced-update path, because a wrong pin locks out every installed copy. dio's `IOHttpClientAdapter(validateCertificate: …)` is not a substitute: it runs after the request was sent, so the token and body have already reached the server it then rejects. Use it only on top of the pinned `SecurityContext` (return `false` when `cert` is null, otherwise compare `sha256.convert(cert.der)`). `SecurityContext` covers only `dart:io` clients: `cronet_http`, `cupertino_http`, WebViews and native SDKs need Android `network_security_config.xml` `<pin-set>` and iOS `NSPinnedDomains`.

### S6 / P11 — the HTTP client

`dio` and `package:http` have **no default timeout**, and `dart:io` sends `http://` if asked (the platform cleartext settings do not apply to it). Build one client, bound every phase, attach the token only for your own `https` host, log no headers or bodies.

```dart
// BAD: a client per call, no timeouts, the token sent to whatever host the URL names, headers logged
Future<Response<dynamic>> fetchBad(String url, String token) =>
    (Dio()..interceptors.add(LogInterceptor(requestHeader: true, requestBody: true)))
        .get(url, options: Options(headers: {'Authorization': 'Bearer $token'}));
// GOOD: one shared client; connect / send / receive bounded; Authorization only for the API host over https
Dio buildApiClient(Future<String?> Function() readAccessToken) {
  const apiHost = 'api.example.com';
  final dio = Dio(BaseOptions(
    baseUrl: 'https://$apiHost',
    connectTimeout: const Duration(seconds: 10),
    sendTimeout: const Duration(seconds: 15),
    receiveTimeout: const Duration(seconds: 15),
  ));
  dio.interceptors.add(InterceptorsWrapper(onRequest: (options, handler) async {
    final token = options.uri.scheme == 'https' && options.uri.host == apiHost ? await readAccessToken() : null;
    if (token != null) options.headers['Authorization'] = 'Bearer $token';
    handler.next(options);
  }));
  if (kDebugMode) dio.interceptors.add(LogInterceptor(requestHeader: false, responseHeader: false));
  return dio;
}
```

- **Refresh:** handle 401 in `onError` of a `QueuedInterceptor` (it runs one failure at a time). First compare the token the failed request carried with the stored one: if they differ, another request already refreshed, so only replay; otherwise every queued 401 refreshes again. Send the refresh and the single replay through a second `Dio` without this interceptor (a replay on the same `Dio` that fails waits for its own queue: deadlock). If refresh is rejected with 400 / 401, clear the stores and go to login; on a timeout keep them.
- **Retry:** only GET / HEAD, or a POST that carries an `Idempotency-Key`; at most 3 attempts with backoff and jitter. `RetryClient` (`package:http/retry.dart`) retries every method on 503 by default: wrap only idempotent calls.
- **Bound:** `receiveTimeout` limits the gap between chunks, not the total, and dio has no size cap: for large or untrusted responses cancel the `CancelToken` from a `Timer` (deadline) and from `onReceiveProgress` when `received` exceeds the cap. **Cancel** in the UI too: pass a `CancelToken` and call `cancel()` in `dispose()` / `ref.onDispose`. With `package:http` use `AbortableRequest(…, abortTrigger: future)`; `.timeout(…)` alone stops waiting but leaves the request running.

### S2 / S4 — JSON into typed models

```dart
// BAD: dynamic chains: a wrong shape throws a TypeError somewhere in the UI, and a negative amount is accepted
int totalBad(String body) => jsonDecode(body)['order']['total_cents'] as int;
// GOOD: generated decoding with checked: true (a wrong type throws CheckedFromJsonException), then the ranges
Order parseOrder(String body) {
  final json = jsonDecode(body);
  if (json is! Map<String, dynamic>) throw const FormatException('order: expected an object');
  final order = Order.fromJson(json); // Order: @JsonSerializable(checked: true), enum fields with unknownEnumValue
  if (order.id <= 0 || order.totalCents < 0 || order.lines.length > 500) throw const FormatException('order: out of range');
  return order;
}
```

### S1 — SQL in sqflite and drift

```dart
// BAD: the search text and the sort column are spliced into the SQL
Future<List<Map<String, Object?>>> searchBad(Database db, String q, String sort) =>
    db.rawQuery("SELECT id, title FROM notes WHERE title LIKE '%$q%' ORDER BY $sort");
// GOOD: values bound with ?, the column from a fixed map, the page size fixed
const _sortColumns = {'created': 'created_at', 'title': 'title'};
Future<List<Map<String, Object?>>> searchNotes(Database db, int ownerId, String q, String sortKey) {
  final column = _sortColumns[sortKey] ?? (throw ArgumentError.value(sortKey, 'sortKey'));
  return db.query('notes', columns: ['id', 'title'],
      where: 'owner_id = ? AND title LIKE ?', whereArgs: [ownerId, '%$q%'],
      orderBy: '$column DESC', limit: 50);
}
```

drift: prefer the generated API (`(select(notes)..where((n) => n.ownerId.equals(ownerId))..limit(50)).get()`); in `customSelect` / `customUpdate` every value is a `Variable`.

### S8 — deep links and routes

A link is attacker input: it may open a screen, never authorize or perform an action. Verified links need `android:autoVerify="true"` with `assetlinks.json` (Android) and an associated domain with `apple-app-site-association` (iOS); a custom scheme (`myapp://`) can be claimed by any app, and before Flutter 3.50 any app could start an exported `FlutterActivity` on an arbitrary route through the `route` Intent extra.

```dart
// BAD: opening the link moves money; the amount and the recipient come from the URL
final badRoute = GoRoute(path: '/pay/:to/:amount', builder: (context, state) => PayScreen.submitNow(state.pathParameters));
// GOOD: sign-in enforced in redirect (and /login left after it), the id matched strictly, a screen that only shows
final _orderId = RegExp(r'^[0-9]{1,12}$');
GoRouter buildRouter(AuthState auth) => GoRouter(
      refreshListenable: auth,
      redirect: (context, state) => state.matchedLocation == '/login'
          ? (auth.isSignedIn ? '/' : null)
          : (auth.isSignedIn ? null : '/login'),
      routes: [
        GoRoute(path: '/', builder: (context, state) => const HomeScreen()),
        GoRoute(path: '/login', builder: (context, state) => const LoginScreen()),
        GoRoute(path: '/orders/:id',
            redirect: (context, state) => _orderId.hasMatch(state.pathParameters['id'] ?? '') ? null : '/not-found',
            builder: (context, state) => OrderScreen(orderId: int.parse(state.pathParameters['id']!))),
      ],
    );
```

The API still decides whether this user may read order `:id`. `/not-found` is deliberately not a route: go_router then shows its `errorBuilder` page. A "return to" parameter after login must be an in-app path: it starts with `/`, does not start with `//`, and matches a known route. Create the `GoRouter` once, never in `build`.

### S3 — WebView

```dart
// BAD: any URL, JavaScript on, and a channel through which page script reaches app code
WebViewController openBad(String urlFromLink, void Function(String) runAppCommand) => WebViewController()
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..addJavaScriptChannel('App', onMessageReceived: (message) => runAppCommand(message.message))
  ..loadRequest(Uri.parse(urlFromLink));
// GOOD: https allowlist on the first load and on every navigation; JavaScript off unless required
const _webHosts = {'help.example.com'};
bool _isAllowed(Uri uri) => uri.scheme == 'https' && _webHosts.contains(uri.host);
WebViewController openHelp(Uri start) {
  if (!_isAllowed(start)) throw ArgumentError.value(start, 'start');
  return WebViewController()
    ..setJavaScriptMode(JavaScriptMode.disabled)
    ..setNavigationDelegate(NavigationDelegate(onNavigationRequest: (request) {
      final uri = Uri.tryParse(request.url);
      return uri != null && _isAllowed(uri) ? NavigationDecision.navigate : NavigationDecision.prevent;
    }))
    ..loadRequest(start);
}
```

If a page needs JavaScript, load only your own origin. Every `addJavaScriptChannel` is an API callable by any script in any frame of the page, iframes included: accept a fixed set of message shapes, validate each field, never return tokens. Never combine remote content with file access (`AndroidWebViewController.setAllowFileAccess(true)`, `loadFile`). Never call `error.proceed()` in `NavigationDelegate(onSslAuthError: …)`: it accepts an invalid certificate. The delegate filters navigations, not sub-resource requests.

### S12 / S19 — platform hardening

| Surface | Do |
|---|---|
| Logs | `print` and `debugPrint` also print in release builds. Guard diagnostics with `if (kDebugMode)` (`kReleaseMode` is true only in release builds; in profile mode both are false); enable the `avoid_print` lint; never log headers, bodies, tokens or personal data in any mode |
| Screenshots, app switcher | Android: `window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)` in `MainActivity.onCreate` for sensitive screens. iOS: cover the window when the scene resigns active (`sceneWillResignActive`) |
| Backups | `android:allowBackup="false"` **and** `android:dataExtractionRules` with `<cloud-backup>` and `<device-transfer>` excludes for preferences, databases and files: for apps targeting API 31+ `allowBackup="false"` alone does not stop device-to-device transfer on some devices. `android:fullBackupContent` covers Android 11 and older |
| Release build | `flutter build appbundle --release --obfuscate --split-debug-info=build/symbols` (keep the symbols; `flutter symbolize` reads stack traces). Obfuscation renames symbols; it does not hide strings, assets or endpoints |
| Root / jailbreak, tampering | `freerasp` 9.x or the platform attestation APIs give a signal to send to the server. A speed bump: never the only barrier |

## Performance rules in Dart and Flutter

A frame has 16 ms at 60 Hz and 8 ms at 120 Hz. **Build → layout → paint** (Dart, UI thread) and **raster** (raster thread) run in a pipeline: a frame drops when either one exceeds the budget; aim for half of it each, which also keeps latency low. DevTools shows the two bars per frame: a slow UI bar means Dart work (rebuilds, layout, synchronous code); a slow raster bar means expensive pixels (`saveLayer`, big images, blurs, clips).

| ID | Do | Avoid |
|---|---|---|
| P1 | `flutter run --profile` on a physical device, then DevTools Performance and the CPU profiler; the performance overlay (key `P` in `flutter run`, or `showPerformanceOverlay: true` on the app widget); record build and raster times before and after | Judging speed in debug mode (unoptimized, asserts on) or on an emulator / iOS simulator |
| P2 | Filter and sort once in the view model; look up through `Map` / `Set`; keep `itemBuilder` O(1) | `where(...).toList()`, `sort` or `firstWhere` inside `build` / `itemBuilder`; `list.contains` in a loop |
| P3 | `const` constructors and literals; `Uint8List` for bytes; immutable models; images decoded at display size | `List<int>` for large binary data; full-resolution bitmaps behind small widgets |
| P4 | `StringBuffer`; `const` subtrees (an identical instance is skipped); the `child` parameter of `AnimatedBuilder` / `ValueListenableBuilder`; `Paint` objects reused in a `CustomPainter` with a precise `shouldRepaint` | `+=` on strings in loops; `Opacity`, `ClipPath`, `ShaderMask`, `BackdropFilter` over large or animated subtrees (each can force a `saveLayer`, an offscreen buffer) |
| P5 | `ListView.builder` / `ListView.separated` / `GridView.builder`, or `SliverList.builder` inside `CustomScrollView`; `itemExtent`, `prototypeItem` or `itemExtentBuilder`; page from the server and keep a bounded window; `ResponseType.stream` and `File.openRead()` for large bodies | `Column` in a `SingleChildScrollView` or `ListView(children: …)` for a long list; `shrinkWrap: true` (lays out every child); `File.readAsBytes()` on big files; a larger `scrollCacheExtent: ScrollCacheExtent.pixels(…)` (replaces `cacheExtent`, deprecated since 3.44) without a measurement |
| P6 | One batch endpoint or query; sqflite `db.batch()` … `commit(noResult: true)`; drift `batch((b) => b.insertAll(table, rows))`; one platform-channel call carrying a list | An HTTP, database or channel call per row, in a loop or in `itemBuilder` |
| P7 | Indexes on the columns used in `where` / `orderBy`; `LIMIT` with keyset paging (`WHERE id < ? ORDER BY id DESC LIMIT ?`); `EXPLAIN QUERY PLAN`; drift `NativeDatabase.createInBackground` | `SELECT *` of a whole table into memory; deep `OFFSET`; synchronous `sqlite3` calls on the UI isolate |
| P8 | One shared `Dio` / `http.Client` (connection reuse; `close()` on shutdown); ETag caching (`dio_cache_interceptor`); `cached_network_image` for a disk image cache; `cronet_http` / `cupertino_http` for the native HTTP/2-3 stacks; `dart:io` already requests gzip. Offline-first: the UI watches the local database (drift `watch()`), a repository syncs it with the API in the background | A client per request; refetching on every rebuild; polling when the server can push |
| P9 | `Isolate.run(() => parse(body))` or `compute(parse, body)` for CPU work above a few milliseconds; a long-lived `Isolate.spawn` worker for repeated jobs; `TransferableTypedData.fromList([bytes])` to move bytes without a copy | Heavy synchronous work in `build`, `initState` or a tap handler; `readAsStringSync`, `sleep` on the UI isolate; believing `async` moves CPU work off the thread; an isolate per tiny task; `Isolate.run` in code that also builds for the web (not supported there: use `compute`) |
| P10 | Single-flight shared async work: keep the in-flight `Future` and return it to later callers (token refresh, config load) | Two refreshes racing; reading shared state, awaiting, then writing it |
| P11 | dio `connectTimeout` / `sendTimeout` / `receiveTimeout`; `HttpClient.connectionTimeout`; `CancelToken`; bounded retries on idempotent calls only | A call with no timeout; `Future.timeout` as the only bound; retry loops without backoff |
| P12 | A repository cache with a TTL and a size bound, keyed by user id, cleared on logout; `PaintingBinding.instance.imageCache.maximumSizeBytes`; `flutter_cache_manager` `Config(key, stalePeriod: …, maxNrOfCacheObjects: …)` | Static maps that outlive the session; an image cache left to grow on low-memory devices |
| P13 | `runApp` first, then initialize non-critical SDKs after the first frame (`WidgetsBinding.instance.addPostFrameCallback`) or on first use; the native splash covers start-up until the first frame; `import '…' deferred as x` + `await x.loadLibrary()` for rarely used features (web, Android deferred components); create futures in `initState` | A chain of awaited SDK initializations before `runApp`; side effects in `build` (it must be pure and may run every frame): `FutureBuilder(future: fetch())`, `StreamBuilder(stream: repo.watch())`, a new controller, a notifier write; decoding the same payload twice |
| P14 | Release builds; `flutter build appbundle` (per-device splits) or `flutter build apk --split-per-abi`; `flutter build apk --analyze-size --target-platform android-arm64` (JSON for the DevTools App size tool); `--split-debug-info`; icon fonts are tree-shaken in release builds; remove unused packages, fonts and assets; compress images | Shipping debug or profile builds; one universal APK; a multi-megabyte PNG for a thumbnail |
| P15 | Small rebuild scope: `const`, widget classes, `ValueListenableBuilder` / `ListenableBuilder`, `context.select` / `Selector` (provider), `ref.watch(p.select((s) => s.x))` (Riverpod), `BlocSelector` / `buildWhen` (flutter_bloc), `MediaQuery.sizeOf(context)`. `ValueKey(item.id)` (or `ObjectKey(item)` when there is no id) on list items that hold state and can move or be removed. `RepaintBoundary` only where `debugRepaintRainbowEnabled = true` shows a large area repainting for a small change | `setState` at the screen root for a small change; `_buildX()` helper methods; `MediaQuery.of(context)` in leaves; `GlobalKey` created in `build`; the list index as a key; `IntrinsicHeight` / `IntrinsicWidth` inside lists |
| P16 | `Timeline.timeSync('parse', () => …)` (`dart:developer`); an `integration_test` perf test in CI that fails on a build / raster regression | Removing validation, `mounted` checks or authorization to save time |

### P1 — measure in profile mode

Run `flutter run --profile` on a physical device and open the DevTools link it prints; turn on "Track widget builds" to see which widgets rebuild in each frame. For a repeatable number use the `flutter drive … --profile` command in [Verify](#verify): in the test wrap the interaction in `binding.traceAction(() async { … }, reportKey: 'scrolling_timeline')`; the driver (`test_driver/perf_driver.dart`) turns it into a `TimelineSummary` (average, 90th and 99th percentile build and raster times). Report those numbers before and after the change.

### P15 — rebuild scope

```dart
// BAD: one counter rebuilds the whole screen, the helper method included
class _BadCartState extends State<CartScreen> {
  int count = 0;
  Widget _buildHeader() => HeavyHeader(title: widget.title);
  @override
  Widget build(BuildContext context) => Column(children: [
        _buildHeader(), ProductGrid(onAdd: () => setState(() => count++)), Text('$count')]);
}
// GOOD: the state is a ValueNotifier; build runs once; only the Text under the builder rebuilds
class _CartState extends State<CartScreen> {
  final _count = ValueNotifier<int>(0);
  @override void dispose() { _count.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => Column(children: [
        HeavyHeader(title: widget.title),
        ProductGrid(onAdd: () => _count.value++),
        ValueListenableBuilder<int>(valueListenable: _count, builder: (context, count, child) => Text('$count')),
      ]);
}
```

A widget **class** with a `const` constructor is a rebuild boundary; a helper method is not. With a package, select the smallest value: `ref.watch(cartProvider.select((c) => c.count))`, `context.select((CartCubit c) => c.state.count)`. In animations pass the static subtree as `child:` to `AnimatedBuilder`, use `FadeTransition` / `AnimatedOpacity` instead of an `Opacity` rebuilt on every tick, and animate `Transform` (paint only) rather than size or padding (layout every frame). An `AnimationController` takes `vsync: this` from `SingleTickerProviderStateMixin` and is disposed in `dispose()`; implicit widgets (`AnimatedContainer`) need neither.

### P5 — long lists

```dart
// BAD: builds and lays out all 5,000 rows before the first frame
Widget ordersBad(List<Order> orders) =>
    SingleChildScrollView(child: Column(children: [for (final o in orders) OrderRow(order: o)]));
// GOOD: rows built on demand; a fixed extent skips per-row layout; keys keep row state attached to its order
Widget orderList(List<Order> orders, ScrollController controller) => ListView.builder(
      controller: controller, // its listener loads the next page when position.extentAfter < 600
      itemCount: orders.length,
      itemExtent: 72,
      itemBuilder: (context, i) => OrderRow(key: ValueKey(orders[i].id), order: orders[i]),
    );
```

Rows of equal but unknown height: `prototypeItem:`. Mixed content: `CustomScrollView` with slivers, never a `ListView` with `shrinkWrap: true` inside another scroll view. The view model ignores "load next page" while a page is loading; for feeds without an end, drop pages far from the viewport so the list in memory stays bounded.

### P15 / P3 — images

```dart
// BAD: a 4000x3000 photo is decoded at full size (about 48 MB of bitmap) to fill a 96-pixel avatar
Widget avatarBad(String url) => Image.network(url, width: 96, height: 96);
// GOOD: decoded at the displayed size; cacheWidth is in physical pixels
Widget avatar(BuildContext context, String url) => Image.network(url, width: 96, height: 96, fit: BoxFit.cover,
    cacheWidth: (96 * MediaQuery.devicePixelRatioOf(context)).round());
```

The same for other providers: `ResizeImage(provider, width: physicalWidth)`; `cached_network_image` takes `memCacheWidth:`. Warm an image that must appear instantly with `precacheImage(provider, context)`. The image cache defaults to 1000 images / 100 MB: lower `imageCache.maximumSizeBytes` on image-heavy screens. With `BoxFit.cover` and a photo wider than its box, set `cacheHeight` instead of `cacheWidth` (never both: that distorts), or the result is upscaled and blurry. Ask the server or CDN for a resized WebP instead of the original. On the web `cacheWidth` is ignored for network images, so the server-side resize is the only fix.

### P9 — CPU work off the UI isolate

```dart
// BAD: a multi-megabyte body decoded and mapped on the UI isolate: several frames are dropped
List<Product> parseBad(String body) =>
    [for (final j in jsonDecode(body) as List<dynamic>) Product.fromJson(j as Map<String, dynamic>)];
// GOOD: large payloads are parsed in a worker isolate; small ones stay inline (spawning costs time too)
List<Product> _parse(String body) =>
    [for (final j in jsonDecode(body) as List<dynamic>) Product.fromJson(j as Map<String, dynamic>)];
Future<List<Product>> parseProducts(String body) =>
    body.length < 50 * 1024 ? Future.value(_parse(body)) : Isolate.run(() => _parse(body));
```

Tune the threshold with the CPU profiler: move work that takes more than about 2 ms of a frame. Call `Isolate.run` from a top-level or static function as above: a closure written inside a `State` or view model can capture `this` and fail with "Illegal argument in isolate message" or copy the whole object graph. `Isolate.run` returns its result without a copy; messages sent through a `SendPort` are copied unless wrapped in `TransferableTypedData`. Plugins called from a background isolate need `BackgroundIsolateBinaryMessenger.ensureInitialized(token)`. On the web `Isolate.run` is not supported and `compute` runs on the main thread: call `compute` in shared code and keep payloads small through pagination.

### P13 — async work in widgets

`FutureBuilder(future: api.fetchProfile(), …)` inside `build` refetches on every rebuild: create the future once (`late final Future<Profile> _profile = widget.api.fetchProfile();` or in `initState`) and pass the field. After every `await` in a `State` check `mounted`; with only a `BuildContext`, check `context.mounted` (lint: `use_build_context_synchronously`). When the project has view models or notifiers, the debounce, cancel and `ref.mounted` steps below belong there, not in the widget.

```dart
// BAD: a request per keystroke; a slow old response overwrites a newer one; setState runs after dispose
class _BadSearchState extends State<SearchView> {
  List<Hit> hits = const [];
  Future<void> onChanged(String q) async { hits = await widget.api.search(q); setState(() {}); }
}
// GOOD: debounced; the stale request is cancelled and its late result ignored; mounted checked after the await
class _SearchState extends State<SearchView> {
  Timer? _debounce;
  CancelToken? _inFlight;
  List<Hit> _hits = const []; bool _failed = false;
  void onQueryChanged(String query) {
    _debounce?.cancel();
    _debounce = Timer(const Duration(milliseconds: 300), () => _search(query));
  }
  Future<void> _search(String query) async {
    _inFlight?.cancel();
    final token = _inFlight = CancelToken();
    try {
      final hits = await widget.api.search(query, cancelToken: token);
      if (mounted && token == _inFlight) setState(() { _hits = hits; _failed = false; });
    } on DioException catch (e) {
      if (!CancelToken.isCancel(e) && mounted && token == _inFlight) setState(() => _failed = true);
    }
  }
  @override void dispose() { _debounce?.cancel(); _inFlight?.cancel(); super.dispose(); }
  @override
  Widget build(BuildContext context) => SearchBody(hits: _hits, failed: _failed, onChanged: onQueryChanged);
}
```

## Concurrency model

- **One isolate = one thread, one event loop, its own heap.** `async` / `await` interleaves on that thread: concurrency for I/O, no parallelism. A synchronous 50 ms loop blocks every frame and, with merged threads, native input too.
- **Parallelism = isolates.** They share no mutable memory; messages are copied (`TransferableTypedData` moves bytes; `Isolate.run` hands over its result). There are no data races, but every `await` lets other code run: re-check state after it (S14, P10).
- **Bound the fan-out.** Prefer one batch endpoint (P6). Otherwise await in chunks: `for (var i = 0; i < ids.length; i += 6) { out.addAll(await Future.wait(ids.skip(i).take(6).map(api.fetchThumb))); }`. Never `Future.wait` over a list of unknown length.
- **Cancellation is cooperative.** A `Future` cannot be cancelled: pass a `CancelToken` / abort trigger, cancel every `StreamSubscription` and `Timer`, and in Riverpod register `ref.onDispose(token.cancel)` and check `ref.mounted` after an `await`.
- **Classic races:** `setState` or `context` used after dispose; two token refreshes at once (`QueuedInterceptor`, or share the in-flight `Future`); a slow response overwriting a newer one (cancel it or compare a request id); `db` used inside `db.transaction` (sqflite deadlocks: use `txn`). In a `Bloc` choose the transformer from `bloc_concurrency`: `droppable()` for submit, `restartable()` for search.
- **Unawaited futures lose their errors.** Enable the `unawaited_futures` lint; wrap deliberate fire-and-forget calls in `unawaited(…)` and give them their own error handling.

## Errors and resources

- Throw `Exception` subtypes for expected failures; `Error` subtypes (`StateError`, `ArgumentError`) mean a bug and are not caught for control flow. Catch specific types (`on DioException catch (e)`, `on FormatException`, `on CheckedFromJsonException`); never `catch (e) {}`.
- Repositories turn transport errors into typed results (a `sealed class` with `Ok` / `Failure`, matched with `switch`); view models expose state, never exception text.
- Install the global handlers once in `main`: `FlutterError.onError` (framework errors) and `PlatformDispatcher.instance.onError` (uncaught async errors). Both report to the crash reporter; neither shows details to the user (S16).
- Everything a `State` creates it releases in `dispose()`, before `super.dispose()` (as in the P15 and P13 examples): `AnimationController`, `TextEditingController`, `ScrollController`, `TabController`, `FocusNode`, every `ChangeNotifier` / `ValueNotifier` you own, a `removeListener` for each `addListener`, `StreamSubscription.cancel()`, `Timer.cancel()`. Outside widgets: `http.Client.close()`, `Dio.close()`, database handles, `ReceivePort.close()`; in Riverpod use `ref.onDispose`, in a `Bloc` / `Cubit` override `close()`.
- Find leaks with DevTools Memory (Diff Snapshots before and after leaving a screen) and in tests with `LeakTesting.enable()` in `test/flutter_test_config.dart` (`leak_tracker_flutter_testing`).

## Frameworks and architecture fit

The official guidance (docs.flutter.dev/app-architecture): a **UI layer** (views = widgets, view models = state and commands) and a **data layer** (repositories = source of truth, services = wrappers over one API, database or plugin), with an optional **domain layer** (use cases) only when logic is duplicated across view models. Data flows down, events flow up (unidirectional); models are immutable; dependencies are injected; no logic in widgets.

| Style | Option | Pick when |
|---|---|---|
| Built-in | `ChangeNotifier` / `ValueNotifier` + `ListenableBuilder`; `setState` for one widget's ephemeral state | Small or medium app following the official MVVM guidance with no extra dependency |
| DI + notifiers | `provider` 6.1 | The official recommendation for dependency injection; existing provider codebases |
| Reactive, compile-safe DI | `flutter_riverpod` 3.5 (+ `riverpod_generator`, `riverpod_lint`) | Much async server state, caching, testability without `BuildContext` |
| Event-driven | `flutter_bloc` 9.1 (`Cubit` for simple state, `Bloc` for event streams) | Large teams, strict unidirectional flow, traceable transitions |
| Fine-grained reactivity | `signals` 7.x | Many small independent values; teams used to signals elsewhere |
| Server: minimal | `shelf` 1.4 (+ `shelf_router`); `dart_frog` 1.2 (file-based routes) | Small API or backend-for-frontend sharing Dart models; you add validation, limits and auth middleware yourself |
| Server: full stack | `serverpod` 4.2 | ORM, migrations, auth, generated client; PostgreSQL |

Companion libraries: navigation `go_router` 18 (+ `go_router_builder` for typed routes); HTTP `dio` 5.11 or `http` 1.7, typed clients with `retrofit` 4.10; models `freezed` 4 + `json_serializable` 6.15 through `build_runner` 2.17; local data `drift` 2.36 (typed SQL, migrations, isolates) or `sqflite` 2.4 (plain SQL), `shared_preferences` 2.5 (`SharedPreferencesAsync`; non-secret settings only), `isar_community` / `hive_ce` as the maintained forks of isar and hive; service locator `get_it` 9 + `injectable` 3; sign-in `flutter_appauth` 13; background work `workmanager`; tests `mocktail`, `bloc_test`, `patrol`, goldens with `flutter_test` or `alchemist`. Switch on / watch out:

- **Riverpod 3:** a provider that throws is retried automatically (up to 10 times, exponential backoff). Never perform a non-idempotent write in a provider's build; opt out with `ProviderScope(retry: (retryCount, error) => null, …)` or per provider. Read with `ref.watch` in `build`, `ref.read` in callbacks; narrow with `select`.
- **BLoC:** states immutable with value equality (`freezed` / `equatable`), otherwise `buildWhen` and `BlocSelector` cannot skip; one-shot effects (navigation, snack bars) in `BlocListener`, not in `builder`; no `BuildContext` inside a bloc.
- **go_router:** create the router once; guard with `redirect` plus `refreshListenable`; validate parameters per route (S8); `state.extra` is lost on web reload and on deep links, so pass ids in the path; keep `debugLogDiagnostics` off in release.
- **Server-side Dart:** Shelf and Dart Frog neither cap the request body nor authenticate for you: put an auth middleware in front of every non-public route and count body bytes. Serverpod endpoints default to `requireLogin => false` (override it to `true`) and the server caps requests with `maxRequestSize` (default 524288 bytes). In all three bind parameters (S1) and follow `references/api-design.md`.

Layered, as in the official guidance (small and medium apps):

```text
lib/
  main.dart                    # composition root: services, repositories, router (routing/router.dart)
  ui/core/                     # shared widgets, theme
  ui/orders/                   # order_list_screen.dart + order_list_view_model.dart
  domain/models/               # immutable models (use_cases/ only when needed)
  data/repositories/           # abstract class + implementation; the source of truth
  data/services/               # api_client.dart (dio), DTOs, local database
```

Feature-first with Clean boundaries (larger apps; packages in a pub workspace, optionally run with melos). Features never import each other; shared code moves to `core`:

```text
pubspec.yaml                   # workspace: [apps/shop, packages/core, packages/feature_orders]
apps/shop/lib/main.dart        # wiring only
packages/core/                 # api client, token store, error types, design system
packages/feature_orders/lib/src/
  domain/                      # entities, repository interfaces, use cases: pure Dart, imports nothing below
  data/                        # DTOs, data sources, repository implementations -> domain
  presentation/                # screens, view models / blocs / notifiers -> domain
```

## Verify

```bash
dart format --output=none --set-exit-if-changed .   # exit 0 = formatted
dart fix --dry-run                                  # "Nothing to fix!"; apply with dart fix --apply
flutter analyze                                     # "No issues found!"  (pure Dart: dart analyze --fatal-infos)
flutter test --coverage                             # "All tests passed!"; writes coverage/lcov.info
flutter test integration_test                       # needs a device or emulator
flutter drive --driver=test_driver/perf_driver.dart --target=integration_test/scroll_perf_test.dart --profile --no-dds   # perf
flutter pub get --enforce-lockfile                  # CI: fails if pubspec.lock does not match pubspec.yaml
dart pub outdated                                   # review "Resolvable" vs "Latest" and discontinued notes
osv-scanner scan -L pubspec.lock                    # known vulnerabilities in resolved packages
```

- Static security analysis: no Dart-specific scanner is assumed here; run `python3 <skill>/scripts/self_check.py <paths>` and grep for `badCertificateCallback`, `runInShell`, `rawQuery(` with `$`, `String.fromEnvironment`, `JavaScriptMode.unrestricted`, `print(`.
- Widget tests: `pumpWidget`, then `find` / `expect`; goldens with `matchesGoldenFile` (update deliberately with `--update-goldens`). Hostile-input tests: a DTO with a wrong type, a negative amount, an unknown enum; a deep link with a malformed id; a repository whose client throws a timeout.
- Performance evidence: the `TimelineSummary` numbers of the `flutter drive … --profile` run on a physical device (see "P1 — measure in profile mode"), or "not measured". No Flutter SDK on this machine: say so and give the user the commands above; never report "analyzed" or "tests pass" without output.

## Checklist

1. No secret, signing key or privileged API key is in Dart source, assets, `--dart-define` values or bundled env files; the app holds only per-user tokens (S11).
2. Tokens are in `flutter_secure_storage` with device-only accessibility, a biometric vault has its own namespace, and both are cleared on logout and on first launch after install; nothing sensitive is in `SharedPreferences` (S11, S12).
3. No `badCertificateCallback` returns `true`; every URL built in Dart is `https`; cleartext traffic is disabled on Android and no ATS exception exists on iOS (S10, S19).
4. Every HTTP call goes through one shared client with connect / send / receive timeouts; no interceptor logs headers or bodies; retries cover only idempotent requests (S6, P11, S14).
5. Every deep-link / route parameter and every platform-channel argument is validated; no link performs an action without an authenticated confirmation; the server authorizes each object (S2, S8, S18).
6. Every WebView has a navigation allowlist; JavaScript is off unless the page is your own origin; no JavaScript channel returns secrets (S3).
7. All SQL uses `whereArgs` / `Variable` / named parameters; sort columns come from a map; local multi-step writes are in a transaction (S1, S14).
8. API responses are decoded into typed models (`checked: true`) and range-checked; no `dynamic` chains reach the UI (S2, S4).
9. No `print` / `debugPrint` / `log` of tokens or personal data; crash reports are scrubbed; sensitive screens set `FLAG_SECURE`; cloud backup and device transfer exclude app data (S12).
10. Long lists use builders or slivers with pagination; images are decoded at display size; nothing above a few milliseconds runs synchronously on the UI isolate (P5, P3, P9).
11. Rebuild scope is small (`const`, widget classes, selectors); every controller, focus node, subscription, timer and listener is disposed; `mounted` is checked after each `await` (P15, P13).
12. `pubspec.lock` is committed and enforced in CI; new packages were checked on pub.dev; `flutter analyze`, `flutter test` and the audit ran, with output pasted, and performance claims come from profile mode (S17, P1).
