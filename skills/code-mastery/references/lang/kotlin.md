# Kotlin — secure and fast

Read this when writing or reviewing Kotlin: server-side (Ktor, Spring Boot, http4k) or Android (Jetpack Compose, Room, coroutines).
JVM-wide issues — Java deserialization (`ObjectInputStream`), XXE-safe XML factories, JDBC / JPA injection, Spring Security configuration, GC and JIT flags — are owned by `references/lang/java.md`; this file covers only the Kotlin-specific side and Kotlin-first libraries.

**Contents:** [Orient](#orient) · [Security rules](#security-rules-in-kotlin) · [Performance rules](#performance-rules-in-kotlin) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks and architecture fit](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

**Baseline** (checked 2026-12)

| Item | Current | Notes |
|---|---|---|
| Kotlin | 2.5.0 (2026-12-02); 2.4.21 is the previous line | Language release every 6 months (`2.x.0`), tooling release `2.x.20` three months later. 2.3 and older are end-of-life. |
| Compiler (K2) | The only compiler since 2.0 | Smarter smart casts, faster builds, compiler plugins must be K2 (KSP 2.3.x, K2 kapt). 2.5 rejects `-language-version` below 2.2 and fails when the compiler itself runs on a JDK older than 17. |
| JVM target | `-jvm-target` 1.8 … 28; default 1.8 unless a toolchain is set | `kotlin { jvmToolchain(21) }` sets the JDK and the target together; use the LTS JDK the project already runs (17, 21 or 25). |
| Build | Gradle 9.9.4, Kotlin DSL (`build.gradle.kts`), version catalog `gradle/libs.versions.toml` | Kotlin 2.5.0 fully supports Gradle 8.14 – 9.8.1 and AGP 8.8.2 – 9.4.1; newer versions work but may print warnings. The JDK that runs Gradle must be 17+: `jvmToolchain()` does not change it. |
| Android build | AGP 9.5.3 (needs Gradle 9.6.0+, JDK 17); Compose BOM `androidx.compose:compose-bom:2026.12.00` | AGP 9 has built-in Kotlin: remove the `org.jetbrains.kotlin.android` plugin, applying it fails the build. Compose compiler = Gradle plugin `org.jetbrains.kotlin.plugin.compose`, same version as Kotlin. |
| Formatter | ktlint 1.8.0 (`org.jlleitschuh.gradle.ktlint` 15.0.1) or ktfmt 0.64 (`com.ncorti.ktfmt.gradle` 0.29.0) | Spotless (`com.diffplug.spotless` 8.12.0) can drive either. Use the one the build already applies. |
| Static analysis | detekt 1.23.8 stable (`io.gitlab.arturbosch.detekt`); 2.0.0-alpha.8 (`dev.detekt`) is a pre-release | 1.23.8 was built for Kotlin 2.0.21; the 2.0 alpha is the line built for Kotlin 2.5. Android Lint (`./gradlew lint`) carries the Android security checks. |
| Tests | JUnit 6.1.3 (Java 17 and Kotlin 2.2 baseline, `suspend` test methods), Kotest 6.3.0, MockK 1.14.13, Turbine 1.2.1 | `kotlinx-coroutines-test` (`runTest`) for suspend code; Ktor `testApplication {}`. |
| Coverage | Kover 0.9.11 (`org.jetbrains.kotlinx.kover`) | |
| Core libraries | kotlinx.coroutines 1.11.0, kotlinx.serialization 1.13.0 | |
| Server | Ktor 3.6.3; Spring Boot 4.2.1 (needs Kotlin 2.2+; 4.1 also supported, 4.0 leaves open-source support 2026-12-31); http4k 6.61; Micronaut 5.3; Quarkus 4.0 (LTS line: 3.40) | The December 2026 Ktor patches (3.6.3, 3.5.4, 3.4.5, 3.3.5, 3.2.5, 3.1.5) close a `staticFiles` authentication bypass; stay on the last patch of the line in use. |
| Data | Exposed 1.6.2 (packages `org.jetbrains.exposed.v1.*`), jOOQ 3.21, SQLDelight 2.4.1, Room 2.8.5 (`androidx.room`) and Room 3.0.3 (`androidx.room3`) | Room 3 is KSP-only, coroutine-only, multiplatform, and has no `SupportSQLite*` types. jOOQ's free edition covers open-source databases only. |
| DI | Koin 4.2.2, Hilt 2.61, kotlin-inject 0.9.0, Metro 1.6.1 | |
| Dependency audit | OWASP `org.owasp.dependencycheck` 13.1.0; Gradle dependency verification and locking | |
| Benchmark | kotlinx-benchmark 0.6.0 (JMH on the JVM); Android `androidx.benchmark:benchmark-macro-junit4` 1.5.0 | |
| Profiler | JDK Flight Recorder, async-profiler 4.6 (`asprof`), IntelliJ Profiler; Android Studio Profiler, Perfetto, Layout Inspector | `kotlinx-coroutines-debug` dumps coroutines. |

The project's manifest decides; this table only tells you what is current.

## Orient

| Look at | It tells you |
|---|---|
| `settings.gradle.kts`, `build.gradle.kts`, `build-logic/` | Modules, plugins (`io.ktor.plugin`, `org.springframework.boot`, `com.android.application`), repositories |
| `gradle/libs.versions.toml` | Every pinned library and plugin version: add new dependencies here, not inline |
| `gradle/wrapper/gradle-wrapper.properties` | Gradle version and `distributionSha256Sum` |
| `gradle/verification-metadata.xml`, `gradle.lockfile` | Dependency verification / locking is on: regenerate after any dependency change |
| `src/main/resources/application.conf` or `application.yaml` (Ktor), `application.yml` (Spring) | Ports, database, secrets wiring |
| `AndroidManifest.xml`, `res/xml/network_security_config.xml`, `proguard-rules.pro` | Exported components, cleartext policy, R8 rules; `minSdk` / `targetSdk` are in the module's `build.gradle.kts` |

Always run the wrapper (`./gradlew`), never a system `gradle`. Build + all checks: `./gradlew build`. Tests: `./gradlew test` (Android: `:app:testDebugUnitTest`). Lint: `./gradlew detekt ktlintCheck` (Android adds `:app:lintDebug`). Resolved dependency tree: `./gradlew :app:dependencies --configuration runtimeClasspath`. Maven projects (`pom.xml`): `./mvnw verify`.

## Security rules in Kotlin

String templates (`"$x"`, `"${x.y}"`, `trimIndent()` blocks) make injection one keystroke away: a template is never an argument to a SQL, shell, HTML or log sink.

| ID | Use | Never |
|---|---|---|
| S1 | Exposed DSL (`Orders.select(...).where { Orders.ownerId eq id }`); raw SQL only as `exec(stmt = "… WHERE status = ?", args = listOf(TextColumnType() to status))`; Room / SQLDelight `:name` or `?` arguments; Room dynamic SQL via `SimpleSQLiteQuery(sql, arrayOf(arg))` (Room 2) or `RoomRawQuery(sql) { it.bindText(1, arg) }` (Room 3); Spring `JdbcClient.sql("… = :id").param("id", id)`; jOOQ typed DSL; commands as `ProcessBuilder(listOf(...))` | A template inside `exec()`, `execSQL()`, `rawQuery()`, `@RawQuery` SQL, `DSL.field("$x")`, `createNativeQuery()`, `JdbcClient.sql()`; `Runtime.getRuntime().exec(string)`; `sh -c` |
| S2 | Ktor `install(RequestValidation) { validate<T> { … ValidationResult.Invalid(msg) } }`; typed `call.receive<T>()` with a strict `Json`; Spring `@Valid` with `@field:NotBlank`, `@field:Size(max = 200)` (the `@field:` target makes the constraint land on the field whatever the compiler's annotation default) | `call.parameters["id"]!!`; `toInt()` on input (use `toIntOrNull()` and reject null); hand-parsing `call.receiveText()`; logging a `RequestValidationException` (its message contains the whole body) |
| S3 | kotlinx.html text via `+value` (escaped; allowlist `https` for a user-supplied `href`, URL schemes are not checked); Thymeleaf `th:text`; log with SLF4J placeholders `log.info("login failed for {}", email)` and a JSON encoder, or strip `\r\n` | kotlinx.html `unsafe { +value }` / `unsafe { raw(value) }`; `th:utext`; `WebView.loadData(userHtml, …)`; request data inside a log template |
| S4 | kotlinx.serialization defaults (`ignoreUnknownKeys = false`, `isLenient = false`); polymorphism only through `sealed` hierarchies or `SerializersModule { polymorphic(Base::class) { subclass(Impl::class) } }`; 1.12+ rejects JSON nested deeper than 400 levels | Jackson `activateDefaultTyping(...)`, `@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)`; `java.io.Serializable` / `ObjectInputStream` on input; `isLenient = true` or `coerceInputValues = true` on request bodies |
| S5 | `base.resolve(serverName).normalize()` then `startsWith(base)` (for an existing file compare `toRealPath()`); server-generated names (`UUID.randomUUID()`); Ktor `call.receiveMultipart(formFieldLimit = …)`; Android `FileProvider` `content://` URIs under `filesDir` | `File(dir, part.originalFileName)`; `file://` URIs handed to other apps; uploads on Android external storage |
| S6 | One shared Ktor `HttpClient(OkHttp)` with `followRedirects = false`, `install(HttpTimeout)`, host allowlist, and an OkHttp `Dns` that drops non-public addresses | `HttpClient().get(userUrl)`; following redirects without re-checking; IP-literal hosts (they skip `Dns.lookup`) |
| S7 | Ktor `install(Authentication) { jwt("auth-jwt") { verifier(…); validate { … } } }` and every non-public route inside `authenticate("auth-jwt") { }`; cookie sessions: `cookie.secure = true`, `cookie.httpOnly = true`, `cookie.extensions["SameSite"] = "lax"`, `transform(SessionTransportTransformerEncrypt(encKey, signKey))`; Spring Security Kotlin DSL `authorize(anyRequest, authenticated)` | `JWT.decode(token)` (no signature check); a route outside `authenticate { }`; `authenticate(optional = true)` on protected data; `SessionStorageMemory` in production |
| S8 | Owner / tenant in the same query: `where { (Orders.id eq id) and (Orders.ownerId eq userId) }`; the check lives in the use case, not only the route; separate `@Serializable` request DTOs listing only writable fields | `findById(id)` then respond; `userId` / `role` / `tenantId` read from the body; mapping a request DTO onto an entity with `copy()`; any authorization decided in the Android client |
| S9 | Password hashing through `spring-security-crypto` (`Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()`, which needs `org.bouncycastle:bcprov-jdk18on`, or `BCryptPasswordEncoder`) — works without Spring; tokens from `SecureRandom`, stored as SHA-256 | `kotlin.random.Random`, `.random()`, `shuffled()` for tokens or OTPs; `MessageDigest` alone for passwords |
| S10 | `MessageDigest.isEqual(a, b)` for secrets and MACs; Tink `Aead` for encryption; default TLS verification | `==` / `contentEquals` on tokens or signatures; custom `X509TrustManager` or `hostnameVerifier { _, _ -> true }`; `Cipher.getInstance("AES")` (ECB) |
| S11 | Ktor `environment.config.property("jwt.secret").getString()` fed by `${JWT_SECRET}` in `application.conf`; Spring `@ConfigurationProperties`; a `Secret` wrapper with a redacting `toString()` | Secrets in `const val`, `BuildConfig`, `strings.xml`, `local.properties` shipped in the APK, or as plain `String` properties of a data class |
| S12 | Response DTOs (`@Serializable data class OrderResponse`) mapped explicitly | Serializing an Exposed `ResultRow`, DAO entity or JPA entity; relying on `@Transient` to hide a field |
| S13 | Ktor `install(RequestBodyLimit) { bodyLimit { 1L * 1024 * 1024 } }` (`ktor-server-body-limit`); `install(RateLimit) { register(RateLimitName("login")) { requestKey { it.request.origin.remoteAddress }; rateLimiter(limit = 5, refillPeriod = 60.seconds) } }` + `rateLimit(RateLimitName("login")) { … }` (in-memory, per instance); `limit.coerceIn(1, 100)`; cap input length before `Regex` | A limiter without `requestKey` (the default is one bucket for all callers, so one attacker locks everyone out); unbounded `call.receiveText()`; page size from the query unchecked; nested quantifiers such as `(a+)+` on input |
| S14 | Exposed `transaction { }` with `forUpdate()` or a conditional `update` whose returned row count you check; Room `@Transaction`; money as `Long` minor units or `BigDecimal` | Check-then-act across two transactions; an HTTP call or e-mail inside `transaction { }` (Exposed reruns the block on `SQLException`, 3 attempts by default: `maxAttempts`); `Double` / `Float` for money; price or quantity taken from the client |
| S15 | Ktor `install(CORS) { allowHost("app.example.com", schemes = listOf("https")) }`; `install(CSRF) { allowOrigin("https://app.example.com"); checkHeader("X-CSRF-Token") }` (`ktor-server-csrf`) for cookie sessions; `install(HSTS)`; `install(DefaultHeaders) { header("X-Content-Type-Options", "nosniff") }` | `anyHost()` together with `allowCredentials = true`; `install(XForwardedHeaders)` when clients can reach the app directly — and behind a proxy the default takes the first (client-supplied) `X-Forwarded-For` entry: call `useLastProxy()` or `skipKnownProxies(listOf(…))` |
| S16 | Ktor `install(StatusPages)` mapping each exception type to a status and a generic body with `call.callId` (`install(CallId)`) | No `StatusPages` (Ktor then sends the exception message to the client, even for a 500); `call.respondText("500: $cause")`; `catch (e: Exception)` or `runCatching` in suspend code without rethrowing `CancellationException` |
| S17 | Exact versions in `gradle/libs.versions.toml`; `./gradlew --write-verification-metadata sha256 help`; `dependencyLocking { lockAllConfigurations() }` + `--write-locks`; `distributionSha256Sum`; `repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)` with `content { includeGroupByRegex(...) }` or `exclusiveContent { }` per repository | Dynamic versions (`1.+`, `latest.release`); `jcenter()`; `mavenLocal()` in CI; `maven("https://jitpack.io")` without a content filter |
| S18–S20 | JNI / NDK code follows `references/lang/c-cpp.md`; `android:debuggable` stays false and Ktor `developmentMode` stays off in release; LLM features follow `references/llm-apps.md` | |

Android-specific rules (the client is hostile territory: every check that matters runs on the server):

| Topic | Do | Never |
|---|---|---|
| Secrets at rest | Keystore-backed key + DataStore with `androidx.datastore:datastore-tink` (`AeadSerializer`, 1.3.0+), or Tink `AndroidKeysetManager` with `withMasterKeyUri("android-keystore://…")` | Tokens in plain `SharedPreferences` or files; new code on `EncryptedSharedPreferences` / `MasterKey` (`androidx.security:security-crypto` 1.1.0 deprecated all its APIs) |
| Components | `android:exported="false"` unless another app must call it; exported ones validate every extra and need `android:permission` | Forwarding a received `Intent` to `startActivity()` / `startService()` (intent redirection) |
| `PendingIntent` | `PendingIntent.FLAG_IMMUTABLE` with an explicit `Intent(context, Target::class.java)` | `FLAG_MUTABLE` with an implicit intent |
| Deep links | App Links: `android:autoVerify="true"` + `/.well-known/assetlinks.json`; treat every URI part as input (S2) | Custom schemes (`myapp://`) carrying tokens; navigating to a route named by the URI without an allowlist |
| WebView | `settings.javaScriptEnabled = false` unless required; `allowFileAccess = false`; `allowContentAccess = false`; allowlist hosts in `shouldOverrideUrlLoading`; local pages via `WebViewAssetLoader` | `addJavascriptInterface` on a WebView that loads remote content; `setAllowUniversalAccessFromFileURLs(true)`; `handler.proceed()` in `onReceivedSslError` |
| Network | `android:networkSecurityConfig` with `<base-config cleartextTrafficPermitted="false">`; pin (`<pin-set expiration="…">` or OkHttp `CertificatePinner`) only with a backup pin and a rotation plan — a stale pin bricks the app until users update | `android:usesCleartextTraffic="true"`; a trust-all `X509TrustManager` |
| Screens, backup | `window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)` on sensitive screens; exclude token stores in `android:dataExtractionRules` (API 31+, both `<cloud-backup>` and `<device-transfer>`) and `android:fullBackupContent` (older) | Relying on `android:allowBackup="false"` alone: from API 31 it does not stop device-to-device transfer |
| Logs, R8 | No tokens or personal data in `Log.*`; release builds with `isMinifyEnabled = true` | Treating R8 obfuscation as protection: strings and keys in the APK are extractable |
| Biometrics | `BiometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))` with a Keystore key built with `setUserAuthenticationRequired(true)` and `setInvalidatedByBiometricEnrollment(true)` | Unlocking secrets on `onAuthenticationSucceeded` alone (no `CryptoObject`): the callback can be forged on a rooted device |

### S1 — string templates in SQL

Exposed's DSL binds every value; `exec()` sends its string as-is. Identifiers (sort columns) come from a fixed map.

```kotlin
// BAD: $status and $sort become SQL text
fun listBad(status: String, sort: String) = transaction {
    exec("SELECT id, total_cents FROM orders WHERE status = '$status' ORDER BY $sort")
}

// GOOD: values are bound, the sort column is allowlisted, owner scope and LIMIT are always present
private val sortColumns = mapOf("created" to Orders.createdAt, "total" to Orders.totalCents)

fun list(ownerId: Long, status: String, sortKey: String, limit: Int): List<OrderRow> = transaction {
    val column = sortColumns[sortKey] ?: throw BadRequestException("unknown sort key")
    Orders.select(Orders.id, Orders.totalCents)
        .where { (Orders.ownerId eq ownerId) and (Orders.status eq status) }
        .orderBy(column to SortOrder.DESC)
        .limit(limit.coerceIn(1, 100))
        .map { OrderRow(it[Orders.id], it[Orders.totalCents]) }
}
```

### S1, S5 — commands and paths

```kotlin
// BAD: a shell parses the template; the client's file name chooses the path ("../../etc/cron.d/x")
Runtime.getRuntime().exec(arrayOf("sh", "-c", "cwebp ${part.originalFileName} -o out.webp"))
val unsafeTarget = File(uploadDir, part.originalFileName!!)

// GOOD: argument list, no shell, "--" marks the input file, bounded wait, exit code checked
val process = ProcessBuilder("cwebp", "-o", dest.toString(), "--", source.toString())
    .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
if (!process.waitFor(30, TimeUnit.SECONDS)) { process.destroyForcibly(); error("cwebp timed out") }
check(process.exitValue() == 0) { "cwebp failed" }

// GOOD: server-chosen name, checked against the base directory
val base: Path = uploadDir.toRealPath()
val target: Path = base.resolve("${UUID.randomUUID()}.webp").normalize()
check(target.startsWith(base)) { "path escapes the upload directory" }
```

### S4 — kotlinx.serialization configuration

The defaults are the safe ones: unknown keys and malformed literals are rejected, and only registered subclasses can be instantiated. Keep two instances: a strict one for your own request bodies, and one with `ignoreUnknownKeys = true` only for third-party responses, where a new upstream field must not break decoding.

Declare the strict one as `val strictJson = Json { explicitNulls = false }` (an absent nullable field becomes `null`; every other default stays) and install it with `install(ContentNegotiation) { json(strictJson) }`. Mark each subclass `@Serializable @SerialName("card")` so class names never appear on the wire; range and length checks go in `RequestValidation` (below).

### S6 — outbound HTTP

```kotlin
// GOOD: one shared client; OkHttp connects only to the addresses this Dns returns
object PublicOnlyDns : Dns {
    override fun lookup(hostname: String): List<InetAddress> =
        Dns.SYSTEM.lookup(hostname).filter(::isPublicAddress).ifEmpty { throw UnknownHostException(hostname) }
}

val outbound = HttpClient(OkHttp) {
    followRedirects = false
    engine { config { dns(PublicOnlyDns) } }
    install(HttpTimeout) { connectTimeoutMillis = 2_000; requestTimeoutMillis = 5_000; socketTimeoutMillis = 5_000 }
}

fun checkTarget(url: Url) {
    // host names only: an IP literal never reaches Dns.lookup
    if (url.protocol != URLProtocol.HTTPS || url.port != 443 || url.host !in allowedHosts) throw BadRequestException("target not allowed")
}
```

`isPublicAddress` rejects `isLoopbackAddress`, `isAnyLocalAddress`, `isLinkLocalAddress` (covers `169.254.169.254`), `isSiteLocalAddress`, `isMulticastAddress`, IPv6 unique-local (`fc00::/7`) and `100.64.0.0/10`. Treat a 3xx as a failure, or run `checkTarget` on the `Location` before each hop. Cap the body while streaming, because `get()` buffers all of it: `outbound.prepareGet(url).execute { it.bodyAsChannel().readRemaining(max + 1) }`, and fail when more than `max` bytes arrive.

### S9, S10, S11 — tokens, comparison and secrets in data classes

`toString()`, `copy()` and `componentN()` of a data class include every constructor property, so a `User(…, passwordHash)` that reaches a log line, an exception message or a serializer leaks it.

```kotlin
// BAD: predictable generator; == stops at the first differing character; "$request" prints the password
data class LoginRequest(val email: String, val password: String)
val weakToken = (1..32).map { ('a'..'z').random() }.joinToString("")
if (providedMac == expectedMac) log.info("login ok: $request")

// GOOD: CSPRNG, constant-time comparison, a wrapper that cannot be printed
class Secret(private val value: String) {
    fun reveal(): String = value
    override fun toString(): String = "Secret(***)"
}
data class Credentials(val email: String, val password: Secret)

private val secureRandom = SecureRandom()
fun newToken(): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(secureRandom::nextBytes))

fun sameMac(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)
```

A `@JvmInline value class` with the same `toString()` avoids the allocation, but it is erased to `String` in bytecode: reflection-based libraries (Jackson, some loggers) still see the raw value. Use the normal class when the object crosses such a library.

### S7, S8 — Ktor JWT and object-level authorization

`verifier` checks signature, algorithm, issuer, audience and expiry; `validate` must still reject tokens without the claims you rely on. Authentication does not answer "may this caller read this order": put the owner in the query and return 404 for both "missing" and "not yours".

```kotlin
// BAD: outside authenticate {}, decoded without verification, loaded by id alone, entity returned
fun Route.ordersBad() = get("/orders/{id}") {
    val userId = JWT.decode(call.request.headers["Authorization"]!!.removePrefix("Bearer ")).subject
    call.respond(orderRepo.findById(call.parameters["id"]!!.toLong())!!)
}

// GOOD: verified token, owner in the query, response DTO
fun Application.security(secret: String, issuer: String, audience: String) {
    install(Authentication) {
        jwt("auth-jwt") {
            verifier(
                JWT.require(Algorithm.HMAC256(secret)).withIssuer(issuer).withAudience(audience)
                    .withClaimPresence("exp").acceptLeeway(5).build()
            )
            validate { cred -> if (cred.payload.subject.isNullOrBlank()) null else JWTPrincipal(cred.payload) }
        }
    }
}

fun Route.orders(getOrder: GetOrder) = authenticate("auth-jwt") {
    get("/orders/{id}") {
        val userId = call.principal<JWTPrincipal>()?.payload?.subject?.toLongOrNull()
            ?: return@get call.respond(HttpStatusCode.Unauthorized)
        val orderId = call.parameters["id"]?.toLongOrNull() ?: return@get call.respond(HttpStatusCode.BadRequest)
        val order = getOrder(orderId, ownerId = userId) ?: return@get call.respond(HttpStatusCode.NotFound)
        call.respond(order.toResponse())
    }
}
```

For asymmetric keys use `verifier(jwkProvider, issuer) { withAudience(audience) }`.

### S2, S16 — null-safety holes, `require`, and error responses

`!!`, `lateinit`, `toInt()`, `first()`, `as`, `require()` and `check()` all throw; on a server each uncaught one is a 500, on Android a crash that any app can trigger through an exported component. A Java API without nullability annotations returns a platform type (`String!`): declare the receiving variable as `String?` and handle null. Use `require` / `check` for programmer errors; validate request data at the boundary and map it to 4xx in one place. A `Throwable` handler replaces Ktor's own mapping, so call `defaultExceptionStatusCode` or 404, 413 and 504 all turn into 500.

```kotlin
// GOOD: typed body validated at the boundary; one mapping; generic body plus a correlation id
fun Application.errorHandling() {
    install(RequestValidation) {
        validate<TransferRequest> { r ->
            if (r.amountCents in 1..100_000_000 && r.toAccount.length in 1..34) ValidationResult.Valid
            else ValidationResult.Invalid("amountCents or toAccount out of range")
        }
    }
    install(StatusPages) {
        exception<RequestValidationException> { call, e -> call.respond(HttpStatusCode.BadRequest, ErrorBody(e.reasons)) }
        exception<Throwable> { call, e ->
            val status = defaultExceptionStatusCode(e) ?: HttpStatusCode.InternalServerError
            if (status.value >= 500) call.application.log.error("unhandled error, callId=${call.callId}", e)
            call.respond(status, ErrorBody(listOf(status.description), call.callId))
        }
    }
}
```

## Performance rules in Kotlin

| ID | Do | Avoid |
|---|---|---|
| P1 | kotlinx-benchmark, JFR or async-profiler on a release build (commands in [Verify](#verify)); Android Macrobenchmark (`StartupTimingMetric()`, `FrameTimingMetric()`) on a physical device; Layout Inspector recomposition counts | `measureTimeMillis` around one call; judging Compose or startup in a debug build or emulator |
| P2 | `associateBy { it.id }`, `groupBy`, `toHashSet()` before the loop; sort once | `list.contains(x)`, `first { }` or `filter { }` inside a loop over growing data |
| P3 | `IntArray` / `LongArray` / `DoubleArray`; `ArrayList(n)`, `HashMap(n)`, `buildList(n) { }`; `@JvmInline value class UserId(val value: Long)` for typed ids | `List<Int>` / `Array<Int>` on hot paths and nullable primitives (`Int?`, `Long?`) — both box; `Pair` / `Triple` in hot loops |
| P4 | `asSequence()` when two or more steps run over a large collection or the chain ends in `first` / `take`; `buildString { }`; `sumOf`, `mapNotNull`, `fold`; `inline` for small higher-order functions | `map { }.filter { }.map { }` chains on big lists (one list per step); `+=` on a `String` or a read-only `List` in a loop (copies everything each time); `asSequence()` on small lists |
| P5 | `Flow<T>` or `Sequence<T>` from cursors; `File.useLines { }`; Ktor `call.receiveChannel()` and `call.respondOutputStream { }`; Exposed `fetchBatchedResults(batchSize)` | `readText()`, `readLines()`, `readBytes()`, `flow.toList()`, `selectAll().toList()` on data that can grow |
| P6 | Exposed `inList` + `groupBy`, DSL joins, `batchInsert(rows) { }`; `shouldReturnGeneratedValues = false` when ids are not needed; DAO eager loading `.with(Order::items)`; Room `@Relation` with `@Transaction`, `@Insert` taking a `List` | A query or HTTP call per element of `forEach` / `map` / `Flow.map` |
| P7 | `.limit(n)` on every query; keyset pages (`where { Orders.id less lastId }.orderBy(Orders.id to SortOrder.DESC).limit(n)`); HikariCP `maximumPoolSize` set on purpose and equal to the JDBC dispatcher's parallelism | `.limit(n).offset(large)`; a `transaction { }` that wraps an HTTP call |
| P8 | One `HttpClient` / `OkHttpClient` per process, closed on shutdown; Ktor `install(Compression)`, `install(ConditionalHeaders)`, `install(CachingHeaders)` | `HttpClient()` per request (new connection pool each time) |
| P9 | Blocking calls in `withContext(db)` with one shared `val db = Dispatchers.IO.limitedParallelism(n)`; CPU work on `Dispatchers.Default`; fan-out through `Semaphore(n).withPermit { }`, `flatMapMerge(concurrency = n)` (`@OptIn(ExperimentalCoroutinesApi::class)`) or `chunked(n)` + `awaitAll()` | `limitedParallelism(n)` called inside the function (each call makes a new view with its own limit, so nothing is bounded); `runBlocking` in a handler, a suspend function or the main thread; `GlobalScope`; `Thread.sleep` in a coroutine; `map { async { } }.awaitAll()` over a request-sized list |
| P10 | `MutableStateFlow.update { }`; `Mutex.withLock { }` around memory-only work; load outside the lock and only assign inside it; `AtomicLong`, `ConcurrentHashMap`; confinement with `limitedParallelism(1)` | `ReentrantLock.withLock { suspendCall() }` (compiles, then unlocks on another thread); a `Mutex` held across I/O; `_state.value = _state.value.copy(…)` |
| P11 | `withTimeout(5.seconds) { }` / `withTimeoutOrNull`; Ktor `HttpTimeout`; Exposed `queryTimeout`; `ensureActive()` inside CPU loops; `runInterruptible(Dispatchers.IO) { }` for blocking calls that honour interruption | `withTimeout` around a blocking call (it cannot interrupt it); swallowing `CancellationException`; an uncaught `TimeoutCancellationException` inside `launch` (ends silently, no log) |
| P12 | Bounded caches (Caffeine `maximumSize` + `expireAfterWrite`) keyed with user / tenant; `by lazy { }` for one-time setup | `mutableMapOf` in an `object` as a cache (never shrinks, not thread-safe) |
| P13 | Android `CoroutineWorker` with WorkManager for deferrable work; heavy init behind `by lazy` or after first frame | Disk or network I/O in `Application.onCreate()` or on `Dispatchers.Main` |
| P14 | Android release build with R8 and a Baseline Profile (`androidx.baselineprofile` plugin, `./gradlew :app:generateBaselineProfile`); server JVM flags per `references/lang/java.md` | Shipping or measuring `debuggable` builds |
| P15 | Compose: `ImmutableList` (`kotlinx.collections.immutable`) or `@Immutable` params; `remember(key) { }`; `derivedStateOf { }`; `items(list, key = { it.id })`; lambda modifiers (`Modifier.offset { }`, `graphicsLayer { }`) for per-frame values; `collectAsStateWithLifecycle()`; Coil `AsyncImage` decoding at layout size | Sorting or filtering in composition without `remember`; writing a state object after reading it in the same composition (recomposition loop); `Size.ORIGINAL` for list images |
| P16 | Ktor `install(CallLogging)` + `install(MicrometerMetrics)`; debug-only `StrictMode.setThreadPolicy(StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build())`; LeakCanary as `debugImplementation` | Dropping validation or authorization to save time |

### P9 — blocking calls in a suspend function

A `suspend` function is not automatically non-blocking: JDBC, `File` and most Java SDKs block the thread they run on.

```kotlin
// GOOD: suspend end to end; blocking JDBC runs on an IO view sized like the connection pool
private val dbDispatcher = Dispatchers.IO.limitedParallelism(10)   // = HikariCP maximumPoolSize

suspend fun loadUser(id: Long): UserRow? = withContext(dbDispatcher) {
    transaction {
        Users.select(Users.id, Users.email).where { Users.id eq id }.limit(1).singleOrNull()?.toUserRow()
    }
}
```

### P9, P11 — bounded fan-out, deadline, cancellation

```kotlin
// BAD: one coroutine per id with no cap or deadline; catch (e: Exception) also eats CancellationException
suspend fun enrichBad(ids: List<Long>) = coroutineScope {
    ids.map { async { try { client.fetch(it) } catch (e: Exception) { null } } }.awaitAll()
}

// GOOD: at most 8 in flight, one deadline for the batch, only I/O errors caught (ids.size is capped at the boundary)
suspend fun enrich(ids: List<Long>): List<Profile?> = withTimeout(10.seconds) {
    val gate = Semaphore(permits = 8)
    ids.map { id ->
        async {
            gate.withPermit { try { client.fetch(id) } catch (e: IOException) { null } }
        }
    }.awaitAll()
}
```

### P9, S14 — thread-bound transactions and context

`@Transactional` over JDBC / JPA, `SecurityContextHolder` and SLF4J's `MDC` live in a `ThreadLocal`; a coroutine that changes thread loses them.

```kotlin
// BAD: the transaction belongs to the calling thread; both writes run on another thread, outside it
@Transactional
suspend fun placeBad(order: Order) = withContext(Dispatchers.IO) { orders.save(order); stock.reserve(order.sku) }

// GOOD: switch thread first, then run one blocking transaction there (tx is Spring's TransactionTemplate)
suspend fun place(order: Order) = withContext(dbDispatcher) {
    tx.executeWithoutResult { orders.save(order); stock.reserve(order.sku) }
}
```

Read the caller's identity before launching and pass it as an argument; carry the MDC with `MDCContext()` (`kotlinx-coroutines-slf4j`). With R2DBC use `TransactionalOperator.executeAndAwait { }`.

### P3, P4 — collections and allocation

```kotlin
// BAD: three full intermediate lists to keep 10 items
val firstBad = lines.map { parse(it) }.filter { it.valid }.map { it.id }.take(10)

// GOOD: lazy pipeline stops after 10 matches; presized builder
val first = lines.asSequence().map(::parse).filter { it.valid }.map { it.id }.take(10).toList()
val paidIds = buildList(orders.size) { for (o in orders) if (o.paid) add(o.id) }
```

### P6 — Exposed N+1 and bulk writes

```kotlin
// BAD: one SELECT per order, one INSERT round trip per row
fun loadBad(orderIds: List<Long>) = orderIds.map { id -> Items.selectAll().where { Items.orderId eq id }.toList() }
fun auditBad(rows: List<AuditRow>) = rows.forEach { r -> Audit.insert { it[message] = r.message } }

// GOOD: one IN query grouped in memory; one batched statement
fun load(orderIds: List<Long>) =
    Items.select(Items.orderId, Items.sku, Items.quantity).where { Items.orderId inList orderIds }
        .groupBy { it[Items.orderId] }
fun audit(rows: List<AuditRow>) = Audit.batchInsert(rows) { r -> this[Audit.message] = r.message }
```

### P15 — Compose recomposition

Strong skipping is the default since Kotlin 2.0.20: a composable is skipped when stable parameters are `equals` and unstable ones (a plain `List`, a class from a non-Compose module) are the same instance. A new list instance on every emission therefore recomposes every reader.

```kotlin
// BAD: sorts on every recomposition; recomposes each time the first visible item changes; no keys
@Composable
fun FeedBad(items: List<Item>, listState: LazyListState) {
    val sorted = items.sortedBy { it.rank }
    val showButton = listState.firstVisibleItemIndex > 0
    LazyColumn(state = listState) { items(sorted) { ItemRow(it) } }
    if (showButton) ScrollToTopButton(listState)
}

// GOOD: stable parameter, remembered work, derived state, stable keys and content types
@Composable
fun Feed(items: ImmutableList<Item>, listState: LazyListState) {
    val sorted = remember(items) { items.sortedBy { it.rank } }
    val showButton by remember { derivedStateOf { listState.firstVisibleItemIndex > 0 } }
    LazyColumn(state = listState) { items(sorted, key = { it.id }, contentType = { it.type }) { ItemRow(it) } }
    if (showButton) ScrollToTopButton(listState)
}
```

## Concurrency model

- **What runs in parallel.** Coroutines are multiplexed onto thread pools: `Dispatchers.Default` (one thread per core, CPU work), `Dispatchers.IO` (elastic, 64 threads by default, blocking calls), `Dispatchers.Main` (Android UI). Anything touched from two coroutines on a multi-threaded dispatcher is shared state.
- **Structured concurrency.** Every coroutine belongs to a scope tied to a lifecycle: `viewModelScope`, `lifecycleScope`, the Ktor call, or a class-owned `CoroutineScope(SupervisorJob() + Dispatchers.Default)` that is cancelled in `close()`. Work that must outlive a request goes to a queue or to such an injected application-lifetime scope, never to `GlobalScope`. `runBlocking` belongs only in `main()` and in blocking framework callbacks; tests use `runTest`.
- **Failure.** In `coroutineScope { }` one failing child cancels its siblings and the scope rethrows. In `supervisorScope { }` children fail independently: a failed `async` throws at `await()`, a failed `launch` goes to the `CoroutineExceptionHandler` in its context (on Android an unhandled one crashes the app). Outside a supervisor, a failed `async` cancels its parent even if nobody awaits it.
- **Cancellation is cooperative.** It takes effect at suspension points; CPU loops call `ensureActive()`; cleanup that suspends runs in `withContext(NonCancellable) { }` inside `finally`.
- **Flow.** A cold `Flow` restarts its upstream for every collector; share one with `stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), initial)`. `buffer(n)` decouples a slow collector, `conflate()` and `collectLatest { }` drop stale values, `flowOn(dispatcher)` moves only the upstream, and `MutableSharedFlow(replay = n)` keeps `n` values alive.
- **UI collection.** `collectAsStateWithLifecycle()` in Compose, `repeatOnLifecycle(Lifecycle.State.STARTED) { }` in Views; a bare `lifecycleScope.launch { flow.collect { } }` keeps the upstream working while the app is in the background.
- **Safe to share:** `val` properties holding immutable data, `StateFlow`, `Channel`, atomics, `ConcurrentHashMap`. **Not safe:** `var`, `mutableListOf()`, `HashMap`, a `lateinit` cache.
- **Classic deadlocks.** `runBlocking` on a single-threaded dispatcher (`Dispatchers.Main`, `limitedParallelism(1)`) waiting for a coroutine that needs the same thread; re-entering a `Mutex` (it is not reentrant); coroutines that each hold a JDBC connection while waiting for a second one; Exposed's JDBC `suspendTransaction { }` on a single-threaded dispatcher while another transaction holds the row lock — wrap it in `withContext(Dispatchers.IO)`.
- **Server models.** Ktor runs handlers as coroutines on a small engine thread pool: a blocking call there stalls other requests. Spring MVC is thread-per-request (virtual threads with `spring.threads.virtual.enabled=true` on JDK 21+), so blocking JDBC is fine and `suspend` controller functions are supported. WebFlux is an event loop: only non-blocking drivers. Non-blocking database access: R2DBC (`exposed-r2dbc` `suspendTransaction { }`, Spring Data `CoroutineCrudRepository`), or keep JDBC on `Executors.newVirtualThreadPerTaskExecutor().asCoroutineDispatcher()` — still bounded by the pool size.

## Errors and resources

- Exceptions are unchecked, so the compiler does not remind you. Model expected failures as a `sealed interface` result and consume it with an exhaustive `when` (no `else`), so a new case breaks the build.
- `runCatching { }` and `catch (e: Exception)` / `catch (e: Throwable)` also catch `CancellationException`; in suspend code rethrow it first, or catch the specific type (`IOException`, `SQLException`).
- Close with `use { }` (`Closeable` / `AutoCloseable`: streams, statements, short-lived clients); read lines with `useLines { }`; stream a Ktor client response inside `client.prepareGet(url).execute { response -> … }`.
- Never hide invalid input behind a default: `toIntOrNull() ?: 0` or `?.let { }` that silently skips a required step turns an error into wrong data. Reject instead.
- Android leaks: an `Activity`, `View` or `Context` stored in an `object`, a companion, a `ViewModel` or a long-lived lambda. Use `applicationContext`, unregister listeners in `awaitClose { }` of a `callbackFlow` or in `DisposableEffect { onDispose { } }`.

## Frameworks and architecture fit

| Style | Framework | Pick when |
|---|---|---|
| Full-stack MVC, DI, batteries included | Spring Boot 4 (Spring MVC, Spring Security, Spring Data) | CRUD-heavy products, teams that know Spring; auth, CSRF and validation are built in |
| Minimal, coroutine-first | Ktor 3 | Small services and APIs, shared code with Kotlin Multiplatform clients; every security plugin is opt-in |
| Minimal, functional | http4k | Handlers as `(Request) -> Response` functions, serverless, tests without a server |
| Compile-time DI, fast start, native images | Micronaut 5, Quarkus 4 | Many small services, GraalVM native deployment, mixed Java / Kotlin teams |
| Reactive | Spring WebFlux with coroutines and R2DBC | Very high connection counts or streaming, and every driver is non-blocking |
| Android | Compose + ViewModel + Hilt + Room / DataStore | Official architecture: UI layer → optional domain layer → data layer, unidirectional data flow (MVVM); MVI when one reducer must own all state |
| Shared mobile code | Kotlin Multiplatform; Compose Multiplatform 1.13 | KMP is Stable for Android, iOS, desktop and server. Compose Multiplatform is Stable on Android, iOS and desktop and Beta on web: check before choosing it for web |

Companion libraries — database: Exposed (Kotlin DSL / DAO over JDBC or R2DBC), jOOQ (generated typed SQL), Spring Data, SQLDelight (SQL-first, multiplatform), Room (Android); migrations: Flyway. Serialization: kotlinx.serialization; Spring Boot 4 defaults to Jackson 3 with `tools.jackson.module:jackson-module-kotlin`. HTTP client: Ktor Client, OkHttp 5, Retrofit 3. DI: Koin (its compiler plugin checks the graph at build time; without the plugin add a `verify()` test), Hilt / Dagger (compile-time, the Android default), kotlin-inject and Metro (compile-time, multiplatform), Ktor's own `ktor-server-di`. Background work: WorkManager on Android. Tests: JUnit 6 or Kotest, MockK, Turbine for `Flow`, Testcontainers, Compose `createComposeRule()`.

Switch on / watch out:

- **Ktor** installs nothing by default. A service that takes requests needs `Authentication`, `RequestValidation`, `StatusPages`, `RequestBodyLimit`, `RateLimit` on login and expensive routes, `CallId`, `CallLogging`; add `CORS` only for browser clients on other origins, `CSRF` for cookie sessions, `XForwardedHeaders` only behind a trusted proxy.
- **Spring Boot with Kotlin:** apply `kotlin("plugin.spring")` (opens proxied classes; without it `@Transactional` on a final class does nothing useful) and `kotlin("plugin.jpa")`; JPA entities are not data classes (`equals` / `toString` walk lazy relations); constructor injection instead of `lateinit var` + `@Autowired`; `@field:` on validation annotations.
- **Android:** a `ViewModel` exposes one `StateFlow<UiState>` and receives events; repositories are main-safe (they switch to an injected IO dispatcher themselves); never pass a `Context` or `View` into a `ViewModel`.

Ktor service by feature with a hexagonal core (`domain` imports neither Ktor nor Exposed; adapters depend inward):

```text
src/main/kotlin/com/example/shop/
  Application.kt            # module(): installs plugins, wires features
  plugins/                  # Security.kt, Serialization.kt, ErrorHandling.kt, RateLimits.kt
  orders/
    domain/                 # Order.kt, OrderRepository.kt (port), PlaceOrder.kt, GetOrder.kt (use cases + ownership check)
    adapters/http/          # OrderRoutes.kt, OrderDtos.kt (@Serializable request / response)
    adapters/db/            # OrdersTable.kt, ExposedOrderRepository.kt
  payments/                 # same three folders
src/test/kotlin/com/example/shop/orders/   # use-case tests with fakes, route tests with testApplication {}
```

Android feature modules (`ui → domain ← data`; features never depend on each other; Spring layered projects use `web / service / persistence` packages per feature the same way):

```text
app/                        # Application class, navigation graph, DI root
core/designsystem/  core/network/  core/database/
feature/orders/
  ui/                       # OrdersScreen.kt, OrdersViewModel.kt, OrdersUiState.kt
  domain/                   # Order.kt, GetOrdersUseCase.kt, OrdersRepository.kt (interface; no android.* imports)
  data/                     # OrdersRepositoryImpl.kt, OrdersApi.kt, OrdersDao.kt, mappers
```

## Verify

```bash
./gradlew ktlintCheck          # or ktfmtCheck / spotlessCheck, whichever the build applies (fix: ktlintFormat / ktfmtFormat / spotlessApply)
./gradlew detekt               # static analysis; 1.23.x: detektMain adds type resolution
./gradlew compileKotlin compileTestKotlin    # type-check only (Android: :app:compileDebugKotlin)
./gradlew test                 # Android: :app:testDebugUnitTest, device tests :app:connectedDebugAndroidTest
./gradlew koverHtmlReport koverVerify        # coverage report + thresholds
./gradlew :app:lintDebug       # Android Lint (ExportedReceiver, UnsafeIntentLaunch, SetJavaScriptEnabled, UnspecifiedImmutableFlag, …)
./gradlew dependencyCheckAnalyze             # known CVEs, when org.owasp.dependencycheck is applied
./gradlew dependencies --write-locks         # after a dependency change, then review the gradle.lockfile diff
./gradlew --write-verification-metadata sha256 help   # then review the gradle/verification-metadata.xml diff
./gradlew benchmark            # kotlinx-benchmark (JMH); benchmark classes need the allopen plugin
./gradlew :app:generateBaselineProfile       # Android: Baseline Profile through Macrobenchmark
jcmd <pid> JFR.start duration=60s filename=rec.jfr    # profile a running JVM
asprof -d 30 -f flame.html <pid>             # async-profiler flame graph (CPU; -e alloc or -e lock for the others)
```

Passing looks like `BUILD SUCCESSFUL` with no new warnings: detekt and ktlint print no findings, the test report is `build/reports/tests/test/index.html`, Kover's is `build/reports/kover/html/index.html`. A task that does not exist means the plugin is not applied — say so instead of claiming the check ran. No JDK here: report "not compiled" and give these commands.

## Checklist

1. No string template or concatenation reaches `exec()`, `execSQL()`, `rawQuery()`, `@RawQuery`, a shell, `unsafe { }` or a log format string; sort columns come from a map. (S1, S3)
2. Every request body is a typed `@Serializable` DTO decoded with a strict `Json` and validated (`RequestValidation` or `@Valid` with `@field:` targets); no `!!` or `toInt()` on request data. (S2, S4)
3. Every non-public Ktor route is inside `authenticate { }`; the JWT verifier pins algorithm, issuer and audience and requires `exp`; no `JWT.decode` for trust decisions. (S7)
4. Every read and write of a record carries the caller's id or tenant in the query, in the use case. (S8)
5. No secret is a plain `String` property of a data class, a `const val` or anything in the APK; tokens come from `SecureRandom` and are compared with `MessageDigest.isEqual`. (S9, S10, S11)
6. `StatusPages` (or the Spring equivalent) maps exceptions to generic bodies with a correlation id and keeps 4xx statuses; no `catch` swallows `CancellationException`. (S16)
7. Body size, page size and rate limits are set: `RequestBodyLimit`, `coerceIn`, `RateLimit` with a `requestKey` on login. (S13)
8. Android: exported components are minimal and validate their intents; `PendingIntent`s are immutable and explicit; cleartext is off; tokens sit behind the Keystore, not in plain `SharedPreferences` or `EncryptedSharedPreferences`. (S7, S10, S19)
9. No `GlobalScope`; no `runBlocking` outside `main()` and blocking callbacks; every blocking call runs on `Dispatchers.IO` (or a `limitedParallelism` view of it). (P9)
10. Every fan-out is bounded (`Semaphore`, `flatMapMerge(concurrency)`, `chunked`) and every outbound call has a timeout (`HttpTimeout`, `withTimeout`, `queryTimeout`). (P9, P11)
11. No query or HTTP call inside a loop or `Flow.map`; every query has `.limit()`; large results stream. (P5, P6, P7)
12. Dependencies were added through `gradle/libs.versions.toml` with exact versions, and lock / verification files were regenerated and reviewed. (S17)
