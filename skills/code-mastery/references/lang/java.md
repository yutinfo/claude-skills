# Java — secure and fast

Read this before writing or reviewing any Java. Examples use Spring Boot 4 on JDK 21+; notes say what differs on Boot 3 and older JDKs. For Kotlin on the JVM read `references/lang/kotlin.md`; the JVM, Spring and JPA facts here still apply.

**Contents:** [Baseline](#baseline) · [Orient](#orient) · [Security rules](#security-rules-in-java) · [Performance rules](#performance-rules-in-java) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

## Baseline
| Item | Current (checked 2026-12) |
|---|---|
| JDK | LTS: **25** (newest), 21, 17 (Temurin updates end 2029-01). Newest feature release: 27, supported until 2027-03. Use an LTS in production |
| Final, usable without flags | Virtual threads, record patterns, pattern `switch` (21) · Foreign Function & Memory API (22) · stream gatherers (24) · scoped values, compact object headers `-XX:+UseCompactObjectHeaders` (25; on by default in 27) · AOT cache (24; one-step `-XX:AOTCacheOutput` in 25) |
| Still preview, even in 27 | Structured concurrency (`StructuredTaskScope`; its API changes between releases), primitive patterns, lazy constants, PEM API. They need `--enable-preview`: keep them out of production code |
| Spring | Boot **4.2** (Framework 7.1, Security 7.2, Jackson 3, Servlet 6.1; Java 17–27). Boot 4.0 support ends 2026-12; open-source support for 3.5 ended 2026-06 |
| Build | Maven 3.9 / 3.10 (4.0 is a release candidate), Gradle 9. Always through `./mvnw` / `./gradlew` |
| Format, static analysis | Spotless with google-java-format · Checkstyle 14 · Error Prone 2.54 (must run on JDK 21+) with NullAway + JSpecify 1.0 · SpotBugs 4.10 with FindSecBugs 1.14 |
| Test | JUnit 6.1 (needs Java 17), AssertJ 3.27, Mockito 5, Testcontainers 2.0 (artifact `testcontainers-postgresql`), REST Assured 7 |
| Audit, profile, benchmark | OSV-Scanner 2 · OWASP Dependency-Check 13 (needs an NVD API key to be usable in CI) · JDK Flight Recorder (`jcmd`, `jfr`), async-profiler 4.6 (`asprof`) · JMH 1.37 |

The project's manifest decides; this table only tells you what is current.

## Orient
- **Files:** `pom.xml` (`<parent>`, `<java.version>`, `<maven.compiler.release>`) or `build.gradle(.kts)`, `settings.gradle`, `gradle/libs.versions.toml`, `gradle.lockfile`; `.mvn/`, `.sdkmanrc`, `Dockerfile` (the JDK really used); `src/main/resources/application*.yaml`; `db/migration` (Flyway) or `db/changelog` (Liquibase).
- **Commands:** `./mvnw -q verify` or `./gradlew check`; one test: `./mvnw test -Dtest=OrderApiTest` / `./gradlew test --tests '*OrderApiTest'`; graph: `./mvnw dependency:tree` / `./gradlew dependencies`.
- **`javax.*` or `jakarta.*`?** Boot 3+ and Jakarta EE 9+ use `jakarta.*`. Never mix them: an annotation from the wrong package is ignored without an error.
- **Boot 3 or 4?** Boot 4 uses Jackson 3 (packages `tools.jackson.*`, immutable `JsonMapper`; annotations stay in `com.fasterxml.jackson.annotation`) and split its starters: `spring-boot-starter-webmvc`, `spring-boot-starter-security-oauth2-resource-server`, and one test starter each (`spring-boot-starter-webmvc-test`, `spring-boot-starter-security-test`). `@MockitoBean` replaces `@MockBean`. On **Boot 3.5** write `spring-boot-starter-web`, Jackson 2 `ObjectMapper`, `server.error.*`, `spring.http.client.*` (no `s`), spring-retry for `@Retryable`, `JdbcTemplate.setFetchSize` (no `JdbcClient.withFetchSize`), and cap JSON size at the proxy.
- **JDK 23+ no longer runs annotation processors found on the class path.** Declare Lombok, MapStruct, JMH and Error Prone in `annotationProcessorPaths` / `annotationProcessor`.

## Security rules in Java
| ID | Use | Never |
|---|---|---|
| S1 | `PreparedStatement` `?`, `JdbcClient.param()`, JPQL `:name`, an `enum` for sort keys; `ProcessBuilder` with an argument list | Concatenation or `formatted()` in SQL / JPQL; `Runtime.exec(String)`; `sh -c`; `ScriptEngine` or SpEL on input |
| S2 | `record` DTO + `@Valid @RequestBody`; `@NotNull @Size @Min @Max`; `List<@Valid Item>` with `@Size`; constraints directly on `@RequestParam` (Spring 6.1+ answers 400) | Class-level `@Validated` on a controller (throws `ConstraintViolationException`: a 500 unless you map it); unvalidated `Map<String,Object>` bodies; assuming `@Email` / `@Size` reject `null` (they accept it) |
| S3 | Thymeleaf `th:text`; FreeMarker `.ftlh` templates; OWASP Java Encoder `Encode.forHtml/forJavaScript`; OWASP Java HTML Sanitizer for rich text | `th:utext`, `?no_esc`, JSP `${x}` without `<c:out>`, HTML built with string concatenation |
| S4 | JSON into closed types; `ObjectInputFilter` on legacy streams; hardened XML factories; SnakeYAML `new Yaml(new SafeConstructor(new LoaderOptions()))` | `ObjectInputStream`, `XMLDecoder`, XStream without an allowlist, `activateDefaultTyping`, `@JsonTypeInfo(use = Id.CLASS)` |
| S5 | `root.resolve(name).normalize()` + `Path.startsWith(root)` + `toRealPath()`; server-generated names (`UUID`); type from content with Apache Tika `new Tika().detect(stream)` | `MultipartFile.getOriginalFilename()` in a path; `String.startsWith` on paths; trusting `getContentType()` |
| S6 | Host allowlist; Apache HttpClient 5 with a filtering `DnsResolver`; redirects off; timeouts; `readNBytes(max + 1)` | `new URL(input).openStream()`; checking `InetAddress` and then letting the client resolve again |
| S7 | `SecurityFilterChain` ending in `.anyRequest().denyAll()` or `.authenticated()`; resource server with `issuer-uri` **and** `audiences` | `permitAll()` as the last rule; `web.ignoring()` for endpoints; decoding a JWT without verifying it |
| S8 | `findByIdAndTenantId(...)`; `@PreAuthorize` with `@EnableMethodSecurity`; response `record`s | `findById(id)` from a request without an owner check; `@RequestBody` or `@ModelAttribute` on an `@Entity` |
| S9 | `DelegatingPasswordEncoder` with Argon2id or bcrypt; `sessionFixation().changeSessionId()` (default); throttle logins yourself (Bucket4j or gateway) | `NoOpPasswordEncoder`, `{noop}`, `MessageDigest` for passwords |
| S10 | `SecureRandom`; `MessageDigest.isEqual`; `AES/GCM/NoPadding` with a fresh 12-byte IV per message, or Google Tink | `Random`, `Math.random()`, `ThreadLocalRandom` for tokens; `Cipher.getInstance("AES")` (means ECB); trust-all `X509TrustManager`, `NoopHostnameVerifier` |
| S11 | Environment variables, `spring.config.import=configtree:/run/secrets/`, a secret manager | Secrets in `application.yaml` or `-D` flags; logging a `record` that holds a secret (its `toString()` prints every field) |
| S12 | DTO / projection per response; `@JsonIgnore` on secrets as second line; tenant in every cache key | Returning entities; `@Cacheable` whose key omits the user or tenant |
| S13 | `spring.servlet.multipart.max-*`, Jackson `max-document-length`, `@Max` on page size, RE2/J for complex patterns, Bucket4j | Assuming the server caps JSON bodies: Tomcat's `max-http-form-post-size` covers forms only |
| S14 | Conditional `UPDATE`, `@Version`, `@Lock(PESSIMISTIC_WRITE)`, unique constraints; `BigDecimal` from `String` or `long` cents | Read-check-write without a lock; `double` for money; `new BigDecimal(0.1)`; `BigDecimal.equals` (compares scale: use `compareTo`) |
| S15 | CSRF on for cookie sessions (`csrf.spa()` for an SPA, Security 7); a `UrlBasedCorsConfigurationSource` bean **named `corsConfigurationSource`** with `setAllowedOrigins(List.of("https://app.example.com"))`; set a CSP (Spring Security adds none) | `csrf.disable()` with cookie or Basic auth; `setAllowedOriginPatterns("*")` with credentials; `"redirect:" + param` |
| S16 | `@RestControllerAdvice` + `ProblemDetail` + error id; `spring.web.error.include-message` / `include-stacktrace` left at `never` | `e.getMessage()` in a response; the Boot 3 keys `server.error.*` on Boot 4 (no longer read) |
| S17 | BOMs, wrapper, enforcer `banDynamicVersions` + `requirePluginVersions` + `dependencyConvergence`; Gradle locking and verification metadata | `LATEST`, `1.+`, version ranges, plugins without a version, log4j-core below 2.25.4 (2.17.1 fixed only Log4Shell) |
| S18 | `Math.addExact`, `Math.toIntExact`; `java.lang.foreign` with a confined `Arena` | `sun.misc.Unsafe`; silent `int` overflow in sizes and money; `Math.abs(hash) % n` (use `Math.floorMod`) |
| S19 | Expose only `health` (and `prometheus`) on a private `management.server.port`; non-root image; separate Flyway and runtime DB users | `management.endpoints.web.exposure.include=*`; enabling `heapdump` access or `show-values: always` (both leak secrets); `spring.h2.console.enabled`; open JMX or JDWP ports |
| S20 | Validate model output into a `record`; tool methods re-check the caller's rights | Model output into SpEL, SQL, `ProcessBuilder` or `th:utext` |

### S1 — SQL, JPQL and sort keys
| API | Safe | The trap |
|---|---|---|
| Spring Data `@Query` | `:name` with `@Param` | A client-supplied `Sort` / `Pageable` may order by **any** property path (`owner.passwordHash` leaks order; an unindexed column scans the table). `JpaSort.unsafe` accepts raw text |
| SpEL inside `@Query` | `?#{escape([0])} escape ?#{escapeCharacter()}` — results are bound as parameters | SpEL text assembled from input; `LIKE` without `escape` (`%` matches everything) |
| `createQuery`, `createNativeQuery` | `setParameter("q", q)` | Concatenation: JPQL is injectable too |
| Criteria API | `cb.equal(root.get("status"), value)` | `root.get(input)`: any attribute becomes reachable |
| jOOQ | Generated tables, `field.eq(value)` | `DSL.field(String)`, `condition(String)`, `DSL.raw`, `fetch(String)` with concatenated input |
| MyBatis | `#{value}` | `${value}` is pasted verbatim, typically in `ORDER BY ${column}` |
```java
// BAD: the value and the sort column both become SQL text
jdbc.sql("SELECT id, name FROM customer WHERE name LIKE '" + q + "%' ORDER BY " + sort).query(CustomerRow.class).list();
// GOOD: values bound, wildcards escaped, tenant scoped, LIMIT capped; the enum is the allowlist
enum CustomerSort { NAME("name, id"), NEWEST("created_at DESC, id DESC");
    final String sql; CustomerSort(String sql) { this.sql = sql; } }
List<CustomerRow> search(long tenantId, String q, CustomerSort sort, int size) {
    String prefix = q.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
    return jdbc.sql("SELECT id, name FROM customer WHERE tenant_id = :tenant AND name LIKE :q ESCAPE '!' "
            + "ORDER BY " + sort.sql + " LIMIT :size").param("tenant", tenantId).param("q", prefix).param("size", Math.clamp(size, 1, 100))
        .query(CustomerRow.class).list();
}
```
Declare the parameter as `@RequestParam(defaultValue = "NAME") CustomerSort sort`: Spring answers 400 for any other value. With Spring Data, map the enum to a fixed `Sort` and build `PageRequest.of(page, size, sort)` yourself; if a controller must accept `Pageable`, set `spring.data.web.pageable.max-page-size` (default 2000).

### S1 — Running a program
```java
// BAD: a shell parses the string, there is no timeout, and the child inherits DB_PASSWORD
new ProcessBuilder("sh", "-c", "pdftotext " + fileName + " out.txt").start();
// GOOD: no shell, absolute server-made paths (cannot start with "-"), clean environment, deadline
static void pdfToText(Path in, Path out) throws IOException, InterruptedException {
    var pb = new ProcessBuilder("/usr/bin/pdftotext", in.toAbsolutePath().toString(), out.toAbsolutePath().toString())
        .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD);
    pb.environment().keySet().retainAll(Set.of("PATH", "LANG"));
    Process p = pb.start(); try {
        if (!p.waitFor(20, TimeUnit.SECONDS) || p.exitValue() != 0) throw new IOException("pdftotext failed");
    } finally { p.destroyForcibly(); }
}
```
If you need the output, redirect it to a file: a full pipe blocks the child, and `waitFor` then never succeeds.

### S7, S8, S15 — Spring Security and object-level checks
```java
@Bean // in a @Configuration class with @EnableMethodSecurity; without that, @PreAuthorize is silently ignored
SecurityFilterChain apiSecurity(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(a -> a
            .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll() // else errors rendered by /error turn into 401 / 403
            .requestMatchers("/actuator/health/**").permitAll()
            .requestMatchers("/actuator/prometheus").hasAuthority("SCOPE_metrics") // this chain also guards management.server.port
            .requestMatchers("/admin/**").hasAuthority("SCOPE_admin") // hasRole() needs a JWT authorities mapping
            .requestMatchers("/api/**").authenticated()
            .anyRequest().denyAll())
        .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(c -> c.disable()) // allowed only because no cookie or Basic auth identifies the caller
        .cors(Customizer.withDefaults()).build(); // finds the bean by the NAME corsConfigurationSource; any other name is ignored
}
```
`issuer-uri` alone accepts a token that the same issuer minted for another service; `audiences` closes that. Being authenticated is not a right to the record:
```java
// BAD: any signed-in user reads any invoice, and the entity exposes every column
@GetMapping("/api/invoices/{id}") Invoice get(@PathVariable UUID id) { return invoices.findById(id).orElseThrow(); }
// GOOD: the tenant comes from the verified token and is part of the query; a miss is a 404
@GetMapping("/api/v2/invoices/{id}")
InvoiceView get(@PathVariable UUID id, @AuthenticationPrincipal Jwt jwt) {
    return invoices.findViewByIdAndTenantId(id, UUID.fromString(jwt.getClaimAsString("tenant_id")))
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
```
`@PreAuthorize`, `@Transactional`, `@Cacheable`, `@Async` and `@Retryable` work through a proxy: a call from another method of the same class (`this.save()`) skips them, and private methods are never intercepted.

### S2, S8 — Mass assignment
```java
// BAD: the body can set role, tenantId or balance, and the response returns passwordHash
@PostMapping("/api/users") User create(@RequestBody User user) { return users.save(user); }
// GOOD: only these fields exist; the server sets everything else
record CreateUser(@NotBlank @Size(max = 100) String name, @NotNull @Email @Size(max = 254) String email) {}
record UserView(UUID id, String name) {}
@PostMapping("/api/v2/users") @ResponseStatus(HttpStatus.CREATED)
UserView create(@Valid @RequestBody CreateUser body, @AuthenticationPrincipal Jwt jwt) {
    return userService.create(UUID.fromString(jwt.getClaimAsString("tenant_id")), body);
}
```
Boot ignores unknown JSON fields by default; `spring.jackson.deserialization.fail-on-unknown-properties: true` rejects them.

### S4 — Deserialization
```java
// BAD: gadget classes run inside readObject(), before the cast; default typing lets the JSON name the class
Order order = (Order) new ObjectInputStream(request.getInputStream()).readObject();
JsonMapper open = JsonMapper.builder().activateDefaultTyping(validator).build();
// GOOD: a sealed set of types selected by a logical name; an unknown "type" is a 400
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")
@JsonSubTypes({@JsonSubTypes.Type(value = Card.class, name = "card"), @JsonSubTypes.Type(value = Bank.class, name = "bank")})
sealed interface Payment permits Card, Bank {}
record Card(@NotBlank String token) implements Payment {} record Bank(@NotBlank String iban) implements Payment {}
```
A legacy `ObjectInputStream` you cannot replace yet: before `readObject()` call `in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("maxdepth=5;maxrefs=1000;maxbytes=65536;com.acme.legacy.OrderV1;!*"))`. The final `!*` rejects every other class. Set `-Djdk.serialFilter` the same way for the whole JVM.

### S4 — XML without XXE
With JDK defaults a `DOCTYPE` can read local files through `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory` and `TransformerFactory`. Set all of these on the factory before creating a parser:

| Factory | Exact settings |
|---|---|
| `DocumentBuilderFactory`, `SAXParserFactory` | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`; `setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)`; `setXIncludeAware(false)` |
| `XMLInputFactory` | `setProperty(XMLInputFactory.SUPPORT_DTD, false)`; `setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)` |
| `TransformerFactory` | `setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)`; `setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")`; `setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")`; never compile a user's stylesheet |
| `SchemaFactory`, `Validator` | `setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "")`; `setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")` |

### S5 — Paths and archives
```java
// BAD: "../../etc/passwd" escapes, and resolve("/etc/passwd") discards the base entirely
Path file = base.resolve(request.getParameter("name"));
// GOOD: Path.startsWith compares whole segments; toRealPath() also catches symlinks
static Path inside(Path base, String name) throws IOException {
    Path root = base.toRealPath();
    Path target = root.resolve(name).normalize(); // InvalidPathException: answer 400
    if (!target.startsWith(root) || target.equals(root)) throw new NoSuchFileException(name);
    Path real = target.toRealPath();              // NoSuchFileException: answer 404
    if (!real.startsWith(root)) throw new NoSuchFileException(name);
    return real;
}
```
**Zip slip and zip bombs:** for every `ZipEntry` compute `root.resolve(e.getName()).normalize()` and abort unless it `startsWith(root)`; extract into an empty directory with `StandardOpenOption.CREATE_NEW`; cap the entry count and the total bytes you actually read (`ZipEntry.getSize()` is attacker-supplied).

### S6 — Fetching a URL the user supplied
`InetAddress.isSiteLocalAddress()` misses `100.64.0.0/10`, `0.0.0.0/8` and IPv6 `fc00::/7`, and `getByName("2130706433")` is `127.0.0.1`. `java.net.http.HttpClient` has no resolver hook, so it cannot pin the checked address; Apache HttpClient 5 can.
```java
static boolean isPublic(InetAddress a) {
    if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress() || a.isMulticastAddress()) return false;
    byte[] b = a.getAddress(); int b0 = b[0] & 0xff, b1 = b[1] & 0xff, b2 = b[2] & 0xff;
    if (b.length == 16) // only 2000::/3, minus 2001::/23 (Teredo and friends) and 2002::/16 (6to4)
        return (b0 & 0xe0) == 0x20 && !(b0 == 0x20 && (b1 == 0x02 || (b1 == 0x01 && b2 < 2)));
    return b0 != 0 && b0 < 224 && !(b0 == 100 && (b1 & 0xc0) == 64)
        && !(b0 == 192 && b1 == 0 && b2 == 0) && !(b0 == 198 && (b1 & 0xfe) == 18);
}
// GOOD: the check runs in the resolver, so the client connects to exactly the addresses it checked
static CloseableHttpClient externalFetcher() {
    var publicOnly = new SystemDefaultDnsResolver() {
        @Override public InetAddress[] resolve(String host) throws UnknownHostException {
            InetAddress[] all = super.resolve(host);
            for (InetAddress a : all) if (!isPublic(a)) throw new UnknownHostException("blocked address");
            return all;
        }
    };
    var limits = ConnectionConfig.custom().setConnectTimeout(Timeout.ofSeconds(2)).setSocketTimeout(Timeout.ofSeconds(5)).build();
    var pool = PoolingHttpClientConnectionManagerBuilder.create().setDnsResolver(publicOnly).setDefaultConnectionConfig(limits).build();
    return HttpClients.custom().setConnectionManager(pool).disableRedirectHandling().disableCookieManagement()
        .setRoutePlanner(new DefaultRoutePlanner(null)).build(); // direct routes: 5.7+ obeys -Dhttp.proxyHost by default
}
```
Before the call accept only `https` and the expected ports. Read with `getContent().readNBytes(MAX + 1)` and reject when longer. Socket timeouts are per read: cancel the request at an overall deadline (`HttpGet.cancel()`). Never route this client through a proxy: the proxy would do the resolving. Build the client once and share it. Block your cloud's internal services on public addresses too (Azure: `168.63.129.16`).

### S9, S10 — Passwords, tokens, comparison
```java
// GOOD: Argon2id at the OWASP minimum (19 MiB, t=2, p=1); stored {bcrypt} hashes still verify
@Bean PasswordEncoder passwordEncoder() { // Argon2 needs org.bouncycastle:bcprov-jdk18on on the class path
    return new DelegatingPasswordEncoder("argon2id", Map.of(
        "argon2id", new Argon2PasswordEncoder(16, 32, 1, 19_456, 2), "bcrypt", new BCryptPasswordEncoder(12)));
}
// GOOD: 256 random bits go to the user; the database stores only the SHA-256 of the token
private static final SecureRandom RANDOM = new SecureRandom();
static String newToken() {
    byte[] raw = new byte[32]; RANDOM.nextBytes(raw);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
}
```
Compare MACs, tokens and API keys with `MessageDigest.isEqual(expected, presented)`: `Arrays.equals` and `String.equals` leak timing. Old hashes are re-encoded at login only if a `UserDetailsPasswordService` bean exists. `BCryptPasswordEncoder` throws `IllegalArgumentException` when encoding more than 72 bytes: validate the length first, in UTF-8 bytes. Password reset and session rules: `references/auth-identity.md`.

### S1, S3, S13 — Expression languages, view names, logs, regex
- **SpEL, OGNL, MVEL are code.** Never `parseExpression(input)`. For user-written filters define a small grammar or a `Map<String, Predicate<Row>>`; if SpEL is unavoidable for trusted authors use `SimpleEvaluationContext.forReadOnlyDataBinding().build()`, never `StandardEvaluationContext`.
- **Thymeleaf:** `return "docs/" + page` lets a view name carry an expression, and `__${param}__` evaluates input twice. Map input to fixed view names. **FreeMarker:** never load a template from a user; set `setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER)`. **Bean Validation:** `buildConstraintViolationWithTemplate(...)` interprets its argument: pass a constant, never the rejected value.
- **Logs:** `log.info("login failed user={}", id)`; never concatenate, never log bodies or `Authorization`. A `\n` in a value forges a line in plain-text logs: use `logging.structured.format.console: ecs` (JSON escapes it) or Logback `%replace(%msg){'[\r\n]','_'}`.
- **Regular expressions (S13):** the JDK's matcher backtracks and has no timeout. `(.*)=(.*)=(.*)=x` on 3,000 `=` signs ran over 8 s, and `^(a|b)*$` on 100,000 characters threw `StackOverflowError` (JDK 25). Bean Validation runs **all** constraints, so `@Size` does not shield a slow `@Pattern` on the same field. Check the length first in code, use possessive quantifiers (`[a-z]++`), or `com.google.re2j.Pattern` (linear time). Never compile a pattern from a request.

## Performance rules in Java
| ID | Do | Avoid |
|---|---|---|
| P1 | JFR in production (`settings=default` has low overhead), `asprof` for flame graphs, JMH for a method | `System.nanoTime()` loops in `main` (dead-code elimination, no warm-up) |
| P2 | `HashSet` / `HashMap` for membership and joins; `TreeMap` for ranges; `PriorityQueue` for top-k | `List.contains` or `stream().filter(...).findFirst()` inside a loop |
| P3 | `int[]`, `IntStream`, `mapToLong`; `EnumMap` / `EnumSet`; `new ArrayList<>(n)`; `HashMap.newHashMap(n)` (19+); records as value carriers | `Long total` accumulators, `Map<Integer, Integer>` on hot paths, `LinkedList`; `==` on `Integer` / `Long` |
| P4 | `StringBuilder` in loops, `String.join`; `static final Pattern`; plain loops in the hottest code | `s += x` in a loop; `String.matches` / `replaceAll` per row; `String.format` in hot code; building log strings that are not logged |
| P5 | `Files.lines` in try-with-resources, Jackson `JsonParser`, `InputStream.transferTo`, JDBC fetch size, `StreamingResponseBody` | `readAllBytes`, `Files.readAllLines`, `findAll()`, `XSSFWorkbook` for large sheets (write with `SXSSFWorkbook`) |
| P6 | DTO projection, `JOIN FETCH`, `@EntityGraph`, `hibernate.default_batch_fetch_size`; `JdbcTemplate.batchUpdate`; one `@Modifying` bulk `UPDATE` | A lazy getter or repository call in a loop; `FetchType.EAGER`; `saveAll` with `IDENTITY` ids (disables insert batching) |
| P7 | `Slice` or keyset instead of `Page` (skips `COUNT(*)`); `open-in-view: false`; `@Transactional(readOnly = true, timeout = 5)`; explicit Hikari size | A remote call inside `@Transactional` (holds a pooled connection); a pool as large as the thread count |
| P8 | One shared `HttpClient` / `RestClient` per target; `server.compression.enabled: true`; `ResponseEntity.ok().eTag(...)`, `CacheControl` | `HttpClient.newHttpClient()` or `new RestTemplate()` per call |
| P9 | Virtual threads for blocking I/O, a fixed pool of about `availableProcessors()` for CPU work, `Semaphore` or `@ConcurrencyLimit` per dependency | Pooling virtual threads; blocking inside a Reactor or Vert.x event loop; I/O in `parallelStream()` |
| P10 | `ConcurrentHashMap.computeIfAbsent` / `merge` with short functions, `LongAdder`, immutable records | `synchronized` around I/O; `Collections.synchronizedMap` for hot maps; a remote call inside `computeIfAbsent` |
| P11 | `connectTimeout` + a deadline on the whole exchange (next section); `spring.http.clients.*-timeout`; Hikari `connection-timeout`; driver `socketTimeout`; `@Retryable(includes = ..., delay = 200, multiplier = 2, jitter = 100)` (Spring 7) or Resilience4j | Bare `@Retryable`: retries every exception, fixed 1 s delay, no jitter. The defaults: `HttpClient`, `RestClient` and the PostgreSQL driver wait for a response without limit |
| P12 | Caffeine with `maximumSize` + `expireAfterWrite`, `LoadingCache` (one load per key) | `static Map` as a cache; `@Cacheable` on Boot's default in-memory map (no bound, no expiry) |
| P13 | JobRunr, db-scheduler or a queue for slow work; transactional outbox | Bare `@Async` for work that must survive a restart |
| P14 | `-XX:MaxRAMPercentage`, a deliberate GC, AOT cache; see *JVM settings* | The default heap in a container (25 % of its memory) |
| P16 | Micrometer timers, `hibernate.log_slow_query`, slow-query log, GC log | `show-sql: true` in production |

### P8, P11 — Outbound HTTP
```java
// BAD: new pool and TLS handshake per call; up to JDK 25 timeout() ends at the headers, so a trickling body never times out
HttpClient.newHttpClient().send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(3)).build(), BodyHandlers.ofByteArray());
// GOOD: one shared client; get() bounds the exchange including the body; limiting() caps its size (JDK 25+; on 21 use the Apache client of S6)
private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
static byte[] fetch(URI uri) throws Exception { // TimeoutException: answer 504
    var call = HTTP.sendAsync(HttpRequest.newBuilder(uri).build(), BodyHandlers.limiting(BodyHandlers.ofByteArray(), 1_000_000));
    try { return call.get(5, TimeUnit.SECONDS).body(); } finally { call.cancel(true); }
}
```

### P9 — Virtual threads
```java
// BAD: Executors.newFixedThreadPool(200, Thread.ofVirtual().factory()): pools what is free, shares one limit for all targets
// GOOD: one virtual thread per task, a semaphore per dependency, one deadline for the whole batch
private final Semaphore partnerSlots = new Semaphore(20);
List<Quote> quotes(List<Long> ids) throws InterruptedException, ExecutionException { // ids capped by the DTO
    List<Callable<Quote>> tasks = ids.stream().<Callable<Quote>>map(id -> () -> {
        partnerSlots.acquire();
        try { return partner.fetch(id); } finally { partnerSlots.release(); }
    }).toList();
    var result = new ArrayList<Quote>(ids.size());
    try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
        for (var f : executor.invokeAll(tasks, 5, TimeUnit.SECONDS)) result.add(f.get());
    }
    return result; // f.get() throws CancellationException when the deadline passed: answer 504
}
```
- **Use them** when request threads mostly wait on JDBC or HTTP: `spring.threads.virtual.enabled: true`. They do not speed up CPU work. `server.tomcat.threads.max` then has no effect: `server.tomcat.max-connections` (8192) is the only request cap, so without a semaphore the queue moves to the connection pool or the partner.
- **Pinning:** on JDK 21–23 blocking inside `synchronized` pins the carrier thread; use `ReentrantLock` there or upgrade. Fixed in 24; native frames still pin. Find it with `jfr view pinned-threads rec.jfr`. **`ThreadLocal` caches** (buffers, formatters) become one copy per task: remove them; use `ScopedValue` (25) for request context.
- **Reactive or not:** new services use Spring MVC with virtual threads; choose WebFlux for streaming or when the whole stack is non-blocking. In a pipeline wrap a blocking call as `Mono.fromCallable(() -> repo.load(id)).subscribeOn(Schedulers.boundedElastic())`, bound `flatMap(fn, 16)`, and run BlockHound in tests.

### P6, P7 — JPA and Hibernate
```java
// BAD (N+1): for (Order o : orders.findByTenantId(tenant)) names.add(o.getCustomer().getName());
interface OrderRepository extends JpaRepository<Order, Long> {
    @Query("select new com.acme.OrderRow(o.id, c.name) from Order o join o.customer c " // GOOD for lists: one query, two columns
        + "where o.tenantId = :tenant order by o.createdAt desc, o.id desc")
    List<OrderRow> findRows(@Param("tenant") long tenant, Limit limit);
    // GOOD for parents with children: page over ids, then fetch the collection for exactly those ids
    @Query("select o.id from Order o where o.tenantId = :tenant order by o.createdAt desc, o.id desc")
    List<Long> findPageIds(@Param("tenant") long tenant, Pageable page);
    @Query("select o from Order o left join fetch o.lines "
        + "where o.tenantId = :tenant and o.id in :ids order by o.createdAt desc, o.id desc")
    List<Order> findWithLines(@Param("tenant") long tenant, @Param("ids") List<Long> ids);
}
```
- **`JOIN FETCH` of a collection + `Pageable`:** Hibernate before 7.4 loads **every** matching row and pages in memory (log `HHH90003004`). Use the two queries above and set `hibernate.query.fail_on_pagination_over_collection_fetch: true`. Hibernate 7.4 puts the limit into the SQL.
- Fetch-joining two `List` collections throws `MultipleBagFetchException`; as `Set`s it multiplies rows. Fetch one, load the other with `@BatchSize` or `default_batch_fetch_size: 50`. "The 3 newest children per parent" is `row_number() over (partition by ...)`, not a fetch join.
- A bulk `@Modifying` query bypasses the persistence context: add `clearAutomatically = true, flushAutomatically = true`. Second-level cache: read-mostly entities only; other nodes and direct SQL leave a local provider stale.
```java
// GOOD: bulk upsert, 500 rows per round trip, safe to repeat (PostgreSQL URL: reWriteBatchedInserts=true)
void importRows(long tenant, List<ImportRow> rows) {
    String upsert = "INSERT INTO product (tenant_id, sku, price_cents) VALUES (?, ?, ?) "
        + "ON CONFLICT (tenant_id, sku) DO UPDATE SET price_cents = EXCLUDED.price_cents";
    for (int i = 0; i < rows.size(); i += 500) jdbcTemplate.batchUpdate(upsert, rows.subList(i, Math.min(i + 500, rows.size()))
        .stream().map(r -> new Object[] {tenant, r.sku(), r.priceCents()}).toList());
}
// GOOD: constant memory: PostgreSQL needs a transaction for the cursor, and the stream must be closed
@Transactional(readOnly = true, timeout = 120)
public void export(long tenant, Consumer<ProductRow> sink) {
    try (var rows = jdbc.sql("SELECT sku, price_cents FROM product WHERE tenant_id = :t ORDER BY sku")
            .param("t", tenant).withFetchSize(500).query(ProductRow.class).stream()) { rows.forEach(sink); }
}
```
Deduplicate the rows by key first: PostgreSQL rejects one statement that upserts the same row twice. `JdbcClient` has `.batch()` from Spring 7.1; the `batchUpdate(sql, rows, size, setter)` overload is deprecated there. MySQL ignores the fetch size unless the URL has `useCursorFetch=true`. For entity writes set `hibernate.jdbc.batch_size: 50`, `order_inserts` and `order_updates: true`, use `SEQUENCE` ids, and `flush()` + `clear()` every batch, or use `StatelessSession.insertMultiple`.

### P12 — Caching
```java
// BAD: static final Map<String, Price> CACHE = new HashMap<>(): races, never evicts, mixes tenants
// GOOD: bounded, expiring, tenant in the key, concurrent misses for one key load once
record PriceKey(long tenantId, String sku) {}
private final LoadingCache<PriceKey, Price> prices = Caffeine.newBuilder()
    .maximumSize(50_000).expireAfterWrite(Duration.ofMinutes(5)).recordStats()
    .build(key -> priceRepository.load(key.tenantId(), key.sku()));
```
- With `@Cacheable` the default key is the method's parameters only: a tenant read from `SecurityContextHolder` is **not** in it, so tenants see each other's data. Pass it as a parameter; add `sync = true` against stampedes.
- **Jackson:** share one mapper; building one per call rebuilds every serializer. Jackson 3's `JsonMapper` is immutable (`mapper.rebuild()` for a variant); a Jackson 2 `ObjectMapper` must not be reconfigured after first use. Optional speed-up, measure first: `tools.jackson.module:jackson-module-blackbird` (2.x: group `com.fasterxml.jackson.module`; Afterburner is the older alternative).

### P14 — JVM settings
```bash
java -XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/dumps \
  '-Xlog:gc*:file=/logs/gc.log:time,uptime,level,tags:filecount=5,filesize=20M' -jar app.jar
# Startup: extract the jar, one training run, then reuse the cache (JDK 25+, same JDK and same jar)
java -Djarmode=tools -jar app.jar extract --destination application && cd application
java -XX:AOTCacheOutput=app.aot -Dspring.context.exit=onRefresh -jar app.jar
java -XX:AOTCache=app.aot -jar app.jar
```
- **Memory:** leave 25–30 % for metaspace, thread stacks and direct buffers. A heap dump contains secrets: private volume, short retention. **CPU:** give at least 2 CPUs. Up to JDK 26 the JVM silently picks Serial GC below 2 CPUs or 1792 MB; JDK 27 always picks G1. A small CPU quota also shrinks the common pool.
- **Collector:** G1 almost always (tune only `-XX:MaxGCPauseMillis`, default 200). `-XX:+UseZGC` when pauses hurt p99 and there is spare CPU and heap (generational by default since 23; on 21 add `-XX:+ZGenerational`). `-XX:+UseParallelGC` for batch throughput. `-XX:+UseSerialGC` for one CPU and a heap of a few hundred MB.
- **GraalVM native image:** fast start and small footprint for CLIs and scale-to-zero; costs long builds, reachability metadata for reflection, and usually lower peak throughput. **CRaC** restores a warmed process, but the checkpoint file holds its memory, secrets included, and needs a CRaC-enabled JDK.

### P1 — JMH and profilers
```java
@State(Scope.Benchmark) @Fork(3) @Warmup(iterations = 5) @Measurement(iterations = 5)
public class HashBench {
    @Param({"10", "1000"}) int n; int[] values; // inputs in fields: a constant would be folded away
    @Setup public void fill() { values = IntStream.range(0, n).toArray(); }
    // BAD: the result is unused, so the JIT deletes the loop: n = 1000 scored the same as n = 10
    @Benchmark public void dead() { int h = 0; for (int v : values) h = 31 * h + v; }
    // GOOD: returned (or passed to a Blackhole), so the work must happen
    @Benchmark public int hash() { int h = 0; for (int v : values) h = 31 * h + v; return h; }
}
```
```bash
java -jar target/benchmarks.jar HashBench -prof gc        # gc.alloc.rate.norm = bytes per operation
jcmd <pid> JFR.start duration=60s filename=/dumps/rec.jfr settings=profile
jfr view hot-methods /dumps/rec.jfr                       # also: allocation-by-site, gc-pauses, contention-by-site
asprof -d 30 -e cpu -f /tmp/cpu.html <pid>                # -e alloc, -e lock, -e wall -t (waiting threads)
```
Before JDK 27 a JFR file contains every environment variable and system property, secrets included: share only the output of `jfr scrub --exclude-events InitialEnvironmentVariable,InitialSystemProperty,JVMInformation rec.jfr`.

## Concurrency model
- **What runs in parallel:** platform threads map to OS threads; virtual threads share carriers, one per CPU. Spring beans, servlets and controllers are **singletons used by all requests at once**: no mutable fields.
- **Safe to share:** records and other immutable objects, `ConcurrentHashMap`, `DateTimeFormatter`, `JsonMapper`, `HttpClient`, `DataSource`. **Not safe:** `SimpleDateFormat`, `HashMap`, `ArrayList`, `Matcher`, `MessageDigest`, `Cipher`, `EntityManager`, JPA entities.
- **`CompletableFuture`:** `supplyAsync(fn)` without an executor uses `ForkJoinPool.commonPool()`, sized to the CPUs and shared with every `parallelStream()`; blocking there stalls the JVM. Always pass an executor. `orTimeout` completes the future but does not stop the work.
- **Cancellation is interruption:** on `InterruptedException` rethrow, or call `Thread.currentThread().interrupt()` and return. Swallowing it breaks shutdown and `invokeAll` deadlines.
- **Context does not follow the thread:** `SecurityContextHolder`, MDC and `@Transactional` are thread-bound. Wrap with `DelegatingSecurityContextExecutorService`; pass ids, not entities.
- **Pools:** bound the queue as well as the threads (`ThreadPoolTaskExecutor.setQueueCapacity`); an unbounded queue hides overload until memory ends. With virtual threads on, Boot's `@Async` executor has no limit: set `spring.task.execution.simple.concurrency-limit`. A request that holds one connection and needs a second (`REQUIRES_NEW`) can deadlock the Hikari pool: avoid it.
```java
// BAD: two requests both read 100, both pass the check, both write
if (account.getBalanceCents() >= amount) account.setBalanceCents(account.getBalanceCents() - amount);
// GOOD: check and change are one statement; reject amount <= 0 first; 0 rows means "not enough" (409)
@Modifying(clearAutomatically = true, flushAutomatically = true)
@Query("update Account a set a.balanceCents = a.balanceCents - :amount "
    + "where a.id = :id and a.tenantId = :tenant and a.balanceCents >= :amount")
int debit(@Param("id") long id, @Param("tenant") long tenant, @Param("amount") long amount);
```
Entities edited by people get `@Version`; map `OptimisticLockingFailureException` to 409. Isolation, idempotency keys and outbox: `references/concurrency-resilience.md`.

## Errors and resources
- **Close with try-with-resources:** `Connection`, `Stream` from JDBC / JPA / `Files.lines`, `InputStream`. A leaked connection shows up as Hikari "Connection is not available"; find it with `leak-detection-threshold: 20000`.
- **Checked exceptions do not roll back** a `@Transactional` method: throw an unchecked exception or set `rollbackFor = Exception.class`. Catching an exception inside the method commits half the work.
- **Never swallow** `InterruptedException`, `Error`, or a failed authorization check. `Optional.get()` and bare `orElseThrow()` on client input become a 500: map them to 404. Preserve the cause: `throw new ExportException("order " + id, e)`. Log once, at the boundary.
```java
@RestControllerAdvice
class ApiErrors extends ResponseEntityExceptionHandler { // the base class maps Spring's own exceptions to 4xx
    private static final Logger log = LoggerFactory.getLogger(ApiErrors.class);
    @ExceptionHandler({AccessDeniedException.class, AuthenticationException.class}) // else the catch-all turns a denied @PreAuthorize into a 500
    void security(RuntimeException e) { throw e; }
    @ExceptionHandler(Exception.class)
    ProblemDetail unexpected(Exception e) { // 503 if a dependency failed, else 500; never send e.getMessage()
        boolean dependencyDown = e instanceof TransientDataAccessException || e instanceof ResourceAccessException
            || e instanceof DataAccessResourceFailureException || e instanceof CannotCreateTransactionException;
        String id = UUID.randomUUID().toString(); log.error("request failed errorId={}", id, e);
        ProblemDetail p = ProblemDetail.forStatus(dependencyDown ? 503 : 500); p.setProperty("errorId", id);
        return p;
    }
}
```

## Frameworks and architecture fit
| Style | Framework | Pick when |
|---|---|---|
| Full-stack MVC | Spring Boot 4 + Spring MVC + Thymeleaf | The default: largest ecosystem, security and data access included |
| Structured, DI, fast start | Quarkus 4 (Java 21+), Micronaut 5 (Java 25+; 4.x for 17 / 21) | Kubernetes or serverless with native images; build-time wiring |
| Minimal / micro | Javalin 7 (Java 17+), Helidon 4 (JDK 21 baseline; Helidon 27 follows JDK 27) | A small API without a container; you add auth, validation and limits yourself |
| High-performance, event loop | Vert.x 5, Spring WebFlux | Many idle connections, streaming, gateways; the team knows reactive code |
| Standards | Jakarta EE on WildFly, Open Liberty, Payara | Existing EE estate or a vendor-support requirement |

**Companions:** data: Spring Data JPA / Hibernate 7, Spring Data JDBC (no lazy loading), jOOQ (SQL-heavy), MyBatis; migrations: Flyway or Liquibase, never `ddl-auto: update` in production · validation: Hibernate Validator · mapping: MapStruct · resilience: Spring 7 `@Retryable` / `@ConcurrencyLimit` (needs `@EnableResilientMethods`) or Resilience4j · messaging: Spring for Apache Kafka, Spring AMQP · jobs: db-scheduler, JobRunr (LGPL core, paid Pro), Quartz · boundaries: ArchUnit, Spring Modulith, jMolecules.

**Spring Boot — switch on** (Boot 4 keys):
```yaml
spring:
  threads.virtual.enabled: true
  jpa: { open-in-view: false, properties: { hibernate.default_batch_fetch_size: 50, hibernate.jdbc.batch_size: 50 } }
  datasource.hikari: { maximum-pool-size: 10, connection-timeout: 3000 }  # default timeout is 30 s
  transaction.default-timeout: 10s
  http.clients: { connect-timeout: 2s, read-timeout: 5s }
  servlet.multipart: { max-file-size: 5MB, max-request-size: 6MB }
  jackson.deserialization.fail-on-unknown-properties: true
  jackson.factory.constraints.read.max-document-length: 1000000  # JSON body cap; also cap at the proxy
  security.oauth2.resourceserver.jwt: { issuer-uri: "https://idp.example.com", audiences: "https://api.example.com" }
management: { server.port: 9090, endpoints.web.exposure.include: "health,prometheus" }  # port not routed publicly
```
**Watch out:** `open-in-view` defaults to true: it hides N+1 and holds a connection for the whole request. `spring.http.clients.*` configures only clients made from the injected `RestClient.Builder` / `WebClient.Builder`, not `RestClient.create()`. **Quarkus:** a blocking call on the I/O thread needs `@Blocking` or `@RunOnVirtualThread`; set `quarkus.http.limits.max-body-size`.
```text
com.acme.shop                    Package by feature (default for Spring Boot)
├── order/                       OrderController, OrderService, OrderRepository, Order, dto/ (records)
└── customer/, shared/           same shape; shared holds SecurityConfig and ApiErrors; call only a feature's public service
com.acme.billing                 Hexagonal (modules with real business rules)
├── domain/                      Invoice, Money: no Spring, no JPA imports
├── application/                 use cases; port/in/IssueInvoice, port/out/InvoiceStore
├── adapter/in/web/              controllers + DTOs, call port/in
├── adapter/out/persistence/     JPA entities + mapper, implement port/out
└── configuration/               @Configuration wiring
```
Keep classes package-private unless another package needs them; enforce the direction with an ArchUnit test or `ApplicationModules.of(App.class).verify()` (Spring Modulith).

## Verify
```bash
./mvnw spotless:check                     # or ./gradlew spotlessCheck (when configured)
./mvnw verify                             # or ./gradlew check: compile with Error Prone, unit + integration tests
./mvnw com.github.spotbugs:spotbugs-maven-plugin:check   # FindSecBugs must be listed as a plugin of spotbugs
osv-scanner scan source -r .              # reads pom.xml with transitives, and gradle.lockfile
./mvnw org.owasp:dependency-check-maven:check -DfailBuildOnCVSS=7 -DnvdApiKeyEnvironmentVariable=NVD_API_KEY
./mvnw dependency:tree -Dincludes=org.apache.logging.log4j   # Log4Shell lesson: the bad jar is usually transitive
./gradlew dependencies --write-locks && ./gradlew --write-verification-metadata sha256 help   # needs dependencyLocking { lockAllConfigurations() }
```
- **Passing:** exit code 0, `BUILD SUCCESS`, a test count above zero, no new SpotBugs findings. Dependency-Check never fails the build unless `failBuildOnCVSS` is set (default 11).
- **Test against the real database** with Testcontainers (`@ServiceConnection`), not H2: locking, SQL dialect and plans differ.
- **Hostile tests** with `@SpringBootTest @AutoConfigureMockMvc` and `spring-security-test` (`.with(jwt().jwt(j -> j.claim("tenant_id", other)))`): no token → 401, wrong scope → 403, other tenant's id → 404, unknown field / size 5000 / unknown sort → 400, oversized body → 4xx. **N+1 test:** `hibernate.generate_statistics: true` and assert `Statistics.getPrepareStatementCount()` for 1 and for 50 rows is equal.

## Checklist
1. No SQL, JPQL, SpEL, view name or command contains concatenated input; sort keys are an `enum`; no client `Sort` reaches a repository.
2. The filter chain ends in `denyAll()` or `authenticated()`; `@EnableMethodSecurity` is present if `@PreAuthorize` is used.
3. Every lookup by a client id also filters by tenant or owner; the resource server checks issuer **and** audience.
4. Controllers accept and return `record`s, never entities; bodies carry `@Valid`; unknown fields are rejected.
5. No `ObjectInputStream`, default typing or unhardened XML factory touches external data; paths go through `normalize()` + `Path.startsWith` + `toRealPath()`; archives have entry and byte caps.
6. Every HTTP exchange (body included), JDBC pool, transaction and process has a timeout; clients are shared, not built per call.
7. Tokens use `SecureRandom`, secrets compare with `MessageDigest.isEqual`, passwords use Argon2id or bcrypt.
8. The catch-all handler rethrows security exceptions and returns an error id, never `getMessage()`.
9. `open-in-view` is false; no lazy load, query or HTTP call runs inside a loop; every list has a limit.
10. Virtual threads are not pooled, and each downstream has a semaphore; caches have a size, a TTL and the tenant in the key.
11. `verify`, SpotBugs and the dependency scan ran; heap percentage and GC suit the container; only `health` and metrics are exposed, on a private port.
