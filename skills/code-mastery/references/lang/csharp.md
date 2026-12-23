# C# — secure and fast

Read this when writing or reviewing C# on .NET: ASP.NET Core (controllers, minimal APIs, Razor Pages, Blazor, SignalR, gRPC), EF Core or Dapper, workers and libraries.
It maps S1–S20 and P1–P16 to exact .NET APIs; the concepts behind the rules live in `references/security.md` and `references/performance.md`.

**Contents:** [Orient](#orient) · [Security rules in C#](#security-rules-in-c) · [Performance rules in C#](#performance-rules-in-c) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks and architecture fit](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

**Baseline** (checked 2026-12)

| Item | Current | Notes |
|---|---|---|
| .NET | 11.0 (STS, released 2026-11-10) · 10.0 (LTS) | Both supported until 2028-11. .NET 8 and 9 reached end of life on 2026-11-10. .NET Framework 4.8.x is Windows-only legacy. STS = 24 months of support, LTS = 36. |
| C# | 15 on `net11.0` · 14 on `net10.0` | The target framework sets the default `LangVersion`; a version newer than the target's is unsupported. C# 15: `union` types, closed hierarchies. C# 14: extension members, `field`. C# 13: `System.Threading.Lock`. |
| ASP.NET Core · EF Core | 11.0 (10.0 on the LTS line) | .NET 9: `HybridCache`, built-in OpenAPI documents (`AddOpenApi()` / `MapOpenApi()`), `BinaryFormatter` throws, DATAS GC mode on by default. .NET 10: minimal-API validation (`AddValidation()`), passkeys in Identity, `JsonSerializerOptions.Strict`, `KnownIPNetworks`, cookie auth answers 401 / 403 on API endpoints. .NET 11: automatic CSRF check on form endpoints, async validation attributes, OpenAPI 3.2 by default. |
| Package manager | NuGet through the `dotnet` CLI | Central Package Management in `Directory.Packages.props`; lock file `packages.lock.json`. |
| Formatter · linter · type checker | `dotnet format` (`.editorconfig`) · Roslyn .NET analyzers inside the SDK · the compiler with `<Nullable>enable</Nullable>` | `AnalysisLevel` and `TreatWarningsAsErrors` set the bar; EF Core adds EF1002 / EF1003 (raw SQL built from strings). |
| Test runner | xUnit.net v3 (package `xunit.v3` 4.x; package `xunit` 2.x is the deprecated v2 line) · NUnit 5 · MSTest 4 · TUnit 1.x | `dotnet test` drives VSTest (default) or Microsoft.Testing.Platform (MTP). `xunit.v3` 4.x on SDK 10+ needs the MTP runner in `global.json`, or the package `xunit.v3.mtp-off` to stay on VSTest. |
| Dependency audit | NuGet Audit during restore (warnings NU1901–NU1904) · `dotnet package list --vulnerable --include-transitive` | SDK 9 and older: `dotnet list package --vulnerable --include-transitive`. `NuGetAuditMode` defaults to `all` only for `net10.0`+ targets. |
| Profiler · benchmark | `dotnet-counters`, `dotnet-trace`, `dotnet-gcdump`, `dotnet-dump` (11.0 tools) · BenchmarkDotNet 0.15 | Visual Studio, Rider and PerfView read the same traces. Benchmarks run on Release builds only. |

The project's manifest decides; this table only tells you what is current.

## Orient

| File | Tells you |
|---|---|
| `*.csproj` | `<TargetFramework>` (`net10.0`…), SDK (`Microsoft.NET.Sdk.Web` = ASP.NET Core, `Microsoft.NET.Sdk.Worker` = background service), `<Nullable>`, `PackageReference` names |
| `global.json` | pinned SDK; `"test": { "runner": "Microsoft.Testing.Platform" }` switches `dotnet test` to MTP (SDK 10+) |
| `Directory.Build.props` · `Directory.Packages.props` · `packages.lock.json` · `nuget.config` | shared build settings · central package versions · locked dependency graph · package sources and `<packageSourceMapping>` |
| `Program.cs` · `appsettings*.json` | middleware order, DI registrations, authentication · non-secret configuration |

Every project needs these properties (set once in `Directory.Build.props`): `<Nullable>enable</Nullable>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<AnalysisLevel>latest-recommended</AnalysisLevel>`, `<AnalysisModeSecurity>All</AnalysisModeSecurity>` (most CA3xxx / CA5xxx security rules are off by default), `<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>`, `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`.

```bash
dotnet restore --locked-mode            # restore exactly what packages.lock.json records (dotnet --list-sdks shows the SDKs)
dotnet build -c Release -warnaserror    # compiler + nullable + analyzers
dotnet test -c Release                  # every test project; formatting, coverage and audit commands are under "Verify"
```

## Security rules in C#

| ID | Use | Never |
|---|---|---|
| S1 | EF Core LINQ; `FromSql($"…")` (`FromSqlInterpolated` is the same call, obsolete since EF Core 11), `ExecuteSqlAsync($"…")`, `Database.SqlQuery<T>($"…")` (each `{value}` becomes a `DbParameter`); Dapper `QueryAsync<T>(sql, new { id })`; ADO.NET `cmd.Parameters.Add(new SqlParameter("@id", SqlDbType.BigInt) { Value = id })`; sort and column names from a fixed map or `EF.Property<object>(e, allowlistedName)`; `ProcessStartInfo.ArgumentList` | `FromSqlRaw`, `ExecuteSqlRaw`, `SqlQueryRaw`, Dapper or `CommandText` fed with `$"…"`, `+`, `string.Format` or any pre-built string; `OrderBy(userString)` from `System.Linq.Dynamic.Core`; `Process.Start("sh", "-c " + x)`; `UseShellExecute = true`; `CSharpScript.EvaluateAsync(userText)` |
| S2 | Request DTO `record` with `[Required]`, `[StringLength]`, `[Range]`, `[EmailAddress]`, or a FluentValidation `AbstractValidator<T>`; `[ApiController]` answers 400 `ValidationProblemDetails` automatically; minimal APIs: `builder.Services.AddValidation()` (.NET 10+; call it in the assembly that defines the endpoints), otherwise validate in an endpoint filter; reject unknown fields with `ConfigureHttpJsonOptions(o => o.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)` (minimal APIs) or `AddControllers().AddJsonOptions(o => o.JsonSerializerOptions.UnmappedMemberHandling = …)` (MVC) | Binding an EF entity; controllers without `[ApiController]` that never test `ModelState.IsValid`; assuming a minimal API validates attributes without `AddValidation()`; `[property: Required]` on a positional record (MVC reads validation attributes from the constructor parameter and ignores the property's) |
| S3 | Razor and Blazor `@value` (HTML-encoded); `HtmlEncoder.Default`, `JavaScriptEncoder.Default`, `UrlEncoder.Default`, `Uri.EscapeDataString`; data for scripts through `data-*` attributes; the `HtmlSanitizer` package when HTML is the feature | `@Html.Raw(userValue)`, `new HtmlString(userValue)`, Blazor `(MarkupString)userValue`, `@value` inside `<script>` or an `on*=` attribute, `IJSRuntime.InvokeAsync("eval", …)` |
| S4 | `System.Text.Json` (`MaxDepth` 64 by default); polymorphism only through `[JsonPolymorphic]` + `[JsonDerivedType]`; Newtonsoft.Json with `TypeNameHandling.None` (its default); `XmlSerializer` / `DataContractSerializer` with a compile-time type; `XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })` (both are the defaults on modern .NET — keep them) | `BinaryFormatter` (throws since .NET 9; the `System.Runtime.Serialization.Formatters` compatibility package is unsupported), `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, `ObjectStateFormatter`; `TypeNameHandling.All` / `Auto` / `Objects` / `Arrays`; a `Type` read from the payload; `DtdProcessing.Parse`; `XmlTextReader` on untrusted XML |
| S5 | Server-generated storage name; `Path.GetFileName(file.FileName)` for display only; `Path.GetFullPath(Path.Join(root, relative))` then a `StartsWith(root + Path.DirectorySeparatorChar)` check; `IFormFile.Length` cap plus `[RequestSizeLimit(n)]` and `[RequestFormLimits(MultipartBodyLengthLimit = n)]`; images decoded and re-encoded under a pixel cap, other types checked by magic bytes; `ZipFile.ExtractToDirectory` (refuses entries that escape the target) after capping the entry count and the sum of `ZipArchiveEntry.Length` | `Path.Combine(root, userName)` (a rooted second argument discards `root`); trusting `IFormFile.FileName` or `ContentType`; saving under `wwwroot`; `entry.ExtractToFile(Path.Combine(dir, entry.FullName))`; `File.ReadAllBytes` on an upload |
| S6 | One `SocketsHttpHandler` whose `ConnectCallback` resolves the host, rejects non-public addresses and connects to the checked `IPAddress`; `AllowAutoRedirect = false`; `https` + host allowlist on the parsed `Uri`; `HttpClient.Timeout`, `ConnectTimeout`, `MaxResponseContentBufferSize`; with `ResponseHeadersRead` the last one and `Timeout` do not cover the body: call `Content.LoadIntoBufferAsync(maxBytes, ct)` | `GetAsync(userUrl)` on a default client; checking `Dns.GetHostAddresses(host)` and then letting `HttpClient` resolve again (DNS rebinding); `WebClient`, `HttpWebRequest`; automatic redirects |
| S7 | `AddJwtBearer` with `Authority` + `Audience`, or `TokenValidationParameters { ValidIssuer, ValidAudience, IssuerSigningKey, ValidAlgorithms = [SecurityAlgorithms.RsaSha256] }` (issuer, audience and lifetime validation stay `true`); fallback policy `RequireAuthenticatedUser()`; `[AllowAnonymous]` / `.AllowAnonymous()` only on endpoints meant to be public; `MapGroup(…).RequireAuthorization()`; cookies with `HttpOnly = true`, `SecurePolicy = CookieSecurePolicy.Always` (default is `SameAsRequest`), `SameSite = SameSiteMode.Lax` or `Strict` | `ValidateIssuer`, `ValidateAudience` or `ValidateLifetime = false`; `RequireSignedTokens = false`; `RequireHttpsMetadata = false` outside Development; claims from `JwtSecurityTokenHandler.ReadJwtToken` (it validates nothing); per-controller `[Authorize]` with no fallback policy |
| S8 | Owner and tenant inside the query (`Where(o => o.Id == id && o.OwnerId == userId)`); `IAuthorizationService.AuthorizeAsync(User, resource, "Policy")` with an `AuthorizationHandler<TRequirement, TResource>`; EF global filter `HasQueryFilter(o => o.TenantId == _tenantId)` where `_tenantId` is a field of the `DbContext`; response DTOs | `FindAsync(id)` and return; `[Authorize(Roles = …)]` as the only check for a per-record action; `TenantId`, `OwnerId`, `IsAdmin` or `Role` taken from the body; `IgnoreQueryFilters()` on a request path; a tenant field on a pooled context (`AddDbContextPool`) that is not set again for every request (the previous request's tenant leaks) |
| S9 | ASP.NET Core Identity: `UserManager`, `SignInManager.PasswordSignInAsync(…, lockoutOnFailure: true)`; `PasswordHasher<TUser>` (PBKDF2-HMAC-SHA512, 100 000 iterations by default; set `PasswordHasherOptions.IterationCount = 220_000`, the OWASP minimum); passkeys (.NET 10+: `SignInManager.MakePasskeyCreationOptionsAsync`, `PerformPasskeyAttestationAsync`, `PasskeySignInAsync`); `GeneratePasswordResetTokenAsync` with a short `DataProtectionTokenProviderOptions.TokenLifespan`; `UpdateSecurityStampAsync` after a credential change | `SHA256` / `MD5` of a password; `lockoutOnFailure: false` (what scaffolded login pages pass); `Guid.NewGuid()` or `Random` as a token; "email not found" responses. The BCL has no Argon2: keep Identity's hasher unless the project already ships a vetted Argon2id package |
| S10 | `RandomNumberGenerator.GetBytes(32)`, `GetInt32(max)`, `GetHexString(64)`; `CryptographicOperations.FixedTimeEquals`; `new AesGcm(key, tagSizeInBytes: 16)` or `ChaCha20Poly1305` with a fresh 12-byte nonce per message; `HMACSHA256.HashData(key, body)` for webhooks; Data Protection (`IDataProtectionProvider.CreateProtector("purpose")`) with keys persisted and shared across instances | `System.Random` / `Random.Shared` for anything secret; `==` or `SequenceEqual` on MACs and tokens; `Aes` CBC without a MAC, `CipherMode.ECB`, a constant IV or nonce; `MD5`, `SHA1`, `DES`, `TripleDES`; `DangerousAcceptAnyServerCertificateValidator` or a validation callback that returns `true` |
| S11 | `dotnet user-secrets set` in Development; environment variables (`ConnectionStrings__Default`) or a vault configuration provider in production; `AddOptions<T>().BindConfiguration("Section").ValidateDataAnnotations().ValidateOnStart()` | Secrets in `appsettings*.json` or `launchSettings.json` under source control; connection strings in logs; `EnableSensitiveDataLogging()` outside Development |
| S12 | `Select` into response DTOs; redaction with `Microsoft.Extensions.Compliance.Redaction`; cache keys that carry tenant and user | Returning `IdentityUser` or an EF entity (`PasswordHash` leaks); logging bodies, tokens or `Authorization` headers; `[OutputCache]` on per-user data without varying by user |
| S13 | `AddRateLimiter` + `UseRateLimiter` with partitions per user or IP (`RateLimitPartition.GetFixedWindowLimiter`, `GetSlidingWindowLimiter`, `GetTokenBucketLimiter`, `GetConcurrencyLimiter`) and `RejectionStatusCode = 429` (default is 503); Kestrel `Limits.MaxRequestBodySize` (default 30 000 000 bytes), `RequestHeadersTimeout`, `[RequestSizeLimit(n)]`; `AddRequestTimeouts` + `app.UseRequestTimeouts()` + `.WithRequestTimeout(…)`; `Math.Clamp(pageSize, 1, 100)`; `RegexOptions.NonBacktracking`, a `matchTimeout`, or `[GeneratedRegex(pattern, options, matchTimeoutMilliseconds)]`; SignalR `MaximumReceiveMessageSize` | `[DisableRequestSizeLimit]`; `AddFixedWindowLimiter("login", …)` as the only limiter (one bucket shared by all callers: one attacker locks everybody out); counting on the limit globally (it is per process: N instances allow N times as much); `Regex` over user input with no timeout; a pattern built from user input; `Take(clientValue)`; `Channel.CreateUnbounded<T>()` fed by requests |
| S14 | EF concurrency token (`[Timestamp] byte[] RowVersion`, catch `DbUpdateConcurrencyException`); conditional `ExecuteUpdateAsync` and test the affected-row count; unique index + `DbUpdateException` → 409; `BeginTransactionAsync(IsolationLevel.Serializable)` where needed; `decimal` or integer minor units for money | Read → check → `SaveChanges` without a token or lock; `double` money; price or total from the request; `TransactionScope` in async code without `TransactionScopeAsyncFlowOption.Enabled` |
| S15 | Antiforgery: Razor Pages validate by default; MVC needs the global `AutoValidateAntiforgeryTokenAttribute`; minimal APIs and Blazor need `AddAntiforgery()` + `app.UseAntiforgery()`. .NET 11 also rejects cross-site form posts through `Sec-Fetch-Site` / `Origin`. Neither covers JSON endpoints with cookie auth: keep `SameSite` cookies plus a required custom header, or call `IAntiforgery.ValidateRequestAsync(ctx)`. CORS `WithOrigins("https://app.example.com")`; `UseHttpsRedirection()`, `UseHsts()`; a middleware that sets `ctx.Response.Headers.ContentSecurityPolicy` (with `frame-ancestors`) and `XContentTypeOptions = "nosniff"` (nothing sets them for you); `LocalRedirect(url)`, `Url.IsLocalUrl(url)`, `Results.LocalRedirect(url)` | `[IgnoreAntiforgeryToken]` / `.DisableAntiforgery()` on cookie-authenticated endpoints; `SetIsOriginAllowed(_ => true)` or an echoed `Origin` together with `AllowCredentials()`; `AllowAnyOrigin()` on an authenticated API; `Redirect(returnUrl)` |
| S16 | `AddProblemDetails()` + `app.UseExceptionHandler()` + `AddExceptionHandler<T>()` (`IExceptionHandler`); `HttpContext.TraceIdentifier` as the correlation id; message templates `LogWarning("Login failed for {UserId}", id)`; `[LoggerMessage]` source generation; `AddJsonConsole()` so a newline in a value cannot forge a log line | `UseDeveloperExceptionPage()` outside `IsDevelopment()`; `ASPNETCORE_ENVIRONMENT=Development` in production; returning `ex.Message` or `ex.ToString()`; `catch { }`; `LogInformation($"User {name}")` |
| S17 | `packages.lock.json` + `dotnet restore --locked-mode` in CI; NuGet Audit with `<NuGetAuditMode>all</NuGetAuditMode>` and `<WarningsAsErrors>$(WarningsAsErrors);NU1903;NU1904</WarningsAsErrors>` (already covered where `TreatWarningsAsErrors` is on); `<packageSourceMapping>` in `nuget.config`; Central Package Management | Floating versions (`1.*`); a private feed next to nuget.org without source mapping (dependency confusion); `<NuGetAudit>false</NuGetAudit>`; a major-version bump that crosses a licence change (see Frameworks) |
| S18 | `Span<T>` / `Memory<T>` instead of pointers; `stackalloc` only with a constant bound; `[LibraryImport]` with `SafeHandle`; `checked(…)` on sizes computed from input | `stackalloc byte[inputLength]`; `Unsafe.As`, `MemoryMarshal.Cast`, `Marshal.Copy` with lengths from input; `AllowUnsafeBlocks` for convenience; using a buffer after `ArrayPool<T>.Shared.Return` |
| S19 | `ASPNETCORE_ENVIRONMENT=Production`; non-root container (`USER $APP_UID` in Microsoft's .NET 8+ images); `ForwardedHeadersOptions` with `KnownProxies` or `KnownIPNetworks` (`KnownNetworks` before .NET 10); OpenAPI UI, Hangfire dashboard and detailed health output behind authorization; a database login without DDL rights | Clearing `KnownProxies` and the network list on a public listener (client IP and scheme become spoofable); `MapOpenApi()` or dashboards open in production; `sa` / `db_owner` in the connection string |
| S20 | Model output is request input: validate it (S2), encode it (S3), authorize every tool call as the end user (S8); details in `references/llm-apps.md` | Passing model output to `FromSqlRaw`, `Process.Start`, `Html.Raw` or a file path |

### S1 — Raw SQL, dynamic ORDER BY, processes

```csharp
// BAD: FromSqlRaw does not parameterize: the value and the sort column land in the SQL text; a shell parses the file name
var bad = await db.Orders.FromSqlRaw($"SELECT * FROM orders WHERE status = '{status}' ORDER BY {sort}").ToListAsync(ct);
Process.Start("/bin/sh", $"-c \"ffmpeg -i {inputPath} out.mp4\"");
// GOOD: FromSql turns {status} into a DbParameter; identifiers cannot be parameters: Sorts is a static map of key -> Expression<Func<Order, object>>
if (!Sorts.TryGetValue(sortKey, out var orderBy)) return Results.BadRequest();
var rows = await db.Orders.FromSql($"SELECT * FROM orders WHERE status = {status}")
    .Where(o => o.TenantId == tenantId)
    .OrderByDescending(orderBy).ThenByDescending(o => o.Id)
    .Take(Math.Clamp(pageSize, 1, 100))
    .Select(o => new OrderSummary(o.Id, o.Status, o.TotalCents)).ToListAsync(ct);
// GOOD: no shell; one argv element per value; server-generated paths; bounded run time; exit code checked
var psi = new ProcessStartInfo("/usr/bin/ffmpeg") { UseShellExecute = false };
psi.ArgumentList.Add("-i"); psi.ArgumentList.Add(inputPath); psi.ArgumentList.Add(outputPath);
using var proc = Process.Start(psi) ?? throw new InvalidOperationException("ffmpeg did not start");
using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(TimeSpan.FromSeconds(60));
try { await proc.WaitForExitAsync(deadline.Token); }
catch (OperationCanceledException) { proc.Kill(entireProcessTree: true); throw; }
if (proc.ExitCode != 0) throw new InvalidOperationException($"ffmpeg exited with code {proc.ExitCode}");
```

### S7 + S8 — Deny by default, then check the object

```csharp
// GOOD (Program.cs): a forgotten [Authorize] fails closed; this proves who the caller is, never that a record is theirs
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
// BAD: authenticated, yet any user reads any order by changing the id (IDOR); the entity itself is returned
app.MapGet("/orders/{id:long}", async (long id, AppDb db, CancellationToken ct) => await db.Orders.FindAsync([id], ct));
// GOOD: the owner is part of the query; a DTO leaves; "missing" and "not yours" are both 404
app.MapGet("/orders/{id:long}", async (long id, ClaimsPrincipal user, AppDb db, CancellationToken ct) =>
{
    var userId = user.FindFirstValue(ClaimTypes.NameIdentifier);
    if (userId is null) return Results.Unauthorized();
    var dto = await db.Orders.Where(o => o.Id == id && o.OwnerId == userId)
        .Select(o => new OrderSummary(o.Id, o.Status, o.TotalCents)).SingleOrDefaultAsync(ct);
    return dto is null ? Results.NotFound() : Results.Ok(dto);
});
```

When the rule is richer than an owner column (shares, per-project roles, record state), load the record and call `await authorization.AuthorizeAsync(User, record, "CanEditDocument")` (`IAuthorizationService`); return `Forbid()` or 404 unless `result.Succeeded`.

### S2 + S3 + S15 — Controller footguns: over-posting, raw HTML, open redirect

```csharp
// BAD: the entity is the request model: the client adds "isAdmin": true or another user's id and it is saved
[HttpPut("{id}")]
public async Task<IActionResult> Update(string id, AppUser user, CancellationToken ct) { db.Update(user); await db.SaveChangesAsync(ct); return NoContent(); }
// GOOD: a request record lists the only writable fields ([ApiController] validates it); the row is the caller's own; mapping is explicit ([BindNever] if an entity must be bound)
public sealed record UpdateProfileRequest([Required, StringLength(80, MinimumLength = 1)] string DisplayName, [StringLength(500)] string? Bio);
[HttpPut("me")]
public async Task<IActionResult> UpdateMe(UpdateProfileRequest req, CancellationToken ct)
{
    var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
    var changed = await db.Users.Where(u => u.Id == userId)
        .ExecuteUpdateAsync(s => s.SetProperty(u => u.DisplayName, req.DisplayName).SetProperty(u => u.Bio, req.Bio), ct);
    return changed == 1 ? NoContent() : NotFound();
}
// BAD: MarkupString, Html.Raw and HtmlString switch encoding off (stored XSS); Redirect(returnUrl) is an open redirect
var html = (MarkupString)comment.Body; return Redirect(returnUrl);
// GOOD: render @comment.Body and let Razor / Blazor encode; sanitize only when HTML is the feature; redirect locally
var safeHtml = (MarkupString)_htmlSanitizer.Sanitize(comment.Body);   // Ganss.Xss.HtmlSanitizer, one shared instance
return Url.IsLocalUrl(returnUrl) ? LocalRedirect(returnUrl) : RedirectToAction("Index", "Home");
```

### S4 — Deserializers and XML

```csharp
// BAD: Newtonsoft.Json creates whatever .NET type "$type" names -> remote code execution through known gadget chains
var obj = JsonConvert.DeserializeObject<object>(body, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
// GOOD: XML with DTDs refused, no resolver, bounded size; load XDocument / XmlDocument only through this reader
var xmlSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1_000_000 };
using var reader = XmlReader.Create(stream, xmlSettings);
var doc = XDocument.Load(reader);
// GOOD: System.Text.Json polymorphism over a closed list fixed in code, selected by a discriminator you define
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(CardPayment), "card"), JsonDerivedType(typeof(BankPayment), "bank")]
public abstract record Payment(long AmountCents);
public sealed record CardPayment(long AmountCents, string Token) : Payment(AmountCents);
public sealed record BankPayment(long AmountCents, string Iban) : Payment(AmountCents);
```

### S5 — Paths and uploads

```csharp
// BAD: Path.Combine drops uploadRoot when the name is rooted ("/etc/passwd"); "../" walks out; size and type unchecked
await File.WriteAllBytesAsync(Path.Combine(uploadRoot, file.FileName), bytes);
// GOOD (read by relative key): resolve first, then require the result to stay under the root
static string ResolveUnder(string root, string relative)
{
    var prefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;   // "/data" must not match "/data-old"
    var full = Path.GetFullPath(Path.Join(prefix, relative));   // does not resolve symlinks: never let users create them under root
    return full.StartsWith(prefix, StringComparison.Ordinal) ? full : throw new UnauthorizedAccessException("path escapes the root");
}
// GOOD (upload): size cap; type and pixel count read from the content (SkiaSharp, MIT), never from ContentType or the extension;
// re-encoding drops EXIF / GPS data and appended payloads; generated name outside wwwroot; store (name, ownerId) for S8
[HttpPost("avatar"), RequestSizeLimit(2_100_000)]
public async Task<IActionResult> UploadAvatar(IFormFile file)
{
    if (file.Length is 0 or > 2_000_000) return BadRequest();
    await using var input = file.OpenReadStream();
    using var codec = SKCodec.Create(input);   // reads the header only; null when the bytes are not an image
    if (codec is null || codec.EncodedFormat is not (SKEncodedImageFormat.Png or SKEncodedImageFormat.Jpeg)) return BadRequest();
    if ((long)codec.Info.Width * codec.Info.Height > 25_000_000) return BadRequest();   // before any pixel is decoded
    using var bitmap = SKBitmap.Decode(codec);
    if (bitmap is null) return BadRequest();
    var name = RandomNumberGenerator.GetHexString(32, lowercase: true) + ".png";
    await using var output = new FileStream(Path.Join(_uploadRoot, name), FileMode.CreateNew);
    return bitmap.Encode(output, SKEncodedImageFormat.Png, 100) ? Ok(new { id = name }) : StatusCode(500);
}
```

### S6 — Fetching a URL the caller supplied

```csharp
// BAD: reaches http://169.254.169.254/ and internal hosts, follows redirects, has no size limit
var body = await new HttpClient().GetStringAsync(userUrl);
// GOOD: first require uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort (and an allowlisted host when the feature has one). One shared client then checks
// the resolved address inside ConnectCallback and dials that same address (a second DNS answer cannot differ); no redirects, no proxy, bounded.
static readonly System.Net.IPNetwork[] Blocked = [.. new[] { "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
    "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",   // incl. IPv4 embedded by NAT64, Teredo, 6to4
}.Select(cidr => System.Net.IPNetwork.Parse(cidr))];
static bool IsPublic(IPAddress ip) => !Blocked.Any(net => net.Contains(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip));
static readonly HttpClient Fetcher = new(new SocketsHttpHandler
{
    AllowAutoRedirect = false, UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(5), PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    ConnectCallback = async (context, ct) =>
    {
        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
        var ip = addresses.FirstOrDefault(IsPublic) ?? throw new HttpRequestException("destination not allowed");
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try { await socket.ConnectAsync(new IPEndPoint(ip, context.DnsEndPoint.Port), ct); }
        catch { socket.Dispose(); throw; }
        return new NetworkStream(socket, ownsSocket: true);
    },
}) { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 1_000_000 };
```

### S9 + S10 — Passwords, tokens, comparisons, encryption

```csharp
// BAD: fast unsalted hash; predictable token; comparison that leaks timing
var weak = SHA256.HashData(Encoding.UTF8.GetBytes(password)); var guessable = new Random().Next(); var same = providedMac == expectedMac;
// GOOD: Identity's PasswordHasher<TUser> (salted PBKDF2-HMAC-SHA512); old hashes are upgraded at login.
// In ASP.NET Core call UserManager / SignInManager: they use this hasher and add lockout.
var verdict = hasher.VerifyHashedPassword(user, user.PasswordHash, attempt);
if (verdict == PasswordVerificationResult.Failed) return Results.Unauthorized();
if (verdict == PasswordVerificationResult.SuccessRehashNeeded) user.PasswordHash = hasher.HashPassword(user, attempt);
// GOOD: 256-bit token from the CSPRNG; only its SHA-256 is stored, with an expiry and a used-at column; constant-time comparison
var resetToken = RandomNumberGenerator.GetHexString(64, lowercase: true);
var storedHash = SHA256.HashData(Encoding.UTF8.GetBytes(resetToken));
var matches = CryptographicOperations.FixedTimeEquals(storedHash, SHA256.HashData(Encoding.UTF8.GetBytes(presented)));
// GOOD: AES-GCM; a new random 12-byte nonce for every message, stored beside the ciphertext and tag
var nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
var cipher = new byte[plain.Length]; var tag = new byte[16];
using var aes = new AesGcm(key, tagSizeInBytes: 16);
aes.Encrypt(nonce, plain, cipher, tag, associatedData);
```

### S13 + S15 + S16 + S19 — The pipeline, in the order the middleware expects

```csharp
// GOOD: trusted proxy only; CORS allowlist; limits keyed by user (else IP); generic errors; HSTS; auth before limits
builder.Services.Configure<ForwardedHeadersOptions>(o => { o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownProxies.Add(IPAddress.Parse(builder.Configuration.GetRequiredSection("Proxy:Address").Value!)); });
builder.Services.AddCors(o => o.AddPolicy("spa", p => p.WithOrigins("https://app.example.com")
    .WithMethods("GET", "POST").WithHeaders("content-type", "x-csrf-token").AllowCredentials()));
builder.Services.AddProblemDetails().AddAntiforgery();
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx => RateLimitPartition.GetTokenBucketLimiter(
        ctx.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new TokenBucketRateLimiterOptions { TokenLimit = 100, TokensPerPeriod = 100, ReplenishmentPeriod = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("login", ctx => RateLimitPartition.GetFixedWindowLimiter(   // on the endpoint: .RequireRateLimiting("login")
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});
var app = builder.Build();
app.UseForwardedHeaders();                 // first, so RemoteIpAddress and the scheme are the client's
if (!app.Environment.IsDevelopment()) { app.UseExceptionHandler(); app.UseHsts(); }
app.UseHttpsRedirection(); app.UseCors("spa");
app.UseAuthentication(); app.UseAuthorization();
app.UseRateLimiter();                      // after authentication, so the partition key can be the user id
app.UseAntiforgery();
```

## Performance rules in C#

| ID | Do | Avoid |
|---|---|---|
| P1 | BenchmarkDotNet (`[MemoryDiagnoser]`, `[Benchmark(Baseline = true)]`) in Release; `dotnet-counters`, `dotnet-trace`, `dotnet-gcdump`; EF `ToQueryString()`, `TagWith("…")`, `LogTo(Console.WriteLine, LogLevel.Information)` | `Stopwatch` loops in a Debug build or under a debugger; "faster" without numbers |
| P2 | `Dictionary<,>`, `HashSet<>`, `ToLookup`, `ToDictionary` built before the loop; `FrozenDictionary` / `FrozenSet` (`ToFrozenDictionary()`) for tables built once and read often; `SearchValues.Create(…)`; `PriorityQueue<,>`; `MinBy` / `MaxBy` | `list.Contains`, `First(x => …)` or `Any(…)` inside a loop over growing data; enumerating an `IEnumerable<T>` several times; `OrderBy(…).First()` |
| P3 | `new List<T>(capacity)`, `new Dictionary<K, V>(capacity)`; `readonly record struct` for small immutable values; generic collections; `decimal` for money, `long` for ids | `ArrayList`, `Hashtable`, `object` parameters (boxing); large mutable structs; a struct dictionary key without `IEquatable<T>`; `ToList()` "just in case" |
| P4 | `ReadOnlySpan<char>` slices (`AsSpan`), `ArrayPool<T>.Shared.Rent` / `Return` in `try` / `finally`, `stackalloc` under a constant bound, `StringBuilder`, `string.Create`, `string.Join`; one static `JsonSerializerOptions`, or a source-generated `JsonSerializerContext` (`[JsonSerializable(typeof(T))]`, required for Native AOT and trimming); `[LoggerMessage]`; `Microsoft.IO.RecyclableMemoryStream` | `+=` on a string in a loop; `Substring` / `Split` in hot parsers; LINQ chains in the innermost loop; `new JsonSerializerOptions` per call (rebuilds type metadata every time); a fresh `new byte[n]` of 85 000 bytes or more per request (large object heap, collected only with gen 2) |
| P5 | `IAsyncEnumerable<T>` from query to response (`AsAsyncEnumerable()`, `await foreach`; an endpoint that returns it streams JSON); `Stream.CopyToAsync`; `JsonSerializer.DeserializeAsync(stream, …)` and `DeserializeAsyncEnumerable<T>`; `HttpCompletionOption.ResponseHeadersRead`; `System.IO.Pipelines` (`PipeReader`) for protocol parsers; `MultipartReader` for very large uploads | `ToListAsync()` on an unbounded query; `ReadToEndAsync`, `File.ReadAllBytes`, `GetStringAsync` on large or untrusted bodies; a `MemoryStream` holding a whole upload |
| P6 | `Select` into DTOs; `Include` for one collection, `AsSplitQuery()` for several; `Where(x => ids.Contains(x.Id))` once; `AddRange` + one `SaveChangesAsync` (EF batches the statements); `ExecuteUpdateAsync` / `ExecuteDeleteAsync`; `SqlBulkCopy` or Npgsql binary `COPY` for huge inserts | Lazy-loading proxies (`UseLazyLoadingProxies`) on request paths; a query or `SaveChanges` inside `foreach`; two collection `Include`s in one query (cartesian explosion); loading entities to change one column |
| P7 | `AsNoTracking()` on reads; keyset pages (`Where(o => o.Id < cursor).OrderByDescending(o => o.Id).Take(n)`); `Take` on every list; `HasIndex` matching filter + sort; `EF.CompileAsyncQuery` for the hottest queries; `AddDbContextPool<T>()` only for a context without per-request state (S8); scoped `DbContext` per request, `IDbContextFactory<T>` in singletons, Blazor Server and workers; `EnableRetryOnFailure()`; `CommandTimeout` | `Skip(n)` on deep pages; `ToList()` or `AsEnumerable()` before `Where` / `OrderBy` / `Take` (the rest runs in memory); a C# method inside `Where` that EF cannot translate; one `DbContext` shared across threads; a transaction held open across an HTTP call |
| P8 | `IHttpClientFactory` (`AddHttpClient<TClient>()`) or one static `HttpClient` over `SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(2) }`; `AddResponseCompression()`; ETag / `Cache-Control`; `AddOutputCache()` | `new HttpClient()` per request (socket exhaustion); a static client on the default handler (never sees DNS changes); a typed client injected into a singleton (same effect) |
| P9 | `async` / `await` end to end; `Task.WhenAll` over a small fixed set; `Parallel.ForEachAsync` with `MaxDegreeOfParallelism`; `SemaphoreSlim.WaitAsync`; `Channel.CreateBounded<T>`; `Parallel.For` or PLINQ for CPU work off the request path | `.Result`, `.Wait()`, `.GetAwaiter().GetResult()` on a request path (thread-pool starvation); `Task.Run` around I/O; `Task.WhenAll(items.Select(CallAsync))` over a list of unknown size; `async void` outside event handlers; `Thread.Sleep`; raising `ThreadPool.SetMinThreads` instead of removing the blocking call |
| P10 | `System.Threading.Lock` (.NET 9+) or a private `object` with `lock`; `SemaphoreSlim(1, 1)` when the section awaits; `ConcurrentDictionary`, `Interlocked`, immutable or frozen collections for shared reads | `lock (this)`, `lock (typeof(T))`, locking a string; a lock held across I/O; a `static` mutable `List<T>` or `Dictionary<,>`; assuming `ConcurrentDictionary.GetOrAdd(key, factory)` runs the factory once |
| P11 | A `CancellationToken` parameter on every async method, bound from the request and passed down; `HttpClient.Timeout` (default 100 s — lower it); `CancelAfter`; `AddStandardResilienceHandler(o => o.Retry.DisableForUnsafeHttpMethods())` from `Microsoft.Extensions.Http.Resilience` (Polly v8: total timeout, retry, circuit breaker, attempt timeout) | `CancellationToken.None` where a token exists; `Timeout.InfiniteTimeSpan`; the standard handler's default retry of `POST` without an idempotency key; hand-written retry loops without backoff and jitter |
| P12 | `HybridCache.GetOrCreateAsync` (memory + `IDistributedCache`, one factory per key, tags); `IMemoryCache` with `SizeLimit`, per-entry `Size` and an expiration; `AddOutputCache` / `[OutputCache]` for whole responses; keys shaped `tenant:{t}:user:{u}:…` | `IMemoryCache.GetOrCreateAsync` as stampede protection (concurrent misses all run the factory); a `static Dictionary` cache; keys without tenant and user; no expiration; caching tracked entities. `[ResponseCache]` only sets `Cache-Control` headers |
| P13 | `BackgroundService` reading a bounded `Channel<T>`; Hangfire or Quartz.NET for durable and scheduled jobs; a message bus with a transactional outbox; `IServiceScopeFactory.CreateAsyncScope()` per unit of work; answer `202 Accepted` | `_ = Task.Run(…)` from a request (lost on shutdown, uses a disposed scoped `DbContext`); email or webhook calls inline; an in-memory queue for work that must survive a restart |
| P14 | `dotnet publish -c Release`; Server GC for services (`<ServerGarbageCollection>true</ServerGarbageCollection>`, already the default of `Microsoft.NET.Sdk.Web`); in a container the heap hard limit is 75 % of the memory limit (`System.GC.HeapHardLimitPercent` in `runtimeconfig.template.json`; the variable `DOTNET_GCHeapHardLimitPercent` is read as **hexadecimal**: 75 % is `4B`); DATAS adapts the heap since .NET 9 (`DOTNET_GCDynamicAdaptationMode=0` only if measured throughput drops); tiered compilation and dynamic PGO are on by default; `<PublishReadyToRun>` for startup; `<PublishAot>` for minimal APIs, gRPC and workers | Debug builds in production; `TieredPGO=false` or `TieredCompilation=false` without a measurement; `PublishAot` with MVC, Blazor Server, Session, authentication other than JWT, or reflection-based serializers (unsupported); `GC.Collect()` in application code |
| P15 | Blazor: static server rendering by default, `InteractiveServer` / `InteractiveWebAssembly` / `InteractiveAuto` only on components that need it; `<Virtualize>` for long lists; `@key` in loops | Global interactivity for mostly static pages; large per-user state in Blazor Server circuits (it lives in server memory) |
| P16 | OpenTelemetry (`AddOpenTelemetry().WithTracing(…).WithMetrics(…)`), `System.Diagnostics.Metrics`; EF command logging for slow queries; a BenchmarkDotNet project for the hot path | Dropping validation, `Where` tenant filters or authorization calls to save time; `IgnoreQueryFilters()` as an optimization |

### P8 + P9 + P11 — Async all the way; pooled HttpClient with timeouts

```csharp
// BAD: one blocked pool thread per call (the pool starves: latency climbs while CPU stays low), no cancellation, unbounded fan-out, a new HttpClient per call (socket exhaustion)
public IActionResult GetBatch(int[] ids) => Ok(ids.Select(id => new HttpClient().GetStringAsync($"{_baseUrl}/items/{id}").Result).ToList());
// GOOD: async end to end; the request's token flows down; at most 8 calls in flight; the input is capped
[HttpPost("items/batch")]
public async Task<IActionResult> GetBatch([FromBody, MaxLength(100)] int[] ids, CancellationToken ct)
{
    var results = new ConcurrentBag<ItemDto>();
    await Parallel.ForEachAsync(ids.Distinct(), new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct },
        async (id, token) => results.Add(await _inventory.GetItemAsync(id, token)));
    return Ok(results);
}
// GOOD (Program.cs): typed client on pooled handlers; 10 s in total, 3 s per attempt; retries only for safe methods
builder.Services.AddHttpClient<InventoryClient>(c => c.BaseAddress = new Uri("https://inventory.internal.example/"))
    .AddStandardResilienceHandler(o =>
    {
        o.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(10);
        o.AttemptTimeout.Timeout = TimeSpan.FromSeconds(3);
        o.Retry.DisableForUnsafeHttpMethods();
    });
```

### P6 + P7 — EF Core: shape the query in SQL

```csharp
// BAD: loads the table, filters in memory, then one query per order (N+1); every entity is tracked
var all = db.Orders.ToList().Where(o => o.CustomerId == customerId);
foreach (var o in all) o.Lines = db.OrderLines.Where(l => l.OrderId == o.Id).ToList();
// GOOD: filter, page and project in one SQL statement; keyset cursor instead of Skip; nothing tracked
var page = await db.Orders
    .Where(o => o.TenantId == tenantId && o.CustomerId == customerId && o.Id < cursor)
    .OrderByDescending(o => o.Id)
    .Take(Math.Clamp(pageSize, 1, 100))
    .Select(o => new OrderDetail(o.Id, o.Status, o.TotalCents, o.Lines.Select(l => new LineDto(l.Sku, l.Quantity)).ToList()))
    .ToListAsync(ct);
// GOOD: set-based change without loading rows; the count says whether the state transition happened (S14)
var cancelled = await db.Orders
    .Where(o => o.Id == id && o.TenantId == tenantId && o.Status == OrderStatus.Pending)
    .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, OrderStatus.Cancelled), ct);
```

### P4 — Spans, pooled buffers, bounded stackalloc

```csharp
// BAD: Split allocates an array and a string per field; a stackalloc sized by input can overflow the stack
var total = line.Split(',').Sum(int.Parse); Span<byte> risky = stackalloc byte[length];
// GOOD: slice the input in place (span Split: .NET 9+); checked arithmetic on numbers that come from input
var sum = 0;
foreach (var range in line.AsSpan().Split(','))
    sum = checked(sum + int.Parse(line.AsSpan(range).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture));
// GOOD: stackalloc only under a constant bound; larger buffers are rented and always returned (length is validated)
byte[]? rented = null;
Span<byte> buffer = length <= 256 ? stackalloc byte[256] : (rented = ArrayPool<byte>.Shared.Rent(length));
try { Fill(buffer[..length]); }
finally { if (rented is not null) ArrayPool<byte>.Shared.Return(rented); }
```

### P12 — Caching

```csharp
// BAD: no tenant in the key (cross-tenant leak), no expiration or size, and concurrent misses all hit the database
var leaky = await memoryCache.GetOrCreateAsync($"report:{id}", _ => LoadReportAsync(id));
// GOOD: HybridCache (builder.Services.AddHybridCache()) runs one factory per key; the key names tenant and user
var report = await cache.GetOrCreateAsync(
    $"report:tenant:{tenantId}:user:{userId}:{id}",
    async token => await LoadReportAsync(tenantId, userId, id, token),
    new HybridCacheEntryOptions { Expiration = TimeSpan.FromMinutes(5), LocalCacheExpiration = TimeSpan.FromMinutes(1) },
    tags: [$"tenant:{tenantId}"], cancellationToken: ct);
await cache.RemoveByTagAsync($"tenant:{tenantId}", ct);   // after a write; other servers keep their local copy until LocalCacheExpiration
```

### P1 + P14 — Benchmark and profile

```bash
dotnet run -c Release --project benchmarks -- --filter '*Csv*'   # BenchmarkDotNet; Program.cs: BenchmarkSwitcher.FromAssembly(typeof(CsvBench).Assembly).Run(args)
dotnet-counters monitor -p <pid> --counters System.Runtime,Microsoft.AspNetCore.Hosting
dotnet-trace collect -p <pid> --duration 00:00:00:30    # sampled stacks -> .nettrace for PerfView, Visual Studio, Rider
dotnet-gcdump collect -p <pid>                          # heap by type: what is retained
dotnet-dump collect -p <pid>                            # then: dotnet-dump analyze <file> -> dumpheap -stat, clrstack, dumpasync
```

A benchmark class carries `[MemoryDiagnoser]`, one `[Benchmark(Baseline = true)]` method for the current code and one `[Benchmark]` per candidate. In `dotnet-counters`, `dotnet.thread_pool.queue.length` rising while CPU is low means sync-over-async blocking; a high `dotnet.gc.pause.time` or a fast-growing `dotnet.gc.heap.total_allocated` means allocation pressure (P4).

## Concurrency model

- **Thread pool + tasks.** `await` releases the thread; the continuation may run on any pool thread. ASP.NET Core has no synchronization context; WPF, WinForms, MAUI and Blazor have one, and `.Result` there deadlocks. Library code puts `ConfigureAwait(false)` on every `await`. A `ValueTask` is awaited exactly once, never read through `.Result` before it completes, and converted with `.AsTask()` to store or combine it. `Parallel.ForEach` with an `async` lambda is `async void` in disguise: use `Parallel.ForEachAsync`.
- **Per-request scope.** Scoped services (including `DbContext`) belong to one request and one thread at a time. Never `Task.WhenAll` two queries on one `DbContext`: take contexts from `IDbContextFactory<T>.CreateDbContextAsync(ct)`.
- **Shared state** is every `static` field and every singleton. Make it immutable or frozen, or guard it with `Lock`, `Interlocked` or `ConcurrentDictionary`; concurrent writes to a plain `Dictionary<,>` corrupt it. A singleton must not capture a scoped service (`ValidateScopes` catches it in Development).
- **Async exclusion.** `lock` cannot contain `await`: use `await gate.WaitAsync(ct); try { … } finally { gate.Release(); }` with `SemaphoreSlim(1, 1)`, and keep I/O outside whenever possible (P10).
- **Cancellation** is cooperative: accept the token, pass it to every call, never swallow `OperationCanceledException`. Deadlines: `using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct); cts.CancelAfter(…)`.
- **Backpressure and workers.** `Channel.CreateBounded<T>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.Wait })` makes `await writer.WriteAsync(item, ct)` slow producers down. `BackgroundService.ExecuteAsync` loops over `reader.ReadAllAsync(stoppingToken)` with one DI scope per item; an unhandled exception stops the host by default.
- **Classic bugs.** Sync-over-async starvation; `async void`; a discarded `Task` whose exception nobody sees; `Task.WhenAll` rethrowing only the first exception (read `task.Exception` for the rest); check-then-act on shared state.

## Errors and resources

- Catch specific exceptions where you can act on them; everything else reaches `UseExceptionHandler`, which answers with problem details and the trace id (S16). Rethrow with `throw;`, never `throw ex;`.
- Expected outcomes are return values, not exceptions: `TryParse`, `Results<Ok<T>, NotFound>` with `TypedResults`, nullable returns.
- `using` / `await using` for every `IDisposable` / `IAsyncDisposable` you create: streams, `DbConnection`, transactions, `HttpResponseMessage`, `CancellationTokenSource`, `Process`. Do not dispose injected services or clients from `IHttpClientFactory`.
- Transactions: `await using var tx = await db.Database.BeginTransactionAsync(ct); … await tx.CommitAsync(ct);` — disposal without commit rolls back. With `EnableRetryOnFailure()`, wrap the whole unit in `db.Database.CreateExecutionStrategy().ExecuteAsync(…)`.
- Nullable reference types stay on; `!` hides a bug instead of fixing it. Guard public entry points with `ArgumentNullException.ThrowIfNull(x)` and `ArgumentOutOfRangeException.ThrowIfNegative(n)`.
- Never swallow: `DbUpdateConcurrencyException` (retry or 409), `DbUpdateException` from a unique index (409), a failed `AuthorizationResult` (deny), validation failures, exceptions inside background loops (log, then continue or stop deliberately).
- Log through a source-generated method — `[LoggerMessage(Level = LogLevel.Warning, Message = "Reset requested for user {UserId}")] static partial void LogReset(ILogger logger, string userId);` — and never log the secret itself.

## Frameworks and architecture fit

| Style | Framework | Pick when |
|---|---|---|
| Full-stack MVC | ASP.NET Core MVC or Razor Pages + EF Core + Identity | Server-rendered CRUD; validation, antiforgery and authentication come built in |
| Component UI | Blazor Web App (static SSR plus per-component `InteractiveServer` / `InteractiveWebAssembly` / `InteractiveAuto`) | A C# team wants interactive UI without a JavaScript framework |
| Minimal | ASP.NET Core minimal APIs (`MapGroup`, endpoint filters, `TypedResults`) | Small services, vertical slices, Native AOT |
| Structured API | Controllers with `[ApiController]`; FastEndpoints (MIT, one class per endpoint) | Larger APIs with filters, conventions and versioning |
| Application framework | ABP (LGPL-3.0 core, paid add-ons) | You want modules, multi-tenancy and DDD layers prebuilt and accept its conventions |
| Real-time · RPC · actors | SignalR · gRPC (`Grpc.AspNetCore`) · Orleans (MIT) | Push to browsers · typed service-to-service calls and streaming · very many small stateful entities, each handling one message at a time |
| Local orchestration | Aspire (formerly ".NET Aspire"; `Aspire.Hosting.*` 17.x) | Run services, containers and their connections from one app host with a telemetry dashboard |
| Messaging · jobs | Wolverine (MIT), Rebus (MIT), MassTransit, NServiceBus (commercial) · `BackgroundService`, Hangfire (LGPL core, paid Pro), Quartz.NET (Apache-2.0) | Outbox, sagas and retries over RabbitMQ, Azure Service Bus, SQS or Kafka · in-process loops, persisted retried jobs, cron schedules |

**Licence changes (checked 2026-12 against NuGet metadata).** Never add one of these, or bump it across the boundary, without telling the user:

| Package | Free | Commercial or reciprocal | Maintained alternatives |
|---|---|---|---|
| MediatR | ≤ 12.x (Apache-2.0) | 13+ (RPL-1.5 or paid) | handlers injected directly; `Mediator` (MIT, source-generated); Wolverine |
| AutoMapper | ≤ 14.x (MIT) | 15+ (RPL-1.5 or paid) | explicit mapping code (best for S8); Mapperly (Apache-2.0); Mapster (MIT) |
| MassTransit | 8.x (Apache-2.0, still patched) | 9+ (commercial) | Wolverine, Rebus |
| FluentAssertions | ≤ 7.x (Apache-2.0) | 8+ (paid for commercial use) | AwesomeAssertions (Apache-2.0 fork), Shouldly, plain `Assert` |
| SixLabors.ImageSharp | ≤ 2.x (Apache-2.0) | 3+ (paid for closed-source companies from 1M USD annual revenue) | SkiaSharp (MIT) |

Companion libraries:

- **Data:** EF Core (LINQ, migrations via `dotnet ef`); Dapper (hand-written SQL, fast mapping); linq2db (LINQ to SQL without change tracking); migrations outside EF with DbUp or FluentMigrator.
- **Validation:** data annotations; FluentValidation 12 (call the validator from a filter — the `FluentValidation.AspNetCore` auto-validation package is deprecated); minimal-API `AddValidation()` on .NET 10+.
- **Auth:** ASP.NET Core Identity (`MapIdentityApi<TUser>()`), `Microsoft.AspNetCore.Authentication.JwtBearer`, the OpenID Connect handler against an external identity provider; OpenIddict (Apache-2.0) for your own token server (Duende IdentityServer is commercial).
- **HTTP and API docs:** `IHttpClientFactory` + `Microsoft.Extensions.Http.Resilience`; `Microsoft.AspNetCore.OpenApi` with Scalar or Swashbuckle for the UI.
- **Testing:** xUnit v3; NSubstitute or Moq; `WebApplicationFactory<Program>` for in-memory integration tests; Testcontainers for a real database; Verify for snapshots; Bogus for data. Architecture: project references are the hard boundary; NetArchTest.Rules (last release 2021) or ArchUnitNET (`TngTech.ArchUnitNET`) assert namespace rules in a test.

Switch on / watch out:

- **ASP.NET Core:** fallback authorization policy; `[ApiController]` or `AddValidation()`; `AddProblemDetails()`; rate limiter; `UseForwardedHeaders` with known proxies; `AllowedHosts`; never publish with `ASPNETCORE_ENVIRONMENT=Development`.
- **EF Core:** lazy loading off; `EnableSensitiveDataLogging` off; `ConfigureWarnings(w => w.Throw(RelationalEventId.MultipleCollectionIncludeWarning))`; review `dotnet ef migrations script --idempotent` before it runs; never `EnsureCreated()` on a database that has migrations; startup `Migrate()` needs EF Core 9+ when several instances start (it takes a database-wide lock) and gives the app's login DDL rights (S19).
- **Blazor, SignalR, gRPC:** in `InteractiveServer` every parameter, event argument and JS interop result is client input; authorize in the service a component calls, not only with `[Authorize]` on the page. In WebAssembly all code and configuration is public: no secrets, and the API re-checks everything. Hubs and gRPC services carry `[Authorize]`, validate each method's arguments and keep the message size limits.

```text
Clean Architecture — references point inward only
src/Shop.Domain/            entities, value objects, domain events         references nothing
src/Shop.Application/       use cases, ports (IOrderRepository), DTOs      -> Domain
src/Shop.Infrastructure/    DbContext, repositories, HTTP clients          -> Application
src/Shop.Api/               Program.cs, endpoints, auth, DI wiring         -> Application, Infrastructure (composition only)
tests/                      Shop.Domain.Tests  Shop.Application.Tests  Shop.Api.IntegrationTests  Shop.ArchitectureTests
Vertical slices — one file or folder per feature, minimal APIs
src/Shop.Api/Features/Orders/CreateOrder.cs       request record + validator + handler + MapPost
src/Shop.Api/Features/Orders/OrdersEndpoints.cs   MapGroup("/orders").RequireAuthorization()
Modular monolith — one project group per module; modules meet only through *.Contracts
src/Modules/Orders/         Orders.Api  Orders.Application  Orders.Domain  Orders.Infrastructure  Orders.Contracts   (Modules/Billing/ likewise)
src/Shop.Host/              Program.cs calls AddOrdersModule(), MapOrdersEndpoints(); one database schema per module
```

## Verify

```bash
dotnet format --verify-no-changes                        # pass: exit code 0 and no file listed
dotnet build -c Release -warnaserror                     # pass: "0 Warning(s)  0 Error(s)" (nullable + analyzers included)
dotnet test -c Release --collect:"XPlat Code Coverage"   # pass: exit code 0, no failed test (coverlet.collector on VSTest)
dotnet test -c Release -- --coverage                     # the same on MTP (package Microsoft.Testing.Extensions.CodeCoverage)
dotnet restore --locked-mode                             # fails with NU1004 when packages.lock.json is stale
dotnet package list --vulnerable --include-transitive    # read the output: exit code is 0 even with findings (the CI gate is NuGet Audit, S17); fix: dotnet package update --vulnerable (SDK 10+)
```

- Static security analysis: `<AnalysisModeSecurity>All</AnalysisModeSecurity>` and treat CA2100, CA3001–CA3012, CA2300–CA2330, CA5350, CA5351, CA5394, EF1002 and EF1003 as errors; `Microsoft.CodeAnalysis.BannedApiAnalyzers` with a `BannedSymbols.txt` that bans `System.Random` and `BinaryFormatter`; CodeQL or Semgrep in CI. Async correctness: CA2016 (forward the `CancellationToken`), CA2012 (`ValueTask` misuse), CA1849 (blocking call inside an async method).
- Benchmark and profile: the commands under "P1 + P14"; report Mean, Allocated and Ratio from BenchmarkDotNet, never a `Stopwatch` number. No .NET SDK on this machine? Write "not compiled" in the report and give the user the commands above.

## Checklist

1. Every raw SQL call is `FromSql` / `ExecuteSql` / `SqlQuery` with an interpolated literal, or passes parameters; no `FromSqlRaw`, `ExecuteSqlRaw` or Dapper text built from strings; sort columns come from a map. (S1)
2. A fallback authorization policy exists, each `AllowAnonymous` is intended, and every query for an owned record filters by owner and tenant or calls `IAuthorizationService`. (S7, S8)
3. Request and response types are DTO records; validation runs (`[ApiController]`, `AddValidation()` or an invoked validator); no EF entity is bound or returned. (S2, S8, S12)
4. No `BinaryFormatter`, no `TypeNameHandling` other than `None`, no DTD processing, no `Html.Raw` / `MarkupString` on user data, no `Redirect(userUrl)`. (S3, S4, S15)
5. File paths pass `GetFullPath` plus the prefix check; uploads are size-capped, content-checked (images re-encoded under a pixel cap) and stored under generated names outside `wwwroot`. (S5)
6. User-supplied URLs go only through the `ConnectCallback` client; every other `HttpClient` comes from `IHttpClientFactory` or is static with `PooledConnectionLifetime`; every call has a timeout. (S6, P8, P11)
7. No secret in `appsettings*.json` or code; options validate on start; tokens come from `RandomNumberGenerator`; secrets compare with `FixedTimeEquals`; passwords go through Identity's hasher. (S9, S10, S11)
8. The rate limiter partitions by user or IP and answers 429; body size, page size and regex time are bounded; forwarded headers trust only known proxies. (S13, S19)
9. No `.Result`, `.Wait()`, `GetAwaiter().GetResult()` or `async void`; every async method takes and forwards a `CancellationToken`; fan-out has a `MaxDegreeOfParallelism` or semaphore. (P9, P11)
10. EF reads are projected or `AsNoTracking`, every list has `Take`, deep pages use a keyset, no query sits in a loop, nothing calls `ToList()` before filtering, bulk changes use `ExecuteUpdateAsync` / `ExecuteDeleteAsync`. (P6, P7)
11. State changes that must not repeat use a concurrency token, a conditional update or a unique index, and money is `decimal` or integer minor units. (S14)
12. `dotnet format --verify-no-changes`, `dotnet build -warnaserror`, `dotnet test` and `dotnet package list --vulnerable --include-transitive` ran in this session and their results are in the report; `packages.lock.json` is committed. (S17)
