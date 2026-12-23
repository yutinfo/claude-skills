# PHP — secure and fast

Read this whenever the code is PHP: plain PHP, Laravel, Symfony, Slim / Mezzio, CodeIgniter, Yii, API Platform, Livewire, WordPress.
It maps S1–S20 and P1–P16 to exact PHP APIs, shows the traps that cause real incidents, and lists the commands that prove the work.

**Baseline** (checked 2026-12)

| Item | Current |
|---|---|
| PHP | **8.6** (released 2026-11-19) and **8.5** in active support. 8.4: active support ends 2026-12-31, then security fixes only until 2028-12-31. 8.3: security fixes only until 2027-12-31. 8.2: end-of-life 2026-12-31. 8.1 and older: end-of-life — say so and propose an upgrade |
| New since 8.4 | 8.6: sessions secure by default (`session.use_strict_mode=1`, `session.cookie_httponly=1`, `session.cookie_samesite=Lax`), partial function application, `clamp()`, `return` inside `finally` deprecated. 8.5: always-available `Uri\Rfc3986\Uri` / `Uri\WhatWg\Url`, pipe operator, `#[\NoDiscard]`, `curl_share_init_persistent()`, backticks deprecated. 8.4: property hooks, lazy objects, `Dom\XMLDocument`, `BcMath\Number`, bcrypt default cost 12, JIT off by default |
| Frameworks | Laravel 13 (PHP 8.3–8.6; 12 gets security fixes until 2027-02) · Symfony 8.2 (PHP ≥ 8.4.1) and 7.4 LTS (fixes until 2029-11) |
| Package manager | Composer 2.11 (`composer.json` + `composer.lock`) |
| Formatter | Laravel Pint 1.x (Laravel projects) or PHP-CS-Fixer 3.x; Rector 2.x for automated upgrades |
| Static analysis | PHPStan 2.x (levels 0–10; Larastan 3 for Laravel), Psalm 7 (taint analysis on by default) |
| Tests | PHPUnit 13 and Pest 5 (both need PHP ≥ 8.4; older PHP uses older majors) |
| Dependency audit | `composer audit` (built in); Composer also blocks versions with known advisories during `update` / `require` |
| Profile / benchmark | SPX 0.4 and Xdebug 3 profiler (development), Excimer 1.2 (sampling, production-safe), Blackfire and Tideways (commercial); PHPBench 1.7 for functions, `hyperfine` for whole commands |

The project's manifest decides; this table only tells you what is current.

**Contents:** [Orient](#orient) · [Security rules](#security-rules-in-php) · [Performance rules](#performance-rules-in-php) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks and architecture fit](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

## Orient

| Look at | It tells you |
|---|---|
| `composer.json` → `require.php`, `config.platform.php`; `composer.lock` | PHP version the code must run on; exact dependency versions (`composer show <pkg>` prints one) |
| `artisan`, `bootstrap/app.php` | Laravel (`php artisan about` prints version, environment, debug flag, drivers) |
| `bin/console`, `config/packages/`, `symfony.lock` | Symfony (`php bin/console about`) |
| `phpstan.neon`, `psalm.xml`, `pint.json`, `.php-cs-fixer.dist.php`, `rector.php`, `phpunit.xml`, `deptrac.yaml`, `composer run-script --list` | The checks and scripts the project already runs — run the same ones |
| `wp-config.php`, `wp-content/` | WordPress — see the note under Frameworks |

Runtime matters as much as framework: find out whether the app runs under PHP-FPM / mod_php (one process per request, nothing shared) or a long-running worker (`octane` in `composer.json`, a `Caddyfile` with `worker`, `.rr.yaml`, a Swoole server script). The worker rules in [Performance](#performance-rules-in-php) apply only to the second kind.

## Security rules in PHP

| ID | Use | Never |
|---|---|---|
| S1 | PDO `prepare()` + bound values with `PDO::ATTR_EMULATE_PREPARES => false`; `mysqli::execute_query($sql, $params)` (8.2+) or `mysqli::prepare()` + `bind_param()`; Eloquent `where('col', $v)`, `whereRaw('a > ?', [$v])`, `selectRaw($sql, [$v])`, `DB::select($sql, [$v])`; Doctrine `setParameter()`, DBAL `executeQuery($sql, $params, $types)`; identifiers only from a `match` / array allowlist; processes as an argv array (`Symfony\Component\Process\Process([...])`, `proc_open([...])`) | Interpolation inside `whereRaw`, `selectRaw`, `orderByRaw`, `havingRaw`, `DB::raw`, `DB::statement`, `DB::unprepared`, DQL strings, `createNativeQuery`; a request value as a column name in `orderBy()` / `select()`; `shell_exec`, `exec`, `system`, `passthru`, `popen`, backticks; `eval`, `assert($string)`, `include $requestValue`, `extract($_POST)`, `$$name`, `new $className` from input |
| S2 | `declare(strict_types=1);` in every file; Laravel `FormRequest::rules()` then `$request->validated()` / `->safe()->only([...])`; Symfony `#[MapRequestPayload]` DTO + `#[Assert\...]` constraints; reject unknown fields: Laravel 13 `#[FailOnUnknownFields]` on the FormRequest, Symfony `#[MapRequestPayload(serializationContext: ['allow_extra_attributes' => false])]`; `cuyz/valinor` `(new MapperBuilder())->mapper()->map(Dto::class, Source::json($body))`; plain PHP `filter_var($v, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 100]])`; `json_decode($s, true, 32, JSON_THROW_ON_ERROR)` | `$request->all()` / `$_POST` passed on unvalidated; `==` and `in_array()` without `true`; `is_numeric()` as integer validation (accepts `"1e3"`, `" 1"`); assuming a parameter is a string (`?q[]=x` makes it an array) |
| S3 | `htmlspecialchars($s, ENT_QUOTES \| ENT_SUBSTITUTE \| ENT_HTML5, 'UTF-8')`; Blade `{{ }}`; Twig `{{ }}`; `rawurlencode()` for URL parts; JSON inside `<script>` with `JSON_HEX_TAG \| JSON_HEX_AMP \| JSON_HEX_APOS \| JSON_HEX_QUOT` or Blade `Js::from()`; rich HTML through `symfony/html-sanitizer` or `ezyang/htmlpurifier` | `{!! $userValue !!}`, Twig `\|raw`, `new HtmlString($user)`; `strip_tags()` as an XSS defence; a request URL in `href` / `src` without checking the scheme is `http` / `https` (`javascript:` survives escaping) |
| S4 | `json_decode(..., JSON_THROW_ON_ERROR)` with a depth; XML with default flags plus `LIBXML_NONET`, then reject `$doc->doctype !== null`; `Symfony\Component\Yaml\Yaml::parse()` with default flags | `unserialize()` on anything a client, cache or queue writer can influence; `LIBXML_NOENT`, `LIBXML_DTDLOAD`, `LIBXML_PARSEHUGE`; `Yaml::PARSE_OBJECT`; a `phar://` path built from input |
| S5 | Check `$_FILES[..]['error'] === UPLOAD_ERR_OK`, size, `(new finfo(FILEINFO_MIME_TYPE))->file($tmp)` against an allowlist; name from `random_bytes`; `move_uploaded_file()` to a directory outside the web root; Laravel `$file->store('dir')` / `hashName()` with `File::types([...])->max($kb)`; Symfony `#[Assert\File(maxSize: ..., mimeTypes: [...])]`; path check `realpath()` + `str_starts_with($real, $base . DIRECTORY_SEPARATOR)` | `$_FILES[..]['name']`, `['type']`, `getClientOriginalName()`, `getClientOriginalExtension()`, `getClientMimeType()` as a path or as proof of type; uploads under `public/`; `include` / `readfile` / `file_get_contents` on a request path; `ZipArchive::extractTo()` on an untrusted archive without checking every entry name and total size |
| S6 | curl with `CURLOPT_PROTOCOLS_STR => 'https'`, resolved-and-checked IP pinned with `CURLOPT_RESOLVE`, `CURLOPT_FOLLOWLOCATION => false`, timeouts, byte cap; Symfony `new NoPrivateNetworkHttpClient($client)`; Guzzle `'allow_redirects' => false`, `'timeout'`, `'connect_timeout'` plus the same resolve-check-pin via `'curl' => [CURLOPT_RESOLVE => ...]` | `file_get_contents($url)`, `fopen($url)`, `copy($url, ..)`, `getimagesize($url)`, `simplexml_load_file($url)` with request URLs (wrappers `file://`, `php://`, `phar://`, `data://`, `ftp://`); `allow_url_include=1`; checking only the host name string; `FILTER_VALIDATE_URL` as an SSRF check |
| S7 | Laravel: routes inside `Route::middleware('auth')` / `auth:sanctum` groups; Symfony: `access_control` that denies by default plus `#[IsGranted]`; JWT via `firebase/php-jwt` `JWT::decode($jwt, new Key($key, 'RS256'))` (algorithm pinned in code), then compare `iss` and `aud` yourself: the library checks only signature, `exp`, `nbf`, `iat`; plain PHP sessions: `session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax'])`, `session.use_strict_mode=1` (default only from 8.6), `session_regenerate_id(true)` on login and privilege change (Laravel `$request->session()->regenerate()`) | Hand-parsed tokens; algorithm taken from the token header; `session.use_trans_sid=1`; a route left outside the auth group "because it is internal" |
| S8 | Laravel policies: `Gate::authorize('update', $post)`, route `->can('update', 'post')`, `FormRequest::authorize()`; owner-scoped queries `$request->user()->orders()->findOrFail($id)`; `#[Fillable([...])]` (Laravel 13) or `protected $fillable`; Symfony voters + `#[IsGranted('EDIT', subject: 'post')]` / `denyAccessUnlessGranted('EDIT', $post)`; Livewire `#[Locked]` + `$this->authorize()` in every action; API Platform `security: "object.owner == user"` per operation | `Model::findOrFail($id)` with no owner check; `authorize()` returning `true` as the only check on an object route; `#[Unguarded]`, `$guarded = []`, `Model::unguard()`, `forceFill()` with request data; `create($request->all())`; Symfony form option `allow_extra_fields => true` |
| S9 | `password_hash($pw, PASSWORD_ARGON2ID)` (or `PASSWORD_DEFAULT`), `password_verify()`, `password_needs_rehash()`; Laravel `Hash::make()` / `Hash::check()`; Symfony `UserPasswordHasherInterface` with `algorithm: auto`; tokens `bin2hex(random_bytes(32))`, stored as `hash('sha256', $token)` with an expiry, deleted on use | `md5`, `sha1`, `hash('sha256', $password)`, `crypt()`, a home-made salt; reset tokens stored in clear; different responses for known and unknown e-mail addresses |
| S10 | `random_bytes()`, `random_int()`, `Random\Randomizer` (default engine is `Random\Engine\Secure`); `hash_equals($known, $given)`; `sodium_crypto_secretbox()` / `sodium_crypto_aead_xchacha20poly1305_ietf_encrypt()` with a fresh `random_bytes()` nonce; Laravel `Crypt::encryptString()`; `hash_hmac('sha256', $rawBody, $secret)` for webhook signatures | `rand`, `mt_rand`, `uniqid`, `lcg_value`, `str_shuffle`, `array_rand`, `Random\Engine\Mt19937` for anything unguessable; `==` / `===` / `strcmp` on secrets; `openssl_encrypt` with ECB, a fixed IV or no MAC; `CURLOPT_SSL_VERIFYPEER => false`, Guzzle `'verify' => false`, `Http::withoutVerifying()` |
| S11 | Secrets from the environment, read in one config layer: Laravel `config('services.x.key')` (call `env()` only inside `config/*.php` — it returns `null` after `config:cache`); Symfony `php bin/console secrets:set NAME` + `%env(NAME)%`; `#[\SensitiveParameter]` on password / token parameters (redacted in stack traces) | `.env` committed or reachable from the web root; a shared or leaked `APP_KEY` / `APP_SECRET` (it signs cookies and signed URLs); `phpinfo()`, `dd()`, `var_dump()` in production; `Log::info($request->all())` |
| S12 | Laravel `JsonResource` with explicit fields, `#[Hidden([...])]` / `$hidden`, `'encrypted'` casts; Symfony serializer `#[Groups]` or DTOs; Doctrine `SELECT NEW Dto(...)`; cache keys that contain the tenant / user id | `return $model;`, `->toArray()` or `json_encode($entity)` as a response; one cache key for per-user data |
| S13 | Laravel `RateLimiter::for('login', ...)` + `throttle:login`; Symfony `framework.rate_limiter` + `#[RateLimit('login')]` (8.1+) and firewall `login_throttling`; `post_max_size`, `upload_max_filesize`, `max_input_vars`, `memory_limit`; validated `per_page` with `max:100`; check `preg_match() === false` (backtrack limit hit) | `Model::all()`, `->get()`, `findAll()`, `fetchAll()` on a table that grows; an unbounded `per_page`; treating a failed `preg_*` as "no match"; `set_time_limit(0)` or `memory_limit=-1` in a web request |
| S14 | `DB::transaction(fn () => ...)` + `->lockForUpdate()`; conditional update `->where('stock', '>=', $n)->decrement('stock', $n)` and check the affected-row count; a unique index + catch `UniqueConstraintViolationException`; Doctrine `$em->wrapInTransaction()`, `LockMode::PESSIMISTIC_WRITE`, `#[ORM\Version]`; money as integer minor units, `brick/money` or `BcMath\Number` | Read, compare in PHP, then `save()` without a lock; `float` for money; a price or total taken from the request; `firstOrCreate()` without a unique index |
| S15 | Laravel `web` group CSRF middleware (`PreventRequestForgery` in 13, `VerifyCsrfToken` / `ValidateCsrfToken` before) + `@csrf`; Symfony form CSRF (on by default) and `#[IsCsrfTokenValid('id', tokenKey: 'token')]`; plain PHP: a `bin2hex(random_bytes(32))` token in the session, checked with `hash_equals()` on every non-GET request; `header('X-Content-Type-Options: nosniff')`, CSP, HSTS; redirects via `redirect()->route()` / `redirect()->intended()` or a host allowlist; Laravel `trustProxies(at: [...])`, `trustHosts(at: [...])`; Symfony `framework.trusted_proxies`, `framework.trusted_hosts` | State changes on GET; CSRF `except` entries for cookie-authenticated routes; `redirect($request->input('next'))`, `header('Location: ' . $_GET['url'])`; `trustProxies(at: '*')` when clients can reach the app directly; CORS `*` together with credentials |
| S16 | `display_errors=0`, `log_errors=1`, `error_reporting=E_ALL`; one boundary handler (the framework's); `PDO::ERRMODE_EXCEPTION`; generic message + request id to the client | The `@` operator; an empty `catch (\Throwable)`; `echo $e->getMessage()`; `or die(mysqli_error($c))`; ignoring a `false` return |
| S17 | Commit `composer.lock`; deploy with `composer install --no-dev --no-interaction --classmap-authoritative`; `composer audit --locked` in CI; an explicit `config.allow-plugins` list; `config.policy.cooldown.period: "7 days"` (Composer 2.11+) so freshly published, possibly hijacked releases are not installed | `composer update` during deploy; `"allow-plugins": true`; `"policy": false`, `policy.advisories.block: false` or the older `audit.block-insecure: false`; `"secure-http": false`; a blanket `--ignore-platform-reqs`; requiring a package name you have not seen on packagist.org |
| S19 | `expose_php=0`, `allow_url_include=0`, `open_basedir=/app:/tmp` on shared hosts (it switches the realpath cache off), `cgi.fix_pathinfo=0`, `session.cookie_secure=1`, `session.use_strict_mode=1`, `disable_functions=exec,passthru,shell_exec,system,proc_open,popen` when the app needs no processes; web root = `public/` only; nginx hands only `index.php` to FPM; FPM pool as a non-root user; `APP_DEBUG=false`, Symfony `APP_ENV=prod` | The project root as web root (serves `.env`, `.git`, `vendor/`); `location ~ \.php$` that executes any uploaded `.php`; `APP_DEBUG=true` or the Symfony profiler in production; Telescope / Debugbar installed outside `require-dev`; `chmod 777` |
| S20 | Treat model output as request input: map it with Valinor / the validator before use | Passing it to `eval`, `unserialize`, raw SQL, `{!! !!}` or a shell |

### S1 — SQL: PDO setup, identifiers, the ORM's raw escape hatches

Emulated prepares build the SQL string inside PHP; native prepares send values separately. Placeholders cannot carry identifiers, so sort columns come from a fixed map. Every method with `Raw` in its name, `DB::raw`, `DB::statement`, `DB::unprepared`, DQL strings and native queries take SQL text: check each one in the diff.

```php
// BAD: value and sort column spliced into SQL / DQL text
$rows = $pdo->query("SELECT id FROM orders WHERE user_id = $userId ORDER BY {$_GET['sort']}")->fetchAll();
Order::whereRaw("status = '$status'")->orderByRaw($request->input('sort'))->get();
$em->createQuery("SELECT u FROM App\Entity\User u WHERE u.email = '$email'");

// GOOD (PDO): native prepares, exceptions, utf8mb4, connect timeout; values bound; column from an allowlist; LIMIT bound
$pdo = new PDO('mysql:host=db;dbname=shop;charset=utf8mb4', $user, $pass, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_TIMEOUT => 5,
]);
$column = match ($sortKey) { 'created' => 'created_at', 'total' => 'total_cents', default => throw new InvalidArgumentException('sort') };
$stmt = $pdo->prepare("SELECT id, total_cents FROM orders WHERE user_id = ? ORDER BY $column DESC LIMIT ?");
$stmt->bindValue(1, $userId, PDO::PARAM_INT);
$stmt->bindValue(2, $limit, PDO::PARAM_INT);
$stmt->execute();
// GOOD (Eloquent): bindings inside raw fragments, mapped column, owner-scoped (S8), bounded (S13)
$orders = $request->user()->orders()->whereRaw('total_cents > ? * 100', [$minUnits])->where('status', $status)
    ->orderBy($column, 'desc')->limit(50)->get();
// GOOD (Doctrine): named parameters; a typed array parameter for IN
$found = $em->createQuery('SELECT u FROM App\Entity\User u WHERE u.email = :email')->setParameter('email', $email)->getOneOrNullResult();
$ids = $conn->executeQuery('SELECT id FROM orders WHERE id IN (?)', [$wanted], [ArrayParameterType::INTEGER])->fetchFirstColumn();
```

### S1 — commands

Pass an argv array so no shell parses the string. `escapeshellarg()` is only for an unavoidable shell string and does not stop option injection (a value starting with `-`): validate the value and put `--` before it.

```php
// BAD: a shell parses the string — host "8.8.8.8; cat .env" runs a second command
$output = shell_exec("ping -c 1 {$host}");

// GOOD: argv array (no shell), validated value, "--" ends options, timeout, non-zero exit throws
if (filter_var($host, FILTER_VALIDATE_IP) === false) { throw new InvalidArgumentException('host'); }
$process = new Symfony\Component\Process\Process(['ping', '-c', '1', '--', $host]);
$output = $process->setTimeout(5)->mustRun()->getOutput();
```

### S2 / S9 / S10 — comparison, passwords, tokens

`==` converts types: `'0e1234' == '0e9999'`, `'1e3' == '1000'` and `null == false` are all `true`, and a request parameter can be an array (`?token[]=x`). Use `===`, check the type, compare secrets with `hash_equals()`, and take every unguessable value from `random_bytes()`.

```php
declare(strict_types=1);                       // first statement of every file: scalar arguments are not coerced

// BAD: "magic hash" bypass and timing leak; loose in_array; fast password hash; guessable token
if ($_POST['token'] == $row['token']) { grantAccess(); }
if (in_array($role, ['admin', 'editor'])) { allowEdit(); }
$hash = md5($salt . $password);
$token = md5(uniqid((string) mt_rand(), true));

// GOOD
$given = $_POST['token'] ?? null;
$valid = is_string($given) && hash_equals($row['token_hash'], hash('sha256', $given)) && $row['expires_at'] > time();
if (in_array($role, ['admin', 'editor'], true)) { allowEdit(); }
$algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;    // bcrypt reads only the first 72 bytes
$hash = password_hash($password, $algo);
$known = $user?->passwordHash ?? $dummyHash;    // unknown account: verify against a fixed hash made with $algo, so timing is equal
if (!password_verify($password, $known) || $user === null) { denyLogin(); }     // same response in both cases; exits
if (password_needs_rehash($user->passwordHash, $algo)) { $users->saveHash($user->id, password_hash($password, $algo)); }
$token = bin2hex(random_bytes(32));                                             // send it; store only its hash + expiry
$insert->execute([hash('sha256', $token), $user->id, time() + 900]);            // delete the row when it is used
```

### S4 — unserialize, phar and XML

`unserialize()` instantiates any loaded class and runs its `__wakeup` / `__destruct`; with a framework installed that is remote code execution. On PHP < 8.0 any file function given a `phar://` path unserialized the archive's metadata. Current libxml loads no external entities unless a flag asks for it. Laravel 13 ships `cache.serializable_classes => false`: cache arrays, or list the allowed classes.

```php
// BAD: object injection; XXE switched on by flags
$prefs = unserialize($_COOKIE['prefs']);
$doc->loadXML($body, LIBXML_NOENT | LIBXML_DTDLOAD);

// GOOD: JSON for data; XML with a size cap, default flags + no network, DOCTYPE refused after parsing
$prefs = json_decode($_COOKIE['prefs'] ?? '{}', true, 8, JSON_THROW_ON_ERROR);
if ($body === '' || strlen($body) > 1_000_000) { throw new InvalidArgumentException('xml size'); }
libxml_use_internal_errors(true);               // a text search for "<!DOCTYPE" misses UTF-16 bodies: ask the parser
$doc = new DOMDocument();
if (!$doc->loadXML($body, LIBXML_NONET) || $doc->doctype !== null) { throw new InvalidArgumentException('xml'); }
// a legacy blob your own code serialized: verify its HMAC with hash_equals() first, then
$data = unserialize($blob, ['allowed_classes' => false, 'max_depth' => 16]);
```

### S5 — uploads

The client controls the name, the extension and the `type` field. Decide the type from the bytes, generate the name, store outside the web root, and re-encode images (that also strips metadata and polyglot payloads).

```php
// BAD: client-chosen name inside the web root — upload shell.php, then request it
move_uploaded_file($_FILES['f']['tmp_name'], __DIR__ . '/uploads/' . $_FILES['f']['name']);

// GOOD: error code, size, content type, pixel cap before decoding, generated name, private directory (fail() responds and exits)
$f = $_FILES['avatar'] ?? null;
if (!is_array($f) || $f['error'] !== UPLOAD_ERR_OK || $f['size'] > 5_000_000 || !is_uploaded_file($f['tmp_name'])) { fail(400); }
$mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
if (!in_array($mime, ['image/jpeg', 'image/png', 'image/webp'], true)) { fail(415); }
[$w, $h] = getimagesize($f['tmp_name']) ?: [0, 0];
if ($w < 1 || $h < 1 || $w * $h > 25_000_000) { fail(422); }     // GD needs about 4 bytes per pixel: 100 MB in one worker
$image = imagecreatefromstring((string) file_get_contents($f['tmp_name']));
$name = bin2hex(random_bytes(16)) . '.webp';
if ($image === false || !imagewebp($image, '/var/app/storage/avatars/' . $name, 82)) { fail(422); }
```

Other file types: the same checks, then `move_uploaded_file($f['tmp_name'], $privateDir . '/' . $name)`; serve through a controller that authorizes (S8) and sends `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. Laravel: validate with `['avatar' => ['required', File::image()->max(5 * 1024)->dimensions(Rule::dimensions()->maxWidth(5000)->maxHeight(5000))]]`, then re-encode as above; `$request->file('avatar')->store('avatars')` gives a generated name on the private `local` disk but keeps the client's bytes.

### S6 — outbound requests

`file_get_contents($url)` accepts every stream wrapper and follows redirects. Use curl: one scheme, resolve once, reject non-public addresses, pin the checked address (defeats DNS rebinding), no redirects, time and size limits.

```php
// BAD: file://, php://, http://169.254.169.254/, redirects followed, no timeout
$body = file_get_contents($_POST['url']);

// GOOD
function fetchPublicUrl(string $url, int $maxBytes = 2_000_000): string
{
    $p = parse_url($url);
    if (!is_array($p) || ($p['scheme'] ?? '') !== 'https' || !isset($p['host']) || isset($p['user']) || isset($p['port'])) {
        throw new DomainException('url not allowed');
    }
    $ips = gethostbynamel($p['host']) ?: throw new DomainException('dns');      // IPv4 A records
    foreach ($ips as $ip) {                                                      // FILTER_FLAG_GLOBAL_RANGE needs PHP 8.2
        filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE) ?: throw new DomainException('address not public');
    }
    [$body, $ch] = ['', curl_init($url)];
    curl_setopt_array($ch, [
        CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROXY => '',   // a proxy from the environment would bypass the pin
        CURLOPT_RESOLVE => ["{$p['host']}:443:{$ips[0]}"], CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
        CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 10,     // a write callback returning a wrong length aborts the transfer
        CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$body, $maxBytes): int { $body .= $chunk; return strlen($body) > $maxBytes ? -1 : strlen($chunk); },
    ]);
    if (curl_exec($ch) !== true || curl_getinfo($ch, CURLINFO_RESPONSE_CODE) !== 200) { throw new RuntimeException('fetch failed'); }
    return $body;
}
```

To follow a redirect, read `Location` and call the function again (at most 3 hops) so every hop is checked. `CURLOPT_PROTOCOLS_STR` / `CURLOPT_REDIR_PROTOCOLS_STR` need PHP 8.3 and libcurl 7.85; older builds use `CURLOPT_PROTOCOLS => CURLPROTO_HTTPS`. Symfony: `new NoPrivateNetworkHttpClient(HttpClient::create())` blocks private ranges on every redirect, but not behind an HTTP proxy (the proxy resolves the host). Guzzle has no such guard and its `'timeout'` defaults to `0` (no limit): set `'timeout'`, `'connect_timeout'`, `'allow_redirects' => false` and apply the same resolve-check-pin.

### S3 — output escaping: plain PHP, Blade, Twig

```php
// BAD: reflected XSS; unescaped slashes let a value containing "</script>" close the tag
echo "<p>Hello {$_GET['name']}</p>";
echo '<script>var user = ' . json_encode($user, JSON_UNESCAPED_SLASHES) . ';</script>';

// GOOD: one helper for HTML text and quoted attributes; hex flags for JSON inside <script> (the default still lets "<!--<script>" through)
function esc(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8'); }
echo '<p>Hello ' . esc($name) . '</p><a href="/u/' . rawurlencode($slug) . '" title="' . esc($title) . '">profile</a>';
echo '<script>var user = ' . json_encode($publicUser, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR) . ';</script>';
```

Blade: `{{ $name }}` escapes, `{!! $html !!}` does not; data for scripts goes through `{{ Js::from($publicUser) }}`. Twig: `{{ name }}` escapes, `{{ html|raw }}` does not; inside a JS string use `{{ name|e('js') }}`, and pass structures as `data-user="{{ publicUser|json_encode }}"`. Always quote attributes. `{!! !!}` and `|raw` are allowed only on the output of an HTML sanitizer.

### S8 — object access and mass assignment

```php
// BAD: any logged-in user edits any order (IDOR); {"is_paid": true, "user_id": 7} is accepted; every column is returned
Route::put('/orders/{id}', function (Request $request, int $id) {
    $order = Order::findOrFail($id);
    $order->update($request->all());
    return $order;
})->middleware('auth');

// GOOD: route-model binding + policy; only the fields listed in rules(); response through a Resource (S12)
Route::put('/orders/{order}', function (UpdateOrderRequest $request, Order $order) {
    Gate::authorize('update', $order);                     // OrderPolicy::update(User $user, Order $order): bool
    $order->update($request->validated());
    return new OrderResource($order);
})->middleware('auth');
```

Symfony form of the same rule: `#[IsGranted('EDIT', subject: 'order')]` on the action, a voter that compares the order's owner with the token's user, and `#[MapRequestPayload] UpdateOrderDto $dto` whose properties are the only writable fields.

## Performance rules in PHP

| ID | Do | Avoid |
|---|---|---|
| P1 | Profile with SPX or the Xdebug profiler locally, Excimer / Blackfire / Tideways on real traffic; time with `hrtime(true)`; count queries with `DB::listen()` or the Symfony profiler; benchmark with PHPBench | Benchmarking with Xdebug loaded or OPcache off (`opcache.enable_cli=0` is the CLI default); one-run `microtime()` comparisons |
| P2 | `isset($map[$key])` / `array_key_exists()` (O(1)); `array_flip($ids)` to build a set; `array_column($rows, null, 'id')` to index once; sort once outside the loop | `in_array()` / `array_search()` inside a loop (O(n) each); `array_merge()` inside a loop (O(n²)) |
| P3 | Lists with sequential integer keys (packed arrays); typed DTO classes for many rows (smaller than nested arrays); pass arrays by value (copy-on-write makes it free until written) | `foreach ($a as &$v)` without `unset($v)` afterwards; `range(1, $n)` for large `$n` only to loop; references "for speed" |
| P4 | `.=` or `implode()` for strings; `str_contains()` / `str_starts_with()` instead of `preg_match()`; one `foreach` instead of `array_map` + `array_filter` + `array_values` over large data | `sprintf()` / `preg_*` in a hot loop when a plain operator works; building a large array only to `implode()` it into a response that could be streamed |
| P5 | Generators (`yield`); `fgets()` / `fgetcsv($h, escape: '')` line by line (the CSV methods of `SplFileObject` are deprecated in 8.6); `stream_copy_to_stream()`; Laravel `lazyById()` + `response()->streamDownload()`; Symfony `StreamedResponse` / `StreamedJsonResponse`; Doctrine `toIterable()`; MySQL `PDO::MYSQL_ATTR_USE_BUFFERED_QUERY => false` for huge reads | `file()`, `file_get_contents()` on large files; `fetchAll()`, `->get()`, `Model::all()`, `findAll()` for exports; `iterator_to_array()` on a generator; Eloquent `cursor()` on MySQL for very large sets (the driver still buffers all rows; no eager loading) |
| P6 | Eloquent `with()`, `load()`, `loadMissing()`, `withCount()`, `withSum()`, `select([...])`, `whereIn()`, `upsert()`, chunked `insert()`; `Model::preventLazyLoading()`; Doctrine fetch joins, `SELECT NEW Dto(...)`, `getArrayResult()`, batched `flush()` + `clear()` | A relation touched in a loop or a Blade `@foreach` without `with()`; `->get()->count()`; `save()` or `flush()` per row; filtering a collection in PHP that SQL could filter; a to-many fetch join with `setMaxResults()` (wrap the query in Doctrine's `Paginator`) |
| P7 | Composite indexes in migrations for filter + sort (`$table->index(['tenant_id', 'created_at'])`); `EXPLAIN` the slow query; `cursorPaginate()` for deep pages, `simplePaginate()` to skip the `COUNT`; always `limit()` / `setMaxResults()`; connection budget = sum of `pm.max_children` across all servers ≤ database `max_connections`, else PgBouncer / ProxySQL / RDS Proxy | Deep `OFFSET`; `whereDate()` / `WHERE DATE(col) = ?` on an indexed column; `LIKE '%x%'`; an HTTP call inside a transaction; `PDO::ATTR_PERSISTENT => true` as a "pool" (it leaks open transactions, locks and session variables into the next request and does not cap connections) |
| P8 | One HTTP client instance per service (container-injected); long-running workers keep connections alive; under FPM (8.5+) `curl_share_init_persistent()` keeps DNS / TLS / connection caches across requests; ETag via `$response->setEtag()` + `isNotModified($request)` or Laravel `cache.headers` middleware | `new Client()` per call; fetching whole collections when the API can paginate or select fields |
| P9 | FPM is one blocking process per request; make I/O concurrent with `Http::pool(..., concurrency: 5)`, Guzzle `Pool` (`'concurrency' => 5`), Symfony HttpClient (requests are lazy and multiplexed; `$client->stream($responses)`), `curl_multi_*`; CPU-heavy work goes to queue workers; size `pm.max_children` by memory | Sequential HTTP calls in a loop; `pm.max_children` left at the default 5 or set from CPU count; `sleep()` in a request; a pool with no concurrency cap |
| P10 | Release the session lock early: `session_write_close()` or `session_start(['read_and_close' => true])`; `Cache::lock($key, 10)->block(5, ...)` with a TTL; lock rows in one consistent order | Long requests holding the native session lock, held from `session_start()` to request end (parallel requests of one user run one by one); a lock with no TTL; `flock()` held across an HTTP call |
| P11 | curl `CURLOPT_CONNECTTIMEOUT` + `CURLOPT_TIMEOUT`; Guzzle `'timeout'` + `'connect_timeout'`; Symfony `'timeout'` (idle) + `'max_duration'` (total); Laravel `Http::timeout(5)->connectTimeout(2)` (defaults 30 s / 10 s); `PDO::ATTR_TIMEOUT` (MySQL: connecting only) plus a statement limit per session: MySQL `SET SESSION max_execution_time = 5000` (ms, `SELECT` only), PostgreSQL `SET statement_timeout = '5s'`; FPM `request_terminate_timeout`; retries only for idempotent calls: `Http::retry(3, 200)`, Symfony `RetryableHttpClient` | Guzzle without `'timeout'` (default `0` = wait forever); relying on `max_execution_time` (on Linux it does not count time spent waiting on I/O); retrying POSTs that carry no idempotency key; a job `timeout` longer than the queue's `retry_after` |
| P12 | Laravel `Cache::remember($key, $ttl, $fn)`, `Cache::flexible($key, [$fresh, $stale], $fn)` (stale-while-revalidate); stampede guard `Cache::get($key) ?? Cache::lock("lock:$key", 10)->block(3, fn () => Cache::remember($key, 600, $fn))`; `Cache::tags([...])->flush()` (not on the file, database or DynamoDB stores); Symfony `$cache->get($key, $callback)` (stampede protection built in), `TagAwareCacheInterface::invalidateTags()`; APCu `apcu_entry($key, $fn, $ttl)` for per-server data; tenant / user id and a version in every key | A key without the tenant; no TTL; `rememberForever()` for user data; caching Eloquent models with loaded relations (cache arrays / DTOs); `Cache::flush()` as invalidation; APCu for data that must match across servers or be visible to CLI workers |
| P13 | Laravel `ShouldQueue` jobs (`php artisan queue:work --tries=3 --timeout=60 --max-time=3600`, Horizon for Redis queues); Symfony Messenger (`messenger:consume async --time-limit=3600 --memory-limit=128M`); pass ids, not models; dispatch after commit (`->afterCommit()`); Laravel `defer()` for small after-response work | Mail, PDF, image processing, webhooks or third-party calls inside the request; dispatching inside a transaction that may roll back; unbounded job payloads |
| P14 | OPcache on with `opcache.validate_timestamps=0` and a worker reload on deploy; `composer install --no-dev --classmap-authoritative`; Laravel `php artisan optimize`; Symfony `APP_ENV=prod APP_DEBUG=0`, `composer dump-env prod`, `php bin/console cache:warmup`; worker runtime only after profiling shows bootstrap dominates | Xdebug loaded in production; `validate_timestamps=1` in immutable containers; expecting the JIT to speed up I/O-bound requests; `env()` outside config files |
| P16 | FPM `request_slowlog_timeout = 2s` + `slowlog`, `pm.status_path`; `DB::whenQueryingForLongerThan(500, ...)`; the database slow-query log; `opcache_get_status()` (watch `cache_full`, `oom_restarts`) | Dropping validation, authorization or escaping to save time |

### The runtime model: shared-nothing vs long-running workers

Under PHP-FPM every request starts with empty memory, so statics and singletons are harmless. Under Octane, FrankenPHP worker mode, RoadRunner, Swoole or a queue worker the application boots once and serves many requests: static or singleton state leaks from one user's request into the next, and memory grows.

```php
// BAD in a worker: request A's tenant is still set when request B arrives; the first request is captured forever
final class TenantContext { public static ?int $tenantId = null; }
$this->app->singleton(CartService::class, fn ($app) => new CartService($app['request']));

// GOOD: request-scoped binding; request data passed as arguments
$this->app->scoped(CartService::class, fn () => new CartService());      // rebuilt for every request and job
$cart->addItem($request->user()->id, $sku);
```

Worker rules: no request data in static properties, singletons or constructor-injected `Request` / container; stateful Symfony services implement `Symfony\Contracts\Service\ResetInterface`; no unbounded static arrays; recycle workers (`php artisan octane:start --max-requests=500`, FPM `pm.max_requests`); reload on deploy (`php artisan octane:reload`, `php artisan queue:restart`) because loaded code never refreshes.

### OPcache, JIT and PHP-FPM sizing

```text
; php.ini (production)
opcache.enable=1
opcache.validate_timestamps=0          ; no stat() per file — reload php-fpm / the worker on every deploy
opcache.memory_consumption=256         ; MB; raise when opcache_get_status()['cache_full'] is true
opcache.interned_strings_buffer=32
opcache.max_accelerated_files=32531    ; must exceed: find . -name '*.php' | wc -l
opcache.preload=/app/config/preload.php   ; optional (Symfony generates it); add opcache.preload_user=www-data if FPM starts as root
; php-fpm pool
pm = static                            ; dedicated container; use dynamic on a shared host
pm.max_children = 20                   ; floor((RAM - reserve) / average worker RSS), e.g. (2048 - 448) MB / 80 MB
pm.max_requests = 1000                 ; recycle to bound leaks
request_terminate_timeout = 30s        ; plus request_slowlog_timeout = 2s and slowlog = /proc/self/fd/2
```

Measure worker RSS under load (`ps -o rss= -C php-fpm`); never guess it. The JIT is off by default since 8.4 (`opcache.jit=disable`). `opcache.jit=tracing` helps CPU-bound loops (math, image and text processing) and does almost nothing for requests that wait on a database: enable it only with a benchmark (P1).

### P6 — N+1, columns and bulk writes in Eloquent and Doctrine

```php
// BAD: 1 + N + N queries, every column, the whole table in memory
foreach (Order::all() as $order) { echo $order->customer->name, $order->items->count(); }

// GOOD (Eloquent): 2 queries, needed columns (keep the foreign keys), tenant-scoped, keyset-paginated
$orders = Order::query()->where('tenant_id', $tenantId)
    ->select(['id', 'customer_id', 'total_cents', 'created_at'])
    ->with('customer:id,name')->withCount('items')            // $order->items_count
    ->latest('id')->cursorPaginate(50);
Model::preventLazyLoading(! app()->isProduction());           // AppServiceProvider::boot(): lazy loads throw in dev and tests
Product::upsert($rows, uniqueBy: ['sku'], update: ['price_cents', 'stock']);     // one statement per chunk of 500–1000 rows
Order::where('status', 'paid')->lazyById(1000)->each(fn (Order $o) => $exporter->write($o));   // constant memory

// GOOD (Doctrine): DTO hydration for lists; iterate with batched flush + clear for bulk work
$rows = $em->createQuery('SELECT NEW App\Dto\OrderRow(o.id, c.name, o.totalCents) FROM App\Entity\Order o JOIN o.customer c WHERE o.tenant = :t ORDER BY o.id DESC')
    ->setParameter('t', $tenantId)->setMaxResults(50)->getResult();
$i = 0;
foreach ($em->createQuery('SELECT o FROM App\Entity\Order o WHERE o.status = :s')->setParameter('s', 'paid')->toIterable() as $order) {
    $order->archive();
    if (++$i % 500 === 0) { $em->flush(); $em->clear(); }     // clear() detaches everything loaded so far
}
$em->flush();
```

Use `chunkById()` / `lazyById()` (not `chunk()` / `lazy()`) when the loop updates the column it filters on. Doctrine entities with their relation: a fetch join (`SELECT o, c FROM ... o JOIN o.customer c`).

### P5 — large exports

```php
// BAD: the whole table, then the whole CSV, in memory
return response(Order::all()->map(fn (Order $o) => "{$o->id},{$o->email}")->implode("\n"));

// GOOD: streamed in constant memory; fputcsv quotes; every text cell starting with = + - @ is neutralised (S3)
$cell = fn (?string $v): string => preg_match('/^[=+\-@\t\r]/', (string) $v) === 1 ? "'" . $v : (string) $v;
return response()->streamDownload(function () use ($tenantId, $cell): void {
    $out = fopen('php://output', 'w');
    foreach (Order::where('tenant_id', $tenantId)->select(['id', 'email', 'note'])->lazyById(1000) as $o) {
        fputcsv($out, [$o->id, $cell($o->email), $cell($o->note)], escape: '');
    }
    fclose($out);
}, 'orders.csv', ['Content-Type' => 'text/csv']);
```

Plain PHP: a generator (`while ($row = $stmt->fetch()) { yield $row; }`) written with `fputcsv()` to `php://output`; Symfony: the same callback in `new StreamedResponse($callback)`. An array of 1 million rows costs hundreds of MB; a generator holds one row. Exports longer than a few seconds belong in a queued job that writes a file (P13).

### P9 / P11 — outbound HTTP: timeouts and concurrency

```php
// BAD: sequential, a new client each time, no timeout — 20 slow calls pin one FPM worker for minutes
foreach ($urls as $u) { $out[] = (new GuzzleHttp\Client())->get($u)->getBody()->getContents(); }

// GOOD (Laravel): bounded pool, per-request timeouts; each entry is a Response or a ConnectionException
$responses = Http::pool(fn (Pool $pool) => array_map(
    fn (string $u) => $pool->timeout(5)->connectTimeout(2)->get($u), $urls,
), concurrency: 5);
// GOOD (Symfony HttpClient): request() returns at once and the responses complete concurrently
$pending = array_map(fn (string $u) => $client->request('GET', $u, ['timeout' => 3, 'max_duration' => 8]), $urls);
foreach ($client->stream($pending) as $response => $chunk) { if ($chunk->isLast()) { $out[] = $response->getContent(); } }
```

In the Symfony loop a failed request throws: catch `Symfony\Contracts\HttpClient\Exception\ExceptionInterface` inside the loop, or one dead host discards every result. These URLs are fixed configuration; URLs that come from users pass the S6 guard first.

### P1 — profile and benchmark

```bash
SPX_ENABLED=1 SPX_REPORT=full php artisan app:import           # php-spx; flame graph in its web UI (/?SPX_KEY=dev&SPX_UI_URI=/)
php -d xdebug.mode=profile -d xdebug.output_dir=/tmp bin/task.php   # writes cachegrind.out.*; open in KCachegrind / QCacheGrind
vendor/bin/phpbench run benchmarks --report=aggregate          # compare mode and rstdev before and after
hyperfine --warmup 3 'php bin/task.php'                        # whole-command timing
```

Reading a profile: sort by **exclusive (self) wall time** to find the hot function and by **inclusive time** to find the path that calls it. Hundreds of calls to `PDOStatement::execute` or `curl_exec` mean N+1 (P6 / P9). Time in `Composer\Autoload\ClassLoader` or `include` means OPcache is off or the autoloader is not optimized (P14). Time in `session_start` is lock waiting (P10). Profile with production settings (OPcache on, debug off); Xdebug inflates function-call cost, so trust its proportions, not its totals.

## Concurrency model

- **PHP-FPM / mod_php**: one process per request, no shared memory, no threads. Shared state lives in the database, Redis, APCu, files and the session — races happen there (S14), not in PHP variables.
- **Throughput limit** = `pm.max_children`. A request that waits 10 s on a slow API occupies a worker for 10 s; enough of them and the pool is exhausted. Timeouts (P11) are the only cancellation mechanism: there is no cancellation token, and `connection_aborted()` only works when output is flushed.
- **Long-running workers** (Octane, FrankenPHP, RoadRunner, queue workers): one request at a time per worker, but memory survives between requests — see the worker rules above. **Swoole / OpenSwoole coroutines and the event-loop libraries AMPHP / ReactPHP** interleave tasks inside one process: a blocking call (`sleep`, PDO, `file_get_contents`) stalls every task unless the runtime hooks it.
- **Queues**: at-least-once delivery, so jobs must be idempotent; `ShouldBeUnique` or the `WithoutOverlapping` middleware in Laravel, `symfony/lock` in Symfony; scheduled commands use `->withoutOverlapping()`.
- **Classic deadlock**: two transactions lock the same rows in opposite order. Lock in one order (sort the ids) and retry the whole transaction: `DB::transaction($fn, attempts: 3)`.

## Errors and resources

- Throw exceptions; convert at one boundary (Laravel `bootstrap/app.php` `->withExceptions()`, a Symfony `kernel.exception` listener, one top-level `try` in plain PHP). The client gets a generic message and a request id; the log gets the exception (S16).
- Many built-ins return `false` or `null` on failure instead of throwing: `file_get_contents`, `fopen`, `json_decode` (without `JSON_THROW_ON_ERROR`), `preg_match`, `openssl_*`, `curl_exec`, `strpos`. Compare with `=== false` and handle it. Never silence with `@`.
- Catch the narrowest type. `catch (\Throwable $e) {}` with an empty body hides failed payments and failed permission checks; when a check throws, deny.
- Release in `finally`: file handles, locks (`$lock->release()`), temporary files (`unlink`). A transaction closure (`DB::transaction`, `wrapInTransaction`) rolls back on exception by itself — do not catch inside it and continue.

## Frameworks and architecture fit

| Style | Framework (checked 2026-12) | Pick when |
|---|---|---|
| Full-stack MVC | **Laravel 13** | Default for CRUD and product apps: Eloquent, validation, auth, queues, cache, scheduler built in |
| Structured, DI, Clean-friendly | **Symfony 8.2** (7.4 LTS) | Long-lived, domain-heavy systems: compiled container, Doctrine, Messenger, voters |
| API-first | API Platform 5 (on Symfony or Laravel) | REST / GraphQL with OpenAPI generated from resource classes |
| Micro / PSR-15 | Slim 4, Mezzio 3 | Small services and middleware pipelines; you add ORM, validation and auth yourself |
| Server-driven UI | Livewire 4, Inertia (Laravel adapter 3) | Laravel apps that do not want a separate SPA + API |
| High-performance runtime | FrankenPHP worker mode, RoadRunner, Swoole 6 / OpenSwoole, Laravel Octane 2 | A profile shows framework bootstrap dominates and the team accepts the worker rules |
| Existing codebases | CodeIgniter 4.7; Yii 2.0 (maintained; new Yii work starts on Yii3, `yiisoft/app`); Laminas MVC (security fixes only until 2028-12-31: no new projects, move to Mezzio) | Fit in; do not migrate unasked |

Companion libraries: **data** Eloquent · Doctrine ORM 3 / DBAL 4 · Cycle ORM 2 — **validation** framework validators · Symfony Validator · `cuyz/valinor` 2 — **auth** Laravel Sanctum / Fortify · Symfony Security · `firebase/php-jwt` 7 — **jobs** Laravel queues + Horizon · Symfony Messenger — **HTTP** Guzzle 8 (7.x still patched) · Symfony HttpClient · Laravel `Http` — **money** `brick/money` — **tests** Pest 5 · PHPUnit 13 · `Http::fake()` · Symfony `MockHttpClient` — **architecture** `deptrac/deptrac` 4 (`qossmic/deptrac` is abandoned) · Pest `arch()` · `phparkitect/phparkitect` · custom PHPStan rules.

**Laravel — switch on / watch out**

- `APP_ENV=production`, `APP_DEBUG=false`, a unique `APP_KEY` per environment (it signs cookies and signed URLs: rotate it if leaked); `php artisan optimize` in every deploy.
- Every non-public route inside an `auth` middleware group and every object action through a policy; check with `php artisan route:list -v`. `RateLimiter::for()` + `throttle:` on login, reset and expensive routes; `URL::temporarySignedRoute()` + the `signed` middleware for e-mailed links.
- `#[Fillable]` / `$fillable` on every model and `$request->validated()` into `create()` / `update()`; `Model::preventSilentlyDiscardingAttributes()` and `Model::preventLazyLoading()` outside production.
- Behind a load balancer set `$middleware->trustProxies(at: [...])` and `$middleware->trustHosts(at: [...])`; otherwise client IPs (rate limits) and generated URLs (reset links) can be forged.

**Symfony — switch on / watch out**

- `APP_ENV=prod`, `APP_DEBUG=0`; secrets in the vault (`secrets:set`), production key supplied as `SYMFONY_DECRYPTION_SECRET`, never committed.
- `security.yaml`: `access_control` covering `^/` with explicit public exceptions, voters for object rules, `login_throttling` on the login firewall, `#[RateLimit]` on expensive actions.
- `framework.trusted_proxies` and `framework.trusted_hosts` behind a proxy; `NoPrivateNetworkHttpClient` for user-supplied URLs; in worker mode stateful services implement `ResetInterface`.

**WordPress note**: a nonce (`wp_nonce_field()` + `check_admin_referer()` / `check_ajax_referer()` / `wp_verify_nonce()`) is CSRF protection only — also call `current_user_can('edit_post', $id)` in every admin, AJAX and REST handler (REST: a real `permission_callback`, never `__return_true` for writes). SQL through `$wpdb->prepare('... %s %d %i', ...)` (`%i` = identifier) or `$wpdb->insert()`. Sanitize input (`sanitize_text_field()`, `absint()`), escape at output (`esc_html()`, `esc_attr()`, `esc_url()`, `wp_kses_post()`), redirect with `wp_safe_redirect()`, fetch with `wp_safe_remote_get()`.

```text
Laravel MVC
  app/Http/Controllers/      thin: authorize → call an action → return a Resource
  app/Http/Requests/         FormRequest: authorize() + rules()               (S2, S8)
  app/Http/Resources/        response shape with explicit fields              (S12)
  app/Actions/ or Services/  one use case per class; transactions live here   (S14)
  app/Models/  app/Policies/ Eloquent models (fillable, casts, scopes); per-model authorization (S8)
  app/Jobs/                  slow work off the request path                   (P13)
  bootstrap/app.php  routes/  config/  database/migrations/  resources/views/  tests/Feature/  tests/Unit/

Clean / Hexagonal (Symfony idiom)
  src/Domain/Order/          entities, value objects, domain events, repository interfaces — no framework imports
  src/Application/Order/     use cases: command / query + handler, DTOs, ports (PaymentGateway, Mailer)
  src/Infrastructure/        adapters: Doctrine repositories and mapping, HTTP clients, Messenger transports
  src/UserInterface/Http/    controllers, request DTOs, voters      src/UserInterface/Cli/   console commands
  deptrac.yaml               Domain → nothing · Application → Domain · Infrastructure, UserInterface → Application, Domain
```

## Verify

```bash
composer validate --strict                       # manifest and lock in sync
composer audit --locked                          # exit 0 = no advisories, no abandoned packages
vendor/bin/pint --test                           # or: vendor/bin/php-cs-fixer fix --dry-run --diff   (exit 0 = formatted)
vendor/bin/phpstan analyse --memory-limit=1G     # level comes from phpstan.neon; "[OK] No errors"
vendor/bin/psalm                                 # Psalm 7 includes taint analysis; on Psalm 5 / 6 add --taint-analysis
vendor/bin/pest --parallel --coverage --min=80   # or: vendor/bin/phpunit · php artisan test · php bin/phpunit
vendor/bin/deptrac analyse --config-file=deptrac.yaml    # 0 violations
php -l path/to/File.php                          # syntax only, when nothing else can run
php -m | grep -i -E 'xdebug|opcache'             # production image: opcache present, xdebug absent
php artisan route:list -v                        # Laravel: every route shows its auth / throttle middleware
```

Coverage needs Xdebug (`XDEBUG_MODE=coverage`) or PCOV. If a tool is not installed in the project, say so and give the command; do not add it unasked. Report each command with its real result (step 6 of the procedure).

## Checklist

1. Every file starts with `declare(strict_types=1);`; comparisons use `===`, `in_array(..., true)` and `hash_equals()` for secrets.
2. No request value reaches SQL text: every `*Raw`, `DB::raw`, `DB::statement`, DQL and native query uses bindings; sort and column names come from an allowlist.
3. No `unserialize()`, `eval`, `extract()`, `include`, `shell_exec` / backticks or stream-wrapper function (`file_get_contents`, `fopen`, `copy`) receives request data.
4. Every route is inside an auth group or deliberately public; every object read or write goes through a policy / voter or an owner-scoped query.
5. Writes use `$request->validated()` or a DTO; models declare fillable fields; responses go through Resources / DTOs.
6. Uploads: error code, size, `finfo` type, generated name, storage outside the web root; images re-encoded with a pixel cap.
7. Outbound calls set connect and total timeouts; user-supplied URLs pass the resolve-check-pin guard or `NoPrivateNetworkHttpClient`.
8. Passwords use `password_hash` / `Hash::make`; tokens come from `random_bytes`, are stored hashed and expire.
9. Templates use `{{ }}`; each `{!! !!}` / `|raw` is justified; state-changing routes keep CSRF middleware; session id regenerated on login.
10. No N+1 (`preventLazyLoading` on in tests); lists are paginated and select only needed columns; exports stream with `lazyById()` / `toIterable()`.
11. Production: `APP_DEBUG=false` / `APP_ENV=prod`, `display_errors=0`, OPcache with `validate_timestamps=0`, `composer install --no-dev --classmap-authoritative`, Xdebug absent.
12. Under a worker runtime or queue worker: no request data in statics or singletons, workers recycled and reloaded on deploy.
