# Ruby — secure and fast

Read this before writing or reviewing Ruby: Rails, Hanami, Sinatra, Roda, Grape, gems, scripts and background jobs.
It maps the S / P rule IDs to exact Ruby and Rails APIs; concepts live in the topic files (reset flows and sessions: `references/auth-identity.md`; idempotency and locks: `references/concurrency-resilience.md`; queries: `references/data-access.md`).

**Baseline** (checked 2026-12)

| Item | Current | Notes |
|---|---|---|
| Ruby (CRuby) | 4.0.10 stable; 3.4.13 maintained; 3.3.14 security fixes only until 2027-03 | Run at least these patch levels: they fix remote code execution in the regex engine and in String case conversion (`downcase`, `upcase`), and every earlier release is affected. 3.2 and older are end-of-life. 4.1.0 is at preview2 and due 2026-12-25 (a stable release lands every 25 December): re-check this row then |
| Ruby 4.0 status | YJIT is the production JIT. ZJIT (`--zjit`) is experimental and slower than YJIT. Ractor (`Ractor::Port`) and `Ruby::Box` are experimental. Prism is the default parser since 3.4 | String literals are still mutable by default (3.4+ only warns under `-W:deprecated`): keep `# frozen_string_literal: true`. Bundled gems must be in the `Gemfile` or `require` fails: `csv`, `base64`, `bigdecimal` since 3.4; `benchmark`, `logger`, `ostruct` since 4.0 |
| Rails | 8.1.4.1 (supported to 2027-10); 8.0.5.2 (supported to 2027-01); 7.2 and older are end-of-life | Run at least these patch levels: 8.1.3.1 / 8.0.5.1 fixed CVE-2026-66066 (uploads reaching unsafe libvips loaders), and 8.1.4.1 / 8.0.5.2 fixed more Active Storage and session holes. 8.0 defaults: Solid Queue, Solid Cache, Solid Cable, Propshaft, Kamal 2, Thruster, `bin/rails generate authentication`. 8.1 adds `bin/ci`, `bin/bundler-audit`, `ActiveJob::Continuable`, `Rails.event` |
| Package manager | Bundler 4.1 (`Gemfile`, `Gemfile.lock` with a `CHECKSUMS` section) | `bundle install --deployment` / `--frozen` no longer exist: set `BUNDLE_FROZEN=true` or `BUNDLE_DEPLOYMENT=1` |
| Formatter + linter | RuboCop 1.93 + `rubocop-rails` 2.38 + `rubocop-performance` 1.27 | loaded with `plugins:` in `.rubocop.yml` (RuboCop 1.72+; `require:` before); new Rails apps use `rubocop-rails-omakase` |
| Security analysis | Brakeman 8.1 (Rails static analysis); `bundler-audit` 0.9 (advisories against `Gemfile.lock`) | both are in a new Rails 8.1 `Gemfile` |
| Type checker (optional) | Sorbet 0.6 (`srb tc`, RBI files from Tapioca) or RBS 4.3 + Steep 2.2 | use only what the project already uses |
| Tests | Minitest 6.1 (Rails default) or RSpec 3.13 + `rspec-rails` 8.1; FactoryBot 6.7; Capybara 3.40 | RSpec 4 is beta only. Minitest 6 moved `minitest/mock` to the `minitest-mock` gem |
| Profilers, benchmark | `rack-mini-profiler` 5.0, `stackprof` 0.2, `vernier` 1.13, `memory_profiler` 1.1, `derailed_benchmarks` 2.2; `benchmark-ips` 2.15 | commands under [Verify](#verify) |

The project's manifest decides; this table only tells you what is current.

**Contents:** [Orient](#orient) · [Security rules](#security-rules-in-ruby) · [Performance rules](#performance-rules-in-ruby) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

## Orient

- Versions: `.ruby-version` / `.tool-versions` / `mise.toml` (Ruby); `Gemfile.lock` (every gem, `RUBY VERSION`, `BUNDLED WITH`); `config/application.rb` → `config.load_defaults 8.1`. The `load_defaults` number decides which secure defaults are active, and it is often older than the installed Rails: open-redirect raise needs 7.0, `config.yjit` 7.2, `Regexp.timeout = 1` 8.0.
- Shape: `config/routes.rb` + `app/` = Rails (`config.api_only = true` = API mode); `config/app.rb` + `slices/` = Hanami; `config.ru` alone = Sinatra / Roda / Grape; `*.gemspec` = a gem.
- Infrastructure: `config/database.yml`, `config/queue.yml` (Solid Queue), `config/cache.yml` (Solid Cache), `config/sidekiq.yml`, `config/puma.rb`, `config/deploy.yml` (Kamal), `Dockerfile`. Conventions: `test/` = Minitest, `spec/` + `.rspec` = RSpec; `sorbet/` + `# typed:` comments = Sorbet; `sig/` + `Steepfile` = RBS; `app/policies` = Pundit or Action Policy; `app/models/ability.rb` = CanCanCan; `packwerk.yml` = Packwerk.
- Commands: `bundle install` · `bin/rails test` or `bundle exec rspec` · `bundle exec rubocop` · `bin/brakeman` · `bundle exec bundle-audit check --update` · `bin/ci` (Rails 8.1: all of them, from `config/ci.rb`).

## Security rules in Ruby

| ID | Use | Never |
|---|---|---|
| S1 | `where(status: s)`; `where("total > ?", n)`; `where("a = :a", a: v)`; `find_by_sql(["... WHERE id = ?", id])` for raw SQL; `sanitize_sql_like` for LIKE; sort column and direction from a frozen Hash. Sequel: `where(col: v)`, `Sequel.lit("total > ?", n)`, `DB.fetch(sql, n)`. Commands: `system("cmd", arg, exception: true)`, `Open3.capture3("cmd", arg)`. A frozen Hash from request value to class or method name | Interpolation in `where`, `having`, `joins`, `from`, `select`, `group`, `lock`, `find_by_sql`, `update_all`, `exists?`, `count` / `sum` / `average` / `minimum` / `maximum` / `calculate`, `connection.execute`; `Arel.sql(request_value)`; backticks, `%x()`, `system("one #{string}")`, `IO.popen(string)`; `eval`, `instance_eval(string)`, `send`, `public_send`, `constantize`, `const_get`, `instance_variable_get` on request data; `render inline:`, `render params[:template]` |
| S2 | `params.expect(:id)`, `params.expect(order: [:note, items_attributes: [[:id, :quantity]]])` (Rails 8.0+: wrong shape → 400; an array of hashes needs the double brackets); `params.require(:order).permit(:note)` before 8.0; model validations (`length:`, `inclusion:`, `numericality:`); `dry-validation` contracts (Hanami, Roda); Grape `params do requires :id, type: Integer end`; Sequel `record.set_fields(input, [:name, :note])` | `permit!`; `params.to_unsafe_h`; a raw `params[:x]` (it can be `nil`, which matches `IS NULL`, or a Hash or Array) passed to `where`, `find_by`, `exists?`, `new` |
| S3 | `<%= value %>` (escapes); `sanitize(html, tags:, attributes:)`; `tag.div(data: { config: hash })`; `raw json_escape(hash.to_json)` inside `<script type="application/json">`; prefix CSV cells that start with `=`, `+`, `-`, `@`, tab or CR with `'` | `html_safe`, `raw`, `<%==` on user data; `link_to` with an unchecked user URL (`javascript:`); `content_tag(params[:tag])`; Sinatra ERB without `set :erb, escape: true` (needs the `erubi` gem); Roda without `plugin :render, escape: true` |
| S4 | `JSON.parse(body, max_nesting: 20)`; `YAML.safe_load(text, permitted_classes: [], aliases: false)`; `Oj.load(body, mode: :strict)` or `Oj.safe_load(body)`; `ActiveSupport::MessageVerifier` for state that round-trips through the client; Nokogiri with default parse options | `Marshal.load`; `YAML.unsafe_load`; `YAML.load` on Psych < 4 (Ruby ≤ 3.0); `Oj.load` in its default `:object` mode; `JSON.parse(x, create_additions: true)` and `JSON.load` on json 2.x; `config.action_dispatch.cookies_serializer = :marshal` or `:hybrid`; Nokogiri `NOENT` / `DTDLOAD` options |
| S5 | Active Storage (`has_one_attached`: random key, type sniffed from bytes); `File.expand_path(name, BASE)` + `start_with?(BASE + File::SEPARATOR)`; `Marcel::MimeType.for(Pathname.new(path))`; named variants `attachable.variant :thumb, resize_to_limit: [400, 400]` (libvips) | `upload.original_filename` in a path; `send_file params[:path]`; `File.read` / `File.open` / `Kernel#open` on a request value; uploads written under `public/`; variant options taken from params |
| S6 | `Net::HTTP` with `ipaddr:` set to an address checked with `Resolv` + `IPAddr`, and the proxy argument `nil`; `open_timeout` / `read_timeout` / `write_timeout`; or the `ssrf_filter` gem: `SsrfFilter.get(url, max_redirects: 3)` | `URI.open(user_url)`; `Net::HTTP.get(URI(user_url))`; HTTParty on a user URL without `follow_redirects: false`; `verify_mode = OpenSSL::SSL::VERIFY_NONE` |
| S7 | `before_action :require_authentication` in `ApplicationController` + `allow_unauthenticated_access only:` (Rails 8 generator); Devise `before_action :authenticate_user!`; Rodauth `rodauth.require_authentication`; cookies with `httponly: true, secure: true, same_site: :lax`; `config.force_ssl = true`; `JWT.decode(token, key, true, algorithm: "HS256", iss: ISS, verify_iss: true, aud: AUD, verify_aud: true, required_claims: ["exp"])` (`iss`, `aud` and a missing `exp` are not checked by default) | A controller inheriting from `ActionController::Base` to dodge the filter; `skip_before_action` without `only:`; tokens in query strings; `JWT.decode(token, nil, false)` |
| S8 | Load through the owner: `current_user.orders.find(id)`, `Current.account.projects.find(id)`; Pundit `authorize @order` + `policy_scope(Order)` + `after_action :verify_authorized`; CanCanCan `load_and_authorize_resource`, `Order.accessible_by(current_ability)`; Action Policy `authorize! @order`, `authorized_scope(Order.all)` | `Order.find(params[:id])` on user-owned rows; permitting `:user_id`, `:account_id`, `:role`, `:admin`; a check that exists only in the view |
| S9 | `has_secure_password` (bcrypt, 72-byte limit validated) + `User.authenticate_by(email:, password:)`; `password_reset_token` / `User.find_by_password_reset_token!(token)`; `generates_token_for(:email_change, expires_in: 1.hour) { email }` (the block makes it single-use); `signed_id(purpose:, expires_in:)` / `find_signed!` for download or unsubscribe links (reusable until it expires); Devise `config.paranoid = true` plus the `:lockable` and `:timeoutable` modules; `reset_session` on login and logout | `Digest::SHA256` / `Digest::MD5` of a password; `find_by(email:)&.authenticate(pw)` (timing reveals accounts); tokens from `rand` or `Time.now`; `signed_id`, or `generates_token_for` without a block, for a password reset (replayable); a different message for "unknown email" |
| S10 | `SecureRandom.urlsafe_base64(32)`, `SecureRandom.hex(32)`; `ActiveSupport::SecurityUtils.secure_compare(a, b)`; `OpenSSL::HMAC.hexdigest("SHA256", key, data)`; `encrypts :ssn` (Active Record Encryption); `cookies.signed[:k]` (tamper-proof) / `cookies.encrypted[:k]` (also unreadable); `ActiveSupport::MessageEncryptor` | `==` on tokens, signatures, API keys; `rand`, `Random.rand`, `Array#sample` for secrets; `OpenSSL::Cipher` in ECB mode or with a fixed IV; `Digest::MD5` / `Digest::SHA1` for integrity |
| S11 | `bin/rails credentials:edit` → `Rails.application.credentials.dig(:stripe, :secret_key)`; `ENV.fetch("STRIPE_KEY")` (raises when missing); `RAILS_MASTER_KEY` from the deploy secret store | Committing `config/master.key`, `config/credentials/*.key` or `.env`; secrets in `config/*.yml`, JavaScript, logs, exception messages |
| S12 | `config.filter_parameters += [:passw, :token, :secret, :ssn]`; `self.filter_attributes` on models; `as_json(only: [...])`, Jbuilder or Alba serializers; account / user id inside every cache key | `render json: @user` (every column, including `password_digest`); `to_json` without `only:`; logging `params` or `inspect` of a secret-bearing object |
| S13 | `rate_limit to: 10, within: 3.minutes, only: :create` (Rails 7.2+; keyed by `request.remote_ip` unless `by: -> { ... }` is given; counts in the cache store, so it must be shared between processes; behind a CDN set `config.action_dispatch.trusted_proxies`, or every client shares the CDN's address); `Rack::Attack.throttle("logins/ip", limit: 5, period: 60) { \|req\| req.ip if req.post? && req.path.start_with?("/session") }` (`==` misses `/session.json`); `limit(params[:per_page].to_i.clamp(1, 100))`; `\A` and `\z`; `Regexp.timeout = 1.0`; a request-body limit: Thruster `MAX_REQUEST_BODY` (bytes; default 0 = unlimited), Puma `http_content_length_limit`, or nginx `client_max_body_size` | `^` / `$` in a validation regex; `Regexp.new(request_value)` without `Regexp.escape`; `.all` / `.to_a` on a table; rate limiting on `:memory_store` or `:null_store` |
| S14 | `Order.transaction { }` + `order.with_lock { }`; conditional write `where(id: id, state: "pending").update_all(state: "paid") == 1`; unique index + `rescue ActiveRecord::RecordNotUnique`; `create_or_find_by!`; `lock_version` column; Integer cents or `BigDecimal` | `validates :email, uniqueness: true` as the only guard (it races); `stock -= 1; save`; `Float` money; a price read from params |
| S15 | Default `protect_from_forgery with: :exception` + `csrf_meta_tags`; `redirect_to(url_from(params[:return_to]) \|\| root_path)`; `config.hosts << "app.example.com"` (empty in production by default); `config.content_security_policy { \|p\| p.default_src :self; p.script_src :self; p.object_src :none; p.base_uri :self; p.frame_ancestors :none }` + `config.content_security_policy_nonce_generator` + `javascript_tag nonce: true`; `config.force_ssl = true` (HSTS, secure cookies); `rack-cors` with explicit `origins` | `skip_forgery_protection` on anything a cookie authenticates (only for token- or signature-authenticated endpoints); `redirect_to params[:url], allow_other_host: true`; `origins "*"` with `credentials: true` |
| S16 | `rescue_from` in `ApplicationController`; `Rails.error.report(e)`; `request.request_id` as correlation id; `save!` / `update!` / `create!` | `rescue Exception`; `rescue => e` followed by nothing; `render plain: e.message`; ignoring the `false` from `save` / `update`; `config.consider_all_requests_local = true` in production |
| S17 | Commit `Gemfile.lock`; CI runs `BUNDLE_FROZEN=true bundle install`, `bundle exec bundle-audit check --update`, `bin/brakeman`; check the name on rubygems.org before adding a gem; `BUNDLE_COOLDOWN=7` to skip releases younger than 7 days | `gem "x", git: "..."` without `ref:`; `bundle update` of every gem inside a feature change; a Ruby or Rails line that is end-of-life |
| S19 | `RAILS_ENV=production`; `config.force_ssl = true`; non-root `USER` in the Dockerfile (Rails template: uid 1000); admin constraint or authentication on `/sidekiq`, `/jobs`, `/rails/*` mounts; `Rack::MiniProfiler.authorize_request` only for admins | `web-console`, `debug`, `binding.irb` outside development; seeded default passwords; a database role that owns the schema at run time |
| S20 | Validate model output with a `dry-validation` contract or JSON schema before use; tools do `current_user`-scoped lookups | `eval`, `send`, `constantize`, SQL, shell or `html_safe` on model output |

### S1 — SQL fragments in ActiveRecord

A Hash or a `?` placeholder binds the value; a String argument is SQL text. `order`, `reorder`, `pluck`, `pick` and `in_order_of` raise `ActiveRecord::UnknownAttributeReference` for a String that is not a column name or a one-argument function call, but `Arel.sql` switches that check off, and the check is not an allowlist (it still permits sorting by `password_digest`). `where`, `select`, `group`, `having`, `joins` and `from` have no such check. Sequel has the same split: `where(name: v)` binds, `where("name = '#{v}'")` and `Sequel.lit(v)` do not; escape LIKE input with `dataset.escape_like(q)`.

```ruby
# BAD: values and the sort expression are spliced into SQL; Arel.sql disables the column check
Order.where("status = '#{params[:status]}' AND note LIKE '#{params[:q]}%'").order(Arel.sql(params[:sort]))

# GOOD: bound values, escaped LIKE wildcards, sort from a frozen map, owner scope, LIMIT
SORTS = { "newest" => { created_at: :desc }, "total" => { total_cents: :desc } }.freeze
sort = SORTS.fetch(params[:sort].to_s) { SORTS["newest"] }
orders = current_user.orders.where(status: params[:status].to_s)
  .where("note LIKE ?", "#{Order.sanitize_sql_like(params[:q].to_s)}%")
  .order(sort).limit(50)
```

### S2 / S8 — strong parameters and owner scoping

Mass assignment and missing owner checks are the two most common Rails holes. `expect(:id)` returns a scalar or responds 400, so a Hash or Array can never reach the query. Inside `expect`, `[:a, :b]` means one Hash and `[[:a, :b]]` means an Array of Hashes (also the `fields_for` form); with single brackets the nested rows are dropped without an error. Never permit a foreign key (`address_id`) without loading it through the owner as well: `current_user.addresses.find(...)`.

```ruby
# BAD: any id loads any user's order; permit! lets the client set user_id, state, total_cents
order = Order.find(params[:id])
order.update(params.require(:order).permit!)

# GOOD: the lookup goes through the owner (someone else's id -> 404); writable fields are listed
order = current_user.orders.find(params.expect(:id))
order.update!(params.expect(order: [:note, :gift_wrap, items_attributes: [[:id, :quantity, :_destroy]]]))
```

### S1 — dynamic dispatch and the eval family

`send` reaches private methods (`system`, `exit!`), `constantize` loads any class, and both are code execution when the name comes from a request. `public_send` and `safe_constantize` are not fixes: the caller still chooses.

```ruby
# BAD: the request picks the class and the method
exporter = params[:format].constantize.new
record.send(params[:event])

# GOOD: a frozen map decides; an unknown key is a 400
EXPORTERS = { "csv" => CsvExporter, "xlsx" => XlsxExporter }.freeze
EVENTS = { "approve" => :approve!, "reject" => :reject! }.freeze
exporter = EXPORTERS.fetch(params[:format].to_s) { raise ActionController::BadRequest, "unknown format" }.new
record.public_send(EVENTS.fetch(params[:event].to_s) { raise ActionController::BadRequest, "unknown event" })
```

### S1 — commands and `Kernel#open`

One String goes through `/bin/sh`; an argument list does not. Before Ruby 4.0, `Kernel#open` and `IO.read` also run a command when the name starts with `|`. Use `File.open` / `File.read` for files and never `URI.open` for a caller's URL.

```ruby
# BAD: shell metacharacters in ref execute; open() runs "| cmd" on Ruby < 4.0
log = `git -C #{repo_dir} log #{params[:ref]}`
data = open(params[:source]).read

# GOOD: argv array (no shell), run time capped by GNU coreutils `timeout` (Linux), options ended, status checked
out, err, status = Open3.capture3("timeout", "10", "git", "-C", repo_dir.to_s, "log", "--max-count=20",
                                  "--format=%H %s", "--end-of-options", params[:ref].to_s)
raise GitError, err.byteslice(0, 500) unless status.success?
```

### S4 — deserialization

Psych 4+ (Ruby 3.1+) made `YAML.load` an alias of `safe_load` with `Symbol` permitted; on older Psych it instantiates any class. Write `YAML.safe_load` so the code is safe on both. The json gem removed `create_additions` in 3.0; on 2.x `JSON.load` honoured it. `Rails.cache` (Marshal) and `serialize :prefs, coder: YAML` must never read bytes a client wrote: use `coder: JSON` and a cache store only the app can write to.

```ruby
# BAD: Marshal and Oj's default :object mode build arbitrary objects; unsafe_load does the same for YAML
prefs = Marshal.load(Base64.decode64(cookies[:prefs]))
doc = Oj.load(request.raw_post)
config = YAML.unsafe_load(params[:config])

# GOOD: data-only parsers on a size-capped body (reject, never truncate), with a depth cap
body = request.body.read(1_000_001).to_s
raise ActionController::BadRequest, "body too large" if body.bytesize > 1_000_000
doc = JSON.parse(body, max_nesting: 20)                                     # a JSON body
config = YAML.safe_load(body, permitted_classes: [Date], aliases: false)   # a YAML body; rescue JSON::ParserError, Psych::Exception -> 400
```

### S5 — paths, downloads and uploads

```ruby
# BAD: "../../config/master.key" escapes the folder; the client names the stored file and its type
send_file Rails.root.join("exports", params[:name])
File.binwrite(Rails.root.join("public/uploads", upload.original_filename), upload.read)

# GOOD: resolve, then require "base + separator" as prefix ("/exports_old" must not match "/exports")
BASE = Rails.root.join("storage", "exports").to_s
path = File.expand_path(params[:name].to_s, BASE)
raise ActiveRecord::RecordNotFound unless path.start_with?(BASE + File::SEPARATOR) && File.file?(path)
send_file path, disposition: "attachment"

# GOOD: size cap, type from the bytes (not the declared one), Active Storage picks the storage key
upload = params.expect(:avatar)       # an UploadedFile, or a plain String (no #path) from a hostile client
raise ActionController::BadRequest, "not a file or too large" unless upload.respond_to?(:path) && upload.size <= 5.megabytes
type = Marcel::MimeType.for(Pathname.new(upload.path))
raise ActionController::BadRequest, "unsupported type" unless %w[image/png image/jpeg image/webp].include?(type)
current_user.avatar.attach(upload)
```

When the base directory can contain symlinks, compare `File.realpath(path)` instead; a NUL byte or an unknown `~user` in the name raises `ArgumentError`: map it to 404. Serve user files with `disposition: "attachment"` unless the type is on `config.active_storage.content_types_allowed_inline`. Images: reject above a pixel budget before any resize (`image = Vips::Image.new_from_file(upload.path)` reads only the header; 400 when `image.width * image.height > 40_000_000`), block the unfuzzed loaders (Rails does since 8.1.3.1 / 8.0.5.1; elsewhere set `VIPS_BLOCK_UNTRUSTED=1`), and serve a predefined variant (re-encoded), never the original bytes.

### S3 — ERB escape hatches

`<%= %>` escapes. `html_safe`, `raw` and `<%==` switch escaping off, and string concatenation with a "safe" string keeps the flag.

```text
<%# BAD: escaping disabled for user data; javascript: URL; JSON that can close the script tag %>
<%= raw @comment.body %>  <%== @comment.body %>  <%= "<b>#{@user.name}</b>".html_safe %>
<%= link_to "Website", @user.website %>
<script>var settings = <%= @settings.to_json.html_safe %>;</script>

<%# GOOD: default escaping; allowlist sanitizer for rich text; scheme-checked URL; json_escape %>
<%= @comment.body %>  <%= tag.b @user.name %>
<%= sanitize @comment.body_html, tags: %w[p br strong em a ul ol li], attributes: %w[href] %>
<%= link_to "Website", @user.website if @user.website.to_s.match?(%r{\Ahttps?://}i) %>
<script type="application/json" id="settings"><%= raw json_escape(@settings.to_json) %></script>
```

### S6 — outbound HTTP with a caller-supplied URL

`Net::HTTP` never follows redirects and the function below rejects a 3xx; to follow one, call the function again with the `Location` value, at most 3 times, so every hop is checked. Faraday follows redirects only with the `faraday-follow_redirects` middleware; HTTParty and `open-uri` follow by default (unchecked). When any host is allowed (webhooks), drop `ALLOWED_HOSTS` and keep the rest. The `ssrf_filter` gem does the address check, pinning and redirects: `SsrfFilter.get(url, scheme_whitelist: %w[https], max_redirects: 3, http_options: { open_timeout: 2, read_timeout: 5 })`; it allows `http` by default and has no body cap, so pass a block that calls `read_body` and counts bytes.

```ruby
# BAD: any scheme and host, redirects followed to 169.254.169.254, default 60 s timeouts, unbounded body
body = URI.open(params[:url]).read

# GOOD: https + host allowlist, every resolved address classified, connection pinned, timeouts, size and time cap
BLOCKED = %w[0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16
             198.18.0.0/15 224.0.0.0/3 ::/127 64:ff9b::/96 64:ff9b:1::/48 2001::/32 2002::/16
             fc00::/7 fe80::/10 ff00::/8].map { |cidr| IPAddr.new(cidr) }.freeze
def fetch_allowed(url, max_bytes: 5_000_000)
  uri = URI.parse(url)
  raise ArgumentError, "host not allowed" unless uri.is_a?(URI::HTTPS) && uri.port == 443 && ALLOWED_HOSTS.include?(uri.host)
  ips = Resolv.getaddresses(uri.host).map { |address| IPAddr.new(address).native }
  raise ArgumentError, "internal address" if ips.empty? || ips.any? { |ip| BLOCKED.any? { |net| net.include?(ip) } }
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 15
  body = +""
  options = { use_ssl: true, ipaddr: ips.first.to_s, open_timeout: 2, read_timeout: 5, write_timeout: 5, max_retries: 0 }
  Net::HTTP.start(uri.host, uri.port, nil, **options) do |http|   # nil = no proxy: https_proxy in ENV would undo the pinning
    http.request_get(uri.request_uri) do |response|
      raise ArgumentError, "status #{response.code}" unless response.is_a?(Net::HTTPSuccess)
      response.read_body do |chunk|
        too_slow = Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        raise ArgumentError, "body too large or too slow" if too_slow || (body << chunk).bytesize > max_bytes
      end
    end
  end
  body
end
```

### S9 / S10 — login, tokens, comparing secrets

`authenticate_by` hashes the password even when no user matches, so response time does not reveal accounts. `password_reset_token` (Rails 8.0+, 15 minutes) and `generates_token_for` tokens with a block are signed, expire, and stop working once the value in the block changes (the reset token embeds the password salt), so nothing is stored. Send the token as a query parameter named in `filter_parameters`, not as a path segment: Rails logs `Started GET "/password_resets/<token>/edit"` unfiltered, while `?token=` is logged as `[FILTERED]`. Store API keys as `OpenSSL::Digest::SHA256.hexdigest(key)` and look up by digest; `has_secure_token` stores the plain value. The cookie session store holds at most 4 KB and is encrypted but replayable until it expires: keep an id in it, not state such as a balance. It also cannot be revoked from the server: for sign-out-everywhere and for a password change, keep sessions in a table (the Rails 8 generator's `Session` model: `user.sessions.destroy_all`) or store a fragment of `password_salt` in the session and compare it on every request (Devise does this). Call `reset_session` on logout too.

```ruby
# BAD: timing reveals which emails exist; == on a secret; the pre-login session id is kept (fixation)
user = User.find_by(email: params[:email])
session[:user_id] = user.id if user && user.api_token == params[:token]

# GOOD: throttled, constant-work lookup, same message for both failures, new session id, constant-time compare
class SessionsController < ApplicationController
  rate_limit to: 10, within: 3.minutes, only: :create, name: "ip"       # name: needs Rails 8.0+
  rate_limit to: 10, within: 15.minutes, only: :create, name: "account", by: -> { params[:email].to_s.strip.downcase }
  def create
    user = User.authenticate_by(email: params[:email].to_s, password: params[:password].to_s)
    return redirect_to(new_session_path, alert: "Invalid email or password") unless user
    reset_session                                  # new session id
    session[:user_id] = user.id
    redirect_to root_path
  end
end
valid = ActiveSupport::SecurityUtils.secure_compare(OpenSSL::HMAC.hexdigest("SHA256", secret, payload), signature.to_s)
```

### S13 — regular expressions

`^` and `$` match at every line break, so `"javascript:alert(1)\nhttps://ok"` passes `/^https?:\/\//`. Rails raises `ArgumentError` for such a `format:` validator unless `multiline: true`; plain `=~` checks get no warning.

```ruby
# BAD: line anchors accept "ok\n<script>"; no length bound
return head(:bad_request) unless params[:slug] =~ /^[a-z0-9-]+$/

# GOOD: whole-string anchors, a length bound, and a process-wide matching timeout (Ruby 3.2+)
SLUG = /\A[a-z0-9-]{1,64}\z/.freeze
return head(:bad_request) unless SLUG.match?(params[:slug].to_s)
Regexp.timeout = 1.0   # in an initializer; load_defaults 8.0 already sets 1 second
```

## Performance rules in Ruby

| ID | Do | Avoid |
|---|---|---|
| P1 | `Benchmark.ips` for micro-benchmarks; `rack-mini-profiler` (`?pp=flamegraph`); `vernier run -- cmd`; `StackProf.run(mode: :wall)`; `MemoryProfiler.report { }`; `relation.explain(:analyze)` | One `Benchmark.measure` run; measuring in development mode (reloading, no eager load, YJIT off) |
| P2 | `index_by(&:id)`, `group_by`, `to_set`, `tally`, `min_by` / `max_by`, `sort_by` | `array.include?` / `find` / `select` inside a loop over data that grows; `sort.first`; `array += [x]` or `reduce({}) { \|h, x\| h.merge(...) }` in a loop (copies on every step) |
| P3 | `Set` (core class since 4.0); `Struct` or `Data.define` value objects; Integer cents or `BigDecimal` | `OpenStruct` on a hot path; `Float` money; Hashes rebuilt per call |
| P4 | `# frozen_string_literal: true` in every file; `<<` to append; `filter_map`, `each_with_object`, `sum`; frozen constants for regexes and lookup tables; `defined?(@x)` memoization when `nil` or `false` is a valid value | `+=` on strings or arrays in loops; `map.select.map` chains over large arrays; `@x \|\|= expensive` when the result can be `nil`; memoizing per-request data in a class-level variable |
| P5 | `find_each`, `in_batches`, `find_in_batches`; `File.foreach`, `CSV.foreach`, `IO.copy_stream`; `each_slice(1000)`, `lazy`; `send_stream(filename:)` with `include ActionController::Live`; direct uploads to Active Storage | `Model.all.each`; `.to_a` on a relation; `File.read` / `CSV.read` / `upload.read` of unbounded input; `send_data` of a large generated String |
| P6 | `includes`, `preload`, `eager_load`; `.strict_loading`; `counter_cache: true`; `pluck`, `pick`, `ids`, `select(:id, :name)`; `exists?`; `insert_all`, `upsert_all`, `update_all`, `delete_all`; `ActiveJob.perform_all_later(jobs)` | An association call per row in a loop or view; `.count` per row; `present?` / `blank?` / `length` on an unloaded relation (loads every row); `create` or `perform_later` in a loop |
| P7 | An index for every foreign key and every `where` + `order` pair: `add_index :orders, [:account_id, :created_at]`; keyset pages `where("id < ?", cursor).order(id: :desc).limit(n)`; `explain`; `strong_migrations`; `max_connections:` in `database.yml` (Rails 8.1; `pool:` before) ≥ threads per process | `offset` for deep pages; `default_scope { order(...) }`; a transaction that spans an HTTP call; `add_column :orders, :user_id` without an index |
| P8 | One client per host kept in a constant (Faraday with the `faraday-net_http_persistent` adapter, or `HTTPX`); `stale?(@record)` / `fresh_when(@record)`; `expires_in 5.minutes, public: true` only for non-personal responses | `Net::HTTP.get` per item in a loop; a new Faraday connection per call |
| P9 | Threads for I/O (Puma, Sidekiq, Solid Queue); processes for CPU (Puma `workers`, `WEB_CONCURRENCY`); bounded fan-out with `Concurrent::FixedThreadPool` (concurrent-ruby) or `Async::Semaphore` (async gem); `load_async` for independent queries (needs `config.active_record.async_query_executor = :global_thread_pool`) | `Thread.new` per item; threads for CPU-bound work (GVL); Ractor in application code; CPU-heavy work inside a request |
| P10 | `Mutex#synchronize` around the smallest mutation; `Concurrent::Map`, `Concurrent::AtomicFixnum`; `ActiveSupport::CurrentAttributes` for per-request state | A Mutex held across a query or HTTP call; a class-level Hash mutated at request time |
| P11 | `open_timeout` / `read_timeout` / `write_timeout` on `Net::HTTP` (each defaults to 60 s); Faraday `request: { open_timeout: 2, timeout: 5 }`; `variables: { statement_timeout: 5000 }` in `database.yml` (PostgreSQL); `retry_on Net::OpenTimeout, wait: :polynomially_longer, attempts: 5` | `Timeout.timeout { }` around code that holds locks or connections (it interrupts anywhere); retrying a non-idempotent POST; `attempts: :unlimited` |
| P12 | `Rails.cache.fetch(key, expires_in:, race_condition_ttl:)`; record keys `[account, :dashboard]`; `<% cache [current_account, product] do %>`; `render partial:, collection:, cached: true`; `fetch_multi`. Solid Cache = database, large and cheap; Redis / Memcached = memory, lowest latency | A key without account, user or locale; no `expires_in`; `:memory_store` with several processes; `Rails.cache.clear` as invalidation |
| P13 | `perform_later(record)`; `deliver_later`; `self.enqueue_after_transaction_commit = true`; `variant ..., preprocessed: true`; `render partial: "product", collection: @products, cached: true` (one template lookup, all fragments read in one cache round trip); JSON from `as_json(only:)` or a serializer class (Alba, Blueprinter) | Mail, HTTP, PDF or image work inside the request; a serialized object as job argument; enqueueing inside a transaction that may roll back; `render partial:` inside `each`; Jbuilder templates on a hot JSON endpoint (switch the encoder to Oj only when a profile shows encoding on top) |
| P14 | YJIT in production: `config.yjit` (on with `load_defaults 7.2`+) or `RUBY_YJIT_ENABLE=1`, verify with `RubyVM::YJIT.enabled?`; jemalloc through `LD_PRELOAD` (Rails Dockerfile default) or `MALLOC_ARENA_MAX=2`; `config.eager_load = true`; `bootsnap`. YJIT speeds up time spent executing Ruby, not time waiting on SQL or HTTP, and costs memory (`--yjit-mem-size`, default 128 MiB) | `--zjit` in production (experimental in 4.0); `RAILS_ENV=development` on a server; `config.log_level = :debug` in production |
| P15 | Turbo Frames / Streams instead of full-page re-renders; Propshaft digested assets with far-future caching; `image_tag(..., loading: "lazy")` with `width:` and `height:`; pagination (Pagy) | Thousands of rows in one HTML response; a large JavaScript bundle on every page; images without dimensions (layout shift) |
| P16 | `ActiveSupport::Notifications.subscribe("sql.active_record")`; `config.active_record.query_log_tags_enabled = true`; `Rails.event.notify` (8.1); Bullet or Prosopite raising in tests | Removing `authorize`, validations or `strict_loading` to win a benchmark |

### P6 — N+1 and loading only what is used

`preload` runs one extra query per association; `eager_load` uses one LEFT OUTER JOIN (required to filter or sort by the association); `includes` picks `preload` unless the query references the other table. Make lazy loads fail: `.strict_loading` on a relation, `has_many :comments, strict_loading: true`, `self.strict_loading_by_default = true` on a model, or `config.active_record.strict_loading_by_default = true` with `config.active_record.action_on_strict_loading_violation = :log` in production. Bullet (`Bullet.raise = true`) and Prosopite (`Prosopite.scan` … `Prosopite.finish`, `Prosopite.raise = true`) catch N+1 in tests. `count` always runs `COUNT(*)`; `length` loads the rows; `size` uses loaded rows or the counter cache, else `COUNT(*)`. Use `exists?` for a yes / no and `pluck(:id)` or `select(:id, :name)` when no model behaviour is needed.

```ruby
# BAD: 1 query for posts, then per post 1 for the author and 1 COUNT(*)
@posts = Post.order(created_at: :desc).limit(20)       # view: post.author.name, post.comments.count

# GOOD: 2 queries; a forgotten association raises instead of querying per row
@posts = Post.includes(:author).strict_loading.order(created_at: :desc).limit(20)
# view: post.author.name, post.comments_count           (belongs_to :post, counter_cache: true)
```

### P5 / P6 — batches and bulk writes

```ruby
# BAD: every row becomes a model in memory; one UPDATE or INSERT per row
User.where(active: false).each { |user| user.update(archived: true) }
rows.each { |row| Product.create!(row) }

# GOOD: one UPDATE per 1000 ids; one INSERT per 1000 rows; a CSV export streamed in primary-key batches
User.where(active: false).in_batches(of: 1000) { |batch| batch.update_all(archived: true, updated_at: Time.current) }
rows.each_slice(1000) { |slice| Product.upsert_all(slice, unique_by: :sku) }   # unique_by: PostgreSQL, SQLite
send_stream(filename: "orders.csv") do |stream|                               # include ActionController::Live
  current_account.orders.find_each(batch_size: 1000) { |o| stream.write CSV.generate_line([o.id, o.total_cents]) }
end
```

`update_all`, `delete_all`, `insert_all` and `upsert_all` skip validations and callbacks: enforce the rule with a database constraint, and do not use them where a callback writes an audit record.

### P7 — indexes and migrations that do not lock

```ruby
# BAD: inside an ordinary migration this blocks writes to the table until the index is built (PostgreSQL)
add_index :orders, :user_id

# GOOD: built concurrently, outside the migration transaction; columns match the filter, then the sort
class AddUserCreatedIndexToOrders < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!
  def change
    add_index :orders, [:user_id, :created_at], algorithm: :concurrently
  end
end
```

Add the `strong_migrations` gem: it stops unsafe migrations (blocking index, `remove_column` without `ignored_columns`, a foreign key validated in the same step — use `add_foreign_key ..., validate: false`, then `validate_foreign_key`). Set `StrongMigrations.lock_timeout = 10.seconds` so a waiting `ALTER TABLE` cannot block all traffic. Backfill in `in_batches` outside a transaction.

### P12 — cache keys

A record in the key contributes its class, id and `updated_at` version, so children need `belongs_to :account, touch: true`. Fragment caches follow the same rule (`cache [current_account, product]`).

```ruby
# BAD: one entry for every account, never expires, and every process recomputes it at once when cold
Rails.cache.fetch("dashboard") { Dashboard.build(current_account) }

# GOOD: account in the key, TTL, and one process recomputes while the others serve the old value
Rails.cache.fetch([current_account, :dashboard], expires_in: 10.minutes, race_condition_ttl: 10.seconds) do
  Dashboard.build(current_account)
end
```

### P13 — background jobs

A job runs at least once. Pass a record (serialized as a GlobalID and reloaded) or an id, never an object dump; make a second run harmless.

```ruby
# BAD: a stale copy of the order as argument; a retry after a timeout charges twice
ChargeJob.perform_later(order.to_json)

# GOOD: fresh record, idempotency key at the gateway, state re-checked under a row lock, bounded retries
class ChargeJob < ApplicationJob
  queue_as :payments
  retry_on Net::OpenTimeout, Net::ReadTimeout, wait: :polynomially_longer, attempts: 5
  discard_on ActiveJob::DeserializationError       # the order was deleted
  def perform(order)
    return if order.paid?
    receipt = PaymentGateway.charge(order.total_cents, idempotency_key: "order-#{order.id}")   # client sets timeouts
    order.with_lock { order.update!(state: "paid", receipt_id: receipt.id) unless order.paid? }
  end
end
```

One job per key at a time: Solid Queue `limits_concurrency to: 1, key: ->(order) { order }`; GoodJob `include GoodJob::ActiveJobExtensions::Concurrency` + `good_job_concurrency_rule(label: -> { "charge-#{arguments.first.id}" }, apply_label: true, total_limit: 1)`; Sidekiq needs Enterprise unique jobs or a database unique constraint. In Solid Queue a smaller `priority` number runs first, and queue order in `config/queue.yml` wins over priority. Long loops: `include ActiveJob::Continuable` and `step` (8.1) or `Sidekiq::IterableJob` so a deploy can interrupt and resume.

### P4 / P1 — allocation, and measuring it

```ruby
# BAD: a new String per iteration (O(n^2) copying) and an intermediate Array per chain step
csv = ""
rows.each { |row| csv += row.join(",") + "\n" }
ids = rows.map { |row| row[:id] if row[:active] }.compact

# GOOD: append in place; one pass
csv = +""
rows.each { |row| csv << row.join(",") << "\n" }
ids = rows.filter_map { |row| row[:id] if row[:active] }

# Prove it: iterations per second with warm-up; report the "x.xx times slower" line
require "benchmark/ips"
Benchmark.ips do |x|
  x.report("map+compact") { ROWS.map { |row| row[:id] if row[:active] }.compact }
  x.report("filter_map")  { ROWS.filter_map { |row| row[:id] if row[:active] } }
  x.compare!
end
```

## Concurrency model

- **GVL.** One thread per process executes Ruby code at a time. Threads overlap only while blocked on I/O (database, HTTP, files). CPU-bound work scales with processes: Puma `workers`, more job processes. Ractor gives parallel Ruby but is still experimental in 4.0 and most gems are not Ractor-safe: keep it out of application code.
- **Sizing.** Database connections needed per process = Puma `threads` (Rails default 3) + (`global_executor_concurrency` + 1) when `load_async` is used + job threads when Solid Queue runs inside Puma. `max_connections` in `database.yml` must be at least that, and processes × `max_connections` must fit the database server's limit.
- **Forking.** Puma clustered mode preloads the app and forks. Active Record reconnects by itself; open other clients (Redis, Kafka, gRPC, persistent HTTP) after the fork, in Puma's `before_worker_boot` (named `on_worker_boot` before Puma 7), and never start threads before forking.
- **Shared state.** Controllers, jobs and models are instantiated per request, but classes, constants and `@@` / class-level `@` variables are shared by all threads. Do not mutate them at request time. Per-request data lives in `ActiveSupport::CurrentAttributes` (`Current.user`), which Rails resets; it is not copied into threads you start.
- **Fibers.** The `async` gem and the Falcon server run one fiber per request on a fiber scheduler: thousands of concurrent waits, but a CPU loop or a C extension that ignores the scheduler stalls every fiber on the thread. On Falcon set `config.active_support.isolation_level = :fiber`.
- **Cancellation.** There is no cancellation token: bound waits with the I/O object's own timeouts and with `statement_timeout`. On SIGTERM a job server waits a fixed time, then kills: keep jobs short or resumable.
- **Classic races.** `find_or_create_by` (two inserts) → unique index + `create_or_find_by!`; read-modify-write counters → `Model.update_counters(id, stock: -1)` or `with_lock`; deadlocks from locking rows in different orders → lock in `order(:id)`.

## Errors and resources

- Rescue named classes. A bare `rescue` catches `StandardError`; `rescue Exception` also swallows `SignalException`, `SystemExit` and `NoMemoryError` and must not appear outside a top-level supervisor that re-raises.
- `save`, `update` and `destroy` return `false` on failure. Use `save!` / `update!` / `destroy!` inside transactions and services, or branch on the return value in controllers.
- A transaction rolls back only when an exception leaves the block. `raise ActiveRecord::Rollback` rolls back silently; rescuing inside the block and continuing leaves a half-done change (and on PostgreSQL an aborted transaction).
- Use block forms so resources close on every path: `File.open(path) { |file| ... }`, `Tempfile.create { |file| ... }`, `Net::HTTP.start(host, port, use_ssl: true) { |http| ... }`, `ActiveRecord::Base.connection_pool.with_connection { ... }` in threads you start. Otherwise `ensure`.
- At the boundary: `rescue_from Pundit::NotAuthorizedError` → 403 or 404, `ActiveRecord::RecordNotFound` → 404 (Rails default), everything else → generic 500 plus `Rails.error.report(error)`. Never render `error.message`. In jobs let unexpected errors propagate so the queue retries them; declare `retry_on` / `discard_on` for the expected ones.

## Frameworks and architecture fit

| Style | Framework | Pick when |
|---|---|---|
| Full-stack MVC | Rails 8.1 | Default for a web product: Active Record, migrations, CSRF, sessions, jobs, cache, mail and Hotwire (Turbo + Stimulus) are built in. `rails new --api` for JSON only |
| Structured, DI, Clean-friendly | Hanami 3.1 | Long-lived business rules kept out of the framework: slices, actions, operations (`dry-operation`), repos and relations on ROM (`hanami-db`), `Deps` injection |
| Minimal | Sinatra 4.2 | A small service or webhook receiver; you add database, auth and escaping yourself |
| Minimal, high-performance | Roda 3.111 | Routing tree plus opt-in plugins (`route_csrf`, `sessions`, `json`); pairs with Sequel and Rodauth |
| API DSL | Grape 4.3 | Versioned REST API with declared, coerced parameters, mounted in Rack or Rails |
| Async server | Falcon 0.57 + `async` 2 | Many concurrent slow upstream calls, streaming, WebSockets |

Companions — data: Active Record, Sequel 5, ROM 5 · validation and types: ActiveModel validations and form objects (`ActiveModel::Model`), `dry-validation` 1.12, `dry-types` 1.9 · authentication: `bin/rails generate authentication` (sessions and password reset only), Devise 5 (lockable, confirmable, timeoutable…), Rodauth 2 with `rodauth-rails` (MFA, passkeys), OmniAuth 2 with `omniauth-rails_csrf_protection` · authorization: Pundit 2.5, CanCanCan 3.7, Action Policy 0.7 · jobs: Solid Queue 1.7 (database, Rails default), Sidekiq 8.1 (Redis), GoodJob 4 (PostgreSQL) · HTTP client: `Net::HTTP`, Faraday 2, HTTPX · tests: Minitest, RSpec, FactoryBot, Capybara, WebMock · boundaries: Rails engines, Packwerk 3.4.

**Rails — switch on:** `config.force_ssl = true`; `config.hosts`; the CSP initializer; `rate_limit` on login, signup and password reset; `strict_loading_by_default`; `bin/brakeman` and `bin/bundler-audit` in CI; `load_defaults` equal to the installed version. **Watch out:** business rules in callbacks (bulk methods skip them); `default_scope`; `accepts_nested_attributes_for` without a permit list; Turbo Stream broadcasts reach every subscriber of the stream, so call `turbo_stream_from` only with records the viewer may read; API mode has no CSRF check, so if you add cookie authentication also add `include ActionController::RequestForgeryProtection` and `protect_from_forgery with: :exception`.

**Hanami — switch on:** a `params do ... end` schema in every action and `halt 422 unless request.params.valid?`; sessions (CSRF protection comes with them). Repos return plain structs, so there is no lazy loading: load associations explicitly with `combine`. **Sinatra / Roda — watch out:** no escaping, CSRF token check, production host check or ORM until you add them. Sinatra: `set :erb, escape: true` (then `<%== yield %>` in layouts), `use Rack::Protection::AuthenticityToken`, `set :host_authorization, permitted_hosts: ["app.example.com"]`. Roda: `plugin :render, escape: true`, `plugin :route_csrf` + `check_csrf!`, `plugin :host_authorization, "app.example.com"` + `check_host_authorization!`. Use Sequel datasets with Hash conditions.

```text
app/                       # conventional Rails (MVC + objects for what does not fit a model)
  controllers/             # thin: params.expect, authorize, one service call, render
  models/                  # associations, validations, scopes; no HTTP, no mail
  services/orders/place.rb # Orders::Place.new(user:, params:).call  - one use case, one transaction
  forms/                   # ActiveModel::Model objects for multi-model input
  queries/                 # return ActiveRecord::Relation, composable, always scoped by owner
  policies/                # one Pundit / Action Policy class per model
  jobs/  mailers/  views/  serializers/      # plus config/, db/migrate/, test/ or spec/
```

```text
app/                       # Hanami (Clean-style): shared base classes action.rb, operation.rb, db/
slices/billing/                 # one slice per module (slices/catalog/ ...); wiring in config/app.rb, config/routes.rb
  actions/invoices/create.rb    # HTTP adapter: validate params, call the operation, respond
  operations/issue_invoice.rb   # use case: no HTTP, no SQL
  repos/invoice_repo.rb         # persistence behind the operation (ROM relations/, structs/)
# Rails equivalent: packs/billing/{app/,package.yml} checked by bin/packwerk check, or one engine per module
```

## Verify

```bash
bundle exec rubocop                       # format + lint; pass: "no offenses detected" (-a safe fixes; -A also unsafe ones)
bin/brakeman --no-pager --exit-on-warn    # Rails static security analysis; pass: "No warnings found"
bundle exec bundle-audit check --update   # advisories for Gemfile.lock; pass: "No vulnerabilities found"
BUNDLE_FROZEN=true bundle install         # CI: fails when Gemfile.lock does not match the Gemfile
bin/rails test && bin/rails test:system   # Minitest; pass: "0 failures, 0 errors"   (RSpec: bundle exec rspec)
bin/rails zeitwerk:check                  # eager-load check; pass: "All is good!"
bundle exec srb tc                        # Sorbet; pass: "No errors! Great job."    (RBS: bundle exec steep check)
bin/ci                                    # Rails 8.1: runs every step in config/ci.rb
# coverage: put `require "simplecov"; SimpleCov.start "rails"` first in test/test_helper.rb, read coverage/index.html
bundle exec vernier run --output tmp/profile.json -- bin/rails runner 'Report.build'   # view at https://vernier.prof
bundle exec stackprof tmp/stackprof.dump --text --limit 20   # after StackProf.run(mode: :wall, out: "tmp/stackprof.dump") { ... }
bundle exec derailed bundle:mem           # memory each gem costs at boot
bundle exec derailed exec perf:objects    # objects allocated per request
bundle exec ruby bench/filter.rb          # a Benchmark.ips script; report "x.xx times slower" lines
```

In development, `rack-mini-profiler` shows queries and time per request; append `?pp=flamegraph` (needs `stackprof`), `?pp=profile-memory` (needs `memory_profiler`) or `?pp=help`. A Rails log line `Completed 200 OK in 48ms (Views: 20.1ms | ActiveRecord: 6.3ms (4 queries, 0 cached) ...)` gives the query count per request: assert it in tests with `assert_queries_count(2) { get posts_path }`.

## Checklist

1. No String interpolation reaches `where`, `order`, `joins`, `select`, `group`, `pluck`, `find_by_sql`, `exists?` or a calculation method; every sort key comes from a frozen Hash. (S1)
2. Every controller action reads input through `params.expect` / `permit` with named keys; no `permit!`; no `role`, `admin`, `user_id` or `account_id` in a permit list. (S2, S8)
3. Every record is loaded through its owner (`current_user.orders.find`) or a policy scope, and `verify_authorized` (or the equivalent) is on. (S8)
4. No `send`, `public_send`, `constantize`, `const_get`, `eval`, backticks, single-string `system`, `Kernel#open`, `Marshal.load` or `YAML.unsafe_load` receives request data. (S1, S4)
5. No `html_safe`, `raw` or `<%==` on user data; URLs in `link_to` and `redirect_to` are scheme- and host-checked (`url_from`). (S3, S15)
6. File paths are resolved and prefix-checked against the base directory; uploads go through Active Storage with a size cap and a type sniffed by Marcel. (S5)
7. Login uses `authenticate_by` and `reset_session`; secrets are compared with `secure_compare`; tokens come from `SecureRandom`, `generates_token_for` (with a block); login and reset endpoints have `rate_limit` or `Rack::Attack`. (S9, S10, S13)
8. Outbound requests set `open_timeout` and `read_timeout`; a caller-supplied URL passes the allowlist, the `IPAddr` check and address pinning without a proxy. (S6, P11)
9. `config.hosts`, `config.force_ssl`, `filter_parameters` and a CSP are set; `config/master.key` and `.env` are not in git. (S11, S15, S19)
10. Lists have `limit`, associations used in a loop or view are preloaded, large sets use `find_each` / `in_batches`, bulk writes use `insert_all` / `update_all`; new foreign keys and filter + sort pairs have an index, added with `algorithm: :concurrently` on PostgreSQL. (P5, P6, P7)
11. Jobs take ids or records, are safe to run twice, and declare `retry_on` with a bounded `attempts`; cache keys include the account or user and an `expires_in`. (P12, P13, S12)
12. `bundle exec rubocop`, `bin/brakeman`, `bundle exec bundle-audit check --update` and the test suite were run, and the report quotes their output. (S17)
