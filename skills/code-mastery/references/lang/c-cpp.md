# C and C++ — secure and fast

Read this before writing or reviewing any C or C++: a service, library, parser, CLI, embedded module or FFI boundary.
S18 comes first here: most serious C / C++ vulnerabilities are out-of-bounds accesses, integer overflows in sizes, and uses of dead objects.

**Contents:** Baseline · Orient · Security rules (table, hardening flags, nine traps) · Performance rules (table, three trap sections) · Concurrency model · Errors and resources · Frameworks and architecture fit · Verify · Checklist

**Baseline** (checked 2026-12)

| Item | Current | Notes |
|---|---|---|
| C | C23 (ISO/IEC 9899:2024) | GCC 15+ defaults to `-std=gnu23`; Clang needs `-std=c23`; on MSVC probe each C23 feature. C2y is in development. |
| C++ | C++23 (ISO/IEC 14882:2024) | C++26 is not published: technical work finished 2026-03, the approval ballot failed over contracts, it was re-finished 2026-11 and a second ballot is pending. Write C++23 (or the project's standard); treat contracts, reflection, `std::execution` and `<simd>` as experimental. |
| GCC | 16.2 (supported: 16, 15, 14) | Default `-std=gnu++20` since 16. libstdc++: `<flat_map>` since 15; experimental C++26 `std::simd`, `std::inplace_vector` in 16. |
| Clang / LLVM | 23.1 | Defaults are still `-std=gnu17` and `-std=gnu++17`: pass `-std=` explicitly. libc++: `<flat_map>` 20, `<flat_set>` 21; libc++ 23 still lacks `<generator>`, `<stacktrace>`, `std::move_only_function`, `<simd>`, `std::execution`. Apple Clang 21 numbers differ from upstream (probe a feature, do not infer it) and its Command Line Tools ship no MSan, RTSan or libFuzzer runtime. |
| MSVC | Build Tools 14.52 (VS 2026 18.12+, LTSC 18.11) | `/std:c++23` (was `/std:c++23preview`) and a C++23-complete STL since 14.52; `<flat_map>` since 14.51. |
| Build, packages | CMake 4.5 (`CMakePresets.json`), Meson 1.13, Ninja 1.13; vcpkg 2026.10 (`vcpkg.json` + `builtin-baseline`), Conan 2.36 (`conan.lock`) | |
| Format, lint, static analysis | clang-format, clang-tidy (LLVM 23), cppcheck 2.23; `gcc -fanalyzer`; Clang `scan-build`; MSVC `/analyze` | GCC 16 says `-fanalyzer` is not yet usable on production C++: use it on C. Clang 23 adds `-Wlifetime-safety` (dangling pointers and views). |
| Sanitizers, dynamic analysis, fuzzing | ASan, UBSan, TSan (GCC, Clang); MSan (Clang, Linux); TypeSanitizer `-fsanitize=type` (Clang, experimental: strict-aliasing bugs); RealtimeSanitizer `-fsanitize=realtime` (Clang: functions marked `[[clang::nonblocking]]`); Valgrind 3.28; libFuzzer (`-fsanitize=fuzzer`), AFL++ 5.03c | One build per sanitizer: ASan + UBSan combine; TSan and MSan each need their own build. Fuzz with ASan + UBSan on. |
| Test, benchmark, profile | GoogleTest 1.18, Catch2 3.16, doctest 2.5; Google Benchmark 1.10, nanobench 4.7; `perf` (Linux), Instruments / `xctrace` (macOS), heaptrack, Valgrind cachegrind / massif, Intel VTune | |
| Audit | `conan audit scan`; `osv-scanner` (reads `conan.lock`, git submodules, vendored code) | |

The project's manifest decides; this table only tells you what is current.

## Orient

- **Identify:** `CMakeLists.txt` + `CMakePresets.json`, `meson.build`, `Makefile`, `*.vcxproj`; `vcpkg.json`, `conanfile.txt` / `conanfile.py`; `.clang-format`, `.clang-tidy`; `compile_commands.json` in the build directory. **Versions are pinned in:** `set(CMAKE_CXX_STANDARD 23)` or `target_compile_features(t PUBLIC cxx_std_23)`, the `-std=` flag, `cmake_minimum_required`, `builtin-baseline` / `overrides` in `vcpkg.json`, `conan.lock`. Compiler: `cc --version`.
- **Read the flags actually used** (`compile_commands.json`, `ninja -v`, `make VERBOSE=1`) before calling a build hardened or optimized: a CMake build with no `CMAKE_BUILD_TYPE` has no `-O` flag at all.
- **Commands:** `cmake --preset <name> && cmake --build build/<name>` (presets in `CMakePresets.json`: `configurePresets[].binaryDir`, `cacheVariables` such as `CMAKE_BUILD_TYPE`); `ctest --test-dir build/<name> --output-on-failure`; Meson `meson setup build && meson compile -C build && meson test -C build`; dependencies `vcpkg install` (manifest mode) or `conan install . --build=missing`.
- **New component that parses untrusted input or faces the network:** recommend a memory-safe language (Rust, Go, Swift, C#, Java) where the project allows it, and say so in the report; never rewrite existing code unasked. Sources: CISA / NSA / FBI and partners, "The Case for Memory Safe Roadmaps" (2023-12); NSA / CISA, "Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development" (2025-06); CISA / FBI, "Product Security Bad Practices" (updated 2025-01), which calls a new product line for critical infrastructure written in C or C++ "dangerous" when a memory-safe alternative is readily available.
- **Legacy C / C++ that must stay:** contain it. Run the parser in a separate low-privilege process (privilege separation) that returns validated results over a pipe; sandbox that process (Linux seccomp-bpf, Landlock, namespaces; OpenBSD `pledge` / `unveil`; macOS App Sandbox; Windows AppContainer); `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`; drop root in this order, checking every result: `setgroups(0, NULL)`, `setgid`, `setuid` (skipping `setgroups` keeps root's supplementary groups).

## Security rules in C and C++

| ID | Use | Never |
|---|---|---|
| S18 bounds | C++: `std::span<T>`, `std::array`, `std::string_view`, `.at(i)` or hardened `operator[]` (flags below), `span.subspan()` / `.first(n)`, range-`for`, `std::ranges` algorithms. C: pass pointer and length together; `sizeof buf` only on a real array (`sizeof ptr` is the pointer size); flexible array member `T data[];` with its count beside it, linked by `__attribute__((counted_by(count)))` (GCC 15+, Clang 18+) so `_FORTIFY_SOURCE=3` and `-fsanitize=bounds` can check it | `p[i]` / `p + n` where `i` or `n` came from input and was not checked against the real size; `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf("%s")`; `alloca` or a VLA sized by input; `string_view::data()` given to a C API that reads up to a `'\0'` (a view has no terminator: build a `std::string`) |
| S18 strings | C++: `std::string`, `std::format`, `std::from_chars`. C: `snprintf` with the result checked (`n < 0 \|\| (size_t)n >= size` is an error), `strlcpy` / `strlcat` (BSD, macOS, glibc ≥ 2.38) with the result checked, `memcpy` after the length is verified, `strtol` / `strtoull` with `errno = 0`, end-pointer and range checks, `strtok_r`, `fgets` | `atoi` / `atof` (cannot report errors); `strtok` (hidden shared state); `strncpy` as a "safe strcpy" (no terminator on truncation) |
| S18 integers | Signed overflow is undefined and unsigned overflow wraps silently: both turn `count * size` into a small allocation and a large copy. Check before computing: C23 `<stdckdint.h>` `ckd_add` / `ckd_sub` / `ckd_mul(&r, a, b)` (true = overflow), `__builtin_mul_overflow(a, b, &r)` before C23, `calloc(n, size)`; `size_t` for sizes; `std::cmp_less(a, b)` for mixed signs; `std::in_range<T>(v)` before a narrowing cast | `malloc(n * size)` with unchecked `n`; `int` lengths; `int < size_t` comparisons (`-1` becomes huge); after-the-fact tests such as `a + b < a` on signed values (undefined: the compiler deletes them) |
| S18 lifetime | C++: RAII for every resource; `std::make_unique` first, `std::shared_ptr` only when two or more owners with independent lifetimes hold the object (`std::weak_ptr` breaks cycles). C: one owner per allocation, written in the header; `free(p); p = NULL;`; single-exit `goto cleanup`. Tools: clang-tidy `bugprone-use-after-move` and `bugprone-dangling-handle`, Clang 23 `-Wlifetime-safety` | Naked `new` / `delete`; `p = realloc(p, n)` (on failure the old block is lost: assign to a temporary first); returning the address of a local; a `std::string_view`, `std::span` or reference that outlives its source; an iterator, pointer or reference used after `push_back` / `insert` / `erase` / rehash; `[&]` lambdas that outlive the scope; reading a moved-from object |
| S18 init, UB | `T x{};` for every local and member; `std::bit_cast<T>(v)` or `memcpy` for type punning; shift counts `< width` on unsigned types; `alignas` / `aligned_alloc`; ASan + UBSan and a fuzzer in CI | Uninitialized reads; casting a byte buffer to `struct*` / `uint32_t*` (alignment + strict aliasing); dereferencing before the null check (the check is then removed); `isdigit(c)` / `tolower(c)` on a plain `char` (a negative value is undefined: cast to `unsigned char` first); data races (undefined, not "a stale value") |
| S1 SQL | SQLite `sqlite3_prepare_v2` + `sqlite3_bind_*` (text and blobs with `SQLITE_TRANSIENT` unless the buffer outlives the last `sqlite3_step`); libpq `PQexecParams`; libpqxx `tx.exec("… $1", pqxx::params{v})`; Drogon `execSqlSync(sql, args…)` / `execSqlCoro`; identifiers from a fixed table | `sqlite3_exec`, `PQexec` or `tx.exec` on text built with `snprintf`, `+` or `std::format` |
| S1 commands, format strings | `posix_spawn` / `execve` with an absolute program path and an argument vector, `--` before user values; format strings are literals: `printf("%s", s)`, `syslog(LOG_INFO, "%s", s)` | `system`, `popen`, `sh -c` with user data; `printf(user)`, `fprintf(f, user)`, `syslog(pri, user)`; `std::vformat(user, …)`, `fmt::runtime(user)`; `%n` |
| S2, S4 parsers | A reader over `std::span<const std::byte>` that checks what remains before every read; cap each length prefix and count before allocating; a depth counter on recursion; nlohmann `json::parse(in, nullptr, false)` then `is_discarded()` and typed `.at()` / `.get<T>()`; simdjson: check every `error()`; libxml2 with `XML_PARSE_NONET`; one fuzz target per parser | Trusting a length, count or offset from the input; overlaying a packed struct on the buffer; recursion bounded only by the input; libxml2 `XML_PARSE_NOENT` or `XML_PARSE_DTDLOAD` (XXE); Boost.Serialization or cereal archives from an untrusted source (neither validates what it loads) |
| S3 output | inja `env.set_html_autoescape(true)` (off by default); Crow mustache `{{x}}` (escapes); Drogon CSP views do not escape: wrap values in `HttpViewData::htmlTranslate(s)`; Qt `QString::toHtmlEscaped()`; reject CR / LF in header values and log fields | HTML, JSON or headers assembled with `+` / `std::format` from request data; `{{{x}}}` on user data |
| S5 files | Validate the object you opened, not the name you were given: `openat(dir_fd, name, O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK)` then `fstat(fd)` (`O_NONBLOCK`: opening a FIFO would otherwise hang). `O_NOFOLLOW` guards only the last path component, so `name` is a server-generated id with no `/`; for nested paths Linux 5.6+ `openat2` with `RESOLVE_BENEATH`; create with `O_CREAT \| O_EXCL` and mode `0600`; temp files `mkstemp` / `mkostemp(tmpl, O_CLOEXEC)`; C++ containment: `std::filesystem::weakly_canonical(base / name)` (with `base` canonical too) then the component-wise test `std::mismatch(base.begin(), base.end(), full.begin(), full.end()).first == base.end()` (C: `realpath` + a prefix test that includes the trailing `/`) | `access` / `stat` then `open` (race); `tmpnam`, `mktemp`, `tempnam`; a client filename in a path; a string-prefix test without canonicalizing; relying on `umask` for permissions |
| S6 outbound | libcurl: `CURLOPT_PROTOCOLS_STR "https"` (curl ≥ 7.85), `CURLOPT_FOLLOWLOCATION 0L`, `CURLOPT_PROXY ""` (ignores the `http_proxy` / `https_proxy` environment, so the socket really goes to the target), address check in `CURLOPT_OPENSOCKETFUNCTION`, `CURLOPT_CONNECTTIMEOUT_MS`, `CURLOPT_TIMEOUT_MS`, a byte cap in the write callback; stop if `curl_easy_setopt` fails for a security option | `CURLOPT_SSL_VERIFYPEER 0L`, `CURLOPT_SSL_VERIFYHOST 0L`; checking a resolved address and then letting the client resolve the name again |
| S7, S8 | The framework hook that runs before every handler (Drogon `HttpFilter`, Crow middleware); the caller's id in every statement: `WHERE id = ?1 AND owner_id = ?2` | Identity or role read from a request field; a route registered without the auth filter |
| S9 | libsodium `crypto_pwhash_str` / `crypto_pwhash_str_verify` (Argon2id); tokens: 32 bytes from `randombytes_buf`, store only `crypto_generichash` of them | `SHA256(password)`; tokens from `rand`, `std::mt19937`, time or pid |
| S10 | libsodium (`crypto_secretbox_easy`, `crypto_aead_xchacha20poly1305_ietf_encrypt`) or OpenSSL `EVP_*` only (`EVP_aes_256_gcm`, `EVP_chacha20_poly1305`), with a nonce never reused under one key: random for the 24-byte nonces (`crypto_secretbox`, XChaCha20); for the 12-byte nonces of AES-GCM and ChaCha20-Poly1305 a per-key counter, or random with the key rotated before 2^32 messages. TLS client: `SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL)`, `SSL_CTX_set_default_verify_paths(ctx)`, `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`, `SSL_set_tlsext_host_name(ssl, host)`, and the hostname check `SSL_set1_dnsname(ssl, host)` (OpenSSL ≥ 4.0; on 1.1.0–3.x use `SSL_set1_host`, deprecated in 4.0). PostgreSQL: `sslmode=verify-full` in the libpq connection string (the default `prefer` verifies nothing). CSPRNG: `getrandom(buf, n, 0)` (Linux), `getentropy(buf, n)` (n ≤ 256), `arc4random_buf`, `BCryptGenRandom(NULL, buf, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG)`, `RAND_bytes`; check the result (`getrandom` returns the byte count, `getentropy` 0, `RAND_bytes` 1). Compare secrets with `CRYPTO_memcmp`, `sodium_memcmp` or `timingsafe_bcmp` (BSD, macOS) | `SSL_VERIFY_NONE`; a verified chain without the hostname check; `rand`, `random`, `std::mt19937` for anything secret; `std::random_device` as the only source (its quality is implementation-defined); `memcmp` / `==` on MACs and tokens; `MD5`, `SHA1`, low-level `AES_encrypt`, ECB, a fixed IV |
| S11, S12 | Wipe secrets with a call the optimizer keeps: `explicit_bzero` (glibc ≥ 2.25, BSD), C23 `memset_explicit` (glibc ≥ 2.43), `memset_s` (macOS: `#define __STDC_WANT_LIB_EXT1__ 1` before `<string.h>`), `SecureZeroMemory` (Windows), `sodium_memzero`, `OPENSSL_cleanse`; serialize structs field by field | `memset` before `free` or scope end (a dead store: removed); `write(fd, &s, sizeof s)` of a struct (padding leaks old stack bytes); secrets in `argv`, logs or core dumps |
| S13 | Cap before allocating: body bytes, counts, nesting depth, line length; socket timeouts (Asio `cancel_after`; `SO_RCVTIMEO` limits one `recv` only, so also keep a deadline for the whole request); RE2 for patterns or text from users; bounded queues | `std::regex` on untrusted input (backtracking); `v.resize(n)` with `n` from the wire; an unbounded queue between threads |
| S14 | A transaction plus a conditional `UPDATE … WHERE stock >= ?1`, then check `sqlite3_changes(db)` / `PQcmdTuples`; money as `int64_t` minor units | `double` for money; read-check-write in two statements with no transaction |
| S16 | Check every return value (`[[nodiscard]]` on your functions, `-Werror=unused-result`); `catch (...)` at each thread entry, callback and `extern "C"` boundary: log, return a generic error | Ignored results of `write`, `close`, `snprintf`, `malloc`; an exception leaving a destructor, a `noexcept` function or a C callback; paths or SQL in client-facing errors |
| S17 | `vcpkg.json` with `builtin-baseline`; Conan 2 `conan.lock`; CMake `FetchContent_Declare(… URL_HASH SHA256=…)` or `GIT_TAG <full commit hash>` | `GIT_TAG main`; vendored code with no recorded version; `curl … \| sh` in a build script |
| S19 | The hardening flags below in every release build; security checks as `if` + error return; `O_CLOEXEC` / `SOCK_CLOEXEC` on every descriptor | `assert` as the only bounds check (`-DNDEBUG` removes it); setuid binaries; sanitizer runtimes in production |

### Hardening flags

For every release build. Verified against the OpenSSF "Compiler Options Hardening Guide for C and C++" (2026-08-20 edition; GCC and Clang on Linux; the `-Wl,-z,…` flags are for GNU ld, so leave them out on macOS and Windows). Put them in one CMake `INTERFACE` target that every target links (snippet below the table). They do not reach prebuilt dependencies: set them there too (vcpkg triplet `VCPKG_CXX_FLAGS`, Conan profile `tools.build:cxxflags`).

| Flags | What they do |
|---|---|
| `-Wall -Wextra -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough` · `-Werror=format-security` | Compile-time defect, format, narrowing, sign-change and fallthrough warnings · a non-literal format string with no arguments is an error. Blanket `-Werror` in development and CI only, not in distributed sources. |
| `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` | Does nothing without optimization (`-O1` or higher). glibc checks `memcpy`, `strcpy`, `sprintf`, `read`… against the known object size and aborts on overflow. GCC 12+, Clang 9+. Leave it out of sanitizer builds. |
| `-D_GLIBCXX_ASSERTIONS` (libstdc++) · `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` (libc++ 18+) · `/D_MSVC_STL_HARDENING=1` (MSVC STL) | Standard-library preconditions: an out-of-range `operator[]`, `front()`, `span` or `string_view` access, or reading an empty `optional`, traps instead of corrupting memory. No ABI change. A null smart-pointer dereference is checked by `_GLIBCXX_ASSERTIONS` and by `_LIBCPP_HARDENING_MODE_EXTENSIVE` (which adds further cheap checks), not by the libc++ fast mode. Test builds: `_LIBCPP_HARDENING_MODE_DEBUG`, or `_GLIBCXX_DEBUG` (changes the ABI: define it for every translation unit). |
| `-fstrict-flex-arrays=3` | Only `[]` is a flexible array member, so bounds checks work on other trailing arrays. GCC 13+, Clang 16+. Replace `[0]` / `[1]` idioms first. |
| `-fstack-protector-strong` · `-fstack-clash-protection` | Stack canaries · probes that stop a large allocation from jumping over the guard page. |
| `-fcf-protection=full` (x86_64) · `-mbranch-protection=standard` (AArch64) | Control-flow protection against ROP / JOP. |
| `-fPIE -pie` (executables) · `-fPIC -shared` (libraries) | Position-independent code, so ASLR applies. Never put `-pie` in flags shared with libraries: it conflicts with `-shared`. |
| `-Wl,-z,relro -Wl,-z,now` · `-Wl,-z,noexecstack` · `-Wl,-z,nodlopen` | Read-only relocations with immediate binding · non-executable stack · the object cannot be loaded with `dlopen` (leave it out of plugins). |
| `-Wl,--as-needed -Wl,--no-copy-dt-needed-entries` · C only: `-Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion` · multi-threaded C on glibc: `-fexceptions` | Links only the libraries actually used · pre-C99 constructs become errors (already the default in GCC 14+; in Clang 16+ too, except `incompatible-pointer-types`, still a warning in Clang 23) · unwind tables, so thread cancellation does not leave an unprotected function pointer on the stack. |
| `-ftrivial-auto-var-init=zero` · `-fno-delete-null-pointer-checks` | Zero-fills locals that have no initializer (production only: it hides the bug from MSan and Valgrind, so test builds omit it) · keeps null checks the optimizer would remove after a dereference. |
| `-fno-strict-overflow` | Signed and pointer overflow wrap instead of being undefined (same as `-fwrapv -fwrapv-pointer` on GCC 8.5+ and Clang 20+; older Clang: `-fwrapv` only), so overflow checks written in the source survive. Trade-off: fewer loop optimizations, and a wrapped value is still a logic bug, so keep the explicit checks; test builds omit it and run `-fsanitize=signed-integer-overflow`. `-ftrapv` aborts instead and costs the most. |
| `-fno-strict-aliasing` | Removes type-based alias assumptions. Trade-off: can slow numeric loops; the alternative is code that puns only through `memcpy` / `std::bit_cast`. |
| `-fzero-call-used-regs=used-gpr`; GCC only: `-Wtrampolines -Wbidi-chars=any -fzero-init-padding-bits=all`, and `-fhardened` (GCC 14+, Linux) | Clears used registers on return; GCC extras; `-fhardened` is an umbrella whose content changes per release (`gcc --help=hardened`). |
| MSVC (not covered by the guide): `/W4 /sdl /GS /guard:cf /Qspectre`, link `/DYNAMICBASE /NXCOMPAT /CETCOMPAT` | Warnings and extra checks, stack cookies, Control Flow Guard, Spectre mitigation; ASLR, DEP, shadow-stack compatibility. |
| Clang, not in the OpenSSF guide: `-Wunsafe-buffer-usage` | Warns on every raw-pointer index and pointer arithmetic. With the hardened libc++ this is Clang's "C++ Safe Buffers" model: move to `std::span` / `std::array`; mark audited exceptions with `#pragma clang unsafe_buffer_usage begin` / `end`. |

```text
# cmake/Hardening.cmake — GCC / Clang on Linux; then for every target: target_link_libraries(t PRIVATE project_hardening)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)   # -fPIC for libraries, -fPIE for executables; set before creating targets
include(CheckPIESupported)
check_pie_supported()                     # without this call CMake does not pass -pie to the linker
add_library(project_hardening INTERFACE)  # add the remaining rows of the table; C-only flags go inside $<$<COMPILE_LANGUAGE:C>:…>
target_compile_options(project_hardening INTERFACE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection $<$<COMPILE_LANGUAGE:CXX>:-D_GLIBCXX_ASSERTIONS>)
target_link_options(project_hardening INTERFACE -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
```

### S18, S2 — a length that came from the input

```cpp
// BAD: the length field is trusted: reads past `buf`, overflows `out`
void read_name_bad(const std::uint8_t* buf, char* out) { std::memcpy(out, buf + 2, buf[0] << 8 | buf[1]); }

// GOOD: the span carries the real size; the length is capped, then checked against what remains
enum class ParseError { truncated, too_long };
std::expected<std::string, ParseError> read_name(std::span<const std::uint8_t> in) {
    if (in.size() < 2) return std::unexpected(ParseError::truncated);
    const std::size_t len = (std::size_t{in[0]} << 8) | in[1];   // explicit byte order, no pointer cast
    if (len > 255) return std::unexpected(ParseError::too_long);
    const auto body = in.subspan(2);
    if (len > body.size()) return std::unexpected(ParseError::truncated);
    const auto name = body.first(len);
    return std::string(name.begin(), name.end());
}
// Fuzz target: clang++ -g -O1 -fsanitize=fuzzer,address,undefined
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* d, std::size_t n) { (void)read_name(std::span(d, n)); return 0; }
```

### S18 — integer overflow in a size

```c
// BAD: the product wraps for a huge count -> tiny buffer -> heap overflow; an `int` count can be negative
struct item *load_bad(const unsigned char *src, int count) { struct item *v = malloc(count * sizeof *v); memcpy(v, src, count * sizeof *v); return v; }

// GOOD: cap, checked multiply (C23 <stdckdint.h>), source length verified, malloc checked. The caller frees.
// Only for a struct of fixed-width integers in host byte order: with pointers, bool, enums or padding, read field by field.
struct item *load(const unsigned char *src, size_t src_len, size_t count) {
    size_t bytes;
    if (count == 0 || count > MAX_ITEMS || ckd_mul(&bytes, count, sizeof(struct item))) return NULL;
    if (bytes > src_len) return NULL;
    struct item *v = malloc(bytes);
    if (v == NULL) return NULL;
    memcpy(v, src, bytes);
    return v;
}
```

### S18 — C strings and numbers

```c
// BAD: unbounded write, user data as the format string, a parser that cannot report failure
void label_bad(char *out, const char *name, const char *arg) { sprintf(out, "port %d for %s", atoi(arg), name); printf(name); }

// GOOD: the number is fully checked, the write carries the destination size, truncation is an error
int label(char *out, size_t out_size, const char *name, const char *arg) {
    char *end = NULL;
    errno = 0;
    long port = strtol(arg, &end, 10);
    if (errno != 0 || end == arg || *end != '\0' || port < 1 || port > 65535) return -1;
    int n = snprintf(out, out_size, "port %ld for %s", port, name);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 0;       // n >= out_size: the text was cut
}
```

### S18 — dangling views, invalidated iterators, captured references

```cpp
// BAD: four ways to keep a pointer to something that is gone
void bad(Config& cfg, std::vector<Session>& v, Session extra) {
    std::string_view host = cfg.get("host");        // get() returns std::string: a view of a dead temporary
    for (auto it = v.begin(); it != v.end(); ++it)
        if (it->expired()) v.erase(it);             // erase invalidates `it`
    Session& first = v.front();
    v.push_back(extra);                             // may reallocate: `first` dangles
    std::thread([&] { first.touch(); log_info(host); }).detach();   // [&] outlives this scope
}

// GOOD: own the data, mutate before taking references, move into the closure, join
void good(Config& cfg, std::vector<Session>& v, Session extra) {
    std::string host = cfg.get("host");
    std::erase_if(v, [](const Session& s) { return s.expired(); });
    v.push_back(std::move(extra));
    v.front().touch();                              // a reference taken now is valid until v changes again
    std::jthread worker([h = std::move(host)] { log_info(h); });    // owns its data; joins in its destructor
}
```

### S1 — SQL built from strings

```c
// BAD: the value and the sort column are spliced into the SQL text
int list_bad(sqlite3 *db, char *sql, size_t n, const char *owner, const char *sort) { snprintf(sql, n, "SELECT id FROM orders WHERE owner_id = %s ORDER BY %s", owner, sort); return sqlite3_exec(db, sql, NULL, NULL, NULL); }

// GOOD: whole statements from a fixed table (sort is an index), values bound, bounded, owner-scoped (S8)
static const char *const kListSql[] = {
    "SELECT id, total_cents FROM orders WHERE owner_id = ?1 ORDER BY created_at DESC LIMIT ?2",
    "SELECT id, total_cents FROM orders WHERE owner_id = ?1 ORDER BY total_cents DESC LIMIT ?2",
};
int list_orders(sqlite3 *db, sqlite3_int64 owner_id, size_t sort, int limit, row_fn on_row, void *ctx) {
    if (sort >= sizeof kListSql / sizeof kListSql[0] || limit < 1 || limit > 100) return SQLITE_MISUSE;
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, kListSql[sort], -1, &st, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int64(st, 1, owner_id);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(st, 2, limit);
    if (rc == SQLITE_OK)
        while ((rc = sqlite3_step(st)) == SQLITE_ROW)
            on_row(ctx, sqlite3_column_int64(st, 0), sqlite3_column_int64(st, 1));
    sqlite3_finalize(st);                           // always runs; a NULL statement is a no-op
    return rc == SQLITE_DONE ? SQLITE_OK : rc;
}
```

### S1 — running another program

```c
// BAD: a shell parses the name: "a.txt; rm -rf ~" runs two commands
void compress_bad(char *cmd, size_t n, const char *name) { snprintf(cmd, n, "gzip -k %s", name); system(cmd); }

// GOOD: no shell, absolute program path, argument vector, "--" ends options, fixed environment, status checked
int compress_file(const char *validated_path) {
    char *const argv[] = {"gzip", "-k", "--", (char *)validated_path, NULL};
    char *const envp[] = {"PATH=/usr/bin:/bin", NULL};
    pid_t pid;
    if (posix_spawn(&pid, "/usr/bin/gzip", NULL, NULL, argv, envp) != 0) return -1;
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}
```

### S5 — check, then open (TOCTOU)

```c
// BAD: the file can be swapped between access() and fopen(); follows symlinks; the client chose the path
FILE *open_bad(const char *client_path) { return access(client_path, R_OK) == 0 ? fopen(client_path, "r") : NULL; }

// GOOD: server-chosen name, relative to a directory descriptor, no symlink, then inspect the open file
int open_stored(int base_dir_fd, const char *server_name, off_t max_bytes) {
    int fd = openat(base_dir_fd, server_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);   // a FIFO would block here
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > max_bytes) {
        close(fd);
        return -1;
    }
    return fd;   // to create: openat(dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)
}
```

### S6 — libcurl fetching a user-supplied URL

```c
// BAD: any scheme (file://, gopher://), TLS check off, no timeout, no size cap, internal addresses reachable
void fetch_bad(CURL *h, const char *user_url) { curl_easy_setopt(h, CURLOPT_URL, user_url); curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L); }

// GOOD: https only; the address is checked when the socket is opened; no automatic redirects; bounded time and size
static curl_socket_t open_public_only(void *ctx, curlsocktype purpose, struct curl_sockaddr *a) {
    (void)ctx; (void)purpose;
    if (!is_public_address(&a->addr)) return CURL_SOCKET_BAD;   // your check: loopback, private, link-local, metadata, IPv4-mapped IPv6
    return socket(a->family, a->socktype | SOCK_CLOEXEC, a->protocol);   // macOS has no SOCK_CLOEXEC: fcntl(fd, F_SETFD, FD_CLOEXEC)
}
CURLcode fetch(CURL *h, const char *allowlisted_url, struct capped_buf *out) {
    if (curl_easy_setopt(h, CURLOPT_URL, allowlisted_url) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK ||      // fails on curl < 7.85: do not continue without it
        curl_easy_setopt(h, CURLOPT_OPENSOCKETFUNCTION, open_public_only) != CURLE_OK) return CURLE_FAILED_INIT;
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);            // on 3xx: validate CURLINFO_REDIRECT_URL, fetch again, cap the hops
    curl_easy_setopt(h, CURLOPT_PROXY, "");                     // no proxy from the environment: open_public_only must see the target
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 10000L);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, capped_write);   // returns 0 (abort) when `out` would pass its cap
    curl_easy_setopt(h, CURLOPT_WRITEDATA, out);
    return curl_easy_perform(h);
}
```

### S9, S10, S11 — passwords, tokens, comparison, wiping

```c
// BAD: fast unsalted hash, early-exit compare, a wipe the optimizer deletes, guessable token
int auth_bad(const char *pw, unsigned char *digest, unsigned char *key) {
    SHA256((const unsigned char *)pw, strlen(pw), digest);
    int ok = memcmp(digest, key, 32) == 0;
    memset(key, 0, 32);
    return ok ? rand() : 0;
}

// GOOD (libsodium; call sodium_init() once at start-up and stop if it returns < 0)
int store_password(char hash[crypto_pwhash_STRBYTES], const char *pw, size_t pw_len) {
    return crypto_pwhash_str(hash, pw, pw_len,          // Argon2id; salt and parameters are inside `hash`
        crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE);   // -1 = out of memory
}
bool check_password(const char *stored_hash, const char *pw, size_t pw_len) {
    return crypto_pwhash_str_verify(stored_hash, pw, pw_len) == 0;
}
void new_token(unsigned char token[32]) { randombytes_buf(token, 32); }   // send it; store only its hash
bool same_mac(const unsigned char a[32], const unsigned char b[32]) { return sodium_memcmp(a, b, 32) == 0; }
void wipe(void *secret, size_t len) { sodium_memzero(secret, len); }
```

## Performance rules in C and C++

| ID | Do | Avoid |
|---|---|---|
| P1 | Google Benchmark on the Release build: `benchmark::DoNotOptimize(result)` inside `for (auto _ : state)`, `benchmark::ClobberMemory()` after writing into a buffer; then `perf record` on the real workload | Timing a `-O0`, sanitizer or `_GLIBCXX_DEBUG` build (ASan alone costs about 2x); one `clock()` around one call; a benchmark loop the optimizer deleted |
| P2 | Hash lookups; `std::sort` once + `std::lower_bound`; `std::nth_element` / `std::partial_sort` for top-k | `std::find` on a vector inside a loop; sorting inside a loop |
| P3 | `std::vector` + `reserve(n)`; `std::array` for fixed sizes; a sorted `std::vector` or C++23 `std::flat_map` for read-mostly maps; `absl::flat_hash_map`, `boost::unordered_flat_map` or `ankerl::unordered_dense::map` for hot hash tables; struct-of-arrays when a loop reads one or two fields of many objects; `noexcept` move constructors (otherwise `vector` copies on growth) | `std::list`, `std::map`, `std::set`, `std::unordered_map` on hot paths (one node and one cache miss per element); containers passed by value; `std::vector<bool>` in hot loops |
| P4 | Reuse buffers (`clear()` keeps capacity); a per-request arena: `std::pmr::monotonic_buffer_resource arena(buf.data(), buf.size()); std::pmr::vector<T> v(&arena);`; `std::string::reserve`; `std::format_to(std::back_inserter(out), …)`; `absl::InlinedVector` / `boost::container::small_vector`; an object pool (free list) for same-size objects that churn; link mimalloc, jemalloc or tcmalloc when the profile shows `malloc` | `new` / `std::make_shared` per item in a loop; `+` string building in a loop; `std::stringstream`; `std::function` or `std::shared_ptr` copied per element (allocation, atomic refcount) |
| P5 | Fixed-size chunks (`read` / `fread` into a 64 KiB buffer); `mmap` read-only for large random access; `sendfile` for file-to-socket | Reading a whole file or body of unknown size into a `std::string`; `v.resize(content_length)` |
| P6 | SQLite bulk write: `BEGIN IMMEDIATE`, one `sqlite3_prepare_v2`, per row `sqlite3_bind_*` + `sqlite3_step` + `sqlite3_reset`, then `COMMIT` (`ROLLBACK` on error); multi-row `INSERT`; PostgreSQL `COPY` (libpqxx `pqxx::stream_to::table(tx, {"orders"}, {"id", "total"})`; the constructors are gone in 8); `WHERE id IN (…)` in batches | A query per loop iteration; `sqlite3_prepare_v2` inside the loop; autocommit per row (one fsync each) |
| P7 | `EXPLAIN QUERY PLAN` (SQLite), `EXPLAIN (ANALYZE, BUFFERS)` (PostgreSQL); `LIMIT ?` on every list; SQLite `PRAGMA journal_mode=WAL` + `sqlite3_busy_timeout(db, ms)`; a fixed-size connection pool | Unbounded `SELECT *`; one connection shared by threads without a pool |
| P8 | One long-lived `CURL*` per thread (or `curl_multi`) and one gRPC channel per target, reused; `CURLOPT_ACCEPT_ENCODING ""` | `curl_easy_init` and a new TLS handshake per request |
| P9 | I/O: Asio (epoll, kqueue, io_uring or IOCP underneath) with coroutines. CPU: a fixed pool sized from `std::thread::hardware_concurrency()` (`asio::thread_pool`, oneTBB). C++26 `std::execution` (senders) is in neither libstdc++ 16 nor libc++ 23; NVIDIA `stdexec`, the reference implementation, calls itself experimental | `std::thread` per task or connection; `std::async` in a loop; blocking calls (`sleep`, synchronous DNS, file I/O) inside an Asio handler |
| P10 | `std::scoped_lock` over the shortest region; copy out, unlock, then do I/O; `alignas(std::hardware_destructive_interference_size)` on per-thread counters (false sharing); `std::atomic` with the default ordering unless a benchmark and TSan justify a weaker one; `boost::lockfree::queue`, `moodycamel::ConcurrentQueue`, `folly::MPMCQueue` | A lock held across `write`, a callback or `co_await`; hand-written lock-free structures; `memory_order_relaxed` by guesswork |
| P11 | `CURLOPT_TIMEOUT_MS`; Asio `asio::cancel_after(5s)` as the completion token; gRPC `ClientContext::set_deadline`; `SO_RCVTIMEO` / `poll` timeouts; libpq `connect_timeout=5` + `SET statement_timeout`; `std::stop_token` for cancellation | A blocking `connect` / `recv` with no timeout; retry loops with no cap |
| P12 | A size-bounded LRU with TTL, keyed by tenant + id, guarded by one mutex | An unbounded `std::unordered_map` as a cache; a key without the tenant or user |
| P13 | `constexpr` / `consteval` tables; a `static const` compiled `std::regex` or RE2; parse once and pass the typed value; a worker pool for slow work | Re-parsing JSON in each layer; constructing a regex per call |
| P14 | `-O2` (`-O3` only with a benchmark); `-flto` (GCC) / `-flto=thin` (Clang) or `CMAKE_INTERPROCEDURAL_OPTIMIZATION=ON`; PGO; `-g -fno-omit-frame-pointer`; MSVC `/O2 /GL` + `/LTCG` | No build type; `-march=native` in a binary that runs elsewhere (illegal-instruction crash: use a named level such as `-march=x86-64-v3`); `-Ofast` / `-ffast-math` without checking numeric results |
| P16 | A `benchmarks/` target per hot path; `std::chrono::steady_clock` around I/O; hardening stays on | Removing bounds checks, `_FORTIFY_SOURCE` or validation "for speed" without a profile that shows their cost |

### P3, P4 — containers, copies and moves

```cpp
// BAD: a node per element, both containers copied per call, an element copied per iteration, operator[] inserts
double total_bad(std::list<Sample> samples, std::map<std::string, double> gain) {
    double sum = 0;
    for (auto s : samples) sum += s.value * gain[s.sensor];
    return sum;
}

// GOOD: contiguous input borrowed through a span, no copies, O(1) lookup without insertion (a flat hash map if profiled)
double total(std::span<const Sample> samples, const std::unordered_map<std::string, double>& gain) {
    double sum = 0;
    for (const Sample& s : samples)
        if (const auto it = gain.find(s.sensor); it != gain.end()) sum += s.value * it->second;
    return sum;
}
```

Read-only parameters: `std::string_view` and `std::span<const T>` by value, other large types by `const&`. Sink parameters: take by value and `std::move` into place, or `emplace_back(args…)`. Return by value (copy elision); never `return std::move(local);`. A `[=]` lambda copies every captured container: capture `[&x]` when the lambda does not outlive the scope, `[x = std::move(x)]` when it does.

### P4 — parsing and formatting numbers

```cpp
// BAD: needs a std::string, depends on the locale, throws on bad input, accepts "12abc"
int parse_bad(const std::string& s) { return std::stoi(s); }

// GOOD: no allocation, no locale, no exception; the whole input must be consumed
std::optional<int> parse_int(std::string_view s) {
    int value{};
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return std::nullopt;
    return value;
}
```

### P14, P3, P4 — build settings, calls, vectorization, I/O

- Release means `CMAKE_BUILD_TYPE=Release` (`-O3 -DNDEBUG`) or `RelWithDebInfo` (`-O2 -g -DNDEBUG`). `-DNDEBUG` removes every `assert`: checks that protect memory must be `if` statements. `-g` does not slow the code: profile the optimized build with `-g -fno-omit-frame-pointer`. PGO: build with `-fprofile-generate`, run a representative workload, rebuild with `-fprofile-use` (Clang: first `llvm-profdata merge -o app.profdata *.profraw`, then `-fprofile-use=/abs/path/app.profdata`). Report the gain as measured, or not at all.
- A `virtual` or `std::function` call is not inlined: in a loop over many small items take the callable as a template parameter and mark leaf classes `final`. `[[likely]]`, `__builtin_expect` and branchless rewrites only with a benchmark that shows the gain.
- Vectorization report: Clang `-Rpass=loop-vectorize -Rpass-missed=loop-vectorize`, GCC `-fopt-info-vec-missed`. The usual blocker is possible aliasing: C `restrict` (`__restrict` in C++) on pointers that never overlap. C++26 `std::simd::vec<T>` (`<simd>`) is experimental in libstdc++ 16 and absent from libc++ 23; intrinsics are the last resort, with the scalar version kept as the tested reference.
- Output with `std::to_chars`, `std::format_to` or `std::print` / `fmt::print` instead of `iostream` operators in hot paths. If `iostream` stays: `std::ios::sync_with_stdio(false);` once, and `'\n'` instead of `std::endl` (which flushes). Short strings (15 to 22 characters, by implementation) live inside the `std::string` object; longer ones allocate, so `reserve` before appending in a loop.

## Concurrency model

- Threads run in parallel on shared memory. Unsynchronized access to one object where at least one side writes is a data race: undefined behaviour, and a memory-safety bug (S18) when the object is a container or a `std::shared_ptr` (its control block is atomic; the pointer object and the pointee are not).
- Share nothing, or share `const`, or guard each invariant with one mutex. Lock several mutexes only through one `std::scoped_lock(a, b)` (deadlock-free), or always in the same order.
- Hidden shared state in libc: `strtok`, `localtime`, `gmtime`, `strerror`, `rand`, `getenv` racing with `setenv`. Use `strtok_r`, `localtime_r`, `gmtime_r`, `strerror_r`; never call `setenv` / `putenv` after threads start.
- `std::jthread` joins in its destructor and carries a `std::stop_token`: use it instead of `std::thread`; never `detach()`. A thread pool (`asio::thread_pool`) instead of a thread per task.
- Condition variables: always wait with a predicate (spurious wake-ups, lost notifications). `std::condition_variable_any::wait(lock, stop_token, pred)` returns `false` when stop was requested first.
- Coroutines (`asio::awaitable`): a reference parameter or `[&]` capture may dangle after the first `co_await`, so take parameters by value; hold no mutex across `co_await`.
- Signal handlers may only call async-signal-safe functions (`write`, `_exit`) and set a `volatile sig_atomic_t` or lock-free `std::atomic` flag: no `malloc`, `printf`, locks or exceptions. Prefer `asio::signal_set`, or `sigwait` in a dedicated thread.

## Errors and resources

- **C:** check every call that can fail, at the call. Read `errno` immediately after the failing call and before any other call; set `errno = 0` before `strtol`. Retry on `EINTR`; loop on short `read` / `write`. One exit path releases everything.
- **C++:** follow the project: exceptions, or `std::expected<T, E>` (C++23) / error codes when exceptions are disabled or the failure is routine; do not mix both in one layer. Destructors, move constructors and `swap` are `noexcept`. Catch by `const&`.
- Never let an exception cross a C boundary (callbacks given to libcurl or SQLite, `extern "C"` exports): wrap the body in `try { … } catch (const std::exception& e) { log; return -1; } catch (...) { return -1; }`.
- Never swallow: `catch (...) {}`, an ignored `[[nodiscard]]` result, an unchecked `close` / `fclose` on a file you wrote (that is where a full disk is reported).

```c
// GOOD: pointers start NULL, one exit path, ownership passes to the caller only on success
int read_config(const char *path, char **out, size_t *out_len) {
    int rc = -1;
    char *buf = NULL;
    FILE *f = fopen(path, "rbe");                 // e = O_CLOEXEC (glibc, musl, BSD, macOS)
    if (f == NULL) goto cleanup;
    buf = malloc(MAX_CONFIG);
    if (buf == NULL) goto cleanup;
    size_t n = fread(buf, 1, MAX_CONFIG, f);
    if (ferror(f) || !feof(f)) goto cleanup;        // read error, or the file reaches the cap
    *out = buf;
    *out_len = n;
    buf = NULL;                                     // the caller owns it now
    rc = 0;
cleanup:
    free(buf);                                      // free(NULL) is a no-op
    if (f != NULL) fclose(f);                       // read-only stream: nothing buffered to lose
    return rc;
}
```

## Frameworks and architecture fit

| Style | Framework (checked 2026-12) | Pick when |
|---|---|---|
| Full-stack web | Drogon 1.9 (async HTTP, ORM, filters, WebSocket, coroutines) | A complete web service in C++ |
| Minimal / micro | Crow 1.3 (routes, middleware, mustache); cpp-httplib 0.72 (header-only, blocking, thread pool) | Small APIs, internal tools, test servers |
| Structured | oat++ 1.3 (DTOs, components, Swagger; last release 2024-12) | A layered API with generated docs; check project activity first |
| High performance, building blocks | Boost 1.93 (Asio, Beast for HTTP / WebSocket, JSON); standalone Asio 1.40; gRPC 1.86; C: libuv 1.53, libevent 2.1.13, libcurl 8.24 (client) | Custom protocols, service-to-service RPC, maximum control |
| Desktop UI | Qt 6.12 LTS | Cross-platform desktop or embedded UI |

Companions: fmt 12 / `std::format` and spdlog 1.17 (logging); JSON: simdjson 5.5 for parsing throughput (on-demand API: each value is read once, in document order), glaze 9 for typed read and write (needs C++23), nlohmann/json 3.12 for convenience on cold paths, Boost.JSON; SQLite 3.55, libpq, libpqxx 8 (needs C++20); Abseil LTS 20260817; folly (`meta/folly`; weekly tags, no stable API: pin a commit); libsodium 1.0.23, OpenSSL 3.5 LTS / 4.1; mimalloc 3.7, jemalloc 5.4, tcmalloc; GoogleTest, Catch2, doctest.

- **Drogon:** `app().setClientMaxBodySize(n)`, `setIdleConnectionTimeout(s)`, `setMaxConnectionNumPerIP(n)`; auth as an `HttpFilter` listed on every protected route; SQL only through `execSqlSync` / `execSqlCoro` placeholders; CSP views do not escape (S3).
- **Asio / Beast:** a deadline on every operation (`asio::cancel_after`, Beast `tcp_stream::expires_after`); Beast `parser.body_limit(n)`; TLS client `ssl::context::set_default_verify_paths()`, `stream.set_verify_mode(ssl::verify_peer)`, `stream.set_verify_callback(ssl::host_name_verification(host))`.
- **cpp-httplib:** `svr.set_payload_max_length(n)`, `svr.set_read_timeout(5, 0)`, client `set_connection_timeout` / `set_read_timeout`; never `enable_server_certificate_verification(false)`. **gRPC:** `ServerBuilder::SetMaxReceiveMessageSize`, TLS credentials instead of `InsecureServerCredentials()`, a deadline on every client call.

```text
Layered CMake project. One target per library; PUBLIC = appears in my headers, PRIVATE = implementation only.
CMakeLists.txt  CMakePresets.json  vcpkg.json  .clang-format  .clang-tidy
cmake/Hardening.cmake      # INTERFACE targets project_warnings, project_hardening
include/orders/            # public headers: order_service.hpp
src/                       # order_service.cpp  sqlite_order_repo.cpp  http_handlers.cpp  main.cpp
tests/  fuzz/  benchmarks/ # tests registered with add_test() and run by ctest

add_library(orders src/order_service.cpp src/sqlite_order_repo.cpp)
target_include_directories(orders PUBLIC include PRIVATE src)
target_compile_features(orders PUBLIC cxx_std_23)
target_link_libraries(orders PRIVATE SQLite3::SQLite3 project_warnings project_hardening)   # CMake < 4.3: SQLite::SQLite3. PUBLIC only for a library whose types appear in include/orders/
```

```text
Hexagonal. A port is an abstract class (swappable at run time) or a concept (static, no call overhead);
each adapter is its own target; the domain target links nothing but the standard library.
libs/domain/            order.hpp  order_service.{hpp,cpp}  ports/order_repository.hpp  ports/payment_gateway.hpp
libs/adapters/sqlite/   sqlite_order_repository.cpp    # target adapter_sqlite: PUBLIC domain, PRIVATE SQLite
libs/adapters/http/     routes.cpp                     # target adapter_http:   PUBLIC domain, PRIVATE Drogon
apps/server/main.cpp                                   # composition root: builds adapters, injects them into domain
tests/domain/                                          # domain tests use in-memory fakes of the ports
```

## Verify

```bash
cmake --preset release && cmake --build build/release && ctest --test-dir build/release --output-on-failure
clang-format --dry-run --Werror $(git ls-files '*.c' '*.h' '*.cpp' '*.hpp')
clang-tidy -p build/release --warnings-as-errors='*' $(git ls-files '*.cpp')   # checks: bugprone-*,cert-*,clang-analyzer-*,concurrency-*,performance-*
cppcheck --project=build/release/compile_commands.json --enable=warning,performance,portability --error-exitcode=1
gcc -fanalyzer -Wall -Wextra -c src/parser.c -o /dev/null       # C sources. Clang's analyzer: the clang-analyzer-* checks above, or scan-build around BOTH steps: scan-build cmake -B build/analyze && scan-build cmake --build build/analyze
cmake --preset asan && cmake --build build/asan && ctest --test-dir build/asan   # preset adds, to compile and link: -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all; it leaves out _FORTIFY_SOURCE
cmake --preset tsan && cmake --build build/tsan && ctest --test-dir build/tsan   # -fsanitize=thread. Clang on Linux: also a -fsanitize=memory build (all code instrumented, the C++ library too)
clang++ -std=c++23 -g -O1 -fsanitize=fuzzer,address,undefined fuzz/read_name_fuzz.cpp src/parser.cpp -o read_name_fuzz
./read_name_fuzz -max_total_time=60 corpus/                     # AFL++: build with afl-clang-fast++, run afl-fuzz -i corpus -o out -- ./target @@
cmake --preset debug && cmake --build build/debug && valgrind --leak-check=full --error-exitcode=1 ./build/debug/tests/unit_tests   # -g -O1, without the hardening flags: -ftrivial-auto-var-init=zero hides uninitialized reads
conan audit scan .                                              # needs a provider token (conan audit provider auth); or: osv-scanner scan source -r .
./build/release/benchmarks/parse_bench --benchmark_repetitions=5    # Google Benchmark: compare medians, report the numbers
perf stat -e cycles,instructions,cache-misses,branch-misses ./app   # Linux hardware counters; cache simulation: valgrind --tool=cachegrind ./app
perf record -g ./app && perf report                                 # hot functions; flame graph: perf script | stackcollapse-perf.pl | flamegraph.pl > flame.svg
heaptrack ./app                                                     # who allocates. macOS: xctrace record --template 'Time Profiler' --launch -- ./app
```

Passing means: zero warnings with the hardening flags, `100% tests passed` from `ctest` in the release, ASan + UBSan and TSan builds with no sanitizer report and no clang-tidy, cppcheck or analyzer finding, a fuzz run that ends without a crash file, `ERROR SUMMARY: 0 errors` from Valgrind, no known-vulnerable dependency. If a tool is not installed, say so and give the user the command.

## Checklist

1. Every index, length, count and offset that comes from input is checked against the real size before use (S18, S2).
2. Every size computation uses `ckd_mul` / `ckd_add`, `__builtin_*_overflow` or `calloc`; no `int` lengths; no mixed-sign comparison (S18).
3. No `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf("%s")`, `strtok`, `atoi`; every `snprintf` result is checked (S18).
4. Every resource has one owner: RAII in C++ with no naked `new` / `delete`; a single cleanup path in C (S18).
5. No view, reference, iterator or `[&]` capture outlives its source; nothing is used after `std::move` or `free` (S18).
6. No format string, SQL text or command line contains input: `"%s"`, bound parameters, `posix_spawn` with an argument vector (S1).
7. Files are opened with `openat` + `O_NOFOLLOW | O_CLOEXEC` and checked with `fstat`; no `access`-then-`open`; no client filename in a path (S5).
8. Secrets come from the OS CSPRNG, are compared in constant time and wiped with `explicit_bzero` / `memset_explicit` / `sodium_memzero`; TLS verifies peer and hostname (S10, S11).
9. Release builds carry the hardening flags and standard-library hardening; no security check lives in an `assert` (S19).
10. Tests pass under ASan + UBSan, threaded code under TSan, and every parser has a fuzz target that was run (S18).
11. Hot paths use contiguous containers with `reserve`, no per-item allocation, no copies in range-`for` or lambda captures; every lock is scoped and never held across I/O (P3, P4, P10).
12. Every network and database call has a timeout; every queue, pool and input size is bounded; performance claims come from a Release-build benchmark or profile run in this session (P1, P11, P14, S13).
