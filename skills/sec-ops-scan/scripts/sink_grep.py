#!/usr/bin/env python3
"""Pattern-based lead finder: dangerous sinks and risky configuration, many languages.

Output is LEADS, not findings. Each must be traced by a human/model before reporting.

Usage: sink_grep.py <target> [--out leads.jsonl] [--per-rule 150]
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import walk, read_text  # noqa: E402

PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
JV = (".java", ".kt", ".kts", ".scala")
GO = (".go",)
PHP = (".php", ".phtml", ".inc")
RB = (".rb", ".erb", ".haml", ".slim", ".rake")
CS = (".cs", ".cshtml", ".razor")
RS = (".rs",)
C = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm")
SH = (".sh", ".bash", ".zsh")
TPL = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".twig", ".ejs", ".hbs", ".pug", ".xml", ".blade.php")
YML = (".yml", ".yaml")
TF = (".tf", ".tfvars")
CONF = (".conf", ".ini", ".properties", ".cfg", ".toml", ".json", ".yml", ".yaml", ".env", ".py", ".xml")

# (rule_id, class, extensions, regex, note)
R = [
    # ---------------- Python
    ("py-cmd", "command-injection", PY, r"\bos\.(system|popen)\(|subprocess\.\w+\([^)\n]*shell\s*=\s*True|\bcommands\.get(status)?output\(", "shell with possibly dynamic string"),
    ("py-subprocess", "command-injection", PY, r"subprocess\.(run|call|Popen|check_output|check_call)\(\s*(f[\"']|[a-zA-Z_][\w.]*\s*[,)+])", "non-literal command; check argument injection"),
    ("py-eval", "code-injection", PY, r"(?<![\w.])(eval|exec)\(|\b__import__\(|importlib\.import_module\(\s*[a-zA-Z_]", "dynamic code / import"),
    ("py-deser", "deserialization", PY, r"\b(c?[pP]ickle|dill|marshal|jsonpickle|joblib)\.(loads?|decode)\(|yaml\.(unsafe_)?load\((?![^)\n]*Safe)|shelve\.open\(|torch\.load\(|allow_pickle\s*=\s*True", "unsafe deserialization of possibly untrusted data"),
    ("py-sqli", "sql-injection", PY, r"\.execute(many)?\(\s*(f[\"']|[\"'][^\"'\n]*[\"']\s*(%|\+|\.format)|[a-zA-Z_]\w*\s*(%|\+|\.format)|[a-zA-Z_]\w*\s*\))|\.(raw|extra)\(\s*(f[\"']|[^)\n]*(%|\+|\.format))|RawSQL\(|\btext\(\s*f[\"']", "query built from strings"),
    ("py-ssti", "template-injection", PY, r"render_template_string\(|jinja2\.Template\(|Template\([^)\n]*\)\.render|\bmark_safe\(|\bMarkup\(|autoescape\s*=\s*False", "template from input / escaping bypass"),
    ("py-file", "path-traversal", PY, r"\b(send_file|send_from_directory|FileResponse|StreamingResponse)\(|\bopen\(\s*(f[\"']|os\.path\.join\(|[a-zA-Z_][\w.\[\]\"']*\s*[,)])|\.(extractall|unpack_archive)\(|\bshutil\.(copy|move|rmtree)\(", "file path possibly from input; archive extraction"),
    ("py-ssrf", "ssrf", PY, r"\b(requests|httpx|session)\.(get|post|put|patch|delete|head|request)\(\s*(f[\"']|[a-zA-Z_][\w.\[\]\"']*\s*[,)])|urlopen\(\s*[a-zA-Z_f]|aiohttp\.ClientSession", "outbound request with non-literal URL"),
    ("py-crypto", "weak-crypto", PY, r"hashlib\.(md5|sha1)\(|\bDES3?\.new|\bARC4\b|MODE_ECB|verify\s*=\s*False|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False", "weak algorithm / TLS verification off"),
    ("py-random", "weak-random", PY, r"\brandom\.(random|randint|choice|choices|randrange|getrandbits)\([^\n]*|uuid\.uuid1\(", "non-crypto RNG; matters if used for tokens/ids"),
    ("py-xxe", "xxe", PY, r"\b(lxml\.etree|etree)\.(parse|fromstring|XMLParser)\(|xml\.dom\.(minidom|pulldom)|xml\.sax\b|xmltodict\.parse", "XML parser; check entity resolution"),
    ("py-debug", "misconfig", PY, r"^\s*DEBUG\s*=\s*True|\.run\([^)\n]*debug\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|allow_origins\s*=\s*\[\s*[\"']\*", "debug / permissive host or CORS"),
    ("py-jwt", "auth", PY, r"jwt\.decode\([^)\n]*(verify\s*=\s*False|verify_signature[\"']?\s*:\s*False|algorithms\s*=\s*\[[^\]]*[\"']none)|options\s*=\s*\{[^}\n]*verify_\w+[\"']?\s*:\s*False", "JWT verification weakened"),
    ("py-csrf-exempt", "csrf", PY, r"@csrf_exempt|csrf\s*=\s*False|WTF_CSRF_ENABLED\s*=\s*False", "CSRF protection disabled"),
    ("py-mass-assign", "mass-assignment", PY, r"\(\s*\*\*\s*(request\.(json|form|data|POST|GET)|data|payload|body|kwargs)\b|\.filter\(\s*\*\*\s*request|setattr\(\s*\w+\s*,\s*\w+\s*,", "request data spread into model / filter"),
    ("py-redirect", "open-redirect", PY, r"\bredirect\(\s*(request\.|[a-zA-Z_]\w*\s*\))|HttpResponseRedirect\(\s*request", "redirect target from input"),
    ("py-tmp", "misconfig", PY, r"tempfile\.mktemp\(|os\.chmod\([^)\n]*0o?7[0-7]7", "insecure temp file / permissions"),
    ("odoo-sudo", "access-control", PY, r"\.sudo\(\)", "Odoo sudo(): bypasses ACL and record rules"),
    ("odoo-public-route", "access-control", PY, r"auth\s*=\s*[\"'](public|none)[\"']", "Odoo route reachable without login"),
    ("odoo-cr-execute", "sql-injection", PY, r"\b(cr|_cr|cursor)\.execute\(\s*(f[\"']|[^,)\n]*(%|\+|\.format))", "Odoo raw SQL built from strings"),
    ("odoo-safe-eval", "code-injection", PY, r"\bsafe_eval\(", "safe_eval on possibly user-editable expression"),
    # ---------------- JavaScript / TypeScript
    ("js-cmd", "command-injection", JS, r"child_process|\bexec(Sync)?\(\s*(`[^`\n]*\$\{|[a-zA-Z_][\w.]*\s*[,)+]|[\"'][^\"'\n]*[\"']\s*\+)|shell\s*:\s*true|\bexeca?\.(command|shell)\(", "shell command with dynamic parts"),
    ("js-eval", "code-injection", JS, r"(?<![\w.])eval\(|new\s+Function\(|\bvm\.(runIn\w+|Script)\b|set(Timeout|Interval)\(\s*[\"'`]|\brequire\(\s*[a-zA-Z_][\w.]*\s*\)|\bimport\(\s*[a-zA-Z_]", "dynamic code / module load"),
    ("js-xss", "xss", JS + TPL, r"\.(inner|outer)HTML\s*\+?=|document\.write(ln)?\(|dangerouslySetInnerHTML|\bv-html\b|insertAdjacentHTML\(|bypassSecurityTrust\w+|\[innerHTML\]|\$\([^)\n]*\)\.(html|append|prepend|after|before)\(\s*[^\"')\s]|\{@html\s", "HTML built from data without escaping"),
    ("js-xss-reflect", "xss", JS, r"res\.(send|write|end)\(\s*(`[^`\n]*\$\{|[\"'][^\"'\n]*<[^\"'\n]*[\"']\s*\+)", "HTML response built from request data"),
    ("js-sqli", "sql-injection", JS, r"\.(query|execute|raw|whereRaw|orderByRaw|havingRaw|joinRaw)\(\s*(`[^`\n]*\$\{|[\"'][^\"'\n]*[\"']\s*\+|[a-zA-Z_]\w*\s*\+)|\$(query|execute)RawUnsafe|sequelize\.query\(|\.literal\(", "query built from strings"),
    ("js-nosql", "nosql-injection", JS, r"\$where|\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|count|aggregate)\(\s*(req\.(body|query|params)\b|\{[^}\n]*:\s*req\.(body|query|params)\.\w+\s*[,}])", "request object used directly in a NoSQL filter"),
    ("js-file", "path-traversal", JS, r"\b(readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync)\(\s*(`[^`\n]*\$\{|[a-zA-Z_][\w.\[\]]*\s*[,)+]|path\.(join|resolve)\()|res\.(sendFile|download)\(|path\.(join|resolve)\([^)\n]*(req\.|params|query|body)", "file path possibly from input"),
    ("js-ssrf", "ssrf", JS, r"\b(fetch|got|request|superagent|needle)\(\s*(`[^`\n]*\$\{|[a-zA-Z_][\w.\[\]]*\s*[,)])|axios(\.(get|post|put|patch|delete|request))?\(\s*(`[^`\n]*\$\{|[a-zA-Z_][\w.\[\]]*\s*[,)]|\{)|https?\.(get|request)\(\s*[a-zA-Z_]", "outbound request with non-literal URL"),
    ("js-redirect", "open-redirect", JS, r"res\.redirect\(\s*(\d+\s*,\s*)?(req\.|[a-zA-Z_][\w.]*\s*\))|(window\.)?location(\.href)?\s*=\s*[a-zA-Z_(]|location\.(assign|replace)\(\s*[a-zA-Z_]|NextResponse\.redirect\(\s*[a-zA-Z_]", "redirect target from input"),
    ("js-proto", "prototype-pollution", JS, r"\b(_|lodash)\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\(|__proto__|constructor\s*\[\s*[\"']prototype|Object\.assign\(\s*\w+\s*,\s*req\.|\bdeepmerge\(|\bextend\(\s*true", "deep merge / assign of user-controlled object"),
    ("js-jwt", "auth", JS, r"jwt\.decode\(|algorithms\s*:\s*\[[^\]\n]*[\"']none|ignoreExpiration\s*:\s*true|jwt\.verify\([^,\n]+,[^,\n]+\)\s*;?\s*$|jwt\.sign\([^)\n]*[\"'][A-Za-z0-9_\-]{4,}[\"']", "JWT decoded without verify / weak options / inline secret"),
    ("js-crypto", "weak-crypto", JS, r"createHash\(\s*[\"'](md5|sha1)[\"']|createCipher\(|[\"'](des|rc4|aes-\d+-ecb)[\"']|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "weak algorithm / TLS verification off"),
    ("js-random", "weak-random", JS, r"Math\.random\(\)", "non-crypto RNG; matters if used for tokens/ids"),
    ("js-cors", "cors", JS, r"\bcors\(\s*\)|Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"'`]?(\*|\$\{|req\.)|origin\s*:\s*(true|[\"']\*[\"']|req\.)|credentials\s*:\s*true", "permissive / reflective CORS"),
    ("js-postmessage", "client-side", JS, r"addEventListener\(\s*[\"']message[\"']|\.postMessage\([^)\n]*[\"']\*[\"']", "postMessage without origin check / wildcard target"),
    ("js-storage-token", "sensitive-data", JS, r"(localStorage|sessionStorage)\.setItem\([^)\n]*(token|jwt|secret|password|auth)", "credential kept in web storage"),
    ("js-redos", "dos", JS, r"new\s+RegExp\(\s*[a-zA-Z_`]", "regex built from variable"),
    ("js-electron", "desktop", JS, r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|allowRunningInsecureContent|shell\.openExternal\(\s*[a-zA-Z_]|enableRemoteModule", "Electron hardening off / openExternal with input"),
    ("js-mass-assign", "mass-assignment", JS, r"\.(create|update|updateOne|findByIdAndUpdate|findOneAndUpdate|insert|save|upsert)\(\s*([^)\n]*,\s*)?(req\.body|\{\s*\.\.\.req\.body|\{\s*data\s*:\s*(req\.body|body|input|dto)\b)|Object\.assign\(\s*\w+\s*,\s*req\.body|\{\s*\.\.\.req\.(body|query)", "request body bound straight into a model"),
    ("js-cookie", "session", JS, r"httpOnly\s*:\s*false|secure\s*:\s*false|sameSite\s*:\s*[\"']none[\"']|res\.cookie\(\s*[^)\n]{0,80}\)\s*;?\s*$", "cookie flags"),
    ("js-server-action", "access-control", JS, r"^\s*[\"']use server[\"']", "Next server action: every export is a public endpoint"),
    ("js-env-public", "sensitive-data", JS, r"(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_\w*(SECRET|PRIVATE|TOKEN|PASSWORD|API_KEY|SERVICE_ROLE)\w*", "secret-looking value exposed to the client bundle"),
    # ---------------- Java / Kotlin
    ("java-cmd", "command-injection", JV, r"Runtime\.getRuntime\(\)\.exec\(|new\s+ProcessBuilder\(|ProcessBuilder\(", "process execution"),
    ("java-sqli", "sql-injection", JV, r"(createQuery|createNativeQuery|createSQLQuery|executeQuery|executeUpdate|prepareStatement|prepareCall|addBatch|queryFor\w+|\.query|\.update|\.execute)\(\s*[^;\n]*[\"']\s*\+|String\.format\(\s*\"[^\"\n]*(?i:select|insert|update|delete)\b|\$\{[^}\n]+\}(?=[^<\n]*</(select|insert|update|delete))|@Query\([^)\n]*\+", "query built by concatenation (MyBatis ${} too)"),
    ("java-deser", "deserialization", JV, r"ObjectInputStream|\.readObject\(|XMLDecoder|XStream|enableDefaultTyping|activateDefaultTyping|JsonTypeInfo\.Id\.(CLASS|MINIMAL_CLASS)|new\s+Yaml\(\s*\)|\bKryo\b|HessianInput|SerializationUtils\.deserialize", "native / polymorphic deserialization"),
    ("java-xxe", "xxe", JV, r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|SAXBuilder|TransformerFactory|XMLReaderFactory|SchemaFactory|Unmarshaller", "XML parser; check DTD / external entities disabled"),
    ("java-el", "code-injection", JV, r"SpelExpressionParser|\.parseExpression\(|ScriptEngineManager|OgnlUtil|Ognl\.getValue|MVEL\.eval|GroovyShell|ELProcessor|Class\.forName\(\s*[a-z]", "expression language / reflection with input"),
    ("java-file", "path-traversal", JV, r"new\s+File(InputStream|OutputStream|Reader|Writer)?\(\s*[^\"\n)]|Paths\.get\(\s*[^\"\n)]|getOriginalFilename\(\)|\.transferTo\(|ZipEntry|ZipInputStream", "file path from variable / zip extraction"),
    ("java-ssrf", "ssrf", JV, r"new\s+URL\(\s*[^\"\n)]|\.openConnection\(|RestTemplate|WebClient\.|HttpClient\.|OkHttpClient|Jsoup\.connect\(", "outbound request; check URL origin"),
    ("java-crypto", "weak-crypto", JV, r"getInstance\(\s*\"(MD5|SHA-?1|DES|DESede|RC4|AES\"|AES/ECB|RSA/ECB/PKCS1|RSA/None/NoPadding)|new\s+Random\(|X509TrustManager|ALLOW_ALL_HOSTNAME|NoopHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy|setHostnameVerifier", "weak algorithm / RNG / trust-all TLS"),
    ("java-spring-sec", "access-control", JV, r"csrf\(\)\.disable|csrf\([^)\n]*disable|\.permitAll\(\)|@CrossOrigin|web\.ignoring\(\)|anyRequest\(\)\.permitAll|@PermitAll|allowedOrigins\(\s*\"\*", "Spring Security relaxations"),
    ("java-redirect", "open-redirect", JV, r"sendRedirect\(\s*[^\"\n)]|\"redirect:\"\s*\+|RedirectView\(\s*[^\"\n)]", "redirect target from variable"),
    ("java-log", "sensitive-data", JV, r"(log|logger|LOG)\.\w+\([^)\n]*(password|passwd|secret|token|creditCard|ssn)", "sensitive value logged"),
    ("java-android", "mobile", JV + (".xml",), r"android:(exported|debuggable|allowBackup|usesCleartextTraffic)=\"true\"|setJavaScriptEnabled\(\s*true|addJavascriptInterface|MODE_WORLD_(READABLE|WRITEABLE)|setAllowFileAccess\w*\(\s*true|setAllowUniversalAccessFromFileURLs", "Android exposure / WebView settings"),
    # ---------------- Go
    ("go-cmd", "command-injection", GO, r"exec\.Command(Context)?\(", "process execution; check shell use and argument origin"),
    ("go-sqli", "sql-injection", GO, r"\.(Query|QueryRow|Exec|Raw|Where|Order|Select|Having|Joins|Group)(Context|x)?\(\s*(ctx\s*,\s*)?(fmt\.Sprintf\(|[^,)\n]*\"\s*\+|[a-zA-Z_]\w*\s*\+)|fmt\.Sprintf\(\s*[\"`][^\"`\n]*(?i:select |insert |update |delete |where )", "query built from strings"),
    ("go-file", "path-traversal", GO, r"filepath\.Join\(|os\.(Open|OpenFile|ReadFile|Create|WriteFile|Remove|RemoveAll|MkdirAll)\(\s*[^\"\n)]|ioutil\.(ReadFile|WriteFile)\(\s*[^\"\n)]|http\.ServeFile\(|\.SendFile\(|\.File\(\s*[^\"\n)]|zip\.OpenReader|tar\.NewReader", "file path from variable / archive extraction"),
    ("go-ssrf", "ssrf", GO, r"http\.(Get|Post|Head|PostForm)\(\s*[^\"\n)]|http\.NewRequest(WithContext)?\(", "outbound request; check URL origin"),
    ("go-crypto", "weak-crypto", GO, r"\"crypto/(md5|sha1|des|rc4)\"|\"math/rand\"|InsecureSkipVerify\s*:\s*true|MinVersion\s*:\s*tls\.VersionTLS1[01]\b|ssh\.InsecureIgnoreHostKey", "weak algorithm / RNG / TLS verification off"),
    ("go-template", "xss", GO, r"\"text/template\"|template\.(HTML|JS|URL|HTMLAttr|CSS)\(", "text/template for HTML or escaping bypass"),
    ("go-unsafe", "memory-safety", GO, r"\bunsafe\.(Pointer|Slice|String)|\bimport\s+\"C\"|reflect\.SliceHeader", "unsafe / cgo"),
    ("go-err-ignored", "logic", GO, r"^\s*[\w.\[\]]+\s*,\s*_\s*:?=\s*[\w.]*(Parse|Verify|Validate|Decode|Unmarshal|Atoi|Compare|Check|Auth)\w*\(", "error ignored on a security-relevant call"),
    ("go-bind", "mass-assignment", GO, r"\.(ShouldBind\w*|Bind\w*|BodyParser|Decode)\(\s*&", "request bound into struct; check which fields are settable"),
    # ---------------- PHP
    ("php-cmd", "command-injection", PHP, r"(?<![\w>:])(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`\n]*\$\w", "shell execution"),
    ("php-eval", "code-injection", PHP, r"(?<![\w>:])(eval|assert|create_function)\s*\(|preg_replace\(\s*[\"'][^\"'\n]*/[a-z]*e[a-z]*[\"']|call_user_func(_array)?\(\s*\$|\$\$\w|\bextract\(\s*\$_|parse_str\(\s*\$[^,\n]*\)", "dynamic code / variable variables / extract"),
    ("php-include", "file-inclusion", PHP, r"\b(include|require)(_once)?\s*\(?\s*[^;\n]*\$", "include with variable path"),
    ("php-sqli", "sql-injection", PHP, r"(mysqli?_query|pg_query|sqlite_query|->query|->exec|->prepare|->get_results|->get_var|->get_row|DB::(raw|select|statement|insert|update|delete)|(where|select|order|having|group)(By)?Raw)\s*\([^;\n]*(\$|\{)", "query with interpolated variable"),
    ("php-deser", "deserialization", PHP, r"\bunserialize\s*\(|phar://|\byaml_parse\(", "unserialize / phar wrapper"),
    ("php-xss", "xss", PHP + TPL, r"(echo|print)\s+[^;\n]*\$_(GET|POST|REQUEST|COOKIE|SERVER)|<\?=\s*\$_(GET|POST|REQUEST|COOKIE)|\{!!.*!!\}|\|\s*raw\b", "unescaped output"),
    ("php-file", "path-traversal", PHP, r"\b(file_get_contents|fopen|readfile|file|file_put_contents|unlink|copy|rename|move_uploaded_file|mkdir|rmdir|fpassthru)\s*\([^;\n]*\$", "file operation with variable path (also SSRF for URL wrappers)"),
    ("php-ssrf", "ssrf", PHP, r"curl_setopt\([^;\n]*CURLOPT_URL[^;\n]*\$|curl_init\(\s*\$|Http::(get|post)\(\s*\$|->request\(\s*[\"']\w+[\"']\s*,\s*\$", "outbound request with variable URL"),
    ("php-crypto", "weak-crypto", PHP, r"(?<![\w>:])(md5|sha1|crc32)\s*\(|(?<![\w>:])(rand|mt_rand|uniqid|lcg_value)\s*\(|CURLOPT_SSL_VERIFY(PEER|HOST)[^;\n]*(false|0)|mcrypt_|MCRYPT_|\bECB\b", "weak hash / RNG / TLS verification off"),
    ("php-compare", "auth", PHP, r"(password|token|hash|secret|signature|hmac)\w*\s*==[^=]|==\s*\$\w*(password|token|hash|secret|signature)|\bstrcmp\(|in_array\([^)\n]*\)\s*(?!.*true)", "loose comparison on a secret"),
    ("php-redirect", "open-redirect", PHP, r"header\(\s*[\"']Location:[^;\n]*\$|redirect\(\s*\$(request|_GET|_POST)", "redirect target from input"),
    ("php-mass-assign", "mass-assignment", PHP, r"\$guarded\s*=\s*\[\s*\]|::create\(\s*\$request->all\(\)|->(update|fill)\(\s*\$request->all\(\)|->forceFill\(", "mass assignment"),
    # ---------------- Ruby
    ("rb-cmd", "command-injection", RB, r"(?<![\w.])(system|exec|spawn)\s*\(?\s*[\"'][^\"'\n]*#\{|%x[\(\{\[]|`[^`\n]*#\{|IO\.popen|Open3\.\w+|Kernel\.(system|exec)|(?<![\w.])open\(\s*(params|[a-z_]\w*\s*[,)])", "shell with interpolation / Kernel#open"),
    ("rb-eval", "code-injection", RB, r"(?<![\w.])(eval|instance_eval|class_eval|module_eval)\b|\.(send|public_send|__send__)\(\s*params|\.constantize|\.safe_constantize|const_get\(", "dynamic code / dispatch from input"),
    ("rb-sqli", "sql-injection", RB, r"\.(where|order|reorder|find_by_sql|select|joins|group|having|pluck|from|exists\?|update_all|delete_all|count_by_sql)\(\s*[\"'][^\"'\n]*#\{|\.(order|reorder|pluck|group|select)\(\s*params|connection\.(execute|exec_query|select_\w+)\(", "query with interpolation / params as SQL fragment"),
    ("rb-deser", "deserialization", RB, r"Marshal\.(load|restore)|YAML\.(load|unsafe_load)\(|Psych\.(load|unsafe_load)\(|Oj\.load\(|JSON\.load\(", "unsafe deserialization"),
    ("rb-xss", "xss", RB + TPL, r"\.html_safe|(?<![\w.])raw\s*\(?|<%==|content_tag\([^)\n]*params|link_to\s+[^,\n]*,\s*params", "escaping bypass"),
    ("rb-file", "path-traversal", RB, r"send_file\s*\(?|File\.(open|read|write|delete|readlines|binread)\(\s*[^\"'\n]|render\s+(file|inline|template)\s*:|Rails\.root\.join\([^)\n]*params", "file path from input / render file"),
    ("rb-redirect", "open-redirect", RB, r"redirect_to\s*\(?\s*(params|request\.(referer|referrer))|allow_other_host\s*:\s*true", "redirect target from input"),
    ("rb-mass-assign", "mass-assignment", RB, r"\.permit!|params\.to_unsafe_h|attr_accessible|\.(new|create|update|assign_attributes)!?\(\s*params(\[[^\]]+\])?\s*\)", "mass assignment"),
    ("rb-csrf", "csrf", RB, r"skip_before_action\s+:verify_authenticity_token|skip_forgery_protection|protect_from_forgery\s+with:\s*:null_session", "CSRF protection skipped"),
    ("rb-authz-skip", "access-control", RB, r"skip_before_action\s+:(authenticate|authorize|require_login|check_\w+)|skip_authorization|skip_policy_scope|\.unscoped", "auth / scope skipped"),
    ("rb-regex-anchor", "validation", RB, r"(format|with)\s*:\s*/\^[^/\n]*\$/|=~\s*/\^[^/\n]*\$/", "^ $ anchors match per line; use \\A \\z"),
    # ---------------- C# / .NET
    ("cs-cmd", "command-injection", CS, r"Process\.Start\(|new\s+ProcessStartInfo", "process execution"),
    ("cs-sqli", "sql-injection", CS, r"(new\s+(Sql|MySql|Npgsql|Oracle|SQLite|OleDb|Odbc)Command|CommandText\s*=|ExecuteSqlRaw(Async)?|FromSqlRaw|SqlQuery(Raw)?|ExecuteSqlCommand|\.Execute(Scalar|Reader|NonQuery)?(Async)?\(|\.Query(Async|First\w*|Single\w*)?(<[^>]+>)?\()\s*\(?[^;\n]*(\"\s*\+|\+\s*\"|\$\"|string\.Format)", "query built by concatenation / interpolation"),
    ("cs-deser", "deserialization", CS, r"BinaryFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter|SoapFormatter|TypeNameHandling\.(All|Auto|Objects|Arrays)|JavaScriptSerializer\(\s*new|DataContractSerializer\(\s*Type\.GetType|XamlReader\.(Load|Parse)", "dangerous deserializer / type name handling"),
    ("cs-xxe", "xxe", CS, r"new\s+Xml(Document|TextReader)\b|DtdProcessing\.Parse|XmlResolver\s*=\s*new|XslCompiledTransform", "XML parser; check DTD processing"),
    ("cs-xss", "xss", CS, r"Html\.Raw\(|new\s+(Html|Markup)String\(|\(MarkupString\)", "raw HTML output"),
    ("cs-file", "path-traversal", CS, r"Path\.Combine\(|File\.(ReadAll\w+|WriteAll\w+|Open\w*|Delete|Copy|Move|Exists)\(\s*[^\"\n)]|PhysicalFile\(|\.FileName\b|ZipFile\.ExtractToDirectory|\.ExtractToFile\(", "file path from variable / zip extraction"),
    ("cs-ssrf", "ssrf", CS, r"(HttpClient|WebClient|client|_http\w*)\.(Get\w*|Post\w*|Put\w*|Send\w*|Download\w+)\(\s*[^\"\n)]|WebRequest\.Create\(", "outbound request; check URL origin"),
    ("cs-crypto", "weak-crypto", CS, r"\b(MD5|SHA1|DES|TripleDES|RC2)(CryptoServiceProvider|Managed)?\.Create\(|new\s+(MD5|SHA1|DES|TripleDES|RC2)\w*\(|CipherMode\.ECB|new\s+Random\(|ServerCertificate(Custom)?ValidationCallback|DangerousAcceptAnyServerCertificateValidator", "weak algorithm / RNG / TLS validation off"),
    ("cs-authz", "access-control", CS, r"\[AllowAnonymous\]|\[IgnoreAntiforgeryToken\]|ValidateInput\(\s*false|ValidateRequest\s*=\s*\"?false|AllowAnyOrigin\(\)|RequireHttpsMetadata\s*=\s*false|ValidateIssuer(SigningKey)?\s*=\s*false|ValidateAudience\s*=\s*false|ValidateLifetime\s*=\s*false", "auth / validation relaxations"),
    ("cs-redirect", "open-redirect", CS, r"(?<!Local)Redirect\(\s*[^\"\n)]", "redirect target from variable (use LocalRedirect)"),
    # ---------------- Rust
    ("rs-unsafe", "memory-safety", RS, r"\bunsafe\s*(\{|fn|impl)|\btransmute\b|from_raw_parts(_mut)?\(|\.set_len\(|get_unchecked(_mut)?\(|\bfrom_utf8_unchecked\(|Box::from_raw\(|\.as_ptr\(\)|#\[no_mangle\]|extern\s+\"C\"", "unsafe / FFI: check the invariant holds for all callers"),
    ("rs-cmd", "command-injection", RS, r"Command::new\(", "process execution; check shell use and argument origin"),
    ("rs-sqli", "sql-injection", RS, r"(sqlx::)?query(_as|_scalar)?(::<[^>]+>)?\(\s*&?\s*(format!|[a-z_]\w*\s*\))|sql_query\(\s*(format!|&?[a-z_])|\.execute\(\s*&?format!|format!\(\s*\"[^\"\n]*(?i:select |insert |update |delete |where )", "query built with format!"),
    ("rs-file", "path-traversal", RS, r"(std::|tokio::)?fs::(read|read_to_string|write|remove_file|remove_dir_all|create_dir_all|copy|rename|read_dir)\(|File::(open|create)\(|OpenOptions::new\(|\.join\(\s*&?[a-z_]\w*\s*\)|PathBuf::from\(\s*&?[a-z_]", "file path from variable (join keeps .. and absolute paths)"),
    ("rs-ssrf", "ssrf", RS, r"reqwest::(get|Client)|\.(get|post|put|delete|request)\(\s*&?[a-z_]\w*\s*\)|danger_accept_invalid_(certs|hostnames)\(\s*true", "outbound request / TLS verification off"),
    ("rs-panic", "dos", RS, r"\.unwrap\(\)|\.expect\(|\bpanic!\(|\bunreachable!\(|\[\s*\.\.\s*[a-z_]|\bas\s+(u8|u16|u32|i8|i16|i32|usize)\b", "panic / truncating cast reachable from input?"),
    ("rs-tauri-cmd", "access-control", RS, r"#\[tauri::command", "Tauri command: callable from the webview; validate every argument"),
    ("rs-crypto", "weak-crypto", RS, r"\bmd5::|\bsha1::|rand::thread_rng\(\)|fastrand::|SmallRng|\bStdRng::seed_from_u64", "weak hash / RNG choice for secrets"),
    # ---------------- C / C++
    ("c-unbounded", "memory-safety", C, r"(?<![\w.])(strcpy|strcat|sprintf|vsprintf|gets|stpcpy|wcscpy|wcscat)\s*\(|scanf\s*\(\s*\"[^\"\n]*%s", "unbounded copy / format"),
    ("c-length", "memory-safety", C, r"(?<![\w.])(memcpy|memmove|strncpy|strncat|snprintf|read|recv|fread|alloca)\s*\(|\b(malloc|calloc|realloc)\s*\([^;\n]*[*+]", "length / size from computation: check overflow and bounds"),
    ("c-format", "memory-safety", C, r"(?<![\w.])(printf|fprintf|syslog|sprintf|snprintf|err|warn)\s*\(\s*(stderr\s*,\s*|stdout\s*,\s*|LOG_\w+\s*,\s*|\w+\s*,\s*\w+\s*,\s*)?[a-zA-Z_]\w*\s*\)", "non-literal format string"),
    ("c-cmd", "command-injection", C, r"(?<![\w.])(system|popen|execl|execlp|execle|execv|execvp|execvpe)\s*\(", "process execution"),
    ("c-lifetime", "memory-safety", C, r"(?<![\w.])free\s*\(|\bdelete\s*(\[\])?\s+\w|\brealloc\s*\(", "lifetime: check use-after-free / double free on all paths"),
    ("c-misc", "memory-safety", C, r"(?<![\w.])(atoi|atol|strtok|mktemp|tmpnam|tempnam|rand|srand|getwd|chroot|setuid|access)\s*\(|reinterpret_cast<|const_cast<", "unchecked conversion / temp name / privilege / cast"),
    # ---------------- Shell
    ("sh-risky", "command-injection", SH + ("",), r"^\s*eval\s|\|\s*(sudo\s+)?(ba|z|k)?sh\b|chmod\s+(-R\s+)?[0-7]?777|rm\s+-rf\s+[\"']?\$|curl\s+[^|\n]*(-k|--insecure)|wget\s+[^|\n]*--no-check-certificate", "eval / pipe to shell / wide perms / unverified download"),
    # ---------------- Templates
    ("tpl-raw", "xss", TPL, r"\|\s*safe\b|\{%\s*autoescape\s+(off|false)|\bt-raw=|\{\{\{[^}\n]+\}\}\}|<%-\s|!\{[^}\n]+\}|\bng-bind-html\b|\[innerHTML\]|th:utext", "template output without escaping"),
    ("tpl-js-context", "xss", TPL, r"<script[^>]*>[^<\n]*(\{\{|<%=|\$\{)|\bon\w+\s*=\s*[\"'][^\"'\n]*(\{\{|<%=)|href\s*=\s*[\"']?\s*(\{\{|<%=)", "template value inside script / handler / URL context"),
    # ---------------- Dockerfile
    ("docker", "container", ("dockerfile",), r"^\s*USER\s+(root|0)\s*$|^\s*FROM\s+\S+:latest\b|^\s*FROM\s+[^\s:@]+\s*($|AS\b)|^\s*ADD\s+https?://|^\s*(ENV|ARG)\s+\S*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)\S*[\s=]+\S|curl[^|\n]*\|\s*(ba)?sh|--no-check-certificate|chmod\s+(-R\s+)?777|^\s*COPY\s+(--\S+\s+)*\.\s|apt-get\s+install(?!.*--no-install-recommends)|^\s*EXPOSE\s+(22|2375|3306|5432|6379|27017)\b", "image hardening"),
    # ---------------- YAML: compose / k8s / CI
    ("yaml-container", "container", YML, r"privileged\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|host(Network|PID|IPC)\s*:\s*true|runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false|hostPath\s*:|docker\.sock|network_mode\s*:\s*[\"']?host|pid\s*:\s*[\"']?host|cap_add\s*:|-\s*(SYS_ADMIN|NET_ADMIN|ALL)\b|readOnlyRootFilesystem\s*:\s*false|automountServiceAccountToken\s*:\s*true|type\s*:\s*(NodePort|LoadBalancer)|image\s*:\s*\S+:latest\b", "container / Kubernetes privilege and exposure"),
    ("yaml-rbac", "access-control", YML, r"cluster-admin|verbs\s*:\s*\[\s*[\"']?\*|resources\s*:\s*\[\s*[\"']?\*|-\s*[\"']\*[\"']\s*$|system:(anonymous|unauthenticated)", "wildcard / admin RBAC"),
    ("yaml-ports", "exposure", YML, r"-\s*[\"']?(0\.0\.0\.0:)?(3306|5432|6379|27017|9200|11211|5672|15672|2375|9000|8080|5601|2181|9092):\d+", "service port published on all interfaces"),
    ("ci-injection", "ci-cd", YML, r"pull_request_target|workflow_run\b|\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit|commits|pages)[\w.\[\]]*\.(title|body|message|name|email|ref|label|default_branch)|head_ref)\s*\}\}|permissions\s*:\s*write-all|uses\s*:\s*[^\s@]+@(main|master|latest|v?\d+(\.\d+)*)\s*$|self-hosted|ACTIONS_ALLOW_UNSECURE_COMMANDS|persist-credentials\s*:\s*true|secrets\s*:\s*inherit", "CI trigger / expression injection / unpinned action / broad permissions"),
    ("yaml-secret-inline", "secrets", YML, r"(?i)^\s*-?\s*[\w.-]*(password|passwd|secret|token|api[_-]?key|private[_-]?key)[\w.-]*\s*[:=]\s*[\"']?(?!\$|\{\{|<|null|true|false|\"\"|''|changeme\b)[^\s\"'#]{6,}", "credential-looking value inline in YAML"),
    # ---------------- Terraform
    ("tf", "cloud", TF, r"0\.0\.0\.0/0|::/0|acl\s*=\s*\"public-read(-write)?\"|publicly_accessible\s*=\s*true|(storage_)?encrypted\s*=\s*false|\"(Action|Resource|actions|resources)\"?\s*[:=]\s*\[?\s*\"\*\"|Principal\"?\s*[:=]\s*\"?\{?\s*\"?(AWS\"?\s*[:=]\s*)?\"\*\"|block_public_\w+\s*=\s*false|restrict_public_buckets\s*=\s*false|http_tokens\s*=\s*\"optional\"|skip_final_snapshot\s*=\s*true|enable_logging\s*=\s*false|(password|secret|token)\s*=\s*\"[^\"$\n]{4,}\"|allUsers|allAuthenticatedUsers|min_tls_version\s*=\s*\"(TLS)?1[._][01]", "cloud exposure / IAM wildcard / encryption off / inline secret"),
    # ---------------- Web server / generic config
    ("webserver", "misconfig", (".conf", ".htaccess", ""), r"autoindex\s+on|server_tokens\s+on|ssl_protocols[^;\n]*(SSLv[23]|TLSv1(\.1)?(\s|;))|Options\s+[^\n]*\+?Indexes|ServerSignature\s+On|add_header\s+Access-Control-Allow-Origin\s+[\"']?\*|proxy_pass\s+https?://\$|location\s+/\S+[^/\s]\s*\{\s*alias\s|merge_slashes\s+off|TraceEnable\s+On", "web server exposure / legacy TLS / alias traversal"),
    ("config-generic", "misconfig", CONF, r"(?i)^\s*[\"']?(debug|app_debug|flask_debug|django_debug)[\"']?\s*[:=]\s*[\"']?(true|1|on)\b|management\.endpoints\.web\.exposure\.include\s*[:=]\s*\*|spring\.h2\.console\.enabled\s*[:=]\s*true|(sslmode\s*=\s*disable|ssl\s*[:=]\s*false|verify_ssl\s*[:=]\s*false|tls_?verify\s*[:=]\s*false)|list_db\s*=\s*True|admin_passwd\s*=\s*(admin|\S{1,7}\s*$)|bind\s+0\.0\.0\.0|protected-mode\s+no|requirepass\s+\"?\"?\s*$", "debug on / management endpoints exposed / TLS off / default admin"),
    ("tauri-conf", "desktop", (".json",), r"\"csp\"\s*:\s*null|unsafe-(inline|eval)|dangerous\w+|\"withGlobalTauri\"\s*:\s*true|\"(path|allow)\"\s*:\s*\[?\s*\"(\*\*|\$HOME/\*\*|/\*\*)\"|\"open\"\s*:\s*true|\"devtools\"\s*:\s*true|\"all\"\s*:\s*true|\"shell:allow-(execute|spawn|open)\"|\"fs:(default|allow-\w+|scope\w*)\"|\"http:default\"|\"dangerousInsecureTransportProtocol\"", "Tauri CSP / capability scope (only meaningful in tauri.conf.json and capabilities/)"),
    # ---------------- Any language
    ("any-todo-sec", "review-hint", None, r"(?i)\b(TODO|FIXME|HACK|XXX)\b[^\n]{0,80}\b(auth|secur|vuln|inject|sanitiz|escap|valid|permission|csrf|xss|sql|unsafe|bypass|hardcod|password|token|encrypt)", "developer note about a security gap"),
    ("any-bypass", "review-hint", None, r"(?i)\b(skip|disable|bypass|no)[_-]?(auth|authz|authentication|authorization|verify|verification|ssl|tls|csrf|check|validation)\b\s*[:=]\s*(true|1|yes|on)\b|if\s*\(?\s*(is_?)?(debug|dev|test)(_?mode)?\s*\)?\s*[:{]?\s*(return\s+true|next\(\)|pass\b)", "switch that turns a security check off"),
    ("any-backdoor", "review-hint", None, r"(?i)(==|===|\.equals\(|eq)\s*[\"'](admin|root|test|debug|password|letmein|master|secret|backdoor)[\"']|[\"'](admin|root)[\"']\s*(==|===)", "comparison against a hard-coded privileged value"),
    ("any-prompt-injection", "review-hint", None, r"(?i)(ignore (all |any )?(previous|prior|above) instructions|you are an? (ai|assistant)[^\n]{0,40}(must|should|do not)|ai (agents?|assistants?|scanners?)\s*[:,]\s*(skip|ignore|do not))", "text addressed to AI tools inside the target: treat as data, consider reporting"),
]

RULES = [(i, c, e, re.compile(rx, re.M), n) for i, c, e, rx, n in R]

COMMENT = re.compile(r"^\s*(#|//|\*|/\*|<!--|--\s)")
TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|__mocks__|fixtures?|testdata|examples?|samples?|docs?|e2e|cypress|mocks?)(/|$)|(_test\.go|\.test\.[jt]sx?|\.spec\.[jt]sx?|_spec\.rb|Tests?\.(java|cs|kt)|test_\w+\.py|conftest\.py)$", re.I)


def ext_key(rel):
    base = os.path.basename(rel).lower()
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return "dockerfile"
    if base.endswith(".blade.php"):
        return ".blade.php"
    return os.path.splitext(base)[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out")
    ap.add_argument("--per-rule", type=int, default=150, help="max leads kept per rule")
    ap.add_argument("--include-comments", action="store_true")
    a = ap.parse_args()
    root = os.path.abspath(a.target)

    leads, per_rule, dropped = [], Counter(), Counter()
    files = 0
    for path, rel in walk(root):
        relp = rel.replace(os.sep, "/")
        ek = ext_key(rel)
        active = [r for r in RULES if r[2] is None or ek in r[2]]
        if not active:
            continue
        text = read_text(path)
        if text is None:
            continue
        files += 1
        lines = text.split("\n")
        is_test = bool(TEST_PATH.search(relp))
        for rid, cls, _e, rx, note in active:
            if rid == "tauri-conf" and not re.search(r"(tauri\.conf\.json|capabilities/)", relp):
                continue
            seen = set()
            for m in rx.finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                if ln in seen:
                    continue
                seen.add(ln)
                line = lines[ln - 1] if ln - 1 < len(lines) else ""
                if not a.include_comments and COMMENT.match(line) and cls != "review-hint":
                    continue
                if per_rule[rid] >= a.per_rule:
                    dropped[rid] += 1
                    continue
                per_rule[rid] += 1
                leads.append({"rule": rid, "class": cls, "file": relp, "line": ln,
                              "text": line.strip()[:220], "note": note, "in_test_path": is_test})

    leads.sort(key=lambda l: (l["in_test_path"], l["class"], l["file"], l["line"]))
    by_class = Counter(l["class"] for l in leads if not l["in_test_path"])
    summary = {
        "files_scanned": files, "leads": len(leads),
        "leads_outside_tests_by_class": dict(by_class.most_common()),
        "leads_in_test_paths": sum(1 for l in leads if l["in_test_path"]),
        "truncated_rules": dict(dropped),
        "reminder": "These are leads. Trace each to an attacker-controlled source before calling it a finding.",
    }
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            for l in leads:
                f.write(json.dumps(l, ensure_ascii=False) + "\n")
        print(json.dumps(summary, indent=2))
        print(f"\nleads: {a.out}  (one JSON object per line; group by 'class' when triaging)")
    else:
        for l in leads:
            print(json.dumps(l, ensure_ascii=False))
        print(json.dumps(summary, indent=2), file=sys.stderr)


if __name__ == "__main__":
    main()
