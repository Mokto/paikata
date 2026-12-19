# Source analysis coverage

This is the working inventory of what the `sast` scope detects in application
source code. Update it in the same change as any source policy. The measured
table at the end is generated: run `python3 tests/sast.py --matrix` and paste
the output; `tests/sast.py` fails when it is stale, and `--static` checks
only that and the annotations, as the `rust` CI job does.

Status levels:

- **Tested**: original policies with positive, safe and syntax-variant fixtures
  in [tests/sast](../tests/sast), exact rule, file, line, severity and CWE
  assertions, and `scan`, `run` and `worker` parity.
- **Partial**: tested policies for a few settings or APIs; most categories absent.
- **Parser only**: Opengrep 2.1 parses the language but Paikata has no policy for
  it. A clean result means nothing.
- **Unsupported**: no parser. Files are not analysed and not reported as unknown.

Parser availability is not language support.

## Languages

| Language | Status | Frameworks with policies | Main gaps |
| --- | --- | --- | --- |
| JavaScript, TypeScript, Node.js | Tested | Express, Koa, Fastify, hapi, NestJS, Next.js route handlers, AWS Lambda, React, Angular, Electron, jsonwebtoken, express-session, cors, helmet, Prisma, Knex, TypeORM, Sequelize, MongoDB/Mongoose, pg, mysql2 | Cross-file flow, destructured request parameters, template engines (EJS, Pug, Handlebars unescaped output), prototype pollution, Vue `v-html`, GraphQL, CSRF and authorization middleware, mass assignment |
| Python | Tested | Flask, Django, Django REST framework, FastAPI/Starlette, Pydantic, AWS Lambda, DB-API, SQLAlchemy, pandas, Jinja2, Mako, markupsafe, PyJWT, python-jose, PyYAML, pickle/dill/joblib, PyTorch, NumPy, lxml, pycryptodome, cryptography, paramiko, Requests, HTTPX, urllib3, ssl, pyOpenSSL, flask-cors, django-cors-headers | Dynamic imports and dispatch, inherited Django view methods, custom path converters, ORM query chains, Jinja2 environments that omit `autoescape`, `tarfile` extraction, `tempfile` permissions, Django `@csrf_exempt` |
| Perl | Tested (native) | CGI, Mojolicious, Dancer, Plack, DBI, LWP, IO::Socket::SSL, Mojo::UserAgent, XML::LibXML, Storable, Digest::MD5/SHA, File::Temp, CGI::Cookie | Cross-file and inter-subroutine flow, Catalyst and DBIx::Class specifics, `s///e`, string `eval` through aliases, template engines (Template Toolkit, Mason), taint mode (`-T`) awareness |
| PHP | Tested | Plain PHP superglobals, Laravel (`Request`, `DB`, query builder, `Http`, `Storage`, redirects), Symfony `Request` and responses, mysqli, PDO, pgsql, cURL, OpenSSL, libxml | Cross-file flow (included files, output assembled elsewhere), backtick operator, validation guards, WordPress `$wpdb`, Twig/Blade raw output, `preg_replace` `/e`, CSRF middleware, session fixation |
| Java | Tested | Spring MVC (`@RequestParam`, `@PathVariable`, `@RequestBody` and other binding annotations), JAX-RS parameters, Servlet API, JDBC, JdbcTemplate, JPA/Hibernate, RestTemplate, WebClient, Spring Security, auth0 java-jwt, jjwt, Jackson, SnakeYAML, XStream, JAXP parser factories, Apache HttpClient, Netty, Android WebView | Cross-file flow (helper classes returning request data), validation guards, LDAP and XPath injection, `java.util.Random` secrets, algorithms read from configuration, Thymeleaf/JSP unescaped output, Spring Boot properties files |
| Kotlin | Tested | Spring MVC and Spring Security (including the Kotlin DSL), JAX-RS and Micronaut parameters, Servlet API, Ktor server routes, Ktor client and kotlinx.html, JDBC, JdbcTemplate, JPA, Exposed `exec`, R2DBC `DatabaseClient`, RestTemplate, WebClient, OkHttp, Jackson, SnakeYAML, XStream, JAXP, Android WebView | Cross-file flow, validation guards, property-style Spring CORS configuration, Ktor CORS and sessions, `kotlin.random.Random` secrets, Android intents and content providers, files using syntax the Kotlin parser rejects (such as `AbstractHttpConfigurer<*, *>::disable`) |
| Go | Tested | net/http (including `PathValue`), gorilla/mux, chi, httprouter, Gin, Echo, Fiber, database/sql, sqlx, GORM, pgx, os/exec, html/template and text/template, archive/zip and archive/tar, crypto/md5, sha1, des and rc4, math/rand, golang-jwt, rs/cors, gorilla/sessions, crypto/tls | Cross-file and global-variable flow, calls in `defer` statements, field-sensitive flow through struct constructors, validation guards other than archive prefix checks, log injection, SSH host key callbacks, TLS cipher suites, decompression bombs, integer conversion overflow, gRPC handlers |
| Ruby | Tested | Rails (controller `params`, cookies and request headers, ActiveRecord including legacy `find(:all, :conditions => ...)` options, `render`, `redirect_to`, `send_file`, strong parameters, `protect_from_forgery`, environment and session store configuration), Sinatra, Rack, Open3, Kernel, IO, File and Pathname, ERB, Haml, Slim, Tilt, Psych/YAML, Marshal, Oj, CSV, Nokogiri, LibXML, OpenSSL, Digest, ruby-jwt, rack-cors, Net::HTTP, open-uri, Faraday, HTTParty, RestClient, Excon, Typhoeus, pg, mysql2, sqlite3, Sequel | Cross-file and inter-method flow (instance variables set in `before_action`, helpers returning `params`), model attributes as sources, view templates (ERB, Haml), validation guards other than `include?` allowlists, `link_to` href XSS, symbol creation, unscoped finds, Rails version advisories |
| C#, .NET | Tested | ASP.NET Core MVC, Web API and Razor Pages (action parameters, `[From*]` binding, minimal API handlers, `HttpRequest`), classic ASP.NET (`Request.QueryString`, `Params`, `Form`, `Response.Write`, `IHttpHandler`), SignalR hubs, ADO.NET (SqlClient, Npgsql, MySql, SQLite, Oracle, OleDb, Odbc), Entity Framework and EF Core raw SQL, Dapper, NHibernate, `Process`, `System.IO`, `HttpClient`, `WebClient`, `WebRequest`, RestSharp, DirectoryServices, XPath, `Regex`, Roslyn scripting, CodeDom, RazorEngine, RazorLight, MongoDB driver, BinaryFormatter and other formatters, Json.NET, `XmlReaderSettings`, `XmlDocument`, XSLT, `System.Security.Cryptography`, Microsoft.IdentityModel tokens, cookies, CORS, antiforgery, developer exception page | Cross-file flow, fields, services and expression-bodied helper methods, Razor views (`.cshtml`), WebForms controls (`Label.Text`), validation by `int.TryParse` or similar before using the original string, cookies created without `Secure` (only an explicit `false` is reported), version-dependent XML parser defaults |
| Rust | Tested (native pairs) | Axum, Actix Web, Rocket, Hyper requests, one same-file helper call, Tokio, Reqwest, SQLx, Diesel, Postgres, rkyv, OpenSSL, cURL, jsonwebtoken, ZIP, tar, selected unsafe APIs | Cross-file flow, macro expansion, custom guards, trait resolution, authorization logic, general unsafe-code soundness |
| C, C++ | Tested | libc and POSIX (`system`, `popen`, `exec*` with `sh -c`, the printf family, `syslog`, `err`/`warn`, string copies, `scanf`, temporary names, `access`, `chmod`, `umask`, `rand`), C++ `std::` equivalents and `std::cin`, OpenSSL, libcurl, mbed TLS, Windows CryptoAPI and CNG, CommonCrypto | No taint tracking (all policies are structural), calls hidden behind macros (`#define SYSTEM system`), `v*printf` wrappers, buffer sizes and integer overflow, memory lifetime (use after free, double free), parse errors on macro-heavy code (see below) |
| Shell | Tested | Bash and POSIX `sh` scripts (`.sh`, `.bash`, and extensionless executables with a shell shebang): curl, wget, git, npm, yarn, ssh, scp, rsync, `eval`, `chmod`, `mktemp` | Values from arguments or the environment are not tracked, `eval` of strings built in the same command, zsh/fish, shell in Dockerfile `RUN` and CI `run:` steps (GitHub Actions interpolation is covered separately), parse errors (see below) |
| Scala, Swift, Dart, Elixir, Lua, Solidity, Apex, Julia, OCaml, Clojure | Parser only | — | No policies |

## Security categories

Rows follow OWASP Top 10 (2021) and common CWE classes. "—" means no policy.

| Category | CWE | JS/TS | Python | PHP | Java, Kotlin | Go | Ruby | C# | Rust | Perl | C, C++ | Shell |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OS command injection | 78 | Taint | Taint | Taint | Taint | Taint, shell with built command | Taint | Taint | Request-supplied executable or shell command | Taint | Shell with a command built at run time | — |
| Code injection | 94, 95 | Taint, `new Function` | Taint | Taint, file inclusion | — | — | Taint, `load`/`require`, unsafe reflection | Taint (Roslyn, CodeDom), unsafe reflection, XSLT scripts | — | Taint | — | `eval` of a variable |
| SQL injection | 89 | Taint | Taint, formatted SQL | Taint | Taint, concatenated SQL, Kotlin string templates | Taint, formatted or concatenated SQL (database/sql, sqlx, GORM, pgx) | Taint, interpolated or concatenated SQL (ActiveRecord, pg, mysql2, sqlite3, Sequel) | Taint, interpolated or concatenated SQL (ADO.NET, EF, Dapper) | SQLx, Diesel, Postgres | Interpolated or concatenated DBI SQL | — | — |
| NoSQL injection | 943 | Taint | — | — | — | — | — | MongoDB | — | — | — | — |
| Path traversal | 22 | Taint | Taint | Taint | Taint | Taint, archive entries (zip slip) | Taint | Taint | Request paths, ZIP and tar entries | Taint | — | — |
| SSRF | 918 | Taint | Taint | Taint | Taint | Taint | Taint | Taint | Reqwest | — | — | — |
| Open redirect | 601 | Taint | Taint | Taint | Taint | Taint | Taint | Taint | Axum, Rocket | Taint | — | — |
| Reflected and DOM XSS | 79 | Taint, React, Angular | Taint, `mark_safe`/`Markup`, Jinja2 autoescape | Taint | Servlet writers, Ktor HTML responses, kotlinx.html `unsafe` | Taint (ResponseWriter, Gin, Echo, `template.HTML`), text/template pages | Taint, `html_safe`/`raw` on interpolated strings | Taint | Reflected HTML | Taint | — | — |
| ReDoS from input | 1333 | Taint | — | — | — | — | Taint | Taint | — | — | — | — |
| Unsafe deserialization | 502 | node-serialize | pickle family, PyYAML, PyTorch, NumPy | `unserialize` | Java serialization, XMLDecoder, Jackson default typing, SnakeYAML, XStream | — | YAML, Marshal, Oj, CSV | BinaryFormatter family, Json.NET `TypeNameHandling` | Unchecked rkyv | Storable | — | — |
| XXE | 611 | libxmljs | lxml, SAX | libxml flags | JAXP factories | — | Nokogiri, LibXML | `DtdProcessing.Parse`, resolvers | — | XML::LibXML | — | — |
| TLS verification | 295, 297 | Yes | Yes | cURL, streams, Laravel HTTP | Trust-all managers and verifiers | Yes | Yes | Callbacks | Yes | Yes | OpenSSL, libcurl, mbed TLS | curl, wget, git, npm, yarn, environment switches |
| Legacy TLS versions | 327 | Yes | Yes | — | — | Yes | — | Yes | — | — | OpenSSL, libcurl | — |
| Weak hash, cipher, password hashing | 327, 328, 916 | Yes | Yes | Yes | Hashes, ciphers | Hashes, ciphers | Hashes, ciphers | Hashes, ciphers, RSA keys, PBKDF2 | Hashes, ciphers, ECB | Hashes | Hashes, ciphers, ECB | — |
| Insecure randomness | 338 | Yes | Yes | Yes | — | math/rand in secret contexts | Yes | Yes | Selected credential contexts | Yes | `rand` in secret contexts | — |
| JWT verification | 347, 613 | Yes | Yes | — | `none` | `none` | Yes | Yes | Signature, expiry | — | — | — |
| Hard-coded signing secrets | 798 | JWT, sessions | JWT, Flask, Django | — | JWT | JWT | JWT, Rails secrets | JWT, keys, connection strings | JWT and cookies (321) | Mojolicious | — | — |
| Cookie flags | 614, 1004 | Yes | Django, Flask | Yes | Yes | Yes | Yes | Yes | Actix sessions | Yes | — | — |
| CORS, CSP, framing, postMessage | 942, 693, 345 | Yes | CORS, HSTS | — | Spring CORS (Java call syntax), WebView mixed content | CORS | CORS | CORS | — | — | — | — |
| Debug or development mode | 489 | Electron | Django, Flask | `display_errors` | WebView | Gin | Rails, Sinatra | ASP.NET Core | — | — | — | — |
| HTTPS enforcement | 319 | — | Django | — | — | — | Rails | JWT metadata | — | — | — | — |
| Mass assignment of variables | 621 | — | — | `extract`, `parse_str` | — | — | Rails `permit!` (915) | `TryUpdateModel` (915) | — | — | — | — |
| CSRF protection disabled | 352 | — | — | — | Spring Security, Kotlin DSL | — | Rails | ASP.NET Core | — | — | — | — |
| Secrets in logs or client bundles | 532, 200 | Yes | Logs | — | — | — | — | — | Logs | — | — | — |
| Missing timeouts | 400 | — | Requests, HTTPX | — | — | HTTP server read timeouts | — | — | — | — | — | — |
| Server-side template injection | 1336 | — | Taint | — | — | Taint | Taint | Razor | — | Mojolicious `inline` | — | — |
| SSH host key verification | 295 | — | paramiko | — | — | — | — | — | — | — | — | ssh, scp, rsync, `GIT_SSH_COMMAND` |
| Insecure temporary files | 377 | — | `mktemp` | — | — | — | — | — | Predictable creation | `mktemp`, `tmpnam` | `tmpnam`, `tempnam`, `mktemp` | `mktemp -u` |
| World-writable file permissions | 732 | — | — | — | — | `os.Chmod` | — | — | — | — | `chmod`, `umask(0)` | `chmod` |
| Format string | 134 | — | — | — | — | — | — | — | — | — | `printf` family with a non-literal format | — |
| Unbounded copy or read | 120, 242 | — | — | — | — | — | — | — | — | — | `gets`, `strcpy`/`strcat`, `sprintf %s`, `scanf %s`, `cin >>` into arrays | — |
| Check-then-use race | 367 | — | — | — | — | — | — | — | — | — | `access` then open | — |
| Download without integrity check | 494 | — | — | — | — | — | — | — | — | — | — | `curl`/`wget` piped or substituted into a shell |

Hard-coded credentials in general are a `secrets` scope concern (Gitleaks),
not `sast`.

## Engine assessment

Opengrep provides syntax-aware matching with import and alias resolution,
constant propagation and taint tracking. Paikata uses it as follows:

- **Syntax-aware patterns** for explicit settings (TLS flags, cookie options,
  Electron preferences). Regex-only matching would confuse strings, comments
  and unrelated objects; the fixtures include such controls.
- **Symbol resolution** through module import idioms. Opengrep does not resolve
  the `node:` prefix or `fs/promises`, so policies match `require` and `import`
  forms of the module explicitly, including destructuring and aliases.
- **Bounded data flow**: injection policies use taint mode with
  `taint_intrafile`, which follows values through local variables, string
  building and calls to functions in the same file. Request objects are
  recognised by conventional names, NestJS parameter decorators and
  FastAPI route parameters; parameters annotated as `int`, `float`, `bool`,
  `UUID` or dates are treated as validated. Python SQL policies also treat
  string formatting (`%`, `.format`, f-strings, `+`) as a source, so a query
  built in one function and executed in another is still reported. The
  [Python project pass](#python-project-flows) can clear a formatted query
  when every substitution is fixed or validated. A type hint on a plain
  function is not runtime validation.
  Go SQL policies do the same for `fmt.Sprintf`, concatenation and `+=`
  onto a query, but not when every interpolated value is a constant, a
  `strconv` number, a `pq` quoted identifier or an integer-only `Sprintf`.
  A Go shell (`sh -c`, `cmd /C`) running a command string built the same
  way is reported without request data.
  Go response writes are XSS sinks when the handler sets an HTML
  Content-Type, or sets none and the output can start with `<`: Go sniffs
  the type from the first bytes, so output after a literal prefix such as
  `"Hello "` is served as text. This was refined after a noise check on
  go-chi/chi, gin-gonic/examples and golang-gin-realworld-example-app (169
  files), which now give 3 open-redirect findings (two redirects built from
  `RequestURI`, which can start with `//`, and one sanitized path with the
  query appended), 10 server-timeout findings and one each for an insecure
  Gin cookie, a literal JWT key and text/template rendering the Host header.
  Java and Kotlin SQL policies do the same for concatenation with SQL text and
  `String.format`; Kotlin also treats string templates (including raw
  strings) that interpolate into SQL text as a source, so a numeric value in
  such a template is a known false positive.
- **Validation guards**: outside JavaScript and TypeScript, whose taint
  policies run in a native engine that does not evaluate guards yet, an
  allowlist check clears the checked value in the
  branch it guards, and after a negated check whose body ends by returning,
  raising, leaving a loop or reassigning the value. Membership tests count
  (`in` in Python and Kotlin, `contains` and `containsKey` in Java and Kotlin, `slices.Contains` and map
  lookups in Go, `in_array`, `array_key_exists` and `isset` in PHP,
  `Contains` in C#, `include?` in Ruby) when the collection is not a string
  literal, alone or joined to other conditions by `and` (guarded branch) or
  `or` (before an exit). Path traversal policies also accept a prefix check
  (`startswith`, `is_relative_to`, `commonpath`, `startsWith`,
  `strings.HasPrefix`, `str_starts_with`, `strpos(...) === 0`) on a path
  normalized earlier (`realpath`, `abspath`, `normpath`, `Path.resolve`,
  Go's `filepath.Join`,
  `Clean` and `Abs`, `normalize()`, `toRealPath`, `getCanonicalPath`), and
  Go's `filepath.IsLocal`; a Java or Kotlin path constructed into a variable
  that such a check covers is not reported. Python redirects accept Django's
  `url_has_allowed_host_and_scheme` and `is_safe_url`. Built SQL and shell
  strings interpolating a guarded value are not reported. A prefix check on
  an unnormalized path, a negated check whose body only logs, and the else
  branch of a positive check clear nothing. Opengrep matches statements
  inside nested blocks, so an exit nested in another condition or a callback
  at the end of the guard body still counts (a `todoruleid` fixture); PHP's
  guarded branch is not cleared when the `if` also has an `else`; and checks
  wrapped in a helper function are not recognised. A noise check on
  NetBox, Wagtail, phpMyAdmin, koel, WordPress, spring-petclinic, mall, Halo, chi,
  gin-gonic/examples, golang-gin-realworld-example-app, ktor-samples and
  spring-petclinic-kotlin removed five findings and added none, all false
  positives: two Wagtail redirects validated with
  `url_has_allowed_host_and_scheme`, and three WordPress values read from
  registered tables after an `isset` check. No held-out score changed.
- **Ruby**: taint rules run without `taint_intrafile`, which timed out on
  ordinary Rails files, so values are followed within a method but not
  through helper methods or instance variables set in filters. ActiveRecord
  string arguments, legacy finder options and connection queries that
  interpolate or concatenate a non-constant value into SQL text are built
  SQL; IDs, counts, numeric conversions, table names and `sanitize`/`quote`
  results are not. A shell running a command string built the same way is
  reported without request data. A noise check on lobsters, rubygems.org,
  mastodon, danbooru and discourse (12,780 Ruby files outside `spec/` and
  `test/`) gave 13, 21, 17, 60 and 402 findings. Most of Discourse's are
  built SQL (231, for example `where("#{fk} in (?)", ...)` with a column
  name from code) and SHA-1 cache keys (82, `INFO`); 14 are shell commands
  built in scripts and boot code. Discourse also had 13 rule timeouts on
  large RSpec files (see below).
- **C#**: taint rules use `taint_intrafile`, so request data is followed
  through private helpers and other methods of the same file. Opengrep does
  not summarise expression-bodied members (`string Path(string id) => ...`),
  so flows through them are missed. Enabling it cost up to 19% more time
  in the noise check below and changed only jellyfin's findings: an image
  path reached through an enum route parameter and table names from the
  database model in a `DELETE` were added, and a subtitle path read from the
  library database was no longer reported. Request sources are public
  action parameters in classes deriving
  from a `Controller`, `ControllerBase`, `PageModel` or `Hub` type or marked
  `[ApiController]` (except numeric, `Guid`, date and `[FromServices]`
  parameters), string and `[From*]` parameters of minimal API handlers, and
  `Request`/`HttpRequest` collections. Interpolated, concatenated and
  `string.Format` SQL text with a non-constant value is built SQL; constants,
  numeric-typed values and identifiers quoted with `QuoteForTableName` and
  similar dialect helpers are not. EF Core `FromSql` and `SqlQuery` with an
  interpolated string argument are parameterized and not reported; Entity
  Framework 6 has no such overload, so an interpolated string passed
  directly to its `SqlQuery` is missed. A shell
  (`cmd.exe /c`, `sh -c`, PowerShell) running a built command string is
  reported without request data. `StringBuilder.Append`, `AppendLine`,
  `AppendFormat` and `Insert` carry taint into the builder. A noise check on
  dotnet/eShop, jellyfin, nopCommerce, bitwarden/server and OrchardCore
  (16,983 C# files outside test directories) gave 3, 14, 24, 2 and 56
  findings; 54 of them are explicit antiforgery opt-outs, mostly OrchardCore
  API endpoints, and most SQL findings interpolate table or sequence names
  read from configuration or code.
- **C and C++**: the policies are structural. A shell call (`system`,
  `popen`, `execl` of `sh -c`) whose command is not a string literal, a
  constant pointer to one or an all-caps macro is reported as a command
  built at run time, whatever its source; a `printf`-family call whose only
  argument after the stream or buffer is a non-literal format is a format
  string finding. `v*printf` calls are not reported, because variadic
  logging wrappers pass their own format parameter. Opengrep does not
  expand macros, so `#define SYSTEM system` hides the call. A noise check on
  curl, redis, nginx, git and aria2 (3,638 C and C++ files) gave 22, 13, 8,
  23 and 7 findings, mostly OpenSSL SHA-1 use (`INFO`), libcurl examples
  that turn off verification, and `strcpy` between buffers of known size.
- **Shell**: `eval` is reported when its first argument is a single
  variable (`eval "$cmd"`), which runs a stored command; indirect
  assignments such as `eval "$name=\$value"` are not. A noise check on
  acme.sh, nvm, docker-install, dokku, kubernetes, git, curl and redis
  (1,917 shell scripts) gave 20 findings in acme.sh (reload hooks run with
  `eval`), 37 in git (mostly test helpers), 15 in kubernetes (`curl -k`
  against local test clusters and `StrictHostKeyChecking=no` in log
  collection), 2 in dokku, 1 in redis and none in the others.
- **Multi-language rules**: patterns that parse as both Java and Kotlin use
  the `java, kotlin` language group, so `.kt` and `.kts` files select them.
  Kotlin syntax (constructors without `new`, property access, trailing
  lambdas, templates, Ktor's `call`, Spring parameter annotations) lives in
  `kotlin` rules. Kotlin parameters typed `Int`, `Long`, `Boolean`, `UUID` and
  similar, and `toInt()`/`toLongOrNull()` conversions, are sanitizers. Numeric
  conversion and context-specific encoders are sanitizers. A `typeof` check
  clears a local variable, but not a request field path such as
  `req.body.id`.
- **Not used**: Opengrep 2.1's cross-file taint (`--enable-interfile`).
  The [Python project pass](#python-project-flows) runs in Rust and
  does not enable this mode.
  It was measured on 20 projects (Ghost, WordPress, outline, koel,
  phpMyAdmin, NetBox, Wagtail, spring-petclinic, mall, Halo, chi,
  gin-gonic/examples, golang-gin-realworld-example-app, ktor-samples,
  spring-petclinic-kotlin, eShop, nopCommerce, jellyfin, lobsters and
  mastodon) with every taint rule set to `taint_interfile`. The cost was
  unbounded: outline used 41 GB of resident memory (162 GB peak footprint)
  and was killed after 15 minutes, WordPress did not finish in 30 minutes
  (40 s without it), ktor-samples took 937 s instead of 10 s and jellyfin
  used 18 GB. A rule that runs out of time in this mode loses all its
  findings rather than falling back to single-file analysis. Two jellyfin
  runs gave different findings. The 127 added findings were mostly false
  positives, chiefly redirects validated by a guard in another file
  (`safe_for_redirect`, `get_valid_next_url_from_request`), GORM struct
  conditions passed through an `interface{}` parameter, and URLs built from
  configuration. Revisit when a newer Opengrep bounds the analysis.

The JavaScript and TypeScript taint policies are evaluated by
[engine/src/scanners/opengrep/javascript/taint.rs](../engine/src/scanners/opengrep/javascript/taint.rs), which
mirrors their rules.yaml definitions and Opengrep's taint semantics for them;
rules.yaml stays the reference, and Opengrep applies them to files the native
pass can't parse. See [the comparison](../tests/small-jobs.md#native-javascript-taint-policies).

The [PHP provider](../engine/src/scanners/opengrep/php.rs) evaluates all 20
PHP policies against the original source. It tracks local request flows and
keeps sanitizers specific to each sink. When local analysis cannot decide
a flow, the [second pass](../engine/src/scanners/opengrep/php/flow.rs) tracks
which positional arguments and returns can carry request data. It can
resolve independent methods and report SQL injection and open redirects
through supported method calls. Other possible sink paths, ambiguous
dispatch, unsupported guards and non-converging flows defer the whole
file to Opengrep. This pass shares the parsed tree and the file deadline
and stops after ten traversals or 300,000 node visits.
The [range test](../engine/tests/php.rs) checks native matches independently
of fallback; the annotated matrix covers the combined scanner.

The [Go provider](../engine/src/scanners/opengrep/go.rs) checks local
bindings, typed HTTP parameters, selected decoding and builder calls,
and simple allowlist and path guards. It follows up to five nested calls
to unambiguous same-file functions with named parameters, local declarations,
conditionals and a final return or sink. It passes flow through parameters,
not the caller's local scope. A variadic parameter can carry a single flow
when all its arguments agree. The provider also follows simple methods
without return values when the receiver type is known and the method is
unambiguous. It can fold short concatenations of unescaped string literals
and known literal bindings in prefixes and format strings.

The provider merges assignments to outer variables after `if`/`else` and
simple expression switches, keeping early returns separate. It also
recognises a forward jump that skips a single alternative assignment.
It can track one tainted field or decimal index per local value, including
a value passed to or returned by a helper. A setter can write one field
through its first pointer parameter. Overwriting a member replaces its
flow; writing a clean value to another member does not. Multiple tainted
members, more complex indirect writes and switch fallthrough can require
Opengrep.

Like Opengrep, the provider follows writes to package variables within
a function, not from package initializers or across functions. A direct
`defer` call is not a taint sink. These limits can miss SQL injection.
A local string method can match a SQL conversion exclusion by its
written qualifier. The provider checks the receiver and method body
and defers uncertain return flows.

The timeout rule excludes an entire server declaration when a matching
field receives a read timeout later. This can hide a sibling server
without a timeout. An explicit zero header timeout is a separate check.
See [Go compatibility limits](../tests/small-jobs.md#go-without-fallback-on-the-pinned-gosec-samples).

For counted and range loops, the provider joins the initial value with
updates to a single string accumulator. Branches can use different
concatenations. A call that reads the accumulator before a later write
requires fallback. For archive extraction it also tracks names collected
by a final append in a range loop when nothing else in the loop reads the
collection.

The provider resolves explicit package aliases from plain import paths,
including numeric major-version suffixes, without rewriting the source.
For grouped arguments it reports the reference expression's token range.
It recognises simple HTTP request forwarding to a member but does not
resolve arbitrary method dispatch. Dot imports other than `strconv`,
shadowed or conflicting aliases, deeper server nesting and uncertain
match ranges can require Opengrep for the file. This changes execution, not
the policy inventory or default `*_test.go` exclusion.

The [Ruby provider](../engine/src/scanners/opengrep/ruby.rs) checks 15
structural and 11 taint policies. It tracks request data separately for each
sink, so escaping a shell argument does not make it safe to evaluate as Ruby.
Like the reference rules, it does not follow calls across method definitions.
Prism reports a heredoc at its opening token; findings that include the
heredoc extend through its terminator. Ambiguous flows, including potential
allowlist guards, can defer the whole file to Opengrep. A failed fallback
leaves SAST incomplete without discarding results from other files.
The [range tests](../engine/tests/ruby.rs) check both sides of each policy
without fallback. See [repository comparisons](../tests/small-jobs.md#native-ruby-policies).

The [C# provider](../engine/src/scanners/opengrep/csharp.rs) checks 20
structural and 13 taint policies with Opengrep's semantics, including its
gaps. It resolves calls to the file's own methods by name, as Opengrep does:
in the caller's type for unqualified, `this` and `base` calls, and in the only
type declaring that name for any other receiver. A resolved call ignores the
receiver's taint, and an expression-bodied method returns clean data. Calls to
`Add`, `TryAdd`, `Push` and `Enqueue` taint the receiver but return nothing.
A string variable holding one of several literals still matches `"..."`.
Opengrep's parser loses an expression such as `M<(string A, int B)>(x)` outside
the head of a statement, so the provider ignores the same span. Captured
variables in local functions, unresolved constants and other ambiguous flows
can leave a file unanalysed. C# has no external fallback. These files and
unsupported handlers leave SAST incomplete, even if other files succeeded.
The [range test](../engine/tests/csharp.rs) checks all 85 fixture matches.
The [routing tests](../tests/native.rs) check for missing coverage without
dispatching C# files or policies to Opengrep. See
[repository comparisons](../tests/small-jobs.md#native-c-policies).

The [Rust provider](../engine/src/scanners/opengrep/rust.rs) retains two
Opengrep TLS policies in the annotated matrix below. Another 33 native policies
use [paired cases](../tests/coverage.py) through scan, run and worker, not
that matrix. They include credentials derived from process IDs, null slice
pointers, unchecked raw-slice lengths in safe wrappers, uninitialized values,
invalid zeroed references and temporary CString lifetimes. Neither an unsafe
block nor a possible panic from ordinary slice indexing is enough to report
a memory violation. See [measurements and remaining gaps](../tests/rust-analysis.md),
including eleven synthetic panels and seven historical RustSec fix pairs.
The scanner inspects selected helper calls in formatting arguments and
direct uninitialized-value calls in invoked declarative macro templates.
It does not expand macros.

Perl has no Opengrep parser, so [engine/src/scanners/perl.rs](../engine/src/scanners/perl.rs) parses
it with tree-sitter-perl in Rust. Policies are in
[engine/src/scanners/perl.json](../engine/src/scanners/perl.json), which `tests/sast.py` also
reads; findings use `tool: paikata`. It scans `.pl`, `.pm`, `.cgi`, `.psgi`
and `.fcgi` files and extensionless executables with a Perl shebang, skips
links and the directories in Opengrep's built-in ignore list plus `t/`,
`xt/`, `blib/` and `local/`, and reads at most 1,000,000 bytes per file. Request data (CGI
`param`, Mojolicious and Dancer parameters, Plack request bodies, request
`%ENV` keys) is followed through assignments, `foreach`, interpolation,
heredocs and expressions within a file and within each subroutine plus the
file scope. Regex matches untaint (Perl's capture idiom), as do `int`,
`quotemeta`, `basename`, `encode_entities`, `escapeHTML`, `uri_escape` and
DBI `quote`. DBI SQL built by interpolation or concatenation is reported
even without request data. A parse error, an oversized file or a walk over
500,000 entries or 10,000 Perl files marks `sast` incomplete; matches in a
partly parsed file are kept. Native analysis could later add guard-aware
validation or framework route discovery for other languages.

## Input handling and completeness

- A parse error in a file that could match a selected rule marks `sast`
  incomplete; valid findings elsewhere are kept. When every such file is
  named and another file parsed, `sast` is listed in `skipped_scopes`.
  Parse errors under test data directories and scaffolding templates (see
  the README) don't mark `sast` incomplete. Fixtures under
  `tests/sast/malformed` check JavaScript, TypeScript, Python, Kotlin, Go, Ruby, C#, C, shell and Perl.
- Opengrep skips files that contain none of a rule's required literals before
  parsing. Such files cannot match, so their parse errors are not reported.
- Source files over 1,000,000 bytes are skipped and named in
  `configuration_issues` (`source_analysis_limit_reached`); `sast` is then
  incomplete. In the noise-check repositories they are bundled JavaScript
  (OrchardCore's Monaco and Font Awesome, a Graphviz build in Discourse) and
  generated Go and OpenAPI files in kubernetes. Paikata reads the list from
  Opengrep's `--verbose` output, so it matches what Opengrep did; a file it
  could not read is named with `unparsed_source_file`. JSON and YAML files
  that a rule reads are rescanned up to 8,000,000 bytes (a 4.5 MB
  `package-lock.json` took 1.6 s and 490 MB). Built-in path exclusions
  (`tests/`, `vendor/`, `build/`, `*.min.js` and others, listed in the
  README) and Yarn's `.pnp.cjs` loader are scope, not gaps, and are not
  named.
- Opengrep's Python parser silently recovers from some syntax errors (for
  example an unclosed parameter list in `def f(:`). Those files can still
  produce findings and are not reported as incomplete.
- Opengrep's YAML parser rejects some valid YAML, such as double-quoted
  strings mixing markup and Cyrillic in Rails locale files (188 Mastodon
  locale files). Outside GitHub workflow and action files only the Kubernetes
  rules read YAML, and each needs a `kind` key, so a rejected file without
  one doesn't mark `sast` incomplete. A rejected file with a `kind` key still
  does. A guard test fails if a YAML rule stops needing `kind`.
- Opengrep's and tree-sitter's TypeScript parsers can miss the automatic
  semicolon between generic call signatures in an interface, including ones
  separated by doc comments (Vite's `importGlob.d.ts`). Paikata rescans a
  temporary copy with one indentation character before each such signature
  replaced by `;`, keeping every line and offset, and accepts it only if the
  copy parses with each inserted `;` between call signatures.
- Opengrep's Dockerfile parser rejects `ARG NAME=` with an empty default and
  skips the following instructions, including a later `FROM`. Paikata
  rescans a temporary copy with that `=` replaced by a space, which keeps
  every line and offset, and merges the new matches. Other Dockerfile parse
  errors, such as `LABEL key=`, still mark `sast` incomplete.
- Opengrep can't parse Helm templates as YAML. A YAML file with `{{` under a
  `templates/` directory next to a `Chart.yaml` doesn't mark `sast`
  incomplete: the `iac` scope renders and checks the chart. The same file
  outside a chart still does.
- Opengrep's TypeScript parser skips the rest of a type argument list that
  starts with an import type, such as Drizzle's `$type<import("./m").T>()`.
  Paikata rescans a temporary copy with each `import("m")` replaced by an
  identifier of the same length and merges the new matches.
- Opengrep's Bash parser rejects `for name do`, the POSIX loop over the
  positional parameters, and skips the loop. Paikata rescans a temporary copy
  with `for name;do`, which keeps every line and offset.
- Opengrep's Bash parser also rejects `<`, `>`, `;`, `(`, `)`, `|` and `&`
  in the word of a parameter expansion (`${v:-<unset>}`, `${v%;}`) and a
  line starting with a nested brace expansion (`{{,us-}ascii,arabic}`).
  Paikata rescans a copy with each such character, or the first brace,
  replaced by `_`. Extensionless scripts with a `sh`, `bash`, `dash` or `ksh`
  shebang get the same repairs. An operand with a command substitution or a
  line break is not repaired.
- Opengrep's Ruby parser rejects Ruby 3.1's anonymous block argument `&`
  when a line break follows it in an argument list. Paikata rescans a copy
  with `_` in its place.
- Opengrep's C and C++ parser doesn't expand Windows SAL annotations
  (`_In_`, `_Out_opt_` and similar ones without arguments), the calling
  conventions `WINAPI`, `APIENTRY`, `CALLBACK`, `__stdcall`, `__cdecl`,
  `__fastcall` and `__vectorcall`, or GLib's `g_autoptr(T)`. Paikata rescans
  a copy with the annotations and conventions blanked and `g_autoptr(T)`
  written as `T *` in the same span, outside comments, strings and
  preprocessor lines.
- Every repair keeps each line and offset and leaves the original file
  unchanged. Paikata repairs at most 8 files per scan, and accepts a
  repaired copy only if it parses without errors, so any other parse error
  in that file still marks `sast` incomplete.
- Opengrep ignores files over 1,000,000 bytes and its built-in paths (`tests/`,
  `vendor/`, `node_modules/`, minified bundles) without reporting them.
- Opengrep's Kotlin parser rejects some valid Kotlin: star-projected callable
  references (`AbstractHttpConfigurer<*, *>::disable`), the `..<` range
  operator, function types with a receiver (`Config.() -> Unit`) and calls
  named like soft keywords (`annotation(...)` in Gradle scripts). Such files
  mark `sast` incomplete rather than clean; matches elsewhere in them are
  kept. In spring-petclinic-kotlin and ktor-samples this affected 5 of 247
  Kotlin files, both before and after the Kotlin policies were added.
- Opengrep's Go taint analysis does not follow calls in `defer` statements
  or values stored in package-level variables, so `defer db.Exec(query)` is
  missed.
- Opengrep stops a rule on a file after 5 seconds. Ruby taint rules can
  exceed that on very large RSpec files (8,000 to 12,000 lines of nested
  blocks in Discourse); the timeout marks `sast` incomplete and matches from
  other rules and files are kept.
- Opengrep can report one taint match once per identical trace; Paikata keeps
  one finding per rule and location.
- Opengrep's C and C++ parser does not expand macros and gives a partial
  parse for many valid files: in the noise check above, 693 of 3,638 C and
  C++ files (19%), for example `"%" FMT_OFF_T` string pasting and
  attribute macros such as `CURL_DEPRECATED(...)`. Its Bash parser rejects
  some valid scripts (127 of 1,917, 7%), such as a line starting with `&&`
  or a one-line `case` arm. A partial parse marks `sast` incomplete, so most
  C and C++ repositories, and many repositories with shell scripts, report
  `sast` as incomplete; findings elsewhere in those files are kept, and each
  affected file is named in `configuration_issues` (`unparsed_source_file`,
  with the first skipped line). The parser also accepts some invalid scripts
  silently (a stray `fi`).
  Treating a partial parse as complete when the skipped tokens hold no
  policy identifier was measured and rejected. Skipped spans are short (8,418
  of 8,849 cover one line), but even counting only sink names every C
  repository above kept 3 to 43 files with a sink on a skipped line, so no
  repository would become complete. The project macros behind those spans
  (`CURLOPT(...)`, `OSSL_PACKAGE` string pasting, `CXX11_OVERRIDE`) differ
  from project to project, so no general repair was found. Only the Windows
  and GLib platform macros listed above are repaired.
- Perl `.semgrepignore` and `.opengrepignore` entries are not applied to the native Perl analysis.

## Held-out evaluation

[tests/sast_heldout.py](../tests/sast_heldout.py) scores external corpora.
It reports numbers and never fails on them; compare a run against the tables
below before and after changing a policy.

### JavaScript: OWASP Juice Shop

The scorecard scans OWASP Juice Shop
v20.5.0 (MIT) and scores labelled challenge lines. Each `<challenge>_<n>.ts`
code-fix alternative that keeps the flaw is a positive, each `_correct` fix a
negative. The JavaScript policies were written without this corpus.

First run, before any change informed by it:

| Family | App lines found | Wrong fixes flagged | Correct fixes flagged | Fixes that don't parse |
| --- | --- | --- | --- | --- |
| SQL injection | 5/5 | 4/4 | 0/2 | 12 |
| NoSQL injection | 0/1 | 0/2 | 0/1 | 0 |
| XSS | 3/3 | 4/6 | 0/3 | 3 |
| Open redirect | 0/2 | 0/6 | 0/2 | 0 |

The run also showed `node-nosql-injection` firing on Sequelize
`findOne({where: ...})` calls throughout the application. Three general
corrections followed and the scores after them are no longer independent for
this rule:

- ORM filters with a `where` key (Sequelize, TypeORM, Prisma) are excluded.
- MongoDB's legacy `update` and `remove` methods are sinks.
- A `typeof` check on a local variable sanitizes it.

| Family | App lines found | Wrong fixes flagged | Correct fixes flagged |
| --- | --- | --- | --- |
| NoSQL injection | 1/1 | 2/2 | 1/1 |

The correct NoSQL fix checks `typeof req.body.id` and returns early; taint
does not see that guard on a field path (also a `todook` fixture). The two
XSS misses call non-existent Angular methods. Both open redirect labels are
flawed allowlist logic, which taint cannot judge, and the handler
destructures `{ query }` from the request, which the sources don't follow.

### Python project flows

The file-level rules still run independently. The project pass links
the summaries of functions actually scanned, including calls with
positional and named arguments, local assignments, simple returns and
`await`. It adds evidence to the same eight data-flow policies where
the destination and relevant argument are statically known. Constructor
calls get distinct field maps. Reads and writes through `self` use the
same map across calls on that instance. Maps contain only analysis facts
and are discarded after each entry point. The scanner never executes
Python or imports the packages under analysis.

| Pattern | Supported | Outside the current model |
| --- | --- | --- |
| Imports | Direct imports, aliases and relative imports between modules under the scan root | Re-exports, wildcard imports, `sys.path` changes, arbitrary source roots |
| String and path building | f-strings, concatenation, `%`, literal `.format()` with simple fields, `os.path.join`, `Path` and `/` | Dynamic format specifications, arbitrary overloaded operators |
| Services | Direct constructors, `__init__`, instance methods and simple field writes | General inheritance, descriptors, monkey patching |
| Django and REST framework | Named `path()` captures (including literal keys in `**kwargs` and `self.kwargs`), function views, `as_view()` on direct `View` or `APIView` subclasses, `@api_view`, request data and query parameters | `re_path()`, custom dispatch, generated routes |
| FastAPI | Direct router decorators, `Depends` and `Security` in defaults or `Annotated`, named providers, typed parameters and direct Pydantic `BaseModel` fields | Factory-produced dependencies, dependency overrides, custom validators |
| Flask | `Flask` and `Blueprint` route decorators with string and path captures | Custom converters, programmatic registration |
| SQL | Database cursor execution, SQLAlchemy text, Django `objects.raw`, `RawSQL` and `objects.extra` where/select expressions | Dynamic query builders, general ORM dispatch |
| Validation | Constant-list, tuple or set membership; numeric and UUID conversions; Django host guards; context-specific HTML escaping | General predicates, arbitrary boolean combinations and joins after conditional writes |

Modules with conditional imports, top-level control flow or assignment
expressions (`:=`) keep their file-local analysis but are not linked.
Ambiguous names, recursion, unsupported control flow and calls beyond
six hops do not establish that a value is safe. For a positive Django
host check the accepted host list must be explicit, with string literals
or `request.get_host()`. Merely calling a validator, logging a rejected
value or checking a different name does not sanitize the value.
The check does not attest that an application configured its allowed
hosts correctly. Repeated calls to one sink are deduplicated by location.

For SQL, a mixed query with even one unknown interpolation keeps its
existing finding. A direct numeric conversion or a scalar validated by
FastAPI can account for an interpolation. Bind parameters are not query
text. A model field's annotation is used to clear a direct finding only
for a simple schema of required fields. A write replaces the field's
previous value, and passing the model to another call invalidates the
original validation evidence.

The paired examples in [coverage.py](../tests/coverage.py) exercise
source, hosted bundle and worker scans. Against `00b6157`, the service
fixture adds six findings: two redirects, two file reads and two Django
`extra` clauses. Five previous findings no longer apply: two numeric-only
queries, one required integer model field and two methods on unrelated
local classes. Three remaining findings move to the first occurrence of
their rule in their file, changing only the ordinal-based fingerprint.
These are synthetic regressions, not an independent estimate of recall.

### Python: Ruff flake8-bandit tests

Ruff's Markdown tests (MIT, the pinned revision `source_accuracy.py` already
uses) mark each line a flake8-bandit check reports. Only families whose
intent matches a Paikata policy are scored; every call is a candidate line.
The Python policies were written before these files were read.

First run:

| Family | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| unsafe-yaml-load | python-unsafe-yaml-load | 2 | 0 | 0 | 24 |
| suspicious-pickle-usage | python-pickle-deserialization | 1 | 1 | 0 | 1 |
| hashlib-insecure-hash-function | python-weak-hash | 10 | 11 | 0 | 14 |
| flask-debug-true | flask-debug-enabled | 1 | 0 | 2 | 7 |
| jinja2-autoescape-false | jinja2-autoescape-disabled | 1 | 4 | 1 | 7 |
| ssh-no-host-key-verification | python-ssh-auto-add-host-key | 2 | 6 | 0 | 9 |
| unsafe-markup-use | django-mark-safe | 0 | 10 | 0 | 7 |
| django-raw-sql | python-sql-injection | 2 | 4 | 0 | 1 |
| django-extra | python-sql-injection | 4 | 7 | 0 | 4 |

General corrections made after that run (scores after them are not
independent for these policies): `hashlib.new(name=...)` and SHA-0, the
paramiko policy passed as a class or with `policy=`, `RawSQL(sql=...)`,
and `django-mark-safe` became `python-unsafe-markup`, which also covers
`markupsafe.Markup` and accepts `bleach.clean` output.

| Family | TP | FN | FP | TN |
| --- | ---: | ---: | ---: | ---: |
| hashlib-insecure-hash-function | 13 | 8 | 0 | 14 |
| ssh-no-host-key-verification | 8 | 0 | 2 | 7 |
| unsafe-markup-use | 4 | 6 | 0 | 7 |
| django-raw-sql | 4 | 2 | 0 | 1 |

A later receiver check removed the two calls immediately following a
literal reassignment, one per family. These are development results on
the same examples, not independent measurements:

| Family | TP | FN | FP | TN |
| --- | ---: | ---: | ---: | ---: |
| flask-debug-true | 1 | 0 | 1 | 8 |
| ssh-no-host-key-verification | 8 | 0 | 1 | 8 |

Remaining disagreements are by design:

- Ruff flags the DES-based `crypt` module and any `RawSQL` or `extra` with a
  non-literal argument; Paikata reports SQL only for request data or string
  formatting.
- Ruff flags `Markup` with values that Opengrep constant-folds to literals,
  and webhelpers `literal`.
- Ruff also flags Jinja2 environments that omit `autoescape` or pass a
  non-literal; Paikata reports only an explicit `False`, since Jinja2 is often
  used for non-HTML templates. Paikata reports the call's first line, Ruff
  the keyword's line.
- Ruff ignores `run(debug=True)` and `set_missing_host_key_policy` on
  unknown receivers. Paikata keeps those candidates: apps and SSH clients
  can come from parameters or factories. It excludes unshadowed imports
  of `asyncio.run` and direct calls on names just assigned a scalar literal.
- Ruff flags a bare reference to `pickle.load`.

### PHP: DVWA

DVWA (GPL-3.0, downloaded during the test and not distributed) ships each
module's `low`, `medium` and `high` source, which keep the flaw, and an
`impossible` source that removes it. Only the module source files are
scanned, so code in the shared page templates is out of view. The PHP
policies were written before DVWA was read.

First run:

| Module | Policy | Vulnerable flagged | Fixed flagged |
| --- | --- | --- | --- |
| sqli | php-sql-injection | 1/3 | 0/1 |
| sqli_blind | php-sql-injection | 3/3 | 0/1 |
| exec | php-command-injection | 3/3 | 1/1 |
| fi | php-file-inclusion | 0/3 | 0/1 |
| xss_r | php-reflected-xss | 0/3 | 0/1 |
| open_redirect | php-open-redirect | 0/3 | 0/1 |

One general correction followed: the `Location` header name is matched
case-insensitively, after which open redirect is 3/3 with the fixed source
quiet. The remaining disagreements are by design or known limits:

- `xss_r` builds `$html` that a shared template echoes, and `fi` includes the
  file from the module's `index.php`; both flows cross files.
- `sqli/medium` escapes a value with `mysqli_real_escape_string` and uses it
  unquoted, which the sanitizer list cannot judge; `sqli/high` reads the
  value from `$_SESSION`, which is not a request source.
- `exec/impossible` validates each octet with `is_numeric` guards that taint
  tracking cannot see.

### Java: OWASP Benchmark

OWASP Benchmark 1.2 (GPL-2.0, downloaded during the test and not
distributed) labels 2,740 servlet test cases by category and by whether the
flaw is real. Negatives are designed to defeat pattern and taint tools, for
example values made constant in another class. The Java policies were
written before the Benchmark was read.

First run, by category (TP/FN on real flaws, FP/TN on decoys):

| Category | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| sqli | java-sql-injection | 267 | 5 | 213 | 19 |
| cmdi | java-command-injection | 64 | 62 | 17 | 108 |
| pathtraver | java-path-traversal | 0 | 133 | 0 | 135 |
| xss | java-reflected-xss | 95 | 151 | 35 | 174 |
| crypto | jvm-weak-cipher | 0 | 130 | 0 | 116 |
| hash | jvm-weak-hash | 0 | 129 | 0 | 107 |
| securecookie | jvm-cookie-insecure | 36 | 0 | 0 | 31 |

General corrections followed: fully qualified class names
(`java.security.MessageDigest`, `javax.crypto.Cipher`, `java.io.File`,
`java.nio.file.Paths` and friends), any argument of servlet writer methods
(`format`, `printf`), and concatenation with a constant string no longer
counts as built SQL. After them:

| Category | TP | FN | FP | TN |
| --- | ---: | ---: | ---: | ---: |
| sqli | 267 | 5 | 213 | 19 |
| pathtraver | 93 | 40 | 40 | 95 |
| xss | 187 | 59 | 72 | 137 |
| crypto | 97 | 33 | 0 | 116 |
| hash | 89 | 40 | 0 | 107 |

Remaining disagreements: SQL decoys concatenate values that another class
makes constant, which a formatted-SQL source cannot rule out without
cross-file analysis; algorithms read from a properties file are unknown;
taint does not see decoys whose value is replaced through collections or
conditionals. `weakrand`, `ldapi`, `xpathi` and `trustbound` have no policy.

### Perl

No labelled, licence-compatible Perl vulnerability corpus has been found
yet, so the Perl policies are measured only by the development fixtures.

### Kotlin

OWASP Benchmark is Java only. No openly licensed, labelled server-side Kotlin
corpus has been found yet (Android training apps label mostly
platform-specific flaws), so the Kotlin policies are measured only by the
development fixtures.

### Go: gosec rule samples

gosec's rule samples (Apache-2.0, pinned revision in `sast_heldout.py`) give
each Go code sample the number of issues one gosec rule reports. A sample with
issues is a positive for the mapped Paikata policies, one without a negative.
The Go policies were written before these samples were read.

First run:

| gosec rule | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| G201 | `go-sql-injection` | 21 | 2 | 7 | 6 |
| G202 | `go-sql-injection` | 25 | 17 | 8 | 13 |
| G701 | `go-sql-injection` | 81 | 0 | 12 | 6 |
| G702 | `go-command-injection` | 3 | 1 | 0 | 2 |
| G703 | `go-path-traversal` | 7 | 3 | 0 | 5 |
| G305 | `go-archive-path-traversal` | 2 | 5 | 0 | 1 |
| G704 | `go-ssrf` | 2 | 2 | 0 | 4 |
| G705 | `go-reflected-xss` | 3 | 0 | 0 | 7 |
| G203 | `go-reflected-xss` | 0 | 4 | 0 | 3 |
| G708 | `go-template-injection`, `go-text-template-html` | 3 | 0 | 1 | 2 |
| G710 | `go-open-redirect` | 1 | 1 | 0 | 2 |
| G112 | `go-http-server-timeouts` | 8 | 3 | 7 | 6 |
| G114 | `go-http-server-timeouts` | 4 | 0 | 0 | 0 |
| G401 | `go-weak-hash` | 2 | 0 | 0 | 0 |
| G405 | `go-weak-cipher` | 2 | 0 | 0 | 0 |
| G402 | `go-disabled-tls-check`, `go-legacy-tls-minimum` | 2 | 19 | 0 | 22 |
| G404 | `go-math-rand-secret` | 0 | 14 | 0 | 3 |
| G124 | `go-cookie-insecure` | 1 | 6 | 0 | 5 |

Six general corrections followed, so the scores below are no longer
independent for the affected policies:

- Formatted or concatenated SQL and shell strings whose interpolated values
  are all constants, `strconv` numbers, `pq` quoted identifiers or
  integer-only `Sprintf` results are not treated as built text. This also
  fixed a pattern that skipped a shell command whenever any argument was a
  literal.
- Appending to a query with `+=` builds SQL text.
- `*zip.File` and `*tar.Header` parameters are archive entry sources.
- `ReadHeaderTimeout: 0` counts as no timeout.
- A read timeout assigned after the server is constructed (to the variable or
  struct field holding it) counts as configured.
- Assignments such as `conf.InsecureSkipVerify = true` and
  `conf.MinVersion = tls.VersionTLS10` are TLS findings.

| gosec rule | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| G201 | `go-sql-injection` | 21 | 2 | 1 | 12 |
| G202 | `go-sql-injection` | 32 | 10 | 5 | 16 |
| G701 | `go-sql-injection` | 80 | 1 | 12 | 6 |
| G702 | `go-command-injection` | 3 | 1 | 0 | 2 |
| G703 | `go-path-traversal` | 7 | 3 | 0 | 5 |
| G305 | `go-archive-path-traversal` | 4 | 3 | 0 | 1 |
| G704 | `go-ssrf` | 2 | 2 | 0 | 4 |
| G705 | `go-reflected-xss` | 3 | 0 | 0 | 7 |
| G203 | `go-reflected-xss` | 0 | 4 | 0 | 3 |
| G708 | `go-template-injection`, `go-text-template-html` | 3 | 0 | 1 | 2 |
| G710 | `go-open-redirect` | 1 | 1 | 0 | 2 |
| G112 | `go-http-server-timeouts` | 7 | 4 | 2 | 11 |
| G114 | `go-http-server-timeouts` | 4 | 0 | 0 | 0 |
| G401 | `go-weak-hash` | 2 | 0 | 0 | 0 |
| G405 | `go-weak-cipher` | 2 | 0 | 0 | 0 |
| G402 | `go-disabled-tls-check`, `go-legacy-tls-minimum` | 6 | 15 | 1 | 21 |
| G404 | `go-math-rand-secret` | 0 | 14 | 0 | 3 |
| G124 | `go-cookie-insecure` | 1 | 6 | 0 | 5 |

Most remaining disagreements are differences in intent. gosec treats
command-line arguments and environment variables as untrusted (G702–G704,
G202), flags every `math/rand` call (G404), missing cookie attributes
(G124), any non-literal `template.HTML` (G203) and TLS cipher suites (G402),
and honours its own `#nosec` comments (G112, G402). Many G701 negatives
document flows gosec's taint engine does not follow, such as request data
stored in maps, struct fields or globals; Paikata reports those because the
data does reach SQL or the query is built text. Real misses: calls in `defer`
statements, package-level variables, shadowed variables, methods that shadow
`strconv`, custom `Format` methods, base-36 `FormatInt`, a zero timeout
assigned after construction and two servers built in one struct literal.

### Ruby: Brakeman test applications

Brakeman's test applications (MIT up to revision `e91b901b`, the parent of its
2019 licence change; later revisions are not openly licensed) come with tests
that assert, or rule out, a warning type and message at a file and line.
`sast_heldout.py` keeps the assertions in Ruby files whose warning type matches
a Paikata policy, ignoring view templates and Rails version advisories. A
finding matches the nearest such warning within two lines; "unlabelled" counts
findings near no labelled warning. Brakeman also follows model attributes,
instance variables set in filters and data passed to views, which Paikata does
not treat as sources, so this corpus measures agreement rather than ground
truth. The Ruby policies were written before these files were read.

First run:

| Family | Policy | TP | FN | FP | TN | Unlabelled |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| sql | `ruby-sql-injection` | 35 | 48 | 13 | 20 | 8 |
| command | `ruby-command-injection` | 22 | 14 | 0 | 11 | 0 |
| eval | `ruby-code-injection` | 7 | 1 | 0 | 1 | 0 |
| reflection | `ruby-unsafe-reflection` | 11 | 2 | 1 | 4 | 1 |
| deserialization | `ruby-unsafe-deserialization` | 5 | 6 | 0 | 0 | 0 |
| file | `ruby-path-traversal` | 9 | 11 | 5 | 3 | 4 |
| redirect | `ruby-open-redirect` | 7 | 5 | 10 | 16 | 3 |
| xss | `ruby-reflected-xss`, `ruby-template-injection`, `ruby-unsafe-html-safe` | 4 | 3 | 0 | 0 | 8 |
| regex | `ruby-regex-injection` | 0 | 3 | 0 | 0 | 0 |
| mass-assignment | `rails-mass-assignment` | 5 | 0 | 1 | 0 | 0 |
| csrf | `rails-csrf-disabled` | 2 | 0 | 0 | 0 | 0 |
| cookie | `ruby-cookie-insecure` | 1 | 1 | 0 | 0 | 0 |
| secret | `ruby-hardcoded-secret` | 4 | 2 | 1 | 0 | 0 |
| weak-hash | `ruby-weak-hash` | 6 | 1 | 0 | 0 | 0 |
| tls | `ruby-openssl-peer` | 2 | 0 | 0 | 0 | 0 |
| debug | `rails-production-debug-errors` | 0 | 2 | 0 | 0 | 1 |

General corrections followed, so the scores below are no longer independent
for the affected policies:

- Opengrep's `taint_intrafile` mode timed out on ordinary Rails files (more
  than 60 seconds for a 1,094-line concern in danbooru), so Ruby taint rules
  follow values within each method only.
- Legacy finder options (`find(:all, :conditions => ...)`, `:order`,
  `:select` and similar), any argument of `select`, `pluck`, `order` and
  `group`, hash keys in `where`, and `select_values`-style connection methods
  are SQL sinks; string arguments to ActiveRecord query methods count as built
  SQL. Hash conditions, `permit`/`slice` results, `sanitize`, `quote_value` and
  Arel predicates are not.
- `include?` allowlist guards written as `if`/`unless` blocks or with `!`
  clear a value.
- Predicate methods (`valid?`), `params[:action]` and `params[:controller]`
  are not request strings.
- `render params[:action]`, `Tempfile` names, upload `tempfile`/`path`,
  `YAML.parse_file` and `load`/`require` paths were corrected.
- Redirects to model objects or to `params.merge(host: "...")` are safe, and
  `redirect_to params.permit(...)` is reported only when it permits a host,
  domain, subdomain, protocol or port.
- A shell running a command string built from a non-constant value (single
  string `system`, `exec`, `spawn`, `Open3` and backticks) is reported without
  request data, as in Go; Shellwords escaping, including an escaped local, and
  process IDs or `__FILE__` are not built values.
- Regular expression literals interpolating request data are sinks.
- `CSV.load`, `YAML.load_documents` and `Psych.load_stream` are
  deserialization sinks.

| Family | Policy | TP | FN | FP | TN | Unlabelled |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| sql | `ruby-sql-injection` | 70 | 13 | 9 | 24 | 7 |
| command | `ruby-command-injection` | 33 | 3 | 8 | 3 | 2 |
| eval | `ruby-code-injection` | 7 | 1 | 0 | 1 | 2 |
| reflection | `ruby-unsafe-reflection` | 11 | 2 | 1 | 4 | 1 |
| deserialization | `ruby-unsafe-deserialization` | 7 | 4 | 0 | 0 | 0 |
| file | `ruby-path-traversal` | 10 | 10 | 1 | 7 | 3 |
| redirect | `ruby-open-redirect` | 8 | 4 | 1 | 25 | 3 |
| xss | `ruby-reflected-xss`, `ruby-template-injection`, `ruby-unsafe-html-safe` | 4 | 3 | 0 | 0 | 8 |
| regex | `ruby-regex-injection` | 3 | 0 | 0 | 0 | 0 |
| mass-assignment | `rails-mass-assignment` | 5 | 0 | 0 | 1 | 0 |
| csrf | `rails-csrf-disabled` | 2 | 0 | 0 | 0 | 0 |
| cookie | `ruby-cookie-insecure` | 1 | 1 | 0 | 0 | 0 |
| secret | `ruby-hardcoded-secret` | 4 | 2 | 1 | 0 | 0 |
| weak-hash | `ruby-weak-hash` | 6 | 1 | 0 | 0 | 0 |
| tls | `ruby-openssl-peer` | 2 | 0 | 0 | 0 | 0 |
| debug | `rails-production-debug-errors` | 0 | 2 | 0 | 0 | 1 |

Most remaining disagreements are differences in intent. Brakeman warns on
model attributes (`User.first.bad_stuff`) and on values set in other methods,
reports `YAML.parse_documents`, which builds a node tree without creating
objects, and accepts strings escaped into instance variables in a
constructor. Real misses: SQL in `named_scope`/`scope` lambdas
with arguments, `update_all` with a second string argument, `try(:where, ...)`
and `send(:from, ...)`, multi-line heredoc SQL reported at a different line,
model attributes in `send_file` and `File` calls, `Kernel.open(URI(...))`,
`Module.qualified_const_get`, `constantize::CONST`,
`OpenSSL::Digest::Digest.new('md5')`, `show_detailed_exceptions?` overrides
and Rails 2 `session = { :secret => ... }` hashes. The scan is marked incomplete because a
generator template in `rails2/lib/generators` is ERB, not Ruby.

### C#: Juliet C# 1.3

The NSA Center for Assured Software's Juliet C# 1.3 suite (NIST SARD test
suite 110, public domain) holds one test case per file and flow variant. A
case's `Bad` methods contain the flaw and its `Good` methods do not; a case
counts as detected when a finding of the family's policy falls in a `Bad`
method, and as a false positive when one falls in a `Good` method. Only
single-file variants (01 to 45) are scored; the multi-file variants pass data
between classes and files. Juliet's sources include files, sockets,
databases, environment variables and the console, which Paikata does not
treat as request data, so taint families are also scored on the cases whose
source is the query string, request parameters or cookies ("request"). The
policies were written before these files were read.

First run:

| Family | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| code | `csharp-code-injection` | 0 | 220 | 0 | 220 |
| code (request) | `csharp-code-injection` | 0 | 66 | 0 | 66 |
| command | `csharp-command-injection` | 54 | 166 | 0 | 220 |
| command (request) | `csharp-command-injection` | 54 | 12 | 0 | 66 |
| cookie | `csharp-cookie-insecure` | 0 | 17 | 0 | 17 |
| ldap | `csharp-ldap-injection` | 54 | 166 | 0 | 220 |
| ldap (request) | `csharp-ldap-injection` | 54 | 12 | 0 | 66 |
| path | `csharp-path-traversal` | 108 | 332 | 0 | 440 |
| path (request) | `csharp-path-traversal` | 108 | 24 | 0 | 132 |
| random | `csharp-insecure-random` | 0 | 17 | 0 | 17 |
| redirect | `csharp-open-redirect` | 54 | 144 | 0 | 198 |
| redirect (request) | `csharp-open-redirect` | 54 | 12 | 0 | 66 |
| reflection | `csharp-unsafe-reflection` | 54 | 144 | 0 | 198 |
| reflection (request) | `csharp-unsafe-reflection` | 54 | 12 | 0 | 66 |
| secret | `csharp-hardcoded-secret` | 4 | 62 | 0 | 66 |
| sql | `csharp-sql-injection` | 396 | 198 | 342 | 252 |
| sql (request) | `csharp-sql-injection` | 132 | 66 | 114 | 84 |
| weak-cipher | `csharp-weak-cipher` | 34 | 0 | 0 | 34 |
| weak-hash | `csharp-weak-hash` | 34 | 0 | 0 | 34 |
| xpath | `csharp-xpath-injection` | 54 | 166 | 54 | 166 |
| xpath (request) | `csharp-xpath-injection` | 54 | 12 | 54 | 12 |
| xss | `csharp-reflected-xss` | 162 | 630 | 0 | 792 |
| xss (request) | `csharp-reflected-xss` | 108 | 90 | 0 | 198 |

General corrections followed:

- Appending to `SqlCommand.CommandText` with `+=` is a SQL sink.
- `StringBuilder.Append`, `AppendLine`, `AppendFormat` and `Insert`,
  including chained calls, carry taint into the builder. This found the
  CodeDom compilations, which build their source with a `StringBuilder`.
- `SecurityElement.Escape` encodes quotes and markup, so it sanitizes XPath
  string literals and HTML output.
- `CreateEncryptor` and `CreateDecryptor` with a key decoded from a string
  literal are hard-coded keys.
- After the noise check: identifiers quoted with dialect helpers
  (`QuoteForTableName`, `QuoteIdentifier` and similar) are not built SQL,
  relative URLs starting with one `/` are not SSRF (`HttpClient` resolves
  them against its configured base address), and `DisableAntiforgery` on a
  GET endpoint is not reported.
- Taint rules use `taint_intrafile`, so request data is followed through
  methods of the same file (variants 21, 41 and 42). The only false
  positives it added are 9 code-injection cases of the `int.Parse`
  validation kind described below.

| Family | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| code | `csharp-code-injection` | 63 | 157 | 63 | 157 |
| code (request) | `csharp-code-injection` | 63 | 3 | 63 | 3 |
| command | `csharp-command-injection` | 63 | 157 | 0 | 220 |
| command (request) | `csharp-command-injection` | 63 | 3 | 0 | 66 |
| cookie | `csharp-cookie-insecure` | 0 | 17 | 0 | 17 |
| ldap | `csharp-ldap-injection` | 63 | 157 | 0 | 220 |
| ldap (request) | `csharp-ldap-injection` | 63 | 3 | 0 | 66 |
| path | `csharp-path-traversal` | 126 | 314 | 0 | 440 |
| path (request) | `csharp-path-traversal` | 126 | 6 | 0 | 132 |
| random | `csharp-insecure-random` | 0 | 17 | 0 | 17 |
| redirect | `csharp-open-redirect` | 63 | 135 | 0 | 198 |
| redirect (request) | `csharp-open-redirect` | 63 | 3 | 0 | 66 |
| reflection | `csharp-unsafe-reflection` | 63 | 135 | 0 | 198 |
| reflection (request) | `csharp-unsafe-reflection` | 63 | 3 | 0 | 66 |
| secret | `csharp-hardcoded-secret` | 6 | 60 | 0 | 66 |
| sql | `csharp-sql-injection` | 594 | 0 | 540 | 54 |
| sql (request) | `csharp-sql-injection` | 198 | 0 | 180 | 18 |
| weak-cipher | `csharp-weak-cipher` | 34 | 0 | 0 | 34 |
| weak-hash | `csharp-weak-hash` | 34 | 0 | 0 | 34 |
| xpath | `csharp-xpath-injection` | 63 | 157 | 0 | 220 |
| xpath (request) | `csharp-xpath-injection` | 63 | 3 | 0 | 66 |
| xss | `csharp-reflected-xss` | 189 | 603 | 0 | 792 |
| xss (request) | `csharp-reflected-xss` | 126 | 72 | 0 | 198 |

Most remaining misses follow from scope. Variant 45 passes the value
through a static field, which accounts for every request case missed
outside XSS; built SQL is reported wherever the value comes from, so SQL
finds those too. CWE-81 sets
`HttpResponse.StatusDescription`, which Paikata does not treat as an HTML
sink. Juliet counts every `System.Random` call and every cookie created
without `Secure` as flawed, while Paikata reports randomness only in a
security context and only an explicit `Secure = false`. Hard-coded secrets
are usually assigned to a local in one branch of a constant condition, which
the constant propagation does not resolve. The SQL and code-injection false
positives are of two kinds: a literal assigned in one branch of `if (false)`,
or split with `Split`, and then concatenated into SQL, and `int.Parse(data)`
used as validation before the original string `data` is compiled.

### C and C++: Juliet C/C++ 1.3

The NSA Center for Assured Software's Juliet C/C++ 1.3 suite (NIST SARD,
public domain) is scored like the C# suite: single-file cases only (flow
variants without a letter suffix), a finding in a function named `*_bad`
or `bad*` detects the case and one in `good*` is a false positive. Only
families with a matching policy are scored; buffer overflows, integer
errors and memory lifetime need size and flow reasoning that the
structural policies do not attempt. The policies were written before
these files were read.

First run:

| Family | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| access-race | `c-access-check-race` | 0 | 36 | 0 | 36 |
| command | `c-command-injection` | 0 | 2800 | 0 | 2800 |
| format | `c-format-string` | 468 | 1212 | 180 | 1500 |
| gets | `c-gets` | 18 | 0 | 0 | 18 |
| random | `c-insecure-random` | 0 | 18 | 0 | 18 |
| temp-file | `c-insecure-temp-file` | 0 | 144 | 0 | 144 |
| unbounded-read | `c-unbounded-copy` | 18 | 0 | 0 | 18 |
| weak-cipher | `c-weak-cipher` | 54 | 0 | 0 | 54 |
| weak-hash | `c-weak-hash` | 54 | 0 | 0 | 54 |

General correction after the first run: a variable is excluded as a
literal only when it is declared as a pointer to a string literal.
Opengrep's constant propagation also treated a buffer initialised to `""`
as constant after `fgets` or `strncat` wrote to it through `buf + len`,
which hid format strings and commands built in such buffers.

| Family | Policy | TP | FN | FP | TN |
| --- | --- | ---: | ---: | ---: | ---: |
| access-race | `c-access-check-race` | 0 | 36 | 0 | 36 |
| command | `c-command-injection` | 0 | 2800 | 0 | 2800 |
| format | `c-format-string` | 558 | 1122 | 550 | 1130 |
| gets | `c-gets` | 18 | 0 | 0 | 18 |
| random | `c-insecure-random` | 0 | 18 | 0 | 18 |
| temp-file | `c-insecure-temp-file` | 0 | 144 | 0 | 144 |
| unbounded-read | `c-unbounded-copy` | 18 | 0 | 0 | 18 |
| weak-cipher | `c-weak-cipher` | 54 | 0 | 0 | 54 |
| weak-hash | `c-weak-hash` | 54 | 0 | 0 | 54 |

Juliet wraps the OS command calls in macros (`#define SYSTEM system`,
`POPEN`, `EXECL`) and the temporary-file and `access` calls likewise
(`MKTEMP`, `TMPNAM`, `ACCESS`), so those families score zero: Opengrep
does not expand macros. The format string misses are `snprintf` (also a
macro) and the `vprintf`, `vfprintf` and `vsnprintf` sinks, which are left
out by design. The false positives copy a literal into a buffer with
`strcpy` and print the buffer as the format. Juliet counts every `rand`
call as weak, while Paikata reports it only in a security context.

### Shell

No openly licensed, labelled corpus of shell security flaws was found.
ShellCheck's tests cover correctness rather than security. The shell
policies are checked by the fixtures and the noise check above.

## Roadmap

Highest value first. Each step ships policies with fixtures, held-out
measurement where a labelled corpus exists, and an update to this file.

1. **Cross-cutting**: inter-method flow for Ruby (with Opengrep 2.1,
   `taint_intrafile` cost 1 to 47% more time on the five Ruby noise-check
   projects but added 74 and removed 5 Discourse findings, mostly built SQL
   in models, which need review first), validation guards in the native
   JavaScript taint engine, type checks as guards
   (`is_numeric`, `typeof` on request fields), destructured request sources,
   Razor views and WebForms controls, shell in Dockerfile `RUN` steps,
   C network sources (`recv`, CGI variables) for taint policies,
   and template engine sinks. Evaluate a tree-sitter-kotlin
   fallback for files Opengrep's Kotlin parser rejects.

## Measured fixture coverage

Counts come from annotations in [tests/sast](../tests/sast): `ruleid` lines
are positives, `ok` lines safe controls, `todoruleid` known false negatives
and `todook` known false positives. Rules for YAML, JSON, Dockerfile and
Terraform are measured in [tests/coverage.py](../tests/coverage.py) instead.

| Language | Category | Rules | Positive cases | Safe controls | Known FN | Known FP |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| bash | file-handling | 2 | 4 | 4 | 0 | 0 |
| bash | injection | 1 | 2 | 4 | 0 | 0 |
| bash | supply-chain | 1 | 5 | 2 | 0 | 0 |
| bash | tls | 2 | 11 | 5 | 0 | 0 |
| c/cpp | cryptography | 3 | 10 | 7 | 0 | 0 |
| c/cpp | file-handling | 3 | 8 | 8 | 0 | 0 |
| c/cpp | injection | 2 | 10 | 14 | 0 | 0 |
| c/cpp | memory-safety | 2 | 6 | 8 | 0 | 0 |
| c/cpp | tls | 2 | 5 | 4 | 0 | 0 |
| csharp | authentication | 2 | 3 | 3 | 0 | 0 |
| csharp | browser-security | 1 | 1 | 2 | 0 | 0 |
| csharp | cryptography | 4 | 9 | 7 | 0 | 0 |
| csharp | deserialization | 2 | 4 | 5 | 0 | 0 |
| csharp | file-handling | 1 | 6 | 6 | 1 | 0 |
| csharp | injection | 10 | 32 | 34 | 0 | 1 |
| csharp | input-validation | 3 | 10 | 8 | 0 | 0 |
| csharp | output-encoding | 2 | 5 | 6 | 0 | 0 |
| csharp | secrets | 1 | 3 | 3 | 0 | 0 |
| csharp | secure-configuration | 1 | 2 | 2 | 0 | 0 |
| csharp | session | 4 | 5 | 5 | 0 | 0 |
| csharp | tls | 2 | 4 | 2 | 0 | 0 |
| go | authentication | 1 | 2 | 1 | 0 | 0 |
| go | browser-security | 1 | 2 | 1 | 0 | 0 |
| go | cryptography | 3 | 5 | 4 | 0 | 0 |
| go | file-handling | 3 | 9 | 7 | 0 | 0 |
| go | injection | 4 | 24 | 15 | 0 | 0 |
| go | input-validation | 1 | 4 | 3 | 0 | 0 |
| go | output-encoding | 2 | 6 | 7 | 0 | 0 |
| go | secrets | 1 | 2 | 1 | 0 | 0 |
| go | secure-configuration | 2 | 4 | 3 | 0 | 0 |
| go | session | 1 | 2 | 2 | 0 | 0 |
| go | tls | 2 | 4 | 3 | 0 | 0 |
| java | browser-security | 1 | 1 | 1 | 0 | 0 |
| java | deserialization | 2 | 2 | 2 | 0 | 0 |
| java | file-handling | 1 | 3 | 6 | 0 | 0 |
| java | injection | 3 | 7 | 6 | 0 | 1 |
| java | input-validation | 1 | 2 | 1 | 0 | 0 |
| java | output-encoding | 1 | 2 | 1 | 0 | 0 |
| java | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| java/kotlin | authentication | 2 | 5 | 2 | 0 | 0 |
| java/kotlin | browser-security | 1 | 1 | 1 | 0 | 0 |
| java/kotlin | cryptography | 2 | 6 | 4 | 0 | 0 |
| java/kotlin | secrets | 1 | 1 | 1 | 0 | 0 |
| java/kotlin | session | 1 | 2 | 2 | 0 | 0 |
| java/kotlin | tls | 1 | 5 | 5 | 0 | 0 |
| javascript/typescript | authentication | 2 | 2 | 2 | 0 | 0 |
| javascript/typescript | browser-security | 3 | 4 | 4 | 0 | 0 |
| javascript/typescript | cryptography | 4 | 10 | 5 | 0 | 0 |
| javascript/typescript | deserialization | 2 | 2 | 2 | 0 | 0 |
| javascript/typescript | file-handling | 1 | 8 | 4 | 0 | 3 |
| javascript/typescript | injection | 6 | 30 | 28 | 0 | 2 |
| javascript/typescript | input-validation | 2 | 4 | 4 | 0 | 1 |
| javascript/typescript | output-encoding | 4 | 9 | 11 | 0 | 0 |
| javascript/typescript | secrets | 2 | 3 | 2 | 0 | 0 |
| javascript/typescript | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| javascript/typescript | sensitive-data | 2 | 6 | 4 | 0 | 0 |
| javascript/typescript | session | 1 | 2 | 1 | 0 | 0 |
| javascript/typescript | tls | 6 | 9 | 8 | 0 | 0 |
| kotlin | authentication | 1 | 1 | 1 | 0 | 0 |
| kotlin | browser-security | 1 | 2 | 1 | 0 | 0 |
| kotlin | deserialization | 2 | 6 | 4 | 0 | 0 |
| kotlin | file-handling | 1 | 5 | 7 | 0 | 0 |
| kotlin | injection | 3 | 14 | 7 | 0 | 1 |
| kotlin | input-validation | 1 | 4 | 4 | 0 | 0 |
| kotlin | output-encoding | 1 | 3 | 3 | 0 | 0 |
| kotlin | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| kotlin | session | 1 | 3 | 2 | 0 | 0 |
| kotlin | tls | 1 | 2 | 2 | 0 | 0 |
| perl | cryptography | 3 | 5 | 3 | 0 | 0 |
| perl | deserialization | 2 | 2 | 2 | 0 | 0 |
| perl | file-handling | 2 | 3 | 3 | 0 | 0 |
| perl | injection | 3 | 12 | 8 | 0 | 0 |
| perl | input-validation | 1 | 2 | 2 | 0 | 0 |
| perl | output-encoding | 1 | 2 | 5 | 0 | 0 |
| perl | secrets | 1 | 1 | 1 | 0 | 0 |
| perl | session | 1 | 1 | 1 | 0 | 0 |
| perl | tls | 1 | 5 | 2 | 0 | 0 |
| php | cryptography | 4 | 8 | 5 | 0 | 0 |
| php | deserialization | 2 | 2 | 3 | 0 | 0 |
| php | file-handling | 1 | 3 | 3 | 0 | 0 |
| php | injection | 5 | 14 | 12 | 1 | 0 |
| php | input-validation | 2 | 5 | 5 | 0 | 0 |
| php | output-encoding | 1 | 1 | 2 | 0 | 0 |
| php | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| php | session | 1 | 1 | 1 | 0 | 0 |
| php | tls | 3 | 5 | 3 | 0 | 0 |
| python | authentication | 1 | 1 | 1 | 0 | 0 |
| python | browser-security | 2 | 3 | 4 | 0 | 0 |
| python | cryptography | 4 | 9 | 6 | 0 | 0 |
| python | deserialization | 4 | 6 | 7 | 0 | 0 |
| python | file-handling | 2 | 4 | 4 | 0 | 0 |
| python | injection | 5 | 17 | 17 | 1 | 0 |
| python | input-validation | 1 | 4 | 2 | 0 | 0 |
| python | output-encoding | 3 | 5 | 8 | 0 | 0 |
| python | resource-handling | 2 | 3 | 3 | 0 | 0 |
| python | secrets | 3 | 3 | 4 | 0 | 0 |
| python | secure-configuration | 3 | 3 | 4 | 0 | 0 |
| python | sensitive-data | 1 | 2 | 1 | 0 | 0 |
| python | session | 5 | 5 | 5 | 0 | 0 |
| python | tls | 9 | 12 | 9 | 0 | 0 |
| ruby | authentication | 1 | 2 | 1 | 0 | 0 |
| ruby | browser-security | 1 | 2 | 3 | 0 | 0 |
| ruby | cryptography | 3 | 7 | 5 | 0 | 0 |
| ruby | deserialization | 2 | 6 | 6 | 0 | 0 |
| ruby | file-handling | 1 | 8 | 7 | 0 | 0 |
| ruby | injection | 6 | 51 | 48 | 0 | 0 |
| ruby | input-validation | 3 | 9 | 12 | 0 | 0 |
| ruby | output-encoding | 2 | 6 | 9 | 0 | 0 |
| ruby | secrets | 1 | 2 | 2 | 0 | 0 |
| ruby | secure-configuration | 3 | 3 | 3 | 0 | 0 |
| ruby | session | 2 | 6 | 6 | 0 | 0 |
| ruby | tls | 1 | 5 | 3 | 0 | 0 |
| rust | tls | 2 | 2 | 2 | 0 | 0 |
