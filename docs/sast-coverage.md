# Source analysis coverage

This is the working inventory of what the `sast` scope detects in application
source code. Update it in the same change as any source policy. The measured
table at the end is generated: run `python3 tests/sast.py --matrix` and paste
the output; `tests/sast.py` fails when it is stale.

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
| Python | Tested | Flask, Django, FastAPI/Starlette, AWS Lambda, DB-API, SQLAlchemy, pandas, Jinja2, Mako, markupsafe, PyJWT, python-jose, PyYAML, pickle/dill/joblib, PyTorch, NumPy, lxml, pycryptodome, cryptography, paramiko, Requests, HTTPX, urllib3, ssl, pyOpenSSL, flask-cors, django-cors-headers | Cross-file flow, Django URL parameters as sources, guard-based validation, ORM `extra` with plain variables, Jinja2 environments that omit `autoescape`, `tarfile` extraction, `tempfile` permissions, Django `@csrf_exempt` |
| Perl | Unsupported | — | No Opengrep parser. Needs a native Rust analyser (tree-sitter-perl) |
| PHP | Partial | cURL | SQL, command, code and file inclusion injection, `unserialize`, XSS, Laravel and Symfony configuration, weak crypto |
| Java | Partial | Android WebView | Spring MVC and Security, JDBC and JPA injection, deserialization, XXE, crypto, cookies, CORS |
| Kotlin | Parser only | — | Not in the language selection; no policies |
| Go | Partial | crypto/tls | `database/sql` injection, `os/exec`, `text/template`, `math/rand`, HTTP server timeouts, Gin debug |
| Ruby | Partial | Net::HTTP, Rails `force_ssl` | ActiveRecord injection, `system` and backticks, `YAML.load` and `Marshal.load`, `html_safe`, open redirect, CSRF protection |
| C#, .NET | Partial | ASP.NET Core cookies and JWT bearer metadata | ADO.NET injection, `Process.Start`, `BinaryFormatter`, XML resolvers, certificate callbacks, weak crypto |
| Rust | Partial | reqwest | `unsafe` misuse, `Command` with shell, SQL string building in sqlx and diesel raw queries |
| C, C++ | Parser only | — | Not in the language selection; unbounded copies, format strings, `system`, `rand` |
| Shell | Parser only | — | Not in the language selection; `curl -k`, `curl \| sh`, `eval`, world-writable files. GitHub Actions `run:` interpolation is covered separately |
| Scala, Swift, Dart, Elixir, Lua, Solidity, Apex, Julia, OCaml, Clojure | Parser only | — | No policies |

## Security categories

Rows follow OWASP Top 10 (2021) and common CWE classes. "—" means no policy.

| Category | CWE | JS/TS | Python | PHP | Java | Go | Ruby | C# | Rust | Perl |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OS command injection | 78 | Taint | Taint | — | — | — | — | — | — | — |
| Code injection | 94, 95 | Taint, `new Function` | Taint | — | — | — | — | — | — | — |
| SQL injection | 89 | Taint | Taint, formatted SQL | — | — | — | — | — | — | — |
| NoSQL injection | 943 | Taint | — | — | — | — | — | — | — | — |
| Path traversal | 22 | Taint | Taint | — | — | — | — | — | — | — |
| SSRF | 918 | Taint | Taint | — | — | — | — | — | — | — |
| Open redirect | 601 | Taint | Taint | — | — | — | — | — | — | — |
| Reflected and DOM XSS | 79 | Taint, React, Angular | Taint, `mark_safe`/`Markup`, Jinja2 autoescape | — | — | — | — | — | — | — |
| ReDoS from input | 1333 | Taint | — | — | — | — | — | — | — | — |
| Unsafe deserialization | 502 | node-serialize | pickle family, PyYAML, PyTorch, NumPy | — | — | — | — | — | — | — |
| XXE | 611 | libxmljs | lxml, SAX | — | — | — | — | — | — | — |
| TLS verification | 295, 297 | Yes | Yes | Yes | — | Yes | Yes | — | Yes | — |
| Legacy TLS versions | 327 | Yes | Yes | — | — | Yes | — | — | — | — |
| Weak hash, cipher, password hashing | 327, 328, 916 | Yes | Yes | — | — | — | — | — | — | — |
| Insecure randomness | 338 | Yes | Yes | — | — | — | — | — | — | — |
| JWT verification | 347, 613 | Yes | Yes | — | — | — | — | — | — | — |
| Hard-coded signing secrets | 798 | JWT, sessions | JWT, Flask, Django | — | — | — | — | — | — | — |
| Cookie flags | 614, 1004 | Yes | Django, Flask | — | — | — | — | Yes | — | — |
| CORS, CSP, framing, postMessage | 942, 693, 345 | Yes | CORS, HSTS | — | Mixed content | — | — | — | — | — |
| Debug or development mode | 489 | Electron | Django, Flask | — | WebView | — | — | — | — | — |
| HTTPS enforcement | 319 | — | Django | — | — | — | Rails | JWT metadata | — | — |
| Secrets in logs or client bundles | 532, 200 | Yes | Logs | — | — | — | — | — | — | — |
| Missing timeouts | 400 | — | Requests, HTTPX |
| Server-side template injection | 1336 | — | Taint |
| SSH host key verification | 295 | — | paramiko |
| Insecure temporary files | 377 | — | `mktemp` | — | — | — | — | — | — | — |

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
  built in one function and executed in another is still reported; a
  validated integer interpolated into an f-string is a known false positive. Numeric
  conversion and context-specific encoders are sanitizers. A `typeof` check
  clears a local variable, but not a request field path such as
  `req.body.id`.
- **Not used yet**: Opengrep's cross-file taint (`--enable-interfile`), which
  would reduce false negatives where routes and data access live in separate
  modules. Measure its cost and determinism before enabling it.

Native Rust analysis is needed where Opengrep has no parser (Perl) and could
add guard-aware validation or framework route discovery later.

## Input handling and completeness

- A parse error in a file that could match a selected rule marks `sast`
  incomplete; valid findings elsewhere are kept. Fixtures under
  `tests/sast/malformed` check JavaScript, TypeScript and Python.
- Opengrep skips files that contain none of a rule's required literals before
  parsing. Such files cannot match, so their parse errors are not reported.
- Opengrep's Python parser silently recovers from some syntax errors (for
  example an unclosed parameter list in `def f(:`). Those files can still
  produce findings and are not reported as incomplete.
- Opengrep ignores files over 1,000,000 bytes and its built-in paths (`tests/`,
  `vendor/`, `node_modules/`, minified bundles) without reporting them.
- Perl, Kotlin, C, C++ and shell files are not analysed and not reported.

## Held-out evaluation

[tests/sast_heldout.py](../tests/sast_heldout.py) scores two external corpora.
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
- Ruff resolves receiver types: it ignores `run(debug=True)` and
  `set_missing_host_key_policy` on objects it can't prove are Flask or
  paramiko clients. Paikata matches the method name.
- Ruff flags a bare reference to `pickle.load`.

## Roadmap

Highest value first. Each step ships policies with fixtures, held-out
measurement where a labelled corpus exists, and an update to this file.

1. **Perl in Rust**: tree-sitter-perl based analyser for `system`/`exec`/
   backticks and two-argument `open` with interpolated data, string `eval`,
   DBI `do`/`prepare` with interpolation, CGI parameters, `IO::Socket::SSL` and
   LWP verification switches, `Storable::thaw` and `YAML::Load` on input,
   `Digest::MD5` passwords and `rand` tokens. Must report parse failures as
   incomplete and run identically in `scan`, `run` and `worker`.
2. **PHP**: `$_GET`/`$_POST`/`$_REQUEST` taint into `mysqli_query`, PDO
   `query`, `system`/`exec`/`shell_exec`/backticks, `eval`, `include`/`require`,
   `unserialize`, `echo`, `file_get_contents`; Laravel `DB::raw`/`whereRaw`
   and `APP_DEBUG`; `md5` passwords.
3. **Java and Kotlin**: add `kt`/`kts` to the language selection; Spring MVC
   request sources into JDBC `Statement`, `JdbcTemplate`, JPA `createQuery`,
   `Runtime.exec`, `ProcessBuilder`; `ObjectInputStream`; XML parser
   factories; DES/ECB/MD5; `java.util.Random` secrets; Spring Security
   `csrf().disable()` and permissive CORS.
4. **Go**: `database/sql` with `fmt.Sprintf`, `exec.Command("sh", "-c", ...)`,
   `text/template` for HTML, `math/rand` secrets, `http.Server` without
   timeouts, Gin release mode.
5. **Ruby on Rails**: string interpolation in `where`/`find_by_sql`, `system`
   and backticks, `YAML.load`/`Marshal.load`, `html_safe`/`raw`,
   `render inline:`, `redirect_to params`, disabled CSRF protection.
6. **C# and .NET**: `SqlCommand` concatenation, `Process.Start`,
   `BinaryFormatter`, `XmlResolver`, `ServerCertificateValidationCallback`
   returning true, MD5/SHA-1/DES, `System.Random` secrets.
7. **C, C++ and shell**: add the language groups; `gets`/`strcpy`/`sprintf`,
   non-literal format strings, `system`; `curl -k`, `wget
   --no-check-certificate`, `curl | sh`, `eval` of variables.
8. **Cross-cutting**: evaluate cross-file taint, destructured request sources,
   template engine sinks, and surface files Opengrep skips (size limit,
   built-in ignores) as coverage notes.

## Measured fixture coverage

Counts come from annotations in [tests/sast](../tests/sast): `ruleid` lines
are positives, `ok` lines safe controls, `todoruleid` known false negatives
and `todook` known false positives. Rules for YAML, JSON, Dockerfile and
Terraform are measured in [tests/coverage.py](../tests/coverage.py) instead.

| Language | Category | Rules | Positive cases | Safe controls | Known FN | Known FP |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| csharp | authentication | 1 | 1 | 1 | 0 | 0 |
| csharp | session | 2 | 2 | 2 | 0 | 0 |
| go | tls | 2 | 2 | 2 | 0 | 0 |
| java | browser-security | 1 | 1 | 1 | 0 | 0 |
| java | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| javascript/typescript | authentication | 2 | 2 | 2 | 0 | 0 |
| javascript/typescript | browser-security | 3 | 4 | 4 | 0 | 0 |
| javascript/typescript | cryptography | 4 | 10 | 5 | 0 | 0 |
| javascript/typescript | deserialization | 2 | 2 | 2 | 0 | 0 |
| javascript/typescript | file-handling | 1 | 4 | 4 | 0 | 0 |
| javascript/typescript | injection | 6 | 27 | 28 | 0 | 1 |
| javascript/typescript | input-validation | 2 | 3 | 4 | 0 | 0 |
| javascript/typescript | output-encoding | 4 | 9 | 11 | 0 | 0 |
| javascript/typescript | secrets | 2 | 3 | 2 | 0 | 0 |
| javascript/typescript | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| javascript/typescript | sensitive-data | 2 | 5 | 4 | 0 | 0 |
| javascript/typescript | session | 1 | 2 | 1 | 0 | 0 |
| javascript/typescript | tls | 6 | 9 | 8 | 0 | 0 |
| php | tls | 2 | 3 | 2 | 0 | 0 |
| python | authentication | 1 | 1 | 1 | 0 | 0 |
| python | browser-security | 2 | 3 | 4 | 0 | 0 |
| python | cryptography | 4 | 9 | 6 | 0 | 0 |
| python | deserialization | 4 | 6 | 7 | 0 | 0 |
| python | file-handling | 2 | 3 | 3 | 0 | 0 |
| python | injection | 5 | 15 | 12 | 0 | 1 |
| python | input-validation | 1 | 3 | 1 | 0 | 0 |
| python | output-encoding | 3 | 5 | 8 | 0 | 0 |
| python | resource-handling | 2 | 3 | 3 | 0 | 0 |
| python | secrets | 3 | 3 | 4 | 0 | 0 |
| python | secure-configuration | 3 | 3 | 4 | 0 | 0 |
| python | sensitive-data | 1 | 2 | 1 | 0 | 0 |
| python | session | 5 | 5 | 5 | 0 | 0 |
| python | tls | 9 | 12 | 9 | 0 | 0 |
| ruby | secure-configuration | 1 | 1 | 1 | 0 | 0 |
| ruby | tls | 1 | 1 | 1 | 0 | 0 |
| rust | tls | 2 | 2 | 2 | 0 | 0 |
