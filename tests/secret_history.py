"""Compare native Git history secret screening with the full Gitleaks scan in a scanner image.

Usage: python3 tests/secret_history.py IMAGE

Builds an edge-case history and randomized histories with generated values. Each is scanned
as a single pack, with an extra loose object to force the full history path, and with the
test-only Git CLI generating the reference patch. A Gitleaks wrapper proves which path ran.
History findings must be identical, record for record.
"""

import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


class Repo:
    def __init__(self, path, seed):
        self.path, self.rand, self.time = Path(path), random.Random(seed), 1700000000
        self.path.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                   GIT_AUTHOR_DATE=f"{self.time} +0000", GIT_COMMITTER_DATE=f"{self.time} +0000")
        return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "gc.auto=0", "-c",
                               "maintenance.auto=false", *args], cwd=self.path, env=env,
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, message):
        self.time += 60
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def write(self, name, data, mode="w"):
        path = self.path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, mode + "b") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    def read(self, name):
        return (self.path / name).read_text()

    def rnd(self, n, chars=CHARS):
        return "".join(self.rand.choice(chars) for _ in range(n))


def corpus(path):
    r = Repo(path, 1234)
    ghp = lambda: "ghp_" + r.rnd(36)
    aws = lambda: "AKIA" + r.rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    value = lambda: r.rnd(32)
    hexs = lambda n: r.rnd(n, "0123456789abcdef")
    code = lambda n: "".join(f"export function f{i}(token, key) {{ return token + key + {i}; }} // auth api\n"
                             for i in range(n))
    r.write("README.md", "# corpus\n")
    r.commit("root")

    # Removed, re-added and repeated secrets, renames and deletions.
    token = ghp()
    r.write("src/config.js", code(40) + f'const token = "{token}";\n' + code(40))
    r.commit("add")
    r.write("src/config.js", code(80))
    r.commit("remove")
    r.git("mv", "src/config.js", "src/settings.js")
    r.commit("rename")
    text = r.read("src/settings.js")
    r.write("src/settings.js", text + f'const aws = "{aws()}";\n')
    (r.path / "lib").mkdir()
    r.git("mv", "src/settings.js", "lib/settings.js")
    r.commit("rename with an edit")
    (r.path / "lib/settings.js").unlink()
    r.commit("delete")
    r.write("lib/settings.js", text + f'const token = "{token}";\n')
    r.commit("re-add")
    repeated = "sk_live_" + r.rnd(24)
    for i in range(30):
        r.write(f"many/f{i}.js", code(3) + f'const k = "{repeated}";\n')
    r.write("many/dup.js", "".join(f'const k{i} = "{repeated}";\n' for i in range(10)))
    r.commit("repeated")

    # Multi-line values, line endings, control bytes and a key completed in a later commit.
    r.write("ml/generic.py", code(10) + f'api_key =\n    "{value()}"\n' + code(10))
    r.write("ml/key.pem", "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(r.rnd(64) for _ in range(6))
            + "\n-----END RSA PRIVATE KEY-----\n")
    r.write("ml/crlf.env", f"API_KEY={value()}\r\nSECRET_TOKEN={value()}\r\n".encode())
    r.write("ml/noeol.txt", f'password = "{value()}"')
    r.write("ml/vt.txt", f'x\x0bapi_key = "{value()}"\n')
    r.commit("multi-line")
    r.write("ml/split.pem", "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(r.rnd(64) for _ in range(5)) + "\n")
    r.commit("partial key")
    r.write("ml/split.pem", "\n\n\n-----END RSA PRIVATE KEY-----\n", "a")
    r.commit("finish key")

    # Unicode case folding, Go's rune-wide `.` and invalid UTF-8.
    r.write("u/turkish.json", "{\n" + "".join(f'  "k{i}": "Değer İstanbul {i}",\n' for i in range(200))
            + f'  "APİ_KEY": "{value()}",\n}}\n')
    r.write("u/kelvin.txt", f'\u212aey = "{value()}"\n')
    r.write("u/longs.txt", f'\u017fecret = "{value()}"\n')
    r.write("u/latin1.txt", b'caf\xe9\nnote\xff api_key = "' + value().encode() + b'"\n')
    r.write("u/hook.txt", f"hooks.slack.com\nhooks.slack\u00e9com/services/{r.rnd(44)}\n")
    r.write("u/mailchimp.js", f'MailchimpSDK\u00e9initialize = "{hexs(32)}-us12"\n')
    slack = f"xoxb-{r.rnd(11, '0123456789')}-{r.rnd(12, '0123456789')}-{r.rnd(24)}"
    r.write("u/mixed.js", code(20) + f'// İ\nconst slack = "{slack}";\n' + code(20))
    r.commit("unicode")

    # Rules whose match need not contain the keyword: keyword and match in different commits.
    big = code(300)
    r.write("fl/sg.txt", "sourcegraph instance\n" + big)
    r.commit("keyword")
    r.write("fl/sg.txt", "sourcegraph instance\n" + big + hexs(40) + "\n")
    r.commit("distant match")
    r.write("fl/fb.txt", "facebook app\n" + big)
    r.commit("keyword")
    r.write("fl/fb.txt", "facebook app\n" + big + f"{r.rnd(15, '0123456789')}|{hexs(30)}\n")
    r.commit("distant match")

    # Path-specific rules, a Kubernetes Secret built over two commits.
    r.write("k8s/secret.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\n")
    r.commit("manifest")
    r.write("k8s/secret.yaml", f"data:\n  password: {r.rnd(24)}==\n", "a")
    r.commit("manifest data")
    r.write("k8s/app.yml", f'service:\n  password: "{value()}"\n')
    r.write("infra/main.tf", f'resource "x" "y" {{\n  administrator_login_password = "{hexs(16)}"\n}}\n')
    r.write("web/f.php", f'<?php\n$freemius_secret_key = "sk_{r.rnd(29)}";\n')
    r.write("nuget.config", '<configuration><packageSourceCredentials><x><add key="ClearTextPassword" '
            f'value="{value()}" /></x></packageSourceCredentials></configuration>\n')
    r.write("certs/c.p12", "not really binary\n")
    r.write("docs/curl.md", f'    curl -H "Authorization: Bearer {value()}" https://api.example.invalid\n')
    r.commit("path rules")

    # Allowlisted paths, binaries and diff attributes, symlinks, type and mode changes, a submodule.
    r.write("yarn.lock", f"# {ghp()}\n" + code(50))
    r.write("node_modules/pkg/index.js", f'const t = "{ghp()}";\n')
    r.write("img/logo.png", f"text {ghp()}\n")
    r.write("bin/data.dat", b"\x00\x01\x02" + f'token = "{ghp()}"\n'.encode())
    r.write("bin/forced.bin", b"\x00\x00" + f'token = "{ghp()}"\n'.encode())
    r.write("txt/hidden.txt", f'token = "{ghp()}"\n')
    r.write(".gitattributes", "*.bin diff\ntxt/hidden.txt -diff\n")
    r.commit("allowlist and binaries")
    os.symlink(ghp(), r.path / "link")
    r.write("tc/file.txt", "plain\n")
    r.write("tc/run.sh", "#!/bin/sh\n")
    r.commit("symlink")
    (r.path / "tc/file.txt").unlink()
    os.symlink(f"api_key={value()}", r.path / "tc/file.txt")
    os.chmod(r.path / "tc/run.sh", 0o755)
    r.commit("type and mode change")
    r.git("update-index", "--add", "--cacheinfo", f"160000,{hexs(40)},vendor/sub")
    r.commit("submodule")

    # Large files, a long line, delta chains and similar files deltified against each other.
    large = code(60000)
    r.write("big/large.js", large)
    r.commit("large")
    r.write("big/large.js", large[:1_000_000] + f'const t = "{ghp()}";\n' + large[1_000_000:])
    r.commit("secret inside a large file")
    line = r.rnd(1_000_000, "abcdefghij ") + f' token="{value()}" ' + r.rnd(1000)
    r.write("big/oneline.min.js", line + "\n")
    r.commit("long line")
    r.write("big/oneline.min.js", line[:500_000] + "x" + line[500_000:] + "\n")
    r.commit("edit long line")
    locales = ["de", "fr", "es", "it", "nl", "pt", "sv", "pl"]
    for loc in locales:
        r.write(f"locales/{loc}.json", "{\n" + "".join(f'  "key{i}": "{loc} {i} {r.rnd(8)}",\n' for i in range(400)) + "}\n")
    r.commit("locales")
    for n in range(120):
        name = f"locales/{locales[n % 8]}.json"
        lines = r.read(name).split("\n")
        i = 1 + r.rand.randrange(len(lines) - 3)
        lines[i] = f'  "key{i}": "changed {n} {r.rnd(8)}",'
        if n == 77:
            lines[i] = f'  "apiKey": "{value()}",'
        if n == 91:
            lines.insert(i, f'  "password": "{value()}",')
        r.write(name, "\n".join(lines))
        r.commit(f"locale {n}")
    r.write("mv/a.js", code(5) + f'const t = "{ghp()}";\n' + code(5))
    r.commit("before move")
    lines = r.read("mv/a.js").split("\n")
    r.write("mv/a.js", "\n".join([lines[5]] + lines[:5] + lines[6:]))
    r.commit("moved line")

    # Side branch, evil merge, unmerged branch, orphan history and an annotated tag.
    base = r.git("rev-parse", "HEAD")
    r.git("checkout", "-q", "-b", "side")
    r.write("side/s.js", f'const t = "{ghp()}";\n')
    r.commit("side")
    r.git("checkout", "-q", "main")
    r.write("main/m.js", "x\n")
    r.commit("main")
    r.git("merge", "-q", "--no-ff", "--no-commit", "side")
    r.write("main/evil.js", f'const t = "{ghp()}";\n')
    r.commit("evil merge")
    r.git("checkout", "-q", "-b", "unmerged", base)
    r.write("unmerged/u.js", f'const t = "{ghp()}";\n')
    r.commit("unmerged")
    r.git("checkout", "-q", "--orphan", "orphan")
    r.git("rm", "-rqf", ".")
    r.write("o.txt", f'token = "{ghp()}"\n')
    r.commit("orphan")
    r.git("tag", "-a", "v1", "-m", "annotated")
    r.git("checkout", "-q", "-f", "main")
    r.write("end.txt", f"last {aws()}\n")
    r.commit("end")


def randomized(path, seed, sparse):
    """Keyword-dense files edited many times, so pack deltas split matches and context."""
    r = Repo(path, seed)
    filler = ["const token = getToken(); // auth access", "if (apiKey) { return key; }",
              "password: process.env.PASSWORD,", '  "secret": "${SECRET}",', "", "   ", "'", "=", '"',
              "export const api = createApi({ baseUrl });", "kind: ConfigMap", "İstanbul Değer"]
    secrets = set()

    def secret():
        k = r.rand.randrange(14)
        lines = [
            [f'const t = "ghp_{r.rnd(36)}";'], [f'api_key = "{r.rnd(32)}"'], ["api_key =", f'    "{r.rnd(32)}"'],
            ["token", "=", f"'{r.rnd(28)}'"], [f'AWS = "AKIA{r.rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")}"'],
            ["-----BEGIN RSA PRIVATE KEY-----"] + [r.rnd(64) for _ in range(4)] + ["-----END RSA PRIVATE KEY-----"],
            [f'sourcegraph {r.rnd(40, "0123456789abcdef")}'], [r.rnd(40, "0123456789abcdef")], ["sourcegraph"],
            [f'curl -H "Authorization: Bearer {r.rnd(30)}" https://x.invalid'], [f'password: "{r.rnd(20)}"'],
            [f'APİ_KEY = "{r.rnd(32)}"'], [f'\u212aey = "{r.rnd(32)}"'], [f"secret_token: {r.rnd(40)}"],
        ][k]
        secrets.update(lines)
        return lines

    files = {f"src/f{i}.{['js', 'yaml', 'py', 'json'][i % 4]}":
             [r.rand.choice(filler) for _ in range(r.rand.randrange(200, 3000))] for i in range(6)}
    for name, lines in files.items():
        r.write(name, "\n".join(lines) + "\n")
    r.commit("init")
    for n in range(250):
        for _ in range(r.rand.randrange(1, 4)):
            name = r.rand.choice(list(files))
            lines = files[name]
            op, i = r.rand.random(), r.rand.randrange(len(lines) + 1)
            if op < (0.04 if sparse else 0.30):
                lines[i:i] = secret()
            elif sparse and op < 0.10:
                files[name] = lines = [x for x in lines if x not in secrets]
            elif op < 0.45 and lines:
                del lines[i:i + r.rand.randrange(1, 6)]
            elif op < 0.55 and lines:
                j = r.rand.randrange(len(lines))
                block = lines[j:j + r.rand.randrange(1, 20)]
                del lines[j:j + len(block)]
                k = r.rand.randrange(len(lines) + 1)
                lines[k:k] = block
            elif op < 0.62 and lines:
                j = r.rand.randrange(len(lines))
                lines[i:i] = lines[j:j + r.rand.randrange(1, 10)]
            elif op < 0.66:
                renamed = f"src/r{n}." + name.rsplit(".", 1)[1]
                files[renamed] = lines = files.pop(name)
                (r.path / name).rename(r.path / renamed)
                name = renamed
                lines.insert(r.rand.randrange(len(lines) + 1), r.rand.choice(filler))
            else:
                lines[i:i] = [r.rand.choice(filler) for _ in range(r.rand.randrange(1, 8))]
            r.write(name, "\n".join(lines) + ("\n" if r.rand.random() < 0.9 else ""))
        r.commit(f"c{n}")
    if sparse:
        for name, lines in files.items():
            r.write(name, "\n".join(x for x in lines if x not in secrets) + "\n")
        r.commit("strip")


SCAN = r"""
set -e
cp -R /in /tmp/r
cd /tmp/r
/test-python/bin/git gc -q --prune=now
test -z "$(find .git/objects -path '*/objects/??/*')"
printf '#!/bin/sh\necho "${PAIKATA_HISTORY:-0} ${PAIKATA_SCREENED:-0} $1" >> /tmp/calls\nexec /usr/local/bin/gitleaks "$@"\n' > /tmp/gitleaks
chmod +x /tmp/gitleaks
export GITLEAKS_BIN=/tmp/gitleaks
paikata scan --offline --out /tmp/native /tmp/r > /dev/null 2>&1 || true
echo "native: $(grep ' git$' /tmp/calls)"
echo loose | /test-python/bin/git hash-object -w --stdin > /dev/null
: > /tmp/calls
paikata scan --offline --out /tmp/full /tmp/r > /dev/null 2>&1 || true
echo "full: $(grep ' git$' /tmp/calls)"
: > /tmp/calls
GIT_BIN=/test-python/bin/git paikata scan --offline --out /tmp/reference /tmp/r > /dev/null 2>&1 || true
echo "reference: $(grep ' git$' /tmp/calls)"
/test-python/bin/python3 - <<'EOF'
import json
for name in ("native", "full", "reference"):
    report = json.load(open(f"/tmp/{name}/findings.json"))
    assert not any(s.startswith("history") for s in report["failed_scopes"]), report["failed_scopes"]
    rows = sorted(json.dumps(f, sort_keys=True) for f in report["findings"] if f["scope"].startswith("history"))
    print(name, len(rows), json.dumps(rows))
EOF
"""


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    image = sys.argv[1]
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        cases = [("corpus", corpus)] + [
            (f"random-{seed}{'-sparse' if sparse else ''}", lambda p, s=seed, sp=sparse: randomized(p, s, sp))
            for seed, sparse in [(41, False), (42, False), (43, True), (44, True)]]
        for name, build in cases:
            path = Path(tmp) / name
            build(path)
            out = subprocess.run(["tests/docker-test.sh", "--network", "none", "-v", f"{path}:/in:ro",
                                  "--entrypoint", "sh", image, "-c", SCAN], capture_output=True, text=True)
            lines = out.stdout.splitlines()
            calls = dict(line.split(": ", 1) for line in lines if line.startswith(("native: ", "full: ", "reference: ")))
            reports = {line.split(" ", 1)[0]: line.split(" ", 2) for line in lines
                       if line.startswith(("native ", "full ", "reference "))}
            ok = (out.returncode == 0 and calls == {"native": "1 1 git", "full": "1 0 git", "reference": "1 0 git"}
                  and len(reports) == 3 and reports["native"][2] == reports["full"][2] == reports["reference"][2])
            count = reports.get("full", ["", "?"])[1]
            print(f"{name}: {count} history findings, {'identical' if ok else 'MISMATCH'}", flush=True)
            if not ok:
                failed = True
                print("Exit:", out.returncode, "calls:", calls, "record counts:", {k: v[1] for k, v in reports.items()})
    sys.exit(failed)


if __name__ == "__main__":
    main()
