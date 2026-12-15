import collections, json, subprocess, sys, tempfile, time
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from threading import Thread

class Q(SimpleHTTPRequestHandler):
    def log_message(self, *a): pass

expected = {"10038-1", "10020-1", "10021", "10036-2"}
summary = collections.Counter()
for i in range(int(sys.argv[1])):
    with tempfile.TemporaryDirectory() as site_root, tempfile.TemporaryDirectory() as root:
        Path(site_root, "index.html").write_text("<html><body>Fixture</body></html>")
        with HTTPServer(("127.0.0.1", 0), partial(Q, directory=site_root)) as s:
            Thread(target=s.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{s.server_port}"
            plan = {"env": {"contexts": [{"name": "site", "urls": [url + "/"]}],
                            "parameters": {"failOnError": True, "failOnWarning": False}},
                    "jobs": [{"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True}},
                             {"type": "spider", "parameters": {"context": "site", "maxDuration": 1, "maxDepth": 3,
                                                               "maxChildren": 15, "threadCount": 1,
                                                               "processForm": False, "postForm": False}},
                             {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
                             {"type": "report", "parameters": {"template": "traditional-json", "reportDir": root,
                                                               "reportFile": "report.json", "displayReport": False}}]}
            Path(root, "plan.yaml").write_text(json.dumps(plan))
            t0 = time.time()
            p = subprocess.run(["zap.sh", "-cmd", "-silent", "-notel", "-config", "callhome.tel.enabled=false",
                                "-dir", root + "/home", "-autorun", root + "/plan.yaml"],
                               cwd=root, capture_output=True, text=True, timeout=300)
            r = json.loads(Path(root, "report.json").read_text())
            alerts = {a["alertRef"]: sorted({x["uri"].split(str(s.server_port))[1] for x in a["instances"]})
                      for site in r["site"] for a in site["alerts"]}
            missing = sorted(expected - alerts.keys())
            summary[tuple(missing)] += 1
            print(i, round(time.time() - t0, 1), "missing", missing, alerts, flush=True)
            if missing:
                print(p.stdout[-3000:])
                log = Path(root, "home/zap.log")
                if log.exists():
                    print("\n".join(l for l in log.read_text().splitlines()
                                    if any(w in l for w in ("WARN", "ERROR", "pscan", "PassiveScan", "Job ")))[-6000:])
print("SUMMARY", dict(summary), flush=True)
