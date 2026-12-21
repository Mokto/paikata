"""Run inside the scanner image: serve /site, scan it with the pinned ZAP plan, write /out."""
import json, shutil, socket, subprocess, sys, time
from pathlib import Path

origin = "http://127.0.0.1:8081"
out = Path("/out")
for stale in out.glob("*"):
    if stale.name != "oracle.log":
        stale.unlink()
server = subprocess.Popen([sys.executable, "/harness/server.py", "/site", "8081", out / "requests.jsonl"])
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", 8081), 1).close()
        break
    except OSError:
        time.sleep(0.05)
work = Path("/tmp/zap")
work.mkdir()
# Must match the plan built by `Passive::run` in engine/src/web.rs.
plan = {
    "env": {"contexts": [{"name": "site", "urls": [origin + "/"]}],
            "parameters": {"failOnError": True, "failOnWarning": False}},
    "jobs": [
        {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True}},
        {"type": "spider", "parameters": {"context": "site", "maxDuration": 1, "maxDepth": 3,
            "maxChildren": 15, "threadCount": 1, "processForm": False, "postForm": False}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
        {"type": "report", "parameters": {"template": "traditional-json", "reportDir": str(work),
            "reportFile": "report.json", "displayReport": False}},
    ],
}
(work / "plan.yaml").write_text(json.dumps(plan))
subprocess.run(["zap.sh", "-cmd", "-silent", "-notel", "-config", "callhome.tel.enabled=false",
                "-config", "pscans.threads=1", "-dir", work / "home", "-autorun", work / "plan.yaml"],
               cwd=work, check=True, timeout=300)
server.terminate()
report = json.loads((work / "report.json").read_bytes())
for key in ("@generated", "created"):
    report.pop(key, None)
(out / "zap.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n")
subprocess.run(["paikata", "web", origin, "--zap-report", work / "report.json", "--out", work / "out"],
               check=True, timeout=60)
for name in ("findings.json", "findings.sarif"):
    shutil.copyfile(work / "out" / name, out / name)
