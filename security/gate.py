"""Block every new CWE alert, every HIGH alert, and any incomplete scan."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def main():
    root = Path("src/click")
    files = {f.as_posix() for f in root.rglob("*.py")}
    if not files or not (root / "__init__.py").is_file():
        print("ERROR: missing Click sources", file=sys.stderr)
        return 2
    result = subprocess.run([sys.executable, "-m", "bandit", "-q", "-r", "-f", "json", str(root)],
                            stdout=subprocess.PIPE)
    if result.returncode not in (0, 1):
        return 2
    report = json.loads(result.stdout)
    scanned = {Path(p).as_posix() for p in report["metrics"] if p != "_totals"}
    if report["errors"] or scanned != files:
        print("ERROR: incomplete Bandit scan", report["errors"], sorted(files ^ scanned))
        return 2
    allowed = json.loads(Path(__file__).with_name("reviewed_low.json").read_text(encoding="utf-8"))
    allowed_keys = {(x["file"], x["line"], x["rule"], x["context_sha256"]) for x in allowed}
    alerts = report["results"]
    blocked = []
    for alert in alerts:
        cwe = alert.get("issue_cwe", {}).get("id")
        snippet = alert["code"].replace("\r\n", "\n")
        key = (Path(alert["filename"]).as_posix(), alert["line_number"], alert["test_id"],
               hashlib.sha256(snippet.encode("utf-8")).hexdigest())
        reviewed_low = alert["issue_severity"] == "LOW" and key in allowed_keys
        if alert["issue_severity"] == "HIGH" or (cwe and not reviewed_low):
            blocked.append(alert)
            print(f"{alert['issue_severity']} CWE-{cwe} {alert['test_id']} "
                  f"{alert['filename']}:{alert['line_number']} {alert['issue_text']}")
    print(f"Files: {len(scanned)} | Bandit findings: {len(alerts)} | Blocking: {len(blocked)}")
    return int(bool(blocked))


if __name__ == "__main__":
    sys.exit(main())
