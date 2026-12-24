import argparse
import os
import sys
import tempfile

from .fetch import fetch_repo
from .report import write_html, write_json
from .scanner import scan_dir


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hf-model-scanner", description="Static scan of a model directory or a public HF repo")
    ap.add_argument("target", help="local directory, or hf:<owner>/<repo>")
    ap.add_argument("--out", default="reports", help="directory for report .json/.html")
    ap.add_argument("--max-file-mb", type=int, default=200)
    ap.add_argument("--fail-on", choices=["critical", "high", "medium"], default=None,
                    help="exit 1 if any finding at or above this severity")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    if a.target.startswith("hf:"):
        repo = a.target[3:]
        with tempfile.TemporaryDirectory() as tmp:
            fetched, skipped = fetch_repo(repo, tmp, a.max_file_mb * 1024 * 1024)
            rep = scan_dir(tmp, target=repo)
        stem = repo.replace("/", "__")
        for p, n in skipped:
            print(f"skipped (over size cap): {p} ({n} bytes)", file=sys.stderr)
    else:
        rep = scan_dir(a.target)
        stem = os.path.basename(os.path.abspath(a.target))
    write_json(rep, os.path.join(a.out, f"{stem}.json"))
    write_html(rep, os.path.join(a.out, f"{stem}.html"))
    print(f"{rep.target}: {rep.verdict}, score {rep.score}/100, {len(rep.findings)} findings")
    order = ["medium", "high", "critical"]
    if a.fail_on and any(order.index(f.severity) >= order.index(a.fail_on) for f in rep.findings if f.severity in order):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
