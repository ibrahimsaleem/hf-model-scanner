import html
import json

COLORS = {"critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207", "low": "#475569", "info": "#64748b"}


def write_json(rep, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rep.to_dict(), fh, indent=2)


def write_html(rep, path):
    rows = "".join(
        f"<tr><td style='color:{COLORS[f.severity]};font-weight:700'>{f.severity}</td>"
        f"<td>{html.escape(f.code)}</td><td>{html.escape(f.file)}</td><td>{html.escape(f.message)}</td></tr>"
        for f in rep.findings
    ) or "<tr><td colspan=4>No findings.</td></tr>"
    doc = f"""<!doctype html><meta charset=utf-8><title>Scan: {html.escape(rep.target)}</title>
<style>body{{font:15px system-ui;margin:2rem;max-width:960px}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #e2e8f0;padding:.4rem .6rem;text-align:left;vertical-align:top}}</style>
<h1>{html.escape(rep.target)}</h1>
<p><b>{rep.verdict}</b> &middot; risk score {rep.score}/100 &middot; {len(rep.files)} files scanned</p>
<table><tr><th>Severity</th><th>Code</th><th>File</th><th>Finding</th></tr>{rows}</table>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
