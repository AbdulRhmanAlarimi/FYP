#!/usr/bin/env python3
"""Generate a standalone HTML report from the RASP evaluation artifacts.

Reads confusion_matrices.json (plus sessions.csv when present) and writes
<out>/report.html with overall metrics, per-scenario metrics, per-attack
metrics and a confusion matrix for every group.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.join(HERE, "..", "results", "rasp_performance")


def parse_args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", default=DEFAULT_OUT, help="results directory")
    p.add_argument("--html", default="", help="output path (default <out>/report.html)")
    return p.parse_args()


def esc(value):
    return html.escape(str(value if value is not None else ""))


def pct(value):
    try:
        return f"{float(value) * 100:.1f}%"
    except (TypeError, ValueError):
        return "n/a"


def metric_class(value, higher_better=True):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return ""
    if higher_better:
        if v >= 0.8:
            return "good"
        if v >= 0.5:
            return "warn"
        return "bad"
    if v <= 0.1:
        return "good"
    if v <= 0.3:
        return "warn"
    return "bad"


def matrix_cells(matrix):
    try:
        tn, fp = matrix[0]
        fn, tp = matrix[1]
    except (IndexError, TypeError, ValueError):
        return 0, 0, 0, 0
    return int(tn), int(fp), int(fn), int(tp)


def confusion_matrix_html(row):
    tn, fp, fn, tp = matrix_cells(row.get("matrix"))
    total = tn + fp + fn + tp
    return f"""
    <table class="matrix">
      <thead>
        <tr><th></th><th>Predicted benign</th><th>Predicted attack</th></tr>
      </thead>
      <tbody>
        <tr><th>True benign</th><td class="cell tn">{tn}</td><td class="cell fp">{fp}</td></tr>
        <tr><th>True attack</th><td class="cell fn">{fn}</td><td class="cell tp">{tp}</td></tr>
      </tbody>
      <tfoot><tr><th>Total</th><td colspan="2">{total}</td></tr></tfoot>
    </table>"""


def metrics_table(rows, empty_msg="No rows."):
    if not rows:
        return f'<p class="muted">{esc(empty_msg)}</p>'
    body = []
    for r in rows:
        body.append(f"""
        <tr>
          <td class="group">{esc(r.get('group'))}</td>
          <td class="desc">{esc(r.get('description'))}</td>
          <td>{int(r.get('n_attack', 0))}</td>
          <td>{int(r.get('n_benign', 0))}</td>
          <td class="tp">{int(r.get('tp', 0))}</td>
          <td class="fp">{int(r.get('fp', 0))}</td>
          <td class="tn">{int(r.get('tn', 0))}</td>
          <td class="fn">{int(r.get('fn', 0))}</td>
          <td class="{metric_class(r.get('accuracy'))}">{pct(r.get('accuracy'))}</td>
          <td class="{metric_class(r.get('precision'))}">{pct(r.get('precision'))}</td>
          <td class="{metric_class(r.get('fpr'), higher_better=False)}">{pct(r.get('fpr'))}</td>
          <td class="{metric_class(r.get('recall'))}">{pct(r.get('recall'))}</td>
          <td class="{metric_class(r.get('f1'))}">{pct(r.get('f1'))}</td>
        </tr>""")
    return f"""
    <div class="table-wrap">
    <table class="metrics">
      <thead>
        <tr>
          <th>Group</th><th>Description</th><th>Sessions (attack)</th><th>Sessions (benign)</th>
          <th>TP</th><th>FP</th><th>TN</th><th>FN</th>
          <th>Accuracy</th><th>Precision</th><th>FPR</th><th>Recall</th><th>F1</th>
        </tr>
      </thead>
      <tbody>{''.join(body)}</tbody>
    </table>
    </div>"""


def summary_cards(row):
    tn, fp, fn, tp = matrix_cells(row.get("matrix"))
    cards = [
        ("Accuracy", pct(row.get("accuracy")), metric_class(row.get("accuracy"))),
        ("Precision", pct(row.get("precision")), metric_class(row.get("precision"))),
        ("Recall", pct(row.get("recall")), metric_class(row.get("recall"))),
        ("FPR", pct(row.get("fpr")), metric_class(row.get("fpr"), higher_better=False)),
        ("F1", pct(row.get("f1")), metric_class(row.get("f1"))),
        ("TP", tp, "good"),
        ("FP", fp, "bad" if fp else "good"),
        ("TN", tn, "good"),
        ("FN", fn, "bad" if fn else "good"),
    ]
    return "".join(
        f'<div class="card"><div class="card-label">{esc(label)}</div>'
        f'<div class="card-value {cls}">{esc(value)}</div></div>'
        for label, value, cls in cards
    )


def load_sessions(out_dir):
    path = os.path.join(out_dir, "sessions.csv")
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def sessions_table(sessions):
    if not sessions:
        return '<p class="muted">sessions.csv not found.</p>'
    body = []
    for r in sessions:
        state = "DETECTED" if str(r.get("detected")) == "True" else (
            "skip" if str(r.get("valid")) != "True" else "clean")
        cls = {"DETECTED": "fp", "skip": "fn", "clean": "tn"}[state]
        err_lines = (r.get("error") or "").splitlines()
        err = err_lines[0][:120] if err_lines else ""
        body.append(f"""
        <tr>
          <td>{esc(r.get('session_id'))}</td>
          <td>{esc(r.get('phase'))}</td>
          <td>{esc(r.get('scenario'))}</td>
          <td>{esc(r.get('attack_name'))}</td>
          <td>{esc(r.get('mode'))}</td>
          <td>{esc(r.get('label'))}</td>
          <td class="{cls}">{esc(state)}</td>
          <td class="num">{esc(r.get('n_detected'))}</td>
          <td class="err">{esc(err)}</td>
        </tr>""")
    return f"""
    <div class="table-wrap">
    <table class="metrics sessions">
      <thead><tr><th>Session</th><th>Phase</th><th>Scenario</th><th>Attack</th>
      <th>Mode</th><th>Label</th><th>State</th><th>Detections</th><th>Error</th></tr></thead>
      <tbody>{''.join(body)}</tbody>
    </table>
    </div>"""


CSS = """
:root{--bg:#f5f7fb;--panel:#fff;--ink:#1b2330;--muted:#6b7684;--line:#dde3ec;
--good:#1a7f37;--warn:#b26a00;--bad:#b42318;--accent:#2457d6;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}
header{background:linear-gradient(120deg,#163a8f,#2457d6);color:#fff;padding:28px 32px}
header h1{margin:0 0 6px;font-size:26px}
header .sub{opacity:.85;font-size:13px}
main{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
section{margin:30px 0}
h2{font-size:19px;margin:0 0 12px;border-left:4px solid var(--accent);padding-left:10px}
h3{font-size:15px;margin:18px 0 8px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px;
box-shadow:0 1px 2px rgba(20,30,60,.05)}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px 24px;font-size:13px}
.meta b{color:var(--muted);font-weight:600;display:inline-block;min-width:120px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:6px 0 4px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;text-align:center}
.card-label{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card-value{font-size:24px;font-weight:700;margin-top:4px}
.table-wrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
thead th{background:#eef2fa;color:#33405a;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
tbody tr:hover{background:#f8faff}
td.desc{white-space:normal;min-width:180px;color:#465160}
td.group{font-weight:600}
td.num{text-align:right}
td.err{white-space:normal;color:var(--muted);font-size:12px}
.good{color:var(--good);font-weight:600}
.warn{color:var(--warn);font-weight:600}
.bad{color:var(--bad);font-weight:600}
.muted{color:var(--muted)}
table.matrix{width:auto;min-width:290px}
table.matrix th,table.matrix td{text-align:center;padding:10px 16px}
table.matrix tbody th,table.matrix thead th{background:#eef2fa}
.cell{font-size:18px;font-weight:700}
.tn{background:#eaf6ee;color:var(--good)}
.tp{background:#eaf6ee;color:var(--good)}
.fp{background:#fdecea;color:var(--bad)}
.fn{background:#fdf1e6;color:var(--warn)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
.matrix-card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.matrix-card h4{margin:0 0 8px;font-size:14px}
.matrix-card .sub{color:var(--muted);font-size:12px;margin-bottom:8px}
footer{color:var(--muted);font-size:12px;text-align:center;padding:20px}
"""


def generate(out, html_path=""):
    out_dir = os.path.abspath(out)
    json_path = os.path.join(out_dir, "confusion_matrices.json")
    if not os.path.exists(json_path):
        raise SystemExit(f"missing {json_path}; run the evaluation first")
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)

    meta = data.get("meta", {})
    groups = data.get("groups", {})
    per_attack = data.get("per_attack", [])
    sessions = load_sessions(out_dir)

    all_row = groups.get("ALL", {})
    general_rows = [groups[k] for k in ("ALL", "GENERAL", "MIXED") if k in groups]
    scenario_rows = [r for g, r in groups.items() if g.startswith("AS-")]

    total = meta.get("n_sessions", len(sessions))
    valid = meta.get("n_valid", 0)
    skipped = meta.get("n_invalid", max(0, total - valid))

    matrix_cards = "".join(
        f"""
        <div class="matrix-card">
          <h4>{esc(r.get('group'))}</h4>
          <div class="sub">{esc(r.get('description'))}</div>
          {confusion_matrix_html(r)}
        </div>"""
        for r in general_rows + scenario_rows + per_attack
    )

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IntelliRASP Evaluation Report</title>
<style>{CSS}</style></head>
<body>
<header>
  <h1>IntelliRASP On-Device Evaluation</h1>
  <div class="sub">Detection performance by abuse scenario and attack variant &middot; generated {esc(generated)}</div>
</header>
<main>

<section>
  <h2>Run summary</h2>
  <div class="panel meta">
    <div><b>Generated</b>{esc(meta.get('generated_at', generated))}</div>
    <div><b>Response source</b>{esc(meta.get('response_source', 'on-device alerts.jsonl'))}</div>
    <div><b>Sessions</b>{esc(total)} total / {esc(valid)} valid / {esc(skipped)} skipped</div>
    <div><b>Benign sessions</b>{esc(meta.get('benign_sessions', ''))}</div>
    <div><b>Detection actions</b>{esc(', '.join(meta.get('detection_actions', [])))}</div>
    <div><b>Baseline rules</b>{esc(', '.join(meta.get('baseline_rules', [])) or 'none')}</div>
    <div><b>Excluded attacks</b>{esc(', '.join(meta.get('excluded_attacks', [])) or 'none')}</div>
    <div><b>Base seed</b>{esc(meta.get('base_seed', ''))}</div>
  </div>
</section>

<section>
  <h2>Overall performance (ALL sessions)</h2>
  <div class="cards">{summary_cards(all_row)}</div>
  <div class="panel" style="margin-top:16px">
    <h3>General confusion matrix</h3>
    {confusion_matrix_html(all_row)}
    <p class="muted">Rows are the true label, columns are the predicted label.
    TP = attack detected, TN = benign clean, FP = benign flagged, FN = attack missed.</p>
  </div>
</section>

<section>
  <h2>General metrics</h2>
  {metrics_table(general_rows)}
</section>

<section>
  <h2>Per-scenario metrics</h2>
  {metrics_table(scenario_rows)}
</section>

<section>
  <h2>Per-attack metrics</h2>
  {metrics_table(per_attack)}
</section>

<section>
  <h2>Confusion matrices per group and attack</h2>
  <div class="grid2">{matrix_cards}</div>
</section>

<section>
  <h2>Session log</h2>
  {sessions_table(sessions)}
</section>

</main>
<footer>IntelliRASP evaluation &middot; on-device RULE + ML responses only</footer>
</body></html>
"""

    html_path = html_path or os.path.join(out_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(report)
    return html_path


def main():
    args = parse_args()
    html_path = generate(args.out, args.html)
    print(f">> wrote {html_path}")


if __name__ == "__main__":
    main()
