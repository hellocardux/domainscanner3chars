from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path

from .storage import Storage


def export_html_report(storage: Storage, scan_id: int, output_path: Path) -> None:
    run = storage.get_scan_run(scan_id)
    if run is None:
        raise ValueError(f"Scan #{scan_id} non trovata")

    kpi = storage.get_kpi_payload(scan_id)

    status_counts = kpi["status_counts"]
    latency = kpi["latency_stats"]
    by_tld = kpi["by_tld"]
    confidence = kpi["confidence_counts"]
    http_counts = kpi["http_counts"]
    top_errors = kpi["top_errors"]
    attempts = kpi["attempt_counts"]
    available_domains = kpi["available_domains"]

    title = f"DomainScanner Report - Scan #{scan_id}"

    tld_rows = "\n".join(
        f"""
        <tr>
          <td>.{escape(tld)}</td>
          <td>{counts.get('available', 0)}</td>
          <td>{counts.get('registered', 0)}</td>
          <td>{counts.get('uncertain', 0)}</td>
          <td>{counts.get('error', 0)}</td>
        </tr>
        """
        for tld, counts in sorted(by_tld.items())
    )

    confidence_rows = "\n".join(
        f"<tr><td>{escape(str(level))}</td><td>{count}</td></tr>" for level, count in confidence.items()
    )

    http_rows = "\n".join(
        f"<tr><td>{escape(str(item['http_status']))}</td><td>{item['count']}</td></tr>" for item in http_counts
    )

    attempt_rows = "\n".join(
        f"<tr><td>{item['attempt']}</td><td>{item['count']}</td></tr>" for item in attempts
    )

    error_rows = "\n".join(
        f"<tr><td>{escape(str(item['error']))}</td><td>{item['count']}</td></tr>" for item in top_errors
    )

    available_list_items = "\n".join(f"<li>{escape(domain)}</li>" for domain in available_domains)

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = f"""<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{escape(title)}</title>
  <style>
    :root {{
      --bg: #0e1116;
      --card: #151a22;
      --card-2: #1c2330;
      --text: #e8ecf1;
      --muted: #9ea9bb;
      --line: #2a3342;
      --ok: #1fbf75;
      --warn: #f2a93b;
      --err: #e75858;
      --accent: #3f8cff;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: "Segoe UI", Arial, sans-serif; color: var(--text); background: radial-gradient(circle at top right, #1b2740, var(--bg)); }}
    .wrap {{ max-width: 1220px; margin: 28px auto; padding: 0 18px 40px; }}
    h1 {{ margin: 0 0 6px; font-size: 30px; }}
    .sub {{ color: var(--muted); margin-bottom: 18px; }}
    .grid {{ display: grid; gap: 12px; grid-template-columns: repeat(5, minmax(150px, 1fr)); }}
    .card {{ background: linear-gradient(180deg, var(--card), var(--card-2)); border: 1px solid var(--line); border-radius: 12px; padding: 14px; }}
    .label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .06em; }}
    .kpi {{ font-size: 28px; font-weight: 700; margin-top: 8px; }}
    .ok {{ color: var(--ok); }}
    .warn {{ color: var(--warn); }}
    .err {{ color: var(--err); }}
    .section {{ margin-top: 18px; }}
    h2 {{ font-size: 18px; margin: 0 0 10px; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--line); text-align: left; font-size: 14px; }}
    th {{ background: #111722; color: #c8d3e6; font-weight: 600; }}
    tr:last-child td {{ border-bottom: none; }}
    .cols-2 {{ display: grid; gap: 12px; grid-template-columns: 1fr 1fr; }}
    ul {{ margin: 8px 0 0; padding-left: 18px; max-height: 280px; overflow: auto; }}
    li {{ margin-bottom: 4px; }}
    .meta {{ margin-top: 12px; color: var(--muted); font-size: 13px; }}
    @media (max-width: 1000px) {{
      .grid {{ grid-template-columns: repeat(2, minmax(140px, 1fr)); }}
      .cols-2 {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>{escape(title)}</h1>
    <div class="sub">Scan type: <b>{escape(run.scan_type)}</b> | mode: <b>{escape(run.mode)}</b> | started: <b>{escape(run.started_at)}</b> | finished: <b>{escape(str(run.finished_at))}</b></div>

    <div class="grid">
      <div class="card"><div class="label">Totale Check</div><div class="kpi">{kpi['total']}</div></div>
      <div class="card"><div class="label">Available</div><div class="kpi ok">{status_counts['available']}</div></div>
      <div class="card"><div class="label">Registered</div><div class="kpi">{status_counts['registered']}</div></div>
      <div class="card"><div class="label">Uncertain</div><div class="kpi warn">{status_counts['uncertain']}</div></div>
      <div class="card"><div class="label">Errors</div><div class="kpi err">{status_counts['error']}</div></div>
    </div>

    <div class="grid section">
      <div class="card"><div class="label">Coverage % (avail+reg)</div><div class="kpi">{kpi['coverage_pct']}%</div></div>
      <div class="card"><div class="label">Available %</div><div class="kpi ok">{kpi['available_pct']}%</div></div>
      <div class="card"><div class="label">Uncertain %</div><div class="kpi warn">{kpi['uncertain_pct']}%</div></div>
      <div class="card"><div class="label">Avg Latency</div><div class="kpi">{_fmt(latency['avg'])} ms</div></div>
      <div class="card"><div class="label">P95 Latency</div><div class="kpi">{_fmt(latency['p95'])} ms</div></div>
    </div>

    <div class="section">
      <h2>Breakdown per TLD</h2>
      <table>
        <thead><tr><th>TLD</th><th>available</th><th>registered</th><th>uncertain</th><th>error</th></tr></thead>
        <tbody>{tld_rows}</tbody>
      </table>
    </div>

    <div class="cols-2 section">
      <div>
        <h2>Distribuzione Confidence</h2>
        <table><thead><tr><th>confidence</th><th>count</th></tr></thead><tbody>{confidence_rows}</tbody></table>
      </div>
      <div>
        <h2>Distribuzione Tentativi</h2>
        <table><thead><tr><th>attempt</th><th>count</th></tr></thead><tbody>{attempt_rows}</tbody></table>
      </div>
    </div>

    <div class="cols-2 section">
      <div>
        <h2>Top HTTP Status</h2>
        <table><thead><tr><th>http_status</th><th>count</th></tr></thead><tbody>{http_rows}</tbody></table>
      </div>
      <div>
        <h2>Top Errori</h2>
        <table><thead><tr><th>error</th><th>count</th></tr></thead><tbody>{error_rows}</tbody></table>
      </div>
    </div>

    <div class="section card">
      <h2 style="margin-top:0">Domini Available (sample max 120)</h2>
      <ul>{available_list_items}</ul>
      <div class="meta">Generato il {escape(generated_at)}</div>
    </div>
  </div>
</body>
</html>
"""

    output_path.write_text(html, encoding="utf-8")


def _fmt(value: object) -> str:
    if value is None:
        return "-"
    return str(value)
