"""The local dashboard served at http://127.0.0.1:8788/veil/.

Deliberately one self-contained string: no build step, no CDN, no fonts, no
telemetry. It reads the same ``/veil/stats`` and ``/veil/events`` endpoints any
script can, and it only ever renders hints - the raw values are not in the API
it queries, so they cannot appear here.
"""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Veil</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #fbfbfa; --panel: #ffffff; --line: #e6e4e0; --fg: #1a1a18;
    --muted: #6b6862; --accent: #b4532a; --ok: #2f7a4f;
    --crit: #c0392b; --high: #d2731c; --med: #9a7b1f; --low: #6b6862;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #14141a; --panel: #1b1b22; --line: #2b2b34; --fg: #eceaf0;
      --muted: #9b98a5; --accent: #e08b5f; --ok: #6cc48d;
      --crit: #e57373; --high: #e0a04a; --med: #cbbf6a; --low: #9b98a5;
    }
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--fg);
    font:15px/1.5 ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
  .wrap { max-width: 1020px; margin: 0 auto; padding: 40px 24px 72px; }
  header { display:flex; align-items:baseline; gap:14px; flex-wrap:wrap; margin-bottom:6px; }
  h1 { font-size:26px; margin:0; letter-spacing:-.02em; }
  .pill { font-size:12px; padding:3px 9px; border-radius:999px; border:1px solid var(--line);
    color:var(--muted); background:var(--panel); }
  .pill.live { color:var(--ok); border-color:color-mix(in srgb, var(--ok) 40%, var(--line)); }
  .sub { color:var(--muted); font-size:13px; margin:0 0 28px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:28px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px 18px; }
  .card .n { font-size:30px; font-weight:600; letter-spacing:-.03em; font-variant-numeric:tabular-nums; }
  .card .k { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; margin-top:4px; }
  h2 { font-size:13px; text-transform:uppercase; letter-spacing:.07em; color:var(--muted);
    margin:32px 0 12px; font-weight:600; }
  table { width:100%; border-collapse:collapse; font-size:13.5px; }
  .scroll { overflow-x:auto; border:1px solid var(--line); border-radius:12px; background:var(--panel); }
  th, td { text-align:left; padding:10px 14px; border-bottom:1px solid var(--line); white-space:nowrap; }
  th { color:var(--muted); font-weight:500; font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
  tr:last-child td { border-bottom:0; }
  td.num { text-align:right; font-variant-numeric:tabular-nums; }
  code { font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace; color:var(--muted); }
  .sev { font-size:11px; padding:2px 7px; border-radius:5px; border:1px solid currentColor; }
  .sev.critical{color:var(--crit)} .sev.high{color:var(--high)}
  .sev.medium{color:var(--med)} .sev.low{color:var(--low)}
  .empty { padding:28px; text-align:center; color:var(--muted); font-size:13.5px; }
  footer { margin-top:40px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Veil</h1>
    <span class="pill" id="mode">…</span>
    <span class="pill live" id="live">connecting</span>
  </header>
  <p class="sub" id="sub">Nothing on this page is a raw value. The proxy only ever records fingerprints.</p>

  <div class="grid" id="tiles"></div>

  <h2>What was caught</h2>
  <div class="scroll"><table id="types"><tbody><tr><td class="empty" colspan="3">No detections yet.</td></tr></tbody></table></div>

  <h2>Recent requests</h2>
  <div class="scroll"><table id="events"><tbody><tr><td class="empty" colspan="4">Waiting for traffic.</td></tr></tbody></table></div>

  <footer>Loopback only · mappings live in memory and are never written to disk.</footer>
</div>
<script>
const tile = (n, k) => `<div class="card"><div class="n">${n}</div><div class="k">${k}</div></div>`;
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ago = ts => { const d = Date.now()/1000 - ts;
  return d < 60 ? `${Math.max(0,Math.round(d))}s ago` : d < 3600 ? `${Math.round(d/60)}m ago` : `${Math.round(d/3600)}h ago`; };

async function tick() {
  try {
    const [s, e, h] = await Promise.all([
      fetch('/veil/stats').then(r => r.json()),
      fetch('/veil/events?limit=25').then(r => r.json()),
      fetch('/veil/health').then(r => r.json()),
    ]);
    document.getElementById('live').textContent = 'live';
    document.getElementById('mode').textContent = 'mode: ' + h.mode;

    document.getElementById('tiles').innerHTML =
        tile(s.leaks_caught, 'leaks caught')
      + tile(s.requests, 'requests')
      + tile(s.requests_with_findings, 'requests with findings')
      + tile(s.requests_blocked, 'blocked')
      + tile(s.tokens_restored, 'tokens restored')
      + tile((s.bytes_scanned/1048576).toFixed(1) + ' MB', 'scanned');

    const types = Object.entries(s.by_type);
    const total = types.reduce((a, [, v]) => a + v, 0) || 1;
    document.getElementById('types').innerHTML = types.length
      ? '<thead><tr><th>Detector</th><th class="num">Count</th><th class="num">Share</th></tr></thead><tbody>'
        + types.map(([k, v]) => `<tr><td><code>${esc(k)}</code></td>`
            + `<td class="num">${v}</td>`
            + `<td class="num">${(100 * v / total).toFixed(0)}%</td></tr>`).join('')
        + '</tbody>'
      : '<tbody><tr><td class="empty" colspan="3">No detections yet.</td></tr></tbody>';

    const rows = (e.events || []).flatMap(ev => ev.findings.map(f => `<tr>
        <td>${ago(ev.ts)}</td>
        <td><span class="sev ${esc(f.severity||'high')}">${esc(f.severity||'high')}</span></td>
        <td>${esc(f.label || f.type)}</td>
        <td><code>${esc(f.hint)}</code>${ev.blocked ? ' · blocked' : ''}</td></tr>`));
    document.getElementById('events').innerHTML = rows.length
      ? '<thead><tr><th>When</th><th>Severity</th><th>Detector</th><th>Fingerprint</th></tr></thead><tbody>'
        + rows.join('') + '</tbody>'
      : '<tbody><tr><td class="empty" colspan="4">Waiting for traffic.</td></tr></tbody>';
  } catch (err) {
    document.getElementById('live').textContent = 'offline';
  }
}
tick(); setInterval(tick, 2000);
</script>
</body>
</html>
"""
