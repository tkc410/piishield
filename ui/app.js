// piishield view. Vanilla JS, no dependencies.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const PH = /<[A-Z]+_\d+>/g;
let POLICY = null;
let CASES = [];
let current = null;
let busy = false;
let timer = null;

async function api(path, body) {
  const res = await fetch(path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}
function err(box, e) { const b = $(box); if (!e) { b.classList.add('hidden'); return; } b.textContent = e.message || String(e); b.classList.remove('hidden'); }
const f3 = (x) => (x == null ? 'n/a' : x.toFixed(3));
const sw = (t) => `<span class="sw" style="background:var(--t-${esc(t)})"></span>`;

// ---------- sidebar ----------
function renderPolicy() {
  $('policy').innerHTML = POLICY.types.map((t) => `<label for="p-${t}">${sw(t)}${esc(t)}${POLICY.weak.includes(t) ? ' <span class="weak">WEAK</span>' : ''}</label>
    <select id="p-${t}" data-type="${t}">${POLICY.choices.map((a) => `<option value="${a}" ${POLICY.actions[t] === a ? 'selected' : ''}>${a}</option>`).join('')}</select>`).join('');
  $('legend').innerHTML = POLICY.types.map((t) => `<span>${sw(t)}${esc(t)}</span>`).join('') + '<span><mark class="block">&nbsp;block&nbsp;</mark></span><span><mark class="allow">&nbsp;allow&nbsp;</mark></span>';
}
function renderCases() {
  $('cases').innerHTML = CASES.map((c) => `<button class="item" type="button" data-case="${esc(c.id)}" ${c.id === current ? 'aria-current="true"' : ''}>
    <span class="t">${esc(c.id)}</span><span class="s">${esc(c.title)}</span></button>`).join('');
}
function pickCase(id) {
  const c = CASES.find((x) => x.id === id);
  if (!c) return;
  current = id;
  $('text').value = c.text;
  $('sys').textContent = c.system;
  $('mode').value = c.mode;
  $('stream').checked = c.stream;
  renderCases();
  run();
}
const policyOverrides = () => Object.fromEntries([...document.querySelectorAll('#policy select')].map((s) => [s.dataset.type, s.value]));

// ---------- rendering ----------
function highlightOriginal(text, findings) {
  let out = ''; let last = 0;
  for (const f of [...findings].sort((a, b) => a.start - b.start)) {
    out += esc(text.slice(last, f.start));
    const tip = `${f.type} · ${f.detector} · ${f.validator} · confidence ${f.confidence} · ${f.action}${f.placeholder ? ' → ' + f.placeholder : ''} · line ${f.line}, col ${f.column}`;
    out += `<mark class="${f.action === 'mask' ? '' : esc(f.action)}" style="background:var(--t-${esc(f.type)})" title="${esc(tip)}">${esc(text.slice(f.start, f.end))}</mark>`;
    last = f.end;
  }
  return out + esc(text.slice(last));
}
const highlightPlaceholders = (s) => esc(s).replace(/&lt;([A-Z]+)_(\d+)&gt;/g, (m, t) => `<mark class="ph" style="background:var(--t-${t})" title="placeholder">${m}</mark>`);
function renderSegments(segs) {
  return segs.map((s) => {
    if (s.kind === 'restored') return `<mark class="restored" title="${esc(s.placeholder)}${s.as_written !== s.placeholder ? ` (model wrote ${s.as_written})` : ''}">${esc(s.text)}</mark>`;
    if (s.kind === 'unknown') return `<mark class="unknown" title="${esc(s.placeholder)} was never issued in this session: left as written, not guessed">${esc(s.text)}</mark>`;
    return esc(s.text);
  }).join('');
}

function render(r, text) {
  const counts = (o) => Object.entries(o || {}).map(([t, n]) => `${t}×${n}`).join(' ');
  if (r.status === 'blocked') {
    $('status').innerHTML = `<div class="status blocked">BLOCKED · prompt not sent to the model
      <div class="sub">${r.blocked.map((b) => `<b>${esc(b.type)}</b> at line ${b.line}, column ${b.column} <span class="hint">(${esc(b.detector)}: ${esc(b.validator)})</span>`).join('<br>')}
      <br><span class="hint">The value is not shown in the log or receipt. Switch the type to mask or allow in the policy to send.</span></div></div>`;
  } else {
    const rep = r.restore;
    $('status').innerHTML = `<div class="status sent">Sent · ${esc(counts(r.entry.masked)) || 'nothing'} masked${Object.keys(r.entry.allowed || {}).length ? ` · ${esc(counts(r.entry.allowed))} allowed (sent as-is)` : ''}
      <div class="sub">${rep.restored} placeholder${rep.restored === 1 ? '' : 's'} restored (${rep.exact} exact, ${rep.tolerant.length} tolerant)${rep.unknown.length ? ` · <b style="color:var(--bad)">${rep.unknown.length} unknown flagged: ${esc(rep.unknown.map((u) => u.as_written).join(', '))}</b>` : ''}</div></div>`;
  }
  const sentPane = r.sent
    ? r.sent.map((m) => `<div class="txt"><span class="hint">[${esc(m.role)}]</span> ${highlightPlaceholders(m.content)}</div>`).join('')
    : '<div class="hint">Nothing was sent.</div>';
  const replyPane = r.status === 'sent'
    ? `<div class="txt">${renderSegments(r.segments)}</div><div class="txt"><span class="hint">model wrote:</span>\n${highlightPlaceholders(r.model_text)}</div>`
    : '<div class="hint">No call, no reply.</div>';
  $('panes').innerHTML = `
    <section class="pane"><h4>Original <small>· stays here · ${r.findings.length} span${r.findings.length === 1 ? '' : 's'}</small></h4><div class="txt">${highlightOriginal(text, r.findings)}</div></section>
    <section class="pane"><h4>Sent to model <small>· ${esc(r.model)}</small></h4>${sentPane}</section>
    <section class="pane"><h4>Restored reply <small>· what the user sees</small></h4>${replyPane}</section>`;
  let det = `<section class="card" style="margin-top:14px"><h3>Findings <small>· hover a span above for the same detail</small></h3>
    <table><tr><th>type</th><th>where</th><th>detector</th><th>validator</th><th class="num">conf.</th><th>action</th><th>placeholder</th></tr>
    ${r.findings.map((f) => `<tr><td>${sw(f.type)} ${esc(f.type)}</td><td class="mono">L${f.line}:C${f.column}</td><td class="mono">${esc(f.detector)}</td><td>${esc(f.validator)}</td><td class="num">${f.confidence}</td><td><span class="pill ${esc(f.action)}">${esc(f.action)}</span></td><td class="mono">${esc(f.placeholder || '')}</td></tr>`).join('') || '<tr><td colspan="7" class="hint">Nothing detected.</td></tr>'}</table></section>`;
  if (r.status === 'sent' && (r.chunks || r.restore.tolerant.length || r.restore.unknown.length)) {
    const held = new Set((r.held || []).filter((h) => /^[<&[\\]/.test(h)));
    const chunks = r.chunks ? `<p class="hint" style="margin:0 0 6px">${r.chunks.length} chunks; a placeholder split across chunks is held until complete${held.size ? ` (held: ${[...held].map((h) => `<code>${esc(h)}</code>`).join(', ')})` : ''}.</p>
      <div class="chunks">${r.chunks.map((c) => `<span class="${[...held].some((h) => h.startsWith(c) || c.startsWith(h)) ? 'held' : ''}">${esc(c.replace(/\n/g, '⏎'))}</span>`).join('')}</div>` : '';
    det += `<div class="grid2"><section class="card"><h3>Tolerant restore</h3>
      <table><tr><th>model wrote</th><th>read as</th></tr>${r.restore.tolerant.map((t) => `<tr><td class="mono">${esc(t.as_written)}</td><td class="mono">${esc(t.placeholder)}</td></tr>`).join('') || '<tr><td colspan="2" class="hint">All placeholders came back exactly.</td></tr>'}
      ${r.restore.unknown.map((u) => `<tr><td class="mono"><mark class="unknown">${esc(u.as_written)}</mark></td><td>never issued: <b>flagged, not guessed</b></td></tr>`).join('')}</table></section>
      <section class="card"><h3>Stream</h3>${chunks || '<span class="hint">Single reply (turn on streaming in the sidebar).</span>'}</section></div>`;
  }
  $('details').innerHTML = det;
}

async function renderEgress() {
  const rows = await api('/api/egress');
  const c = (o) => Object.entries(o || {}).map(([t, n]) => `${esc(t)}×${n}`).join(' ');
  $('egress').innerHTML = rows.length ? `<table><tr><th>time</th><th>call</th><th>status</th><th>masked</th><th>allowed</th><th>blocked</th><th>restore</th><th>sha256 of what was sent</th></tr>
    ${rows.map((e) => `<tr><td class="mono">${esc(e.ts.slice(11, 19))}</td><td class="mono">${esc(e.call_id)}</td><td><span class="pill ${esc(e.status)}">${esc(e.status)}</span></td>
    <td class="mono">${c(e.masked)}</td><td class="mono">${c(e.allowed)}</td><td class="mono">${c(e.blocked)}${e.blocked_at?.length ? ` <span class="hint">${e.blocked_at.map((b) => `L${b.line}:C${b.column}`).join(' ')}</span>` : ''}</td>
    <td class="mono">${e.restore ? `${e.restore.restored} back, ${e.restore.tolerant} tolerant${e.restore.unknown.length ? `, <b style="color:var(--bad)">unknown ${esc(e.restore.unknown.join(' '))}</b>` : ''}` : ''}</td>
    <td class="mono">${e.sanitized_sha256 ? esc(e.sanitized_sha256.slice(0, 16)) + '…' : '<span class="hint">nothing sent</span>'}</td></tr>`).join('')}</table>` : '<span class="hint">No calls yet.</span>';
}

async function run() {
  if (busy) return;
  const text = $('text').value;
  if (!text.trim()) return;
  busy = true; $('run').disabled = true; err('err', null);
  try {
    const r = await api('/api/run', { text, system: $('sys').textContent, policy: policyOverrides(), mode: $('mode').value, stream: $('stream').checked });
    render(r, text);
    await renderEgress();
  } catch (e) { err('err', e); } finally { busy = false; $('run').disabled = false; }
}

// ---------- eval ----------
async function runEval() {
  $('runEval').disabled = true; err('evalErr', null);
  try {
    const r = await api('/api/eval', {});
    const bar = (x, gate) => `<div class="bar ${gate != null ? 'gate' : ''}" style="${gate != null ? `--g:${gate * 100}%` : ''}"><span style="width:${(x ?? 0) * 100}%"></span></div>`;
    const gates = { CARD: [0.99, 0.95], SSN: [0.99, 0.95], SECRET: [0.99, 0.95] };
    $('eval').innerHTML = `<p class="hint">${r.records} synthetic records · ${r.gold_spans} labelled spans · match = same type, covers ≥ 50% of the gold span · gate: <span class="pill ${r.gate.passed ? 'pass' : 'FAIL'}">${r.gate.passed ? 'PASS' : 'FAIL'}</span></p>
      <table><tr><th>type</th><th class="num">support</th><th class="num">TP</th><th class="num">FP</th><th class="num">FN</th><th>precision</th><th></th><th>recall</th><th></th><th class="num">F1</th><th>gate</th></tr>
      ${r.rows.map((x) => `<tr><td>${sw(x.type)} ${esc(x.type)}</td><td class="num">${x.support}</td><td class="num">${x.tp}</td><td class="num">${x.fp}</td><td class="num">${x.fn}</td>
        <td class="num mono">${f3(x.precision)}</td><td>${bar(x.precision, gates[x.type]?.[1])}</td><td class="num mono">${f3(x.recall)}</td><td>${bar(x.recall, gates[x.type]?.[0])}</td>
        <td class="num mono">${f3(x.f1)}</td><td>${x.gate ? `<span class="pill ${x.gate}">${x.gate}</span>` : x.weak ? '<span class="pill weak">weak, not gated</span>' : '<span class="hint">not gated</span>'}</td></tr>`).join('')}</table>
      <div class="grid2" style="margin-top:14px">
        <div><h3 style="font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em">False positives <small style="text-transform:none;letter-spacing:0">· would have broken the task</small></h3>
          <table>${r.false_positives.map((x) => `<tr><td class="mono">${esc(x.type)}</td><td class="mono">${esc(x.context)}</td></tr>`).join('') || '<tr><td class="hint">none</td></tr>'}</table></div>
        <div><h3 style="font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em">Missed <small style="text-transform:none;letter-spacing:0">· ${r.false_negatives.length} shown</small></h3>
          <table>${r.false_negatives.map((x) => `<tr><td class="mono">${esc(x.type)}</td><td class="mono">${esc(x.context)}</td></tr>`).join('') || '<tr><td class="hint">none</td></tr>'}</table></div></div>`;
  } catch (e) { err('evalErr', e); } finally { $('runEval').disabled = false; }
}

// ---------- wiring ----------
document.querySelectorAll('nav.tabs button').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('nav.tabs button').forEach((x) => x.setAttribute('aria-selected', String(x === b)));
  $('shieldView').classList.toggle('hidden', b.dataset.tab !== 'shield');
  $('evalView').classList.toggle('hidden', b.dataset.tab !== 'eval');
}));
$('cases').addEventListener('click', (e) => { const b = e.target.closest('[data-case]'); if (b) pickCase(b.dataset.case); });
$('policy').addEventListener('change', run);
$('mode').addEventListener('change', run);
$('stream').addEventListener('change', run);
$('run').addEventListener('click', run);
$('text').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(run, 500); });
$('runEval').addEventListener('click', runEval);

(async () => {
  try {
    [POLICY, CASES] = await Promise.all([api('/api/policy'), api('/api/cases')]);
    renderPolicy();
    renderCases();
    if (CASES.length) pickCase(CASES.find((c) => c.id === 'support_ticket')?.id || CASES[0].id);
  } catch (e) { err('err', e); }
})();
