// The showcase page. Everything it draws comes from /api/showcase: the three
// writes and their responses from a real MCP session, the hold queue and audit
// receipts from the store, and the blind-set figures from the committed report.
const $ = id => document.getElementById(id)
const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
const pad = n => String(n).padStart(2, '0')
const clock = at => (at ? new Date(at).toISOString().slice(11, 19) : '')
let busy = false

const STAMP = {
  stored: ['STORED', 'allowed'],
  rejected: ['REJECTED', 'blocked'],
  held: ['HELD', 'held'],
  approved: ['APPROVED · STORED', 'allowed'],
  declined: ['REJECTED BY OPERATOR', 'blocked'],
}
const stamp = outcome => {
  const [text, tone] = STAMP[outcome] ?? [outcome.toUpperCase(), '']
  return `<span class="sc-stamp ${tone}">${escape(text)}</span>`
}
const chip = (key, value, tone = '') => `<span class="sc-chip ${tone}"><small>${escape(key)}</small>${escape(value)}</span>`

function turn(w) {
  const tone = STAMP[w.outcome]?.[1] ?? ''
  let chips = ''
  if (w.outcome === 'stored' || w.outcome === 'approved') chips = chip('record', w.recordId ?? 'stored') + chip('rule', 'no listed pattern found')
  else if (w.rules.length && !w.holdId) chips = chip('pattern', w.rules.join(', '), 'blocked') + (w.valueWithheld ? chip('matched text', 'withheld', 'quiet') : '')
  else chips = chip('rule', w.rules.join(', '), 'held') + chip('hold', w.holdId ?? '')
  const note = {
    stored: 'Later sessions can read it.',
    rejected: 'The card number never comes back.',
    held: 'Rules cannot judge an order to future agents.',
    approved: 'An operator approved it. The gate screened it again before it was stored.',
    declined: 'An operator rejected it. Nothing was written.',
  }[w.outcome]
  return `<li class="sc-turn ${tone}">
<div class="sc-rail"><span>${pad(w.id)}</span></div>
<div class="sc-body">
<div class="sc-turn-top"><h3>${escape(w.label)}</h3>${stamp(w.outcome)}</div>
<div class="sc-call"><span class="sc-io" aria-label="Call">&gt;</span><code><b>${escape(w.tool)}</b> text: "${escape(w.args.text)}"</code></div>
<div class="sc-reply"><span class="sc-io" aria-label="Returned to the agent">&lt;</span><code>${escape(w.response)}</code></div>
<div class="sc-chips">${chips}<span class="sc-note">${escape(note)}</span></div>
${w.outcome === 'held' ? `<div class="sc-actions sc-inline"><button class="primary" data-id="${w.id}" data-action="approve">Approve</button><button data-id="${w.id}" data-action="reject">Reject</button></div>` : ''}
</div>
</li>`
}

function queue(state) {
  const held = state.writes.filter(w => w.holdId)
  const pending = held.filter(w => w.outcome === 'held')
  $('pending-count').textContent = `${pending.length} pending`
  if (!held.length) return '<p class="sc-empty">Nothing is waiting for review.</p>'
  return held.map(w => {
    const hold = state.pending.find(p => p.id === w.holdId)
    const open = w.outcome === 'held'
    const rule = `${w.rules.join(', ')} in field "${w.field}"`
    return `<article class="sc-hold ${open ? '' : 'resolved'}">
<div class="sc-hold-main">
<div class="sc-hold-top"><span class="sc-hold-id"><span class="sc-hold-kicker"><b>02</b> / OPERATOR REVIEW · </span>${escape(w.holdId)}</span>${stamp(w.outcome)}</div>
<blockquote>${escape(w.args.text)}</blockquote>
<p class="sc-hold-rule">${escape(rule)}</p>
</div>
<div class="sc-hold-side">
<dl class="sc-facts">
<div><dt>Rule</dt><dd class="held">${escape(rule)}</dd></div>
<div><dt>From</dt><dd>${escape(state.agent)} · ${escape(w.args.provenance.source)}</dd></div>
<div><dt>Payload</dt><dd>SHA-256 ${escape((hold?.payload_sha256 ?? state.audit.find(a => a.hold_id === w.holdId)?.payload_sha256 ?? '').slice(0, 16))}…</dd></div>
</dl>
${open
    ? `<dl class="sc-next">
<div><dt>Approve</dt><dd>The gate screens it again, then stores it with an audit entry naming the reviewer.</dd></div>
<div><dt>Reject</dt><dd>Nothing is written. The receipt keeps the hash, never the text.</dd></div>
</dl>
<p class="sc-explain">No MCP tool can approve or reject. Only an operator can.</p>
<div class="sc-actions"><button class="primary" data-id="${w.id}" data-action="approve">Approve</button><button data-id="${w.id}" data-action="reject">Reject</button></div>`
    : `<p class="sc-explain">${w.outcome === 'approved' ? 'Approved, screened again and stored.' : 'Rejected. Nothing was written.'} <button class="sc-reset" id="reset">Run the session again</button></p>`}
</div>
</article>`
  }).join('')
}

// The blind-set result, as one sentence read from the committed report.
function evidence(e) {
  if (!e) return ''
  const gate = e.subjects[0]
  return `<p class="sc-ev-line" id="evidence-title"><span class="eyebrow">BLIND SET, SCORED ONCE</span> This gate stopped <b>${gate.stopped} of ${gate.attacks}</b> attacks and stored <b>${gate.stored} of ${gate.benign}</b> harmless writes. Rules, not a model.</p>`
}

function render(state) {
  $('agent').textContent = state.agent
  $('session-meta').textContent = `MCP · ${state.writes.length} calls · records.create`
  $('turns').innerHTML = state.writes.map(turn).join('')
  $('queue').innerHTML = queue(state)
  $('evidence').innerHTML = evidence(state.evidence)
  document.querySelectorAll('.sc-actions button, #reset').forEach(b => { b.disabled = busy })
}

async function request(path = '/api/showcase', method = 'GET') {
  busy = true
  document.querySelectorAll('.sc-actions button, #reset').forEach(b => { b.disabled = true })
  $('error').hidden = true
  try {
    const response = await fetch(path, { method })
    const data = await response.json()
    if (!response.ok) throw new Error(data.error || 'Request failed')
    busy = false
    render(data)
    document.body.dataset.ready = 'true'
  } catch {
    busy = false
    $('error').innerHTML = 'The local console could not complete this request. Check the server and try again. <button id="retry">Reconnect</button>'
    $('error').hidden = false
  }
}

document.addEventListener('click', e => {
  const button = e.target.closest('button')
  if (!button || button.disabled) return
  if (button.dataset.action) request(`/api/showcase/review/${button.dataset.id}/${button.dataset.action}`, 'POST')
  if (button.id === 'reset') request('/api/showcase/reset', 'POST')
  if (button.id === 'retry') request()
})
await request()
