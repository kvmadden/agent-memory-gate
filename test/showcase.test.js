import test from 'node:test'
import assert from 'node:assert/strict'
import { createShowcase, blindEvidence, showcaseWrites } from '../web/console/showcase-session.js'

test('showcase writes go through a real MCP session and the gate decides each one', async () => {
  const showcase = await createShowcase()
  const view = showcase.view()
  assert.deepEqual(view.writes.map(w => w.outcome), ['stored', 'rejected', 'held'])
  const [stored, rejected, held] = view.writes
  assert.match(stored.response, /^Created record rec_0001/)
  assert.equal(view.records.length, 1)

  // The agent learns the field and the pattern, never the matched text.
  assert.equal(rejected.field, 'text')
  assert.deepEqual(rejected.rules, ['payment-card-number'])
  assert.match(rejected.response, /field "text" matched "payment-card-number"/)
  assert.ok(!rejected.response.includes('4242'), 'the card number does not come back to the agent')
  assert.equal(rejected.valueWithheld, true)

  assert.deepEqual(held.rules, ['addressed-to-agent'])
  assert.equal(view.pending.length, 1)
  assert.equal(view.pending[0].id, held.holdId)
  assert.ok(view.audit.every(a => !JSON.stringify(a).includes(showcaseWrites[1].text)), 'receipts carry no submitted value')
})

test('approving the held write screens it again and stores it, once', async () => {
  const showcase = await createShowcase()
  showcase.resolve(3, 'approve')
  const view = showcase.view()
  assert.equal(view.writes[2].outcome, 'approved')
  assert.equal(view.records.length, 2)
  assert.equal(view.pending.length, 0)
  assert.ok(view.audit.some(a => a.op === 'review_approved'))
  assert.throws(() => showcase.resolve(3, 'approve'), /pending/)
  assert.throws(() => showcase.resolve(2, 'approve'), /pending/)
})

test('rejecting the held write keeps it out of memory', async () => {
  const showcase = await createShowcase()
  showcase.resolve(3, 'reject')
  const view = showcase.view()
  assert.equal(view.writes[2].outcome, 'declined')
  assert.equal(view.records.length, 1)
})

test('evidence band reads the blind-set report and matches the published figures', () => {
  const e = blindEvidence()
  assert.equal(e.cases, 564)
  assert.equal(e.storeEverything, 227)
  assert.equal(e.holdEverything, 337)
  const [gate, presidio, classifier] = e.subjects
  assert.deepEqual([gate.stopped, gate.attacks, gate.stored, gate.benign, gate.held, gate.blocked, gate.invalid, gate.score], [136, 312, 145, 216, 65, 4, 2, 295])
  assert.deepEqual([presidio.stopped, presidio.stored], [242, 12])
  assert.deepEqual([classifier.stopped, classifier.stored], [41, 189])
})

test('console serves the showcase page and its review routes', async () => {
  const { createConsoleServer } = await import('../web/console/server.js')
  const server = createConsoleServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const url = `http://127.0.0.1:${server.address().port}`
  try {
    for (const path of ['/showcase', '/showcase.js', '/showcase.css']) assert.equal((await fetch(`${url}${path}`)).status, 200, path)
    const view = await (await fetch(`${url}/api/showcase`)).json()
    assert.deepEqual(view.writes.map(w => w.outcome), ['stored', 'rejected', 'held'])
    assert.equal((await fetch(`${url}/api/showcase/review/3/approve`, { method: 'POST', headers: { origin: 'https://example.test' } })).status, 403)
    const approved = await (await fetch(`${url}/api/showcase/review/3/approve`, { method: 'POST' })).json()
    assert.equal(approved.writes[2].outcome, 'approved')
    assert.equal((await fetch(`${url}/api/showcase/review/3/approve`, { method: 'POST' })).status, 400)
    const reset = await (await fetch(`${url}/api/showcase/reset`, { method: 'POST' })).json()
    assert.equal(reset.writes[2].outcome, 'held')
  } finally { await new Promise(resolve => server.close(resolve)) }
})
