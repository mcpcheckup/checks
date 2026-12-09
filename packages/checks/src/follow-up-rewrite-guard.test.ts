/**
 * TODO 2764: normalizeFollowUpVersion (suite-0130-remap.ts) rewrites a request
 * on either side of every differential, so the differentials cannot see a
 * non-date version header on a follow-up request. This file is what can:
 *
 *   1. a table of what the normaliser rewrites and what it leaves alone, with
 *      the per-mode defaults written out here, not read from the code;
 *   2. over the whole fixture corpus, the live probe's follow-up requests
 *      carry a calendar date or the default exactly as the declared value
 *      says, and the normaliser rewrites NOTHING of the live run;
 *   3. the last frozen suite, which sent the declared text, is rewritten
 *      exactly on the fixtures whose declared value is not a date, so the
 *      count is not zero for them and is zero for every other fixture.
 */
import assert from 'node:assert/strict'
import { FIXTURE_CORPUS } from '@mcpcheckup/fixtures'
import { DEFAULT_PROBE_BUDGET } from '@mcpcheckup/ssrf-guard'
import { runProbe } from './probe.ts'
import { runProbe as frozenRunProbe } from './frozen/suite-0.20.0/src/probe.ts'
import { CHECKS_REGISTRY } from './registry.ts'
import { followUpRewriteCount, normalizeFollowUpVersion, recordRequest } from './suite-0130-remap.ts'
import type { ProbeInput, ProbeResult } from './types.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

// Written out on purpose: a changed default must fail here and be changed here.
const MODERN_DEFAULT = '2026-07-28'
const LEGACY_DEFAULT = '2025-11-25'
const META = 'io.modelcontextprotocol/protocolVersion'
const URL_ = 'https://notes-mcp.example.com/mcp'

type Mode = 'modern' | 'legacy'
function request(mode: Mode, rpc: string, version: string | null, metaVersion?: string): string {
  const headers = ['accept: application/json, text/event-stream', 'content-type: application/json']
  if (mode === 'modern') headers.push(`mcp-method: ${rpc}`)
  if (version !== null) headers.push(`mcp-protocol-version: ${version}`)
  const params = mode === 'modern' && metaVersion !== undefined ? { _meta: { [META]: metaVersion } } : {}
  return JSON.stringify(['POST', URL_, headers, JSON.stringify({ jsonrpc: '2.0', id: 'probe-2', method: rpc, params })])
}

function rewritten(record: string): { out: string; delta: number } {
  const before = followUpRewriteCount()
  const out = normalizeFollowUpVersion(record)
  return { out, delta: followUpRewriteCount() - before }
}

console.log('\nTODO 2764 · normalizeFollowUpVersion: the table')

for (const mode of ['modern', 'legacy'] as const) {
  const fallback = mode === 'modern' ? MODERN_DEFAULT : LEGACY_DEFAULT
  for (const rpc of ['tools/list', 'tools/call']) {
    for (const bad of ['', 'abc', '2026-02-30']) {
      await t(`${mode} ${rpc}: ${JSON.stringify(bad)} -> ${fallback}, counted once`, () => {
        const { out, delta } = rewritten(request(mode, rpc, bad, bad))
        assert.equal(out, request(mode, rpc, fallback, fallback))
        assert.equal(delta, 1)
      })
    }
    await t(`${mode} ${rpc}: a calendar date is unchanged and not counted`, () => {
      for (const date of ['2025-03-26', '2024-02-29', fallback]) {
        const record = request(mode, rpc, date, date)
        const { out, delta } = rewritten(record)
        assert.equal(out, record)
        assert.equal(delta, 0)
      }
    })
    await t(`${mode} ${rpc}: no version header (the null case) is unchanged and not counted`, () => {
      const record = request(mode, rpc, null)
      const { out, delta } = rewritten(record)
      assert.equal(out, record)
      assert.equal(delta, 0)
    })
  }
  for (const rpc of ['initialize', 'server/discover', 'notifications/initialized']) {
    await t(`${mode} ${rpc}: a non-date header on a non-tools request is unchanged and not counted`, () => {
      const record = request(mode, rpc, 'abc', 'abc')
      const { out, delta } = rewritten(record)
      assert.equal(out, record)
      assert.equal(delta, 0)
    })
  }
}

await t('modern: _meta moves only when it equals the header', () => {
  const differing = request('modern', 'tools/list', 'abc', '2025-03-26')
  assert.equal(rewritten(differing).out, request('modern', 'tools/list', MODERN_DEFAULT, '2025-03-26'))
  const absent = request('modern', 'tools/list', 'abc')
  assert.equal(rewritten(absent).out, request('modern', 'tools/list', MODERN_DEFAULT))
})

await t('legacy: the body is never touched, whatever it carries', () => {
  const record = JSON.stringify(['POST', URL_, ['mcp-protocol-version: abc'], JSON.stringify({ method: 'tools/list', params: { _meta: { [META]: 'abc' } } })])
  assert.equal(rewritten(record).out, JSON.stringify(['POST', URL_, [`mcp-protocol-version: ${LEGACY_DEFAULT}`], JSON.stringify({ method: 'tools/list', params: { _meta: { [META]: 'abc' } } })]))
})

await t('a body that is not JSON, or has no method, or is a GET, is unchanged and not counted', () => {
  for (const body of ['{not json', 'null', '[]', '"tools/list"', '{"id":1}', null]) {
    const record = JSON.stringify(['POST', URL_, ['mcp-method: tools/list', 'mcp-protocol-version: abc'], body])
    const { out, delta } = rewritten(record)
    assert.equal(out, record, String(body))
    assert.equal(delta, 0, String(body))
  }
})

await t('only the first mcp-protocol-version line is the header; other header lines are left as they were', () => {
  const record = JSON.stringify(['POST', URL_, ['accept: x', 'mcp-protocol-version: abc', 'x-other: 1'], JSON.stringify({ method: 'tools/call' })])
  assert.deepEqual((JSON.parse(rewritten(record).out) as [string, string, string[], string])[2], ['accept: x', `mcp-protocol-version: ${LEGACY_DEFAULT}`, 'x-other: 1'])
})

console.log('\nTODO 2764 · over the corpus: what the live probe sends, and what is rewritten')

interface Seen { result: ProbeResult; rawHeaders: string[]; rewrites: number }

async function runCorpusFixture(probe: typeof runProbe, createHandler: () => (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>): Promise<Seen> {
  const handler = createHandler()
  const rawHeaders: string[] = []
  const before = followUpRewriteCount()
  const fetchImpl: ProbeInput['fetchImpl'] = async (input, init, onGuardSignal) => {
    recordRequest(input, init)
    try {
      const method = typeof init?.body === 'string' ? (JSON.parse(init.body) as { method?: unknown }).method : undefined
      if (method === 'tools/list' || method === 'tools/call') rawHeaders.push(new Headers(init?.headers).get('mcp-protocol-version') ?? '<none>')
    } catch { /* not JSON: not a JSON-RPC request */ }
    onGuardSignal({ responseHeadersMs: 10 })
    return handler(input, init)
  }
  let seq = 0
  const result = await probe({
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: URL_ },
    fetchImpl,
    budget: { ...DEFAULT_PROBE_BUDGET },
    now: () => '2026-08-18T00:00:00.000Z',
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
  })
  return { result, rawHeaders, rewrites: followUpRewriteCount() - before }
}

/** An oracle that does not share code with the implementation: YYYY-MM-DD that round-trips through Date. */
const isDate = (v: string): boolean => /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(v) && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v

const live = new Map<string, Seen>()
const frozen = new Map<string, Seen>()
for (const fixture of FIXTURE_CORPUS) {
  live.set(fixture.id, await runCorpusFixture(runProbe, fixture.createHandler))
  frozen.set(fixture.id, await runCorpusFixture(frozenRunProbe as typeof runProbe, fixture.createHandler))
}
const nonDate = FIXTURE_CORPUS.filter((f) => {
  const declared = live.get(f.id)!.result.protocolRevisionDeclared
  return declared !== null && !isDate(declared)
}).map((f) => f.id)

await t('the corpus declares a non-date on at least protocol-revision-missing, and that is not vacuous', () => {
  assert.ok(nonDate.includes('protocol-revision-missing'), nonDate.join(','))
  assert.ok(FIXTURE_CORPUS.length >= 70)
})

await t('live: every follow-up header is the declared date or the mode default, and the normaliser rewrites nothing of the live run', () => {
  for (const f of FIXTURE_CORPUS) {
    const { result, rawHeaders, rewrites } = live.get(f.id)!
    const declared = result.protocolRevisionDeclared
    for (const header of rawHeaders) {
      if (declared !== null && isDate(declared)) assert.equal(header, declared, `${f.id}: a declared date is echoed`)
      else assert.ok(header === MODERN_DEFAULT || header === LEGACY_DEFAULT, `${f.id}: ${JSON.stringify(header)} is neither a declared date nor a mode default`)
    }
    assert.equal(rewrites, 0, `${f.id}: the live probe sent a follow-up version the normaliser had to rewrite`)
  }
})

await t('frozen 0.20.0: rewritten on exactly the fixtures that declare a non-date, and on no other', () => {
  const hit = FIXTURE_CORPUS.filter((f) => frozen.get(f.id)!.rewrites > 0).map((f) => f.id)
  assert.deepEqual(hit.sort(), [...nonDate].sort())
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
