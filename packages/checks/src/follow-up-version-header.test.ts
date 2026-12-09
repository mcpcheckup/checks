/**
 * TODO 1207: the mcp-protocol-version header on tools/list and tools/call.
 *
 * A server's declared version is third-party text. When it is a calendar date
 * the follow-up requests echo it, as before. When it is not ('', 'abc',
 * '2026-02-30') they send the mode's own default (modern 2026-07-28, legacy
 * 2025-11-25), exactly as when nothing was declared. Only the header sent
 * changes: protocolRevisionDeclared keeps the server's raw value.
 */
import assert from 'node:assert/strict'
import { runProbe } from './probe.ts'
import { isCalendarDate } from './calendar-date.ts'
import { CHECKS_REGISTRY } from './registry.ts'
import { DEFAULT_PROBE_BUDGET } from '@mcpcheckup/ssrf-guard'
import type { ProbeInput, ProbeResult } from './types.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

const ENDPOINT = 'https://notes-mcp.example.com/mcp'
const MODERN_DEFAULT = '2026-07-28'
const LEGACY_DEFAULT = '2025-11-25'

const rpc = (id: unknown, body: Record<string, unknown>) =>
  new Response(JSON.stringify({ jsonrpc: '2.0', id, ...body }), { status: 200, headers: { 'content-type': 'application/json' } })

interface Sent { method: string; header: string | null; metaVersion: unknown }

/** A one-tool server of the given mode that declares `declared` as its version. */
async function run(mode: 'modern' | 'legacy', declared: string): Promise<{ result: ProbeResult; sent: Sent[] }> {
  const sent: Sent[] = []
  const fetchImpl: ProbeInput['fetchImpl'] = async (_input, init, onGuardSignal) => {
    onGuardSignal({ responseHeadersMs: 10 })
    if (typeof init?.body !== 'string') return new Response('', { status: 404 })
    const call = JSON.parse(init.body) as { id: unknown; method: string; params?: { _meta?: Record<string, unknown> } }
    sent.push({
      method: call.method,
      header: new Headers(init.headers).get('mcp-protocol-version'),
      metaVersion: call.params?._meta?.['io.modelcontextprotocol/protocolVersion'],
    })
    if (call.method === 'server/discover') {
      return mode === 'modern'
        ? rpc(call.id, { result: { supportedVersions: [declared], capabilities: { tools: {} } } })
        : new Response('', { status: 404 })
    }
    if (call.method === 'initialize') return rpc(call.id, { result: { protocolVersion: declared, capabilities: { tools: {} } } })
    if (call.method === 'notifications/initialized') return new Response('', { status: 202 })
    if (call.method === 'tools/list') {
      return rpc(call.id, { result: { tools: [{ name: 'echo', description: 'Echoes.', inputSchema: { type: 'object', properties: {} } }] } })
    }
    return rpc(call.id, { error: { code: -32601, message: 'Method not found' } })
  }
  let seq = 0
  const result = await runProbe({
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: ENDPOINT },
    fetchImpl,
    budget: { ...DEFAULT_PROBE_BUDGET },
    now: () => '2026-08-18T00:00:00.000Z',
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
  })
  return { result, sent }
}

const headersOf = (sent: Sent[], method: string) => sent.filter((s) => s.method === method).map((s) => s.header)

for (const mode of ['modern', 'legacy'] as const) {
  const fallback = mode === 'modern' ? MODERN_DEFAULT : LEGACY_DEFAULT

  for (const declared of ['', 'abc', '2026-02-30']) {
    for (const method of ['tools/list', 'tools/call']) {
      await t(`${mode}: declared ${JSON.stringify(declared)} -> ${method} sends the default ${fallback}; the declared value is still recorded as the server's`, async () => {
        const { result, sent } = await run(mode, declared)
        assert.deepEqual(headersOf(sent, method), [fallback])
        assert.equal(result.protocolRevisionDeclared, declared)
      })
    }
  }

  await t(`${mode}: a calendar-date declared value is echoed on tools/list and tools/call`, async () => {
    const declared = '2025-03-26'
    const { result, sent } = await run(mode, declared)
    assert.deepEqual(headersOf(sent, 'tools/list'), [declared])
    assert.deepEqual(headersOf(sent, 'tools/call'), [declared])
    assert.equal(result.protocolRevisionDeclared, declared)
  })
}

for (const declared of ['', 'abc', '2026-02-30']) {
  await t(`modern: declared ${JSON.stringify(declared)} -> the _meta version of a follow-up request is the same value as its header`, async () => {
    const { sent } = await run('modern', declared)
    const followUps = sent.filter((x) => x.method === 'tools/list' || x.method === 'tools/call')
    assert.equal(followUps.length, 2)
    for (const s of followUps) assert.equal(s.metaVersion, s.header)
  })
}

await t('legacy: a handshake with no declared version (null) sends the default, unchanged', async () => {
  const listHeaders: (string | null)[] = []
  const fetchImpl: ProbeInput['fetchImpl'] = async (_input, init, onGuardSignal) => {
    onGuardSignal({ responseHeadersMs: 10 })
    const call = typeof init?.body === 'string' ? (JSON.parse(init.body) as { id: unknown; method: string }) : null
    if (!call) return new Response('', { status: 404 })
    if (call.method === 'tools/list') listHeaders.push(new Headers(init?.headers).get('mcp-protocol-version'))
    if (call.method === 'initialize') return rpc(call.id, { result: { capabilities: {} } })
    return new Response('', { status: 404 })
  }
  let seq = 0
  const result = await runProbe({
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: ENDPOINT },
    fetchImpl,
    budget: { ...DEFAULT_PROBE_BUDGET },
    now: () => '2026-08-18T00:00:00.000Z',
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
  })
  assert.equal(result.protocolRevisionDeclared, null)
  assert.deepEqual(listHeaders, [LEGACY_DEFAULT])
})

await t('isCalendarDate: real dates only, every year 0000-9999', () => {
  for (const ok of ['2026-07-28', '2024-02-29', '0000-01-01', '0099-12-31', '9999-12-31']) assert.equal(isCalendarDate(ok), true, ok)
  for (const bad of ['', 'abc', '2026-02-30', '2025-02-29', '2026-13-01', '2026-00-10', '2026-7-28', ' 2026-07-28', '2026-07-28\n']) assert.equal(isCalendarDate(bad), false, JSON.stringify(bad))
})

console.log(`\n${pass} passed, ${fail} failed`)
if (fail > 0) process.exit(1)
