/**
 * Suite 0.22.0 differential: the evidence that suite 0.22.0 changed what it says
 * it changed and nothing else.
 *
 * Suite 0.22.0 (tls-certificate.ts, probe.ts): a run whose handshake stopped at a
 * credential gate judges tls_certificate from the caller's TLS observation like
 * any other run (a v0.5 'auth_gated' payload signs that row with whatever status
 * it has). Suite 0.21.0 wrote SKIPPED/UNVERIFIED tls_certificate_auth_gated_scope
 * there, whatever was observed. No request is added or removed, and no other row
 * or field changes; without a seam nothing changes at all.
 *
 * Two parties, both the real orchestrator:
 *
 *   1. The implementation: runProbe (./probe.ts).
 *   2. FROZEN 0.21.0 — ./frozen/suite-0.21.0/, byte for byte the suite 0.21.0 files
 *      at e5967760 (main; checks.json too: registry 0.20.1, the one suite 0.21.0 last
 *      shipped with): probe.ts's whole in-package import closure under src/, and
 *      checks.json beside it, in the same relative layout as packages/checks, so no
 *      import specifier was edited. The first test checks each git blob id; the
 *      third, that nothing the frozen copy reaches outside it has changed.
 *
 * A + B: suite-0210-differential.test.ts's input sets (the fixture corpus × budget /
 * GuardSignals / baseline / GET-redirect variants; and the corpus with request p
 * throwing), over an untimed and a timed transport. Each input runs four times:
 *
 *   - frozen 0.21.0 and the implementation, with no seam: the same requests and the
 *     same ProbeResult, every row and field;
 *   - frozen 0.21.0 and the implementation, each with a seam answering the same one
 *     of OBSERVATIONS (rotating, so that each is seen on runs whose handshake stopped
 *     at a credential gate and on runs where it did not): each seam is called exactly
 *     once, with the endpoint URL, and the requests are the same. On a run whose
 *     handshake did not stop at a credential gate the ProbeResult is frozen 0.21.0's,
 *     every row and field. On one whose handshake did, it is frozen 0.21.0's with
 *     exactly one named exception: the tls_certificate row, which frozen 0.21.0 must
 *     show as SKIPPED/UNVERIFIED tls_certificate_auth_gated_scope, carries the verdict
 *     that entry of OBSERVATIONS declares. Nothing from tls-certificate.ts is used to
 *     compute it.
 */
import assert from 'node:assert'
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { posix } from 'node:path'
import ts from 'typescript'
import { DEFAULT_PROBE_BUDGET, SsrfBlocked } from '@mcpcheckup/ssrf-guard'
import type { ProbeBudget } from '@mcpcheckup/ssrf-guard'
import type { Assertion } from '@mcpcheckup/attestation-schema'
import { FIXTURE_CORPUS } from '@mcpcheckup/fixtures'
import { runProbe } from './probe.ts'
import { recordRequest } from './suite-0130-remap.ts'
import { runProbe as frozen0210RunProbe } from './frozen/suite-0.21.0/src/probe.ts'
import { OtherHostDeclined } from './other-host-declined.ts'
import { OtherHostDeclined as FrozenOtherHostDeclined } from './frozen/suite-0.21.0/src/other-host-declined.ts'
import { CHECKS_REGISTRY } from './registry.ts'
import type { ApprovedBaseline, FetchLike, GuardSignals, ProbeResult, TlsObserveLike } from './types.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

// ---------------------------------------------------------------------------
// The frozen copy is what it says it is, and so is everything it reaches.
// ---------------------------------------------------------------------------

const REPO_ROOT = new URL('../../../', import.meta.url)
const FROZEN_0210_DIR = 'packages/checks/src/frozen/suite-0.21.0'
const readRepo = (path: string) => readFileSync(new URL(path, REPO_ROOT), 'utf8')
const blobId = (text: string) => {
  const bytes = Buffer.from(text.split('\r\n').join('\n'), 'utf8')
  return createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex')
}

/** Every file in frozen/suite-0.21.0, by its path below that directory, pinned to
 *  `git rev-parse e5967760:packages/checks/<path>` (suite 0.21.0, registry 0.20.1). */
const FROZEN_0210_BLOBS: Record<string, string> = {
  'checks.json': '064d2271b8d2d66048cbc37e4d90e48f4be5b0f9',
  'src/auth-observation.ts': '6edecacca2b159335d6371376e1265e1052e6400',
  'src/auth.ts': '7deee618125d49cddf77a5574be62ccde5405edb',
  'src/calendar-date.ts': 'ed19d93928439f149061ec487486f3fe102ae3f1',
  'src/error-taxonomy.ts': '0a18d6a872a077372ea44589879bdb9f390678b6',
  'src/fingerprint.ts': 'a523c95151b1bcae036c9c97f6c80d2c69b12470',
  'src/hygiene.ts': '47e85969b7ce35cd0d456cd687305dc6d6f9555f',
  'src/latency.ts': '64947a43c414ded3590e599a7f08569391da6bef',
  'src/other-host-declined.ts': 'f8e53d6ca2700e837d265ed4e839c019941cdd67',
  'src/probe.ts': 'd093f20860ef5b27f599212d89a3219571688242',
  'src/protocol.ts': 'acfc8cf6ae06dc7db62904f6c75f34cbd6f6a52a',
  'src/registry.ts': '6f610be98235985b0a27d4cfac5ba805b6a3f51b',
  'src/tls-certificate.ts': '6395934077ea766c7aa14c1c7dca755cf0530c07',
  'src/types.ts': '42b0e24efb2dd5ab7d17aa9c044e335c8adeeb66',
  'src/wire.ts': '4057b3771d2b4cdbd0822f02750daf5578811dba',
}

/** The in-repo import closure of frozen/suite-0.21.0/src/probe.ts OUTSIDE that
 *  directory: only the three other workspace packages it imports by name, each file
 *  pinned to its blob at the base of suite 0.22.0 (attestation-schema as the v0.5
 *  payload schema left it; unchanged by suite 0.22.0). No live packages/checks file
 *  is in this list, so the suite 0.22.0 edits cannot reach the frozen copy. If this
 *  test goes red for any file, the frozen run may no longer compute 0.21.0: freeze
 *  that file's 0.21.0 version first, or re-pin it with the reason it cannot change
 *  what the frozen copy computes. */
const CLOSURE_0210_BLOBS: Record<string, string> = {
  'packages/attestation-schema/schema/attestation-payload-v0.1.json': 'afc710ab67f95d2559b87699dab7d46c2a10ed84',
  'packages/attestation-schema/schema/attestation-payload-v0.2.json': '66f835a57afb80ac24f8e9f56ef360fbb45993f4',
  'packages/attestation-schema/schema/attestation-payload-v0.3.json': 'e530a30f249389a72c1370c6d114bc0bd81ad66a',
  'packages/attestation-schema/schema/attestation-payload-v0.4.json': 'd8d2d203b834a554ffbdc9e2dd3bbe8e968515d6',
  'packages/attestation-schema/schema/attestation.schema.json': '67223f2186d1eb1f416632e907e66420cb9aac75',
  'packages/attestation-schema/src/attestation.ts': '8af0eed51e77696bfd08ec7bc5959df07c94a055',
  'packages/attestation-schema/src/credential-shapes.ts': '4e1957c82d8797c7db68371a9770fac348a1fe8c',
  'packages/attestation-schema/src/dsse.ts': 'eabc711eceea254200bf071d6b339a9fb898b527',
  'packages/attestation-schema/src/generated-types.ts': '2c9855b59db71b4adb7a9e21b4bf7a952745315a',
  'packages/attestation-schema/src/index.ts': '87e0ba3662c2004e453d7a652e8f47d3f62765fa',
  'packages/attestation-schema/src/invariants.ts': '78c4296f187921cf90b19686fe95fbfc61abba8e',
  'packages/canonicalizer/src/canonicalize.ts': '45e467e746de5fa2ba40cae72af915eafdceb27b',
  'packages/canonicalizer/src/digest.ts': '037a30ced41ba496f49b4b0643c181dd60c3bc68',
  'packages/canonicalizer/src/errors.ts': 'cc3295b8b3e6f8c6c5f694137a418458956926a2',
  'packages/canonicalizer/src/index.ts': 'a5873c1742ec25f74ef3354490b46af9af097fe7',
  'packages/canonicalizer/src/projections.ts': 'd4fa9c9067ace15b893842696300b704980ef0ed',
  'packages/ssrf-guard/src/audit.ts': 'c2f08ab05e4bdb6425c5feba789d19e0c7293073',
  'packages/ssrf-guard/src/budget.ts': 'c920ff71d6e0477fd22ef79c0077973227cbb74f',
  'packages/ssrf-guard/src/dns-wire.ts': '8b3a68df760a366844fa9eb3bea021842a607d1b',
  'packages/ssrf-guard/src/errors.ts': '43ed217d85c0c2093ef3bf2ef0fbb1ec0f5652a8',
  'packages/ssrf-guard/src/guarded-fetch.ts': '51ab7a7ca11aab5fa0df1493b36b00c816895625',
  'packages/ssrf-guard/src/index.ts': '9d301879dc35ac0a85a2cd5005d70f2e75406755',
  'packages/ssrf-guard/src/ip-policy.ts': '4de0a34679f66825645d514469c075309143f97f',
  'packages/ssrf-guard/src/rate-limit.ts': '20f0e9e542de6708411456c0a46d7fdad77e0773',
  'packages/ssrf-guard/src/resolve.ts': '8ba7ae7c4a97c0589fbb8da1166de89f36bdb5d0',
  'packages/ssrf-guard/src/response-view.ts': 'f590dc09a1099287011eea1a548f01e002b9606e',
  'packages/ssrf-guard/src/url-target.ts': 'c1d8f47ef7b0402b45bd9f555cd82fd0f0ec103a',
}
const CLOSURE_0210_THIRD_PARTY: string[] = []

/** Verbatim from suite-0190-differential.test.ts. */
function importSpecifiers(path: string, text: string): string[] {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const out: string[] = []
  const literal = (node: ts.Node | undefined, what: string): void => {
    if (node === undefined || !ts.isStringLiteral(node)) {
      throw new Error(`${path}: ${what} whose module specifier is not a string literal (${node === undefined ? 'missing' : ts.SyntaxKind[node.kind]}) — the import closure cannot follow it`)
    }
    out.push(node.text)
  }
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) literal(node.moduleSpecifier, 'import declaration')
    else if (ts.isExportDeclaration(node) && node.moduleSpecifier !== undefined) literal(node.moduleSpecifier, 'export … from')
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) literal(node.moduleReference.expression, 'import = require()')
    else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) literal(node.arguments[0], 'dynamic import()')
    else if (ts.isImportTypeNode(node)) literal(ts.isLiteralTypeNode(node.argument) ? node.argument.literal : node.argument, 'import() type')
    ts.forEachChild(node, visit)
  }
  visit(sf)
  for (const ref of sf.referencedFiles) out.push(ref.fileName.startsWith('.') ? ref.fileName : `./${ref.fileName}`)
  for (const ref of sf.typeReferenceDirectives) out.push(ref.fileName)
  return out
}

/** importClosure0180 from suite-0190-differential.test.ts, verbatim but for the entry point. */
function importClosure0210(): { files: string[]; inside: string[]; thirdParty: string[] } {
  const packagesByName = new Map<string, string>()
  for (const dir of readdirSync(new URL('packages/', REPO_ROOT))) {
    const pj = new URL(`packages/${dir}/package.json`, REPO_ROOT)
    if (existsSync(pj)) packagesByName.set((JSON.parse(readFileSync(pj, 'utf8')) as { name: string }).name, `packages/${dir}`)
  }
  const seen = new Set<string>(), thirdParty = new Set<string>()
  const queue = [`${FROZEN_0210_DIR}/src/probe.ts`]
  while (queue.length > 0) {
    const file = queue.shift()!
    if (seen.has(file)) continue
    seen.add(file)
    if (!file.endsWith('.ts')) continue // JSON leaf
    for (const spec of importSpecifiers(file, readRepo(file))) {
      if (spec.startsWith('.')) { queue.push(posix.normalize(posix.join(posix.dirname(file), spec))); continue }
      const segments = spec.split('/')
      const name = spec.startsWith('@') ? segments.slice(0, 2).join('/') : segments[0]!
      const subpath = spec.slice(name.length)
      const dir = name.startsWith('@mcpcheckup/') ? packagesByName.get(name) : undefined
      if (dir === undefined) { thirdParty.add(spec); continue }
      const target = (JSON.parse(readRepo(`${dir}/package.json`)) as { exports: Record<string, unknown> }).exports[subpath === '' ? '.' : `.${subpath}`]
      assert.equal(typeof target, 'string', `${spec}: exports entry is not a plain path`)
      queue.push(posix.normalize(posix.join(dir, target as string)))
    }
  }
  const all = [...seen]
  return {
    files: all.filter((f) => !f.startsWith(`${FROZEN_0210_DIR}/`)).sort(),
    inside: all.filter((f) => f.startsWith(`${FROZEN_0210_DIR}/`)).map((f) => f.slice(FROZEN_0210_DIR.length + 1)).sort(),
    thirdParty: [...thirdParty].sort(),
  }
}

/** Every file under `dir`, relative to it. */
function listFiles(dir: string, base = ''): string[] {
  const out: string[] = []
  for (const entry of readdirSync(new URL(`${dir}/${base}`, REPO_ROOT), { withFileTypes: true })) {
    const rel = base ? `${base}/${entry.name}` : entry.name
    if (entry.isDirectory()) out.push(...listFiles(dir, rel))
    else out.push(rel)
  }
  return out.sort()
}

await t('the frozen suite-0.21.0 files are the e5967760 blobs, byte for byte (git blob id recomputed, nothing stripped or restored first)', () => {
  for (const [path, blob] of Object.entries(FROZEN_0210_BLOBS)) {
    assert.equal(blobId(readRepo(`${FROZEN_0210_DIR}/${path}`)), blob, `${path} is not the 0.21.0 file`)
  }
})

await t('frozen/suite-0.21.0 holds exactly the pinned files, and they are exactly what its probe.ts reaches inside it (nothing unpinned, nothing unreached)', () => {
  const pinned = Object.keys(FROZEN_0210_BLOBS).sort()
  assert.deepStrictEqual(listFiles(FROZEN_0210_DIR), pinned, 'a file in frozen/suite-0.21.0 is not pinned, or a pinned one is missing')
  assert.deepStrictEqual(importClosure0210().inside, pinned, 'the frozen probe.ts no longer reaches exactly the pinned files')
})

await t('the in-repo import closure of frozen/suite-0.21.0 outside it is exactly the pinned list (no live packages/checks file), and every pinned file hashes to its pinned blob (git blob id recomputed)', () => {
  const closure = importClosure0210()
  assert.deepStrictEqual(closure.files, Object.keys(CLOSURE_0210_BLOBS).sort(), 'the pinned list is not the import closure: recompute it (see CLOSURE_0210_BLOBS)')
  assert.ok(!closure.files.some((f) => f.startsWith('packages/checks/')), 'the frozen copy reaches a live packages/checks file')
  assert.deepStrictEqual(closure.thirdParty, CLOSURE_0210_THIRD_PARTY, 'the closure reaches a new out-of-repo import')
  for (const [path, blob] of Object.entries(CLOSURE_0210_BLOBS)) assert.equal(blobId(readRepo(path)), blob, `${path} changed: freeze its 0.21.0 version into frozen/suite-0.21.0 first`)
})

await t('packages/checks ships this change as suite 0.22.0 and registry 0.21.0, and has not gone back below them; the live probe.ts and tls-certificate.ts are not the frozen ones', () => {
  const parse = (v: string) => v.split('.').map(Number)
  const atLeast = (v: string, [maj, min]: [number, number]) => { const [a = NaN, b = NaN] = parse(v); return a > maj || (a === maj && b >= min) }
  assert.ok(atLeast((JSON.parse(readRepo('packages/checks/package.json')) as { version: string }).version, [0, 22]), 'suite_version')
  assert.ok(atLeast((JSON.parse(readRepo('packages/checks/checks.json')) as { registry_version: string }).registry_version, [0, 21]), 'registry_version')
  assert.notEqual(blobId(readRepo('packages/checks/src/probe.ts')), FROZEN_0210_BLOBS['src/probe.ts'])
  assert.notEqual(blobId(readRepo('packages/checks/src/tls-certificate.ts')), FROZEN_0210_BLOBS['src/tls-certificate.ts'])
})

// ---------------------------------------------------------------------------
// Harness: suite-0190-differential.test.ts's, untimed or timed, with an optional seam.
// ---------------------------------------------------------------------------

type Probe = typeof runProbe
type Handler = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>

const ENDPOINT = 'https://notes-mcp.example.com/mcp'
const CLOCK = '2026-11-23T00:00:00.000Z'

interface Variant {
  budget: ProbeBudget
  approvedBaseline?: ApprovedBaseline
  /** 1-based request positions on which the transport reports GuardSignals. */
  signalOn?: { position: number; signals: GuardSignals }[]
  /** Every GET is answered with this many 302s before reaching the fixture. */
  getRedirects?: { hops: number; crossHost: boolean }
  /** Request number `position` throws `make()` instead of answering. */
  throwAt?: { position: number; make: () => unknown }
}

interface Run {
  result: ProbeResult
  requests: string[]
  threw: boolean
  /** The URLs the seam was called with, in order (none when there is no seam). */
  observed: string[]
}

/** The time the timing transport reports for its `position`-th call: whole ms, varied. */
const timeFor = (position: number) => 5 + ((position * 37) % 90)

async function runOnce(probe: Probe, createHandler: () => Handler, v: Variant, timed: boolean, seam?: () => Promise<unknown>): Promise<Run> {
  const handler = createHandler()
  const requests: string[] = []
  const observed: string[] = []
  let position = 0
  let redirectsServed = 0
  let threw = false
  const answer = async (input: RequestInfo | URL, init: RequestInit | undefined, href: string, method: string): Promise<Response> => {
    if (method === 'GET' && v.getRedirects && redirectsServed < v.getRedirects.hops) {
      redirectsServed++
      const next = new URL(href)
      if (v.getRedirects.crossHost) next.hostname = `hop${redirectsServed}.example.com`
      next.searchParams.set('hop', String(redirectsServed))
      return new Response('', { status: 302, headers: { location: next.href } })
    }
    if (method === 'GET' && v.getRedirects) {
      const original = new URL(href)
      original.searchParams.delete('hop')
      if (v.getRedirects.crossHost) original.hostname = new URL(ENDPOINT).hostname
      return handler(original.href, init)
    }
    return handler(input, init)
  }
  const transport: FetchLike = async (input, init, onGuardSignal) => {
    position++
    const at = position
    const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const method = (init?.method ?? 'GET').toUpperCase()
    requests.push(recordRequest(input, init))
    if (v.throwAt && v.throwAt.position === at) { threw = true; throw v.throwAt.make() }
    for (const s of v.signalOn ?? []) if (s.position === at) onGuardSignal(s.signals)
    const response = await answer(input, init, href, method)
    if (timed) onGuardSignal({ responseHeadersMs: timeFor(at) })
    return response
  }
  const tlsObserveImpl: TlsObserveLike | undefined = seam ? (url) => { observed.push(url); return seam() } : undefined
  let seq = 0
  const result = await probe({
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: ENDPOINT },
    fetchImpl: transport,
    budget: v.budget,
    now: () => CLOCK,
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
    ...(v.approvedBaseline ? { approvedBaseline: v.approvedBaseline } : {}),
    ...(tlsObserveImpl ? { tlsObserveImpl } : {}),
  })
  return { result, requests, threw, observed }
}

/** Identical own keys in identical order at every level, Object.is on every
 *  leaf — verbatim from probe-tool-name-differential.test.ts (T86). */
function identical(a: unknown, b: unknown): boolean {
  const stack: [unknown, unknown][] = [[a, b]]
  while (stack.length > 0) {
    const [x, y] = stack.pop()!
    if (x === null || y === null || typeof x !== 'object' || typeof y !== 'object') {
      if (!Object.is(x, y)) return false
      continue
    }
    if (Array.isArray(x) !== Array.isArray(y)) return false
    const kx = Object.keys(x), ky = Object.keys(y)
    if (kx.length !== ky.length || kx.some((k, i) => k !== ky[i])) return false
    for (const k of kx) stack.push([(x as Record<string, unknown>)[k], (y as Record<string, unknown>)[k]])
  }
  return true
}

/** Verbatim from suite-0190-differential.test.ts. */
function* variants(): Generator<[string, Variant]> {
  yield ['default', { budget: DEFAULT_PROBE_BUDGET }]
  for (let maxRequests = 0; maxRequests < DEFAULT_PROBE_BUDGET.maxRequests; maxRequests++) {
    yield [`maxRequests=${maxRequests}`, { budget: { ...DEFAULT_PROBE_BUDGET, maxRequests } }]
  }
  for (const maxBodyBytes of [0, 16, 200, 1024]) {
    yield [`maxBodyBytes=${maxBodyBytes}`, { budget: { ...DEFAULT_PROBE_BUDGET, maxBodyBytes } }]
  }
  yield ['baseline mismatch', { budget: DEFAULT_PROBE_BUDGET, approvedBaseline: { toolset_fingerprint: 'sha256:0', schema_fingerprint: 'sha256:0' } }]
  for (let position = 1; position <= DEFAULT_PROBE_BUDGET.maxRequests; position++) {
    yield [`dns changed on request ${position}`, { budget: DEFAULT_PROBE_BUDGET, signalOn: [{ position, signals: { dnsAnswerChanged: true } }] }]
  }
  yield ['dns unchanged reported on every request', { budget: DEFAULT_PROBE_BUDGET, signalOn: Array.from({ length: 8 }, (_, i) => ({ position: i + 1, signals: { dnsAnswerChanged: false } })) }]
  for (const crossHost of [false, true]) {
    for (let hops = 1; hops <= DEFAULT_PROBE_BUDGET.maxRedirects + 1; hops++) {
      yield [`GET ${hops}×302 ${crossHost ? 'cross' : 'same'}-host`, { budget: DEFAULT_PROBE_BUDGET, getRedirects: { hops, crossHost } }]
      yield [`GET ${hops}×302 ${crossHost ? 'cross' : 'same'}-host, maxRedirects=1`, { budget: { ...DEFAULT_PROBE_BUDGET, maxRedirects: 1 }, getRedirects: { hops, crossHost } }]
      yield [`GET ${hops}×302 ${crossHost ? 'cross' : 'same'}-host, maxRedirects=0`, { budget: { ...DEFAULT_PROBE_BUDGET, maxRedirects: 0 }, getRedirects: { hops, crossHost } }]
    }
  }
}

/** [label, the error as the implementation receives it, the same error as the frozen 0.21.0 suite receives it]. */
const ERRORS: [string, () => unknown, () => unknown][] = [
  ['OtherHostDeclined', () => new OtherHostDeclined(), () => new FrozenOtherHostDeclined()],
  ['own Error (adapter argument check)', () => new TypeError('guarded-fetch-adapter: unsupported request body type'), () => new TypeError('guarded-fetch-adapter: unsupported request body type')],
  ['guard PRIVATE_USE', () => Object.assign(new SsrfBlocked('PRIVATE_USE', '10.0.0.1 is private-use'), { hop: 0 }), () => Object.assign(new SsrfBlocked('PRIVATE_USE', '10.0.0.1 is private-use'), { hop: 0 })],
]

// ---------------------------------------------------------------------------
// The seam's answers, each with the verdict it must give, from suite 0.22.0 on,
// on every run, its handshake gated or not (verbatim from suite-0210). Written out, not computed.
// ---------------------------------------------------------------------------

type Verdict = Pick<Assertion, 'execution_status' | 'assertion_status' | 'reason'>
const FACTS_NULL = { not_after: null, issuer_cn: null, issuer_o: null, san_match: null, chain_verified: null, authorization_error: null, protocol: null }
const GOOD = { outcome: 'ok', not_after: '2027-03-01T00:00:00.000Z', issuer_cn: 'Example Issuing CA', issuer_o: 'Example CA', san_match: true, chain_verified: true, authorization_error: null, protocol: 'TLSv1.3' }
const failed = (key: string, params: Record<string, string>): Verdict => ({ execution_status: 'COMPLETED', assertion_status: 'FAILED', reason: { key, params } })
const unverified = (key: string, execution_status: Assertion['execution_status'] = 'COMPLETED'): Verdict => ({ execution_status, assertion_status: 'UNVERIFIED', reason: { key } })

const OBSERVATIONS: [string, () => Promise<unknown>, Verdict][] = [
  ['ok, valid', async () => GOOD, { execution_status: 'COMPLETED', assertion_status: 'VERIFIED', reason: null }],
  ['ok, expired', async () => ({ ...GOOD, not_after: '2026-11-01T00:00:00.000Z', chain_verified: false, authorization_error: 'CERT_HAS_EXPIRED' }), failed('tls_certificate_expired', { code: 'CERT_HAS_EXPIRED', not_after: '2026-11-01T00:00:00.000Z' })],
  ['ok, expires at the run\'s clock', async () => ({ ...GOOD, not_after: CLOCK }), failed('tls_certificate_expired', { not_after: CLOCK })],
  ['ok, chain does not verify', async () => ({ ...GOOD, chain_verified: false, san_match: false, authorization_error: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY' }), failed('tls_certificate_chain_invalid', { code: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', not_after: GOOD.not_after })],
  ['ok, chain does not verify, no code', async () => ({ ...GOOD, chain_verified: false }), failed('tls_certificate_chain_invalid', { not_after: GOOD.not_after })],
  ['ok, SAN does not match', async () => ({ ...GOOD, san_match: false }), failed('tls_certificate_san_mismatch', { not_after: GOOD.not_after })],
  ['ok, no leaf', async () => ({ ...GOOD, not_after: null, issuer_cn: null, issuer_o: null, san_match: false, chain_verified: false }), unverified('tls_no_leaf')],
  ['timeout', async () => ({ outcome: 'timeout', ...FACTS_NULL }), unverified('tls_timeout')],
  ['dns_failed', async () => ({ outcome: 'dns_failed', ...FACTS_NULL }), unverified('tls_dns_failed')],
  ['handshake_failed', async () => ({ outcome: 'handshake_failed', ...FACTS_NULL }), unverified('tls_handshake_failed')],
  // Never connected, or nothing came back: SKIPPED, not an executed result.
  ['blocked_by_policy', async () => ({ outcome: 'blocked_by_policy', ...FACTS_NULL }), unverified('tls_blocked_by_policy', 'SKIPPED')],
  ['not_443', async () => ({ outcome: 'not_443', ...FACTS_NULL }), unverified('tls_not_443', 'SKIPPED')],
  ['rejected', () => Promise.reject(new Error('observer down')), unverified('tls_observer_unavailable', 'SKIPPED')],
  ['throws', () => { throw new Error('binding missing') }, unverified('tls_observer_unavailable', 'SKIPPED')],
  ['null', async () => null, unverified('tls_observer_unavailable', 'SKIPPED')],
  ['a batch answer, not an observation', async () => ({ results: [GOOD] }), unverified('tls_observer_unavailable', 'SKIPPED')],
]
/** What frozen 0.21.0 wrote on a credential-gated handshake, whatever the seam answered. */
const RETIRED: Verdict = unverified('tls_certificate_auth_gated_scope', 'SKIPPED')

/** Frozen 0.21.0's result shows a handshake that stopped at a credential gate: the
 *  one branch that writes discovery_handshake UNVERIFIED credential_required. */
const handshakeGated = (r: ProbeResult) => {
  const row = r.assertions.find((a) => a.check_id === 'discovery_handshake')!
  return row.assertion_status === 'UNVERIFIED' && row.reason?.key === 'credential_required'
}

/** The oracle for a gated run: frozen 0.21.0's result with a seam, with only the
 *  tls_certificate row's verdict replaced; frozen 0.21.0's row must be the retired one. */
function withTls(old: ProbeResult, v: Verdict): ProbeResult {
  const out = structuredClone(old)
  const rows = out.assertions.filter((a) => a.check_id === 'tls_certificate')
  if (rows.length !== 1) throw new Error(`${rows.length} tls_certificate rows`)
  const row = rows[0]!
  if (!(row.execution_status === RETIRED.execution_status && row.assertion_status === RETIRED.assertion_status && identical(row.reason, RETIRED.reason) && identical(row.unverified_reason, RETIRED.reason))) {
    throw new Error(`frozen tls_certificate is ${row.execution_status}/${row.assertion_status} ${row.reason?.key}, not the retired auth_gated scope row`)
  }
  row.execution_status = v.execution_status
  row.assertion_status = v.assertion_status
  row.reason = structuredClone(v.reason)
  row.unverified_reason = v.assertion_status === 'UNVERIFIED' ? structuredClone(v.reason) : null
  return out
}

// ---------------------------------------------------------------------------
// A + B: the corpus.
// ---------------------------------------------------------------------------

let violations = 0
const failures: string[] = []
function violation(id: string, what: string) {
  violations++
  if (failures.length < 200) failures.push(`${id}: ${what}`)
}
const row = (r: ProbeResult) => JSON.stringify(r.assertions.map((a) => [a.check_id, a.execution_status, a.assertion_status, a.reason]))
/** `${observation label} / gated|ungated` → runs. */
const seen = new Map<string, number>()
const rotation = { gated: 0, ungated: 0 }
let runs = 0, gatedRuns = 0, differing = 0

async function compareInput(id: string, createHandler: () => Handler, v: Variant, vFrozen: Variant, timed: boolean) {
  runs++
  const old = await runOnce(frozen0210RunProbe as Probe, createHandler, vFrozen, timed)
  const absent = await runOnce(runProbe, createHandler, v, timed)
  if (!identical(absent.requests, old.requests)) { violation(id, 'no seam: request sequence differs'); return }
  if (absent.threw !== old.threw) { violation(id, 'no seam: one side reached the throwing request and the other did not'); return }
  if (!identical(absent.result, old.result)) { violation(id, `no seam: ProbeResult differs\n           new  ${row(absent.result)}\n           old  ${row(old.result)}`); return }

  const gated = handshakeGated(old.result)
  const k = gated ? 'gated' : 'ungated'
  const [label, seam, verdict] = OBSERVATIONS[rotation[k]++ % OBSERVATIONS.length]!
  const oldSeam = await runOnce(frozen0210RunProbe as Probe, createHandler, vFrozen, timed, seam)
  const present = await runOnce(runProbe, createHandler, v, timed, seam)
  const where = `${id} / seam ${label}`
  if (!identical(oldSeam.observed, [ENDPOINT]) || !identical(present.observed, [ENDPOINT])) { violation(where, `seam calls ${JSON.stringify(present.observed)} / frozen ${JSON.stringify(oldSeam.observed)}`); return }
  if (!identical(present.requests, oldSeam.requests) || !identical(present.requests, old.requests)) { violation(where, 'request sequence differs'); return }
  if (present.threw !== oldSeam.threw) { violation(where, 'one side reached the throwing request and the other did not'); return }
  let expected: ProbeResult
  if (gated) {
    gatedRuns++
    try { expected = withTls(oldSeam.result, verdict) } catch (e) { violation(where, `oracle refused: ${(e as Error).message}`); return }
  } else {
    expected = oldSeam.result
  }
  if (!identical(present.result, expected)) { violation(where, `ProbeResult differs\n           new  ${row(present.result)}\n           want ${row(expected)}`); return }
  if (!identical(present.result, oldSeam.result)) differing++
  seen.set(`${label} / ${k}`, (seen.get(`${label} / ${k}`) ?? 0) + 1)
}

const started = Date.now()
let totalA = 0, totalB = 0
for (const timed of [false, true]) {
  for (const [n, fixture] of FIXTURE_CORPUS.entries()) {
    // A progress line every 10 fixtures, so a long run is never silent for long.
    if (n % 10 === 0) console.log(`  … ${timed ? 'timed' : 'untimed'}: fixture ${n + 1}/${FIXTURE_CORPUS.length}, ${((Date.now() - started) / 1000).toFixed(0)}s`)
    for (const [label, v] of variants()) {
      totalA++
      const id = `A ${timed ? 'timed' : 'untimed'} ${fixture.id} / ${label}`
      try { await compareInput(id, fixture.createHandler, v, v, timed) } catch (e) { violation(id, `threw ${(e as Error).message}`) }
    }
    for (let position = 1; position <= DEFAULT_PROBE_BUDGET.maxRequests; position++) {
      for (const [label, make, makeFrozen] of ERRORS) {
        totalB++
        const id = `B ${timed ? 'timed' : 'untimed'} ${fixture.id} / ${label} @ request ${position}`
        try {
          await compareInput(id, fixture.createHandler, { budget: DEFAULT_PROBE_BUDGET, throwAt: { position, make } }, { budget: DEFAULT_PROBE_BUDGET, throwAt: { position, make: makeFrozen } }, timed)
        } catch (e) {
          violation(id, `threw ${(e as Error).message}`)
        }
      }
    }
  }
}
console.log(`  A: ${FIXTURE_CORPUS.length} fixtures × ${[...variants()].length} variants × 2 transports = ${totalA}; B: ${FIXTURE_CORPUS.length} fixtures × ${DEFAULT_PROBE_BUDGET.maxRequests} positions × ${ERRORS.length} errors × 2 transports = ${totalB}; each without and with a seam, on both sides; ${((Date.now() - started) / 1000).toFixed(1)}s`)

const report = (n: number, list: string[]) => `${n} violation(s)\n         ${list.slice(0, 25).join('\n         ')}${list.length > 25 ? '\n         … and more' : ''}`

await t(`A + B, 0.22.0 vs frozen 0.21.0, untimed and timed: without a seam the same requests and the same ProbeResult, every row; with the same seam on both, one call each with the endpoint URL, the same requests, the same ProbeResult on a run not gated at the handshake, and on a gated one only the tls_certificate row differs (the retired scope row becomes the oracle's verdict): all ${totalA + totalB} inputs`, () => {
  if (violations > 0) throw new Error(report(violations, failures))
})

await t('A + B are not vacuous: every observation is seen on gated and on ungated runs, and exactly the gated runs differ from frozen 0.21.0 (in their tls_certificate row)', () => {
  assert.ok(FIXTURE_CORPUS.length >= 76, `fixture corpus shrank to ${FIXTURE_CORPUS.length}`)
  assert.equal(runs, totalA + totalB)
  const counts = [...seen].sort().map(([key, n]) => `${key} ${n}`).join(', ')
  for (const [label] of OBSERVATIONS) {
    for (const k of ['gated', 'ungated']) assert.ok((seen.get(`${label} / ${k}`) ?? 0) > 0, `${label} / ${k} never seen: ${counts}`)
  }
  assert.ok(gatedRuns > 2 * OBSERVATIONS.length, `gated ${gatedRuns}`)
  assert.equal(differing, gatedRuns, 'every gated seam run, and no other, changes the tls_certificate row')
  assert.ok(rotation.ungated > 2 * OBSERVATIONS.length, `ungated ${rotation.ungated}`)
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
