// Suite 0.21.0: tls_certificate is judged from the caller's TLS observation
// (ProbeInput.tlsObserveImpl; tls-certificate.ts), docs_version v0.2.0.
//
//   - Seam absent: nothing is called and the row is the one suites up to 0.20.0
//     wrote, SKIPPED/UNVERIFIED tls_certificate_out_of_scope.
//   - Seam present: called exactly once per remote run, with the endpoint URL,
//     before the run's first request, and awaited at the end; never on stdio.
//   - Suite 0.22.0: a credential-gated handshake is judged like any other run
//     (suite 0.21.0 wrote a scope reason there whatever was observed).
//   - Verdicts, in order: no observation -> SKIPPED/UNVERIFIED
//     tls_observer_unavailable; outcome other than ok -> UNVERIFIED tls_<outcome>
//     (SKIPPED when the observer never connected: blocked_by_policy, not_443);
//     ok without a leaf -> UNVERIFIED tls_no_leaf; expired -> FAILED; chain -> FAILED;
//     SAN -> FAILED; else VERIFIED.
//   - No other row, and no request, depends on the seam.
import assert from 'node:assert'
import { DEFAULT_PROBE_BUDGET } from '@mcpcheckup/ssrf-guard'
import { ATTESTATION_SCHEMA, AUTH_GATED_SIGNED_CHECK_IDS_V0_5 } from '@mcpcheckup/attestation-schema'
import type { Assertion } from '@mcpcheckup/attestation-schema'
import { canonicalize } from '@mcpcheckup/canonicalizer'
import { FIXTURE_CORPUS } from '@mcpcheckup/fixtures'
import { runProbe } from './probe.ts'
import { judgeTlsCertificate, parseTlsObservation, startTlsObservation, TLS_OUTCOMES } from './tls-certificate.ts'
import type { TlsObservation, TlsVerdict } from './tls-certificate.ts'
import { REASON_MESSAGES } from './reason-messages.ts'
import { CHECKS_REGISTRY } from './registry.ts'
import type { FetchLike, ProbeInput, ProbeResult, TlsObserveLike } from './types.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

const ENDPOINT = 'https://notes-mcp.example.com/mcp'
const NOW = '2026-11-23T00:00:00.000Z'

function input(fetchImpl: FetchLike, tlsObserveImpl?: TlsObserveLike, now: () => string = () => NOW): ProbeInput {
  let seq = 0
  return {
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: ENDPOINT },
    fetchImpl,
    budget: DEFAULT_PROBE_BUDGET,
    now,
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
    ...(tlsObserveImpl ? { tlsObserveImpl } : {}),
  }
}

const handlerOf = (id: string): FetchLike => {
  const fixture = FIXTURE_CORPUS.find((f) => f.id === id)
  assert.ok(fixture, `no fixture ${id}`)
  return fixture.createHandler()
}

/** The executor's answer for a host whose certificate is fine (the TLS observer's answer shape). */
const OK: Readonly<Record<string, unknown>> = {
  outcome: 'ok', not_after: '2027-02-01T12:00:00.000Z', issuer_cn: 'Example Issuing CA', issuer_o: 'Example CA',
  san_match: true, chain_verified: true, authorization_error: null, protocol: 'TLSv1.3',
}
const ok = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ ...OK, ...over })
const notOk = (outcome: string): Record<string, unknown> => ({
  outcome, not_after: null, issuer_cn: null, issuer_o: null, san_match: null, chain_verified: null, authorization_error: null, protocol: null,
})
const parsed = (v: Record<string, unknown>): TlsObservation => {
  const p = parseTlsObservation(v)
  assert.ok(p, `parses: ${JSON.stringify(v)}`)
  return p
}

const tlsRow = (r: ProbeResult): Assertion => {
  const rows = r.assertions.filter((a) => a.check_id === 'tls_certificate')
  assert.equal(rows.length, 1, 'exactly one tls_certificate row')
  return rows[0]!
}
const without = (r: ProbeResult) => ({ ...r, assertions: r.assertions.filter((a) => a.check_id !== 'tls_certificate') })
const verdictOf = (a: Assertion): TlsVerdict => ({ execution_status: a.execution_status, assertion_status: a.assertion_status, reason: a.reason })

/** The row suites up to 0.20.0 wrote, with this registry's docs_version. */
const OUT_OF_SCOPE_ROW: Assertion = {
  check_id: 'tls_certificate', docs_version: 'v0.2.0', execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED',
  evidence_provenance: 'INDEPENDENTLY_OBSERVED', reason: { key: 'tls_certificate_out_of_scope' }, unverified_reason: { key: 'tls_certificate_out_of_scope' },
}

console.log('suite 0.21.0: tls_certificate from the caller\'s TLS observation')

// ---------------------------------------------------------------------------
// parseTlsObservation: strict.
// ---------------------------------------------------------------------------

await t('parse: the executor\'s ok answer and each other outcome (all facts null) parse; only the facts a verdict reads are kept', () => {
  assert.deepStrictEqual(parseTlsObservation(OK), { outcome: 'ok', not_after: '2027-02-01T12:00:00.000Z', san_match: true, chain_verified: true, authorization_error: null })
  assert.deepStrictEqual(parseTlsObservation(ok({ not_after: null, chain_verified: false, san_match: false, issuer_cn: null, issuer_o: null })), { outcome: 'ok', not_after: null, san_match: false, chain_verified: false, authorization_error: null })
  assert.deepStrictEqual(parseTlsObservation(ok({ chain_verified: false, authorization_error: 'CERT_HAS_EXPIRED' }))?.authorization_error, 'CERT_HAS_EXPIRED')
  for (const outcome of TLS_OUTCOMES.filter((o) => o !== 'ok')) {
    assert.deepStrictEqual(parseTlsObservation(notOk(outcome)), { outcome, not_after: null, san_match: null, chain_verified: null, authorization_error: null }, outcome)
  }
  assert.deepStrictEqual([...TLS_OUTCOMES], ['ok', 'handshake_failed', 'timeout', 'dns_failed', 'blocked_by_policy', 'not_443'])
})

await t('parse: anything that is not exactly an observation is null', () => {
  const extra = ok({ observed_at: NOW })
  const missing = { ...OK } as Record<string, unknown>; delete missing.protocol
  const throwing = Object.defineProperty({ ...OK }, 'outcome', { get() { throw new Error('boom') }, enumerable: true })
  const proxy = new Proxy({ ...OK }, { ownKeys() { throw new Error('boom') } })
  const bad: [string, unknown][] = [
    ['null', null], ['undefined', undefined], ['a string', 'ok'], ['a number', 1], ['an array', [OK]], ['a batch answer', { results: [OK] }],
    ['an extra key', extra], ['a missing key', missing], ['a throwing getter', throwing], ['a throwing proxy', proxy],
    ['unknown outcome', ok({ outcome: 'OK' })], ['outcome not a string', ok({ outcome: 1 })],
    ['a fact on a non-ok outcome', { ...notOk('timeout'), protocol: 'TLSv1.3' }], ['a false fact on a non-ok outcome', { ...notOk('dns_failed'), san_match: false }],
    ['not_after without ms', ok({ not_after: '2027-02-01T12:00:00Z' })], ['not_after a date', ok({ not_after: '2027-02-01' })],
    ['not_after not a real instant', ok({ not_after: '2027-13-01T00:00:00.000Z' })], ['not_after Feb 30', ok({ not_after: '2027-02-30T00:00:00.000Z' })],
    ['not_after a number', ok({ not_after: 1800000000000 })], ['not_after with an offset', ok({ not_after: '2027-02-01T12:00:00.000+00:00' })],
    ['san_match null on ok', ok({ san_match: null })], ['chain_verified null on ok', ok({ chain_verified: null })], ['san_match a string', ok({ san_match: 'true' })],
    ['code lower case', ok({ chain_verified: false, authorization_error: 'cert_has_expired' })], ['code too long', ok({ chain_verified: false, authorization_error: 'A'.repeat(65) })],
    ['code empty', ok({ chain_verified: false, authorization_error: '' })], ['code a number', ok({ chain_verified: false, authorization_error: 10 })],
    ['a code on a verified chain', ok({ authorization_error: 'CERT_HAS_EXPIRED' })],
    ['protocol unknown', ok({ protocol: 'SSLv3' })], ['protocol null on ok', ok({ protocol: null })],
    ['issuer too long', ok({ issuer_cn: 'x'.repeat(257) })], ['issuer empty', ok({ issuer_o: '' })], ['issuer control char', ok({ issuer_cn: 'a\nb' })], ['issuer a number', ok({ issuer_o: 1 })],
  ]
  for (const [what, value] of bad) assert.equal(parseTlsObservation(value), null, what)
})

// ---------------------------------------------------------------------------
// startTlsObservation: one call, at once, never rejects.
// ---------------------------------------------------------------------------

await t('start: calls the seam once, synchronously, with the URL; a rejection, a throw, null or a malformed answer give null; a plain value is read', async () => {
  const urls: string[] = []
  const p = startTlsObservation(async (u) => { urls.push(u); return OK }, ENDPOINT)
  assert.deepStrictEqual(urls, [ENDPOINT], 'called before start returns')
  assert.equal((await p)?.outcome, 'ok')
  assert.equal(await startTlsObservation(() => Promise.reject(new Error('down')), ENDPOINT), null)
  assert.equal(await startTlsObservation(() => { throw new Error('sync') }, ENDPOINT), null)
  assert.equal(await startTlsObservation(async () => null, ENDPOINT), null)
  assert.equal(await startTlsObservation(async () => ({ results: [OK] }), ENDPOINT), null)
  assert.equal((await startTlsObservation((() => OK) as unknown as TlsObserveLike, ENDPOINT))?.outcome, 'ok')
  const thenable = { get then() { throw new Error('then') } }
  assert.equal(await startTlsObservation((() => thenable) as unknown as TlsObserveLike, ENDPOINT), null)
})

// ---------------------------------------------------------------------------
// judgeTlsCertificate: one test per branch.
// ---------------------------------------------------------------------------

const at = () => NOW
const failedWith = (key: string, params: Record<string, string | number>): TlsVerdict => ({ execution_status: 'COMPLETED', assertion_status: 'FAILED', reason: { key, params } })

await t('judge (suite 0.22.0): takes the observation and the clock only, so nothing about a credential gate can reach the verdict', () => {
  assert.equal(judgeTlsCertificate.length, 2)
})

await t('judge: no observation is SKIPPED/UNVERIFIED tls_observer_unavailable (nothing was observed: never executed, never FAILED)', () => {
  assert.deepStrictEqual(judgeTlsCertificate(null, at), { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_observer_unavailable' } })
})

await t('judge: each outcome other than ok is COMPLETED/UNVERIFIED with its own key, never FAILED', () => {
  // Attempted (COMPLETED) or never connected (SKIPPED).
  const keys: Record<string, [string, string]> = {
    timeout: ['tls_timeout', 'COMPLETED'], dns_failed: ['tls_dns_failed', 'COMPLETED'], handshake_failed: ['tls_handshake_failed', 'COMPLETED'],
    blocked_by_policy: ['tls_blocked_by_policy', 'SKIPPED'], not_443: ['tls_not_443', 'SKIPPED'],
  }
  for (const outcome of TLS_OUTCOMES.filter((o) => o !== 'ok')) {
    assert.deepStrictEqual(judgeTlsCertificate(parsed(notOk(outcome)), at), { execution_status: keys[outcome]![1], assertion_status: 'UNVERIFIED', reason: { key: keys[outcome]![0] } }, outcome)
  }
})

await t('judge: "we never tried" is never an executed row: every way of getting no observation, not_443 and blocked_by_policy are SKIPPED; timeout, dns_failed, handshake_failed and no leaf are COMPLETED', async () => {
  const none: [string, TlsObserveLike][] = [
    ['rejects', () => Promise.reject(new Error('down'))], ['throws', () => { throw new Error('sync') }], ['null', async () => null],
    ['malformed', async () => ({ results: [OK] })], ['undefined', async () => undefined],
  ]
  for (const [what, seam] of none) {
    const row = tlsRow(await runProbe(input(handlerOf('modern-baseline-clean'), seam)))
    assert.deepStrictEqual([row.execution_status, row.assertion_status, row.reason?.key], ['SKIPPED', 'UNVERIFIED', 'tls_observer_unavailable'], what)
  }
  assert.equal(judgeTlsCertificate(parsed(OK), () => 'not a time').execution_status, 'SKIPPED', 'an unreadable clock')
  const status = (o: Record<string, unknown>) => judgeTlsCertificate(parsed(o), at).execution_status
  assert.deepStrictEqual(['not_443', 'blocked_by_policy'].map((o) => status(notOk(o))), ['SKIPPED', 'SKIPPED'])
  assert.deepStrictEqual(['timeout', 'dns_failed', 'handshake_failed'].map((o) => status(notOk(o))), ['COMPLETED', 'COMPLETED', 'COMPLETED'])
  assert.equal(status(ok({ not_after: null })), 'COMPLETED')
})

await t('judge: ok without a leaf certificate is UNVERIFIED tls_no_leaf, even with the chain and SAN false', () => {
  const v = judgeTlsCertificate(parsed(ok({ not_after: null, chain_verified: false, san_match: false, authorization_error: 'UNABLE_TO_GET_ISSUER_CERT' })), at)
  assert.deepStrictEqual(v, { execution_status: 'COMPLETED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_no_leaf' } })
})

await t('judge: not_after at or before the run\'s time is FAILED tls_certificate_expired {code, not_after}, ahead of chain and SAN; one ms later is not', () => {
  assert.deepStrictEqual(judgeTlsCertificate(parsed(ok({ not_after: '2026-11-01T00:00:00.000Z' })), at), failedWith('tls_certificate_expired', { not_after: '2026-11-01T00:00:00.000Z' }))
  assert.deepStrictEqual(judgeTlsCertificate(parsed(ok({ not_after: NOW })), at), failedWith('tls_certificate_expired', { not_after: NOW }), 'equal is expired')
  const all = parsed(ok({ not_after: '2026-11-01T00:00:00.000Z', chain_verified: false, san_match: false, authorization_error: 'CERT_HAS_EXPIRED' }))
  assert.deepStrictEqual(judgeTlsCertificate(all, at), failedWith('tls_certificate_expired', { code: 'CERT_HAS_EXPIRED', not_after: '2026-11-01T00:00:00.000Z' }))
  assert.deepStrictEqual(judgeTlsCertificate(parsed(ok({ not_after: '2026-11-23T00:00:00.001Z' })), at).assertion_status, 'VERIFIED')
  // The run's own clock decides, read once.
  let reads = 0
  assert.equal(judgeTlsCertificate(parsed(ok({ not_after: '2026-11-23T00:00:00.001Z' })), () => { reads++; return '2026-11-23T00:00:00.002Z' }).reason?.key, 'tls_certificate_expired')
  assert.equal(reads, 1)
  assert.deepStrictEqual(judgeTlsCertificate(parsed(OK), () => 'not a time'), { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_observer_unavailable' } })
})

await t('judge: an unexpired certificate whose chain does not verify is FAILED tls_certificate_chain_invalid {code, not_after}, ahead of SAN', () => {
  const o = parsed(ok({ chain_verified: false, san_match: false, authorization_error: 'SELF_SIGNED_CERT_IN_CHAIN' }))
  assert.deepStrictEqual(judgeTlsCertificate(o, at), failedWith('tls_certificate_chain_invalid', { code: 'SELF_SIGNED_CERT_IN_CHAIN', not_after: '2027-02-01T12:00:00.000Z' }))
  assert.deepStrictEqual(judgeTlsCertificate(parsed(ok({ chain_verified: false })), at), failedWith('tls_certificate_chain_invalid', { not_after: '2027-02-01T12:00:00.000Z' }), 'no code: the key is omitted, never null')
})

await t('judge: an unexpired certificate with a verified chain that does not name the host is FAILED tls_certificate_san_mismatch {not_after}', () => {
  assert.deepStrictEqual(judgeTlsCertificate(parsed(ok({ san_match: false })), at), failedWith('tls_certificate_san_mismatch', { not_after: '2027-02-01T12:00:00.000Z' }))
})

await t('judge: unexpired, chain verified, SAN matches: COMPLETED/VERIFIED with no reason', () => {
  assert.deepStrictEqual(judgeTlsCertificate(parsed(OK), at), { execution_status: 'COMPLETED', assertion_status: 'VERIFIED', reason: null })
})

// ---------------------------------------------------------------------------
// runProbe: the seam.
// ---------------------------------------------------------------------------

await t('seam absent: on every corpus fixture the row is the out-of-scope row, and the result equals the same run with a seam except for that row', async () => {
  for (const fixture of FIXTURE_CORPUS) {
    const without0 = await runProbe(input(fixture.createHandler()))
    assert.deepStrictEqual(tlsRow(without0), OUT_OF_SCOPE_ROW, fixture.id)
    let calls = 0
    const withSeam = await runProbe(input(fixture.createHandler(), async () => { calls++; return OK }))
    assert.equal(calls, 1, fixture.id)
    assert.deepStrictEqual(without(withSeam), without(without0), `${fixture.id}: no other row or field depends on the seam`)
  }
})

await t('seam present: called exactly once with the endpoint URL, before the first request, and the run does not wait for it before sending', async () => {
  const log: string[] = []
  let release: (v: unknown) => void = () => {}
  const observe: TlsObserveLike = (u) => { log.push(`tls ${u}`); return new Promise((r) => { release = r }) }
  const inner = handlerOf('modern-baseline-clean')
  const fetchImpl: FetchLike = async (req, init, onGuardSignal, options) => { log.push('fetch'); return inner(req, init, onGuardSignal, options) }
  // How many requests this fixture's run sends at all (no seam).
  let all = 0
  const counting = handlerOf('modern-baseline-clean')
  await runProbe(input(async (req, init, onGuardSignal, options) => { all++; return counting(req, init, onGuardSignal, options) }))
  assert.ok(all >= 3, `precondition: the run sends several requests (${all})`)
  const running = runProbe(input(fetchImpl, observe))
  // Every one of them goes out while the observation is still pending (bounded wait).
  const fetches = () => log.filter((l) => l === 'fetch').length
  for (let i = 0; i < 2000 && fetches() < all; i++) await new Promise((r) => setTimeout(r, 1))
  const fetchesBefore = fetches()
  assert.equal(fetchesBefore, all, 'every request went out while the observation was pending')
  release(OK)
  const result = await running
  assert.deepStrictEqual(log.filter((l) => l.startsWith('tls ')), [`tls ${ENDPOINT}`])
  assert.equal(log[0], `tls ${ENDPOINT}`, 'the observation starts before the first request')
  assert.equal(log.filter((l) => l === 'fetch').length, fetchesBefore, 'nothing was sent after the observation settled')
  assert.deepStrictEqual(verdictOf(tlsRow(result)), { execution_status: 'COMPLETED', assertion_status: 'VERIFIED', reason: null })
  assert.equal(tlsRow(result).unverified_reason, null)
})

await t('seam present on a stdio target: never called; the row is the out-of-scope row', async () => {
  let calls = 0
  const result = await runProbe({ ...input(handlerOf('modern-baseline-clean'), async () => { calls++; return OK }), target: { slug: 'example/local', transport: 'stdio', packageRef: 'npm:example' } })
  assert.equal(calls, 0)
  assert.deepStrictEqual(tlsRow(result), OUT_OF_SCOPE_ROW)
})

await t('each verdict reaches the row through runProbe (unverified_reason follows UNVERIFIED), the clock is the run\'s now()', async () => {
  const cases: [Record<string, unknown> | 'reject', TlsVerdict][] = [
    ['reject', { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_observer_unavailable' } }],
    [notOk('not_443'), { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_not_443' } }],
    [notOk('timeout'), { execution_status: 'COMPLETED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_timeout' } }],
    [ok({ not_after: null }), { execution_status: 'COMPLETED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_no_leaf' } }],
    [ok({ not_after: NOW }), failedWith('tls_certificate_expired', { not_after: NOW })],
    [ok({ chain_verified: false, authorization_error: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }), failedWith('tls_certificate_chain_invalid', { code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', not_after: '2027-02-01T12:00:00.000Z' })],
    [ok({ san_match: false }), failedWith('tls_certificate_san_mismatch', { not_after: '2027-02-01T12:00:00.000Z' })],
    [OK, { execution_status: 'COMPLETED', assertion_status: 'VERIFIED', reason: null }],
  ]
  for (const [answer, want] of cases) {
    const result = await runProbe(input(handlerOf('modern-baseline-clean'), answer === 'reject' ? () => Promise.reject(new Error('down')) : async () => answer))
    const row = tlsRow(result)
    assert.deepStrictEqual(verdictOf(row), want, JSON.stringify(answer))
    assert.deepStrictEqual(row.unverified_reason, want.assertion_status === 'UNVERIFIED' ? want.reason : null)
    assert.equal(row.docs_version, 'v0.2.0')
  }
})

await t('expiry is judged at the run\'s observed_at: the tool snapshot\'s time when there is one, else the run\'s now()', async () => {
  const T1 = '2026-11-23T00:00:00.000Z', T2 = '2026-11-24T00:00:00.000Z'
  const between = async () => ok({ not_after: '2026-11-23T12:00:00.000Z' })
  // With a tool snapshot: its observed_at (the first now()), not a later reading.
  let calls = 0
  const clean = await runProbe(input(handlerOf('modern-baseline-clean'), between, () => (calls++ === 0 ? T1 : T2)))
  assert.equal(clean.toolSnapshot?.observed_at, T1)
  assert.equal(tlsRow(clean).assertion_status, 'VERIFIED')
  // Without one: the run's now().
  let noSnapshotId: string | undefined
  for (const f of FIXTURE_CORPUS) {
    const r = await runProbe(input(f.createHandler()))
    if (r.toolSnapshot === undefined && r.assertions.find((a) => a.check_id === 'discovery_handshake')!.assertion_status !== 'UNVERIFIED') { noSnapshotId = f.id; break }
  }
  assert.ok(noSnapshotId, 'a corpus fixture with no tool snapshot and an ungated handshake')
  assert.equal(tlsRow(await runProbe(input(handlerOf(noSnapshotId), between, () => T1))).assertion_status, 'VERIFIED', noSnapshotId)
  assert.equal(tlsRow(await runProbe(input(handlerOf(noSnapshotId), between, () => T2))).reason?.key, 'tls_certificate_expired', noSnapshotId)
})

await t('suite 0.22.0: a credential-gated handshake with a seam is judged like any other run (called once; ok -> VERIFIED, expired / chain / SAN -> FAILED, no observation -> tls_observer_unavailable), and every row outside the v0.5 auth_gated five is UNVERIFIED with a reason', async () => {
  const cases: [Record<string, unknown> | 'reject', TlsVerdict][] = [
    [OK, { execution_status: 'COMPLETED', assertion_status: 'VERIFIED', reason: null }],
    [ok({ not_after: '2020-01-01T00:00:00.000Z' }), failedWith('tls_certificate_expired', { not_after: '2020-01-01T00:00:00.000Z' })],
    [ok({ chain_verified: false, authorization_error: 'SELF_SIGNED_CERT_IN_CHAIN' }), failedWith('tls_certificate_chain_invalid', { code: 'SELF_SIGNED_CERT_IN_CHAIN', not_after: '2027-02-01T12:00:00.000Z' })],
    [ok({ san_match: false }), failedWith('tls_certificate_san_mismatch', { not_after: '2027-02-01T12:00:00.000Z' })],
    [notOk('not_443'), { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_not_443' } }],
    ['reject', { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_observer_unavailable' } }],
  ]
  const signedWhenGated = new Set<string>(AUTH_GATED_SIGNED_CHECK_IDS_V0_5)
  for (const id of ['credential-gated-handshake', 'probe-tool-name-collision-gated-handshake', 'probe-tool-name-registered-handshake-gated']) {
    for (const [answer, want] of cases) {
      let calls = 0
      const result = await runProbe(input(handlerOf(id), (u) => { calls++; assert.equal(u, ENDPOINT); return answer === 'reject' ? Promise.reject(new Error('down')) : Promise.resolve(answer) }))
      assert.equal(calls, 1, id)
      assert.equal(result.assertions.find((a) => a.check_id === 'discovery_handshake')!.unverified_reason?.key, 'credential_required', `${id}: precondition, the handshake is gated`)
      const row = tlsRow(result)
      assert.deepStrictEqual(verdictOf(row), want, `${id}: ${JSON.stringify(answer)}`)
      assert.deepStrictEqual(row.unverified_reason, want.assertion_status === 'UNVERIFIED' ? want.reason : null, id)
      for (const a of result.assertions) if (!signedWhenGated.has(a.check_id)) assert.ok(a.assertion_status === 'UNVERIFIED' && a.unverified_reason !== null, `${id}: ${a.check_id}`)
    }
  }
  // A gate on tools/list alone leaves the handshake's verdicts, so no auth_gated payload covers it: judged as usual, as before.
  const result = await runProbe(input(handlerOf('credential-gated-tools-list'), async () => ok({ san_match: false })))
  assert.equal(tlsRow(result).reason?.key, 'tls_certificate_san_mismatch')
})

await t('TODO 2481: on a credential-gated handshake runProbe awaits the TLS observation (a deferred seam): every request goes out and is answered, the run still does not settle, and the row is judged from what the seam settles to', async () => {
  const tick = () => new Promise((r) => setTimeout(r, 1))
  // How many requests this fixture's run sends at all (no seam).
  let all = 0
  const counting = handlerOf('credential-gated-handshake')
  await runProbe(input(async (req, init, onGuardSignal, options) => { all++; return counting(req, init, onGuardSignal, options) }))
  assert.ok(all >= 1, `precondition: the run sends a request (${all})`)
  let sent = 0, calls = 0, settled = false
  let release: (v: unknown) => void = () => {}
  const inner = handlerOf('credential-gated-handshake')
  const running = runProbe(input(async (req, init, onGuardSignal, options) => { sent++; return inner(req, init, onGuardSignal, options) }, () => { calls++; return new Promise((r) => { release = r }) }))
  void running.then(() => { settled = true })
  for (let i = 0; i < 2000 && sent < all; i++) await tick()
  // Every request has been sent; give the run time to reach the end of its exchange.
  for (let i = 0; i < 50; i++) await tick()
  assert.equal(sent, all, 'every request went out while the observation was pending')
  assert.equal(calls, 1)
  assert.equal(settled, false, 'the run settled while the TLS observation was still pending')
  release(ok({ san_match: false }))
  const result = await running
  assert.equal(result.assertions.find((a) => a.check_id === 'discovery_handshake')!.unverified_reason?.key, 'credential_required', 'precondition: the handshake is gated')
  assert.equal(sent, all, 'nothing was sent after the observation settled')
  assert.deepStrictEqual(verdictOf(tlsRow(result)), failedWith('tls_certificate_san_mismatch', { not_after: '2027-02-01T12:00:00.000Z' }))
})

await t('every reason this check writes renders in en and zh from its own params, matches the schema\'s key pattern, has string or number params only, and canonicalizes; suite 0.22.0 writes no tls_certificate_auth_gated_scope', async () => {
  const keyPattern = new RegExp((ATTESTATION_SCHEMA as unknown as { $defs: { reasonRef: { oneOf: [unknown, { properties: { key: { pattern: string } } }] } } }).$defs.reasonRef.oneOf[1].properties.key.pattern)
  const observations: (TlsObservation | null)[] = [
    null, ...TLS_OUTCOMES.filter((o) => o !== 'ok').map((o) => parsed(notOk(o))), parsed(ok({ not_after: null })),
    parsed(ok({ not_after: NOW, chain_verified: false, authorization_error: 'CERT_HAS_EXPIRED' })), parsed(ok({ not_after: NOW })),
    parsed(ok({ chain_verified: false, authorization_error: 'DEPTH_ZERO_SELF_SIGNED_CERT' })), parsed(ok({ chain_verified: false })),
    parsed(ok({ san_match: false })), parsed(OK),
  ]
  const seen = new Set<string>()
  for (const o of observations) {
    const v = judgeTlsCertificate(o, at)
    if (v.reason === null) { assert.equal(v.assertion_status, 'VERIFIED'); continue }
    seen.add(v.reason.key)
    assert.ok(keyPattern.test(v.reason.key), v.reason.key)
    for (const value of Object.values(v.reason.params ?? {})) assert.ok(typeof value === 'string' || typeof value === 'number', `${v.reason.key}: ${String(value)}`)
    const messages = REASON_MESSAGES[v.reason.key]
    assert.ok(messages, `${v.reason.key} has copy`)
    for (const text of [messages.en(v.reason.params), messages.zh(v.reason.params)]) assert.ok(text.length > 0 && !text.includes('undefined'), `${v.reason.key}: ${text}`)
    const row: Assertion = { check_id: 'tls_certificate', docs_version: 'v0.2.0', ...v, evidence_provenance: 'INDEPENDENTLY_OBSERVED', unverified_reason: v.assertion_status === 'UNVERIFIED' ? v.reason : null }
    assert.equal(typeof canonicalize(row), 'string')
  }
  assert.deepStrictEqual([...seen].sort(), [
    'tls_blocked_by_policy', 'tls_certificate_chain_invalid', 'tls_certificate_expired', 'tls_certificate_san_mismatch',
    'tls_dns_failed', 'tls_handshake_failed', 'tls_no_leaf', 'tls_not_443', 'tls_observer_unavailable', 'tls_timeout',
  ])
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
