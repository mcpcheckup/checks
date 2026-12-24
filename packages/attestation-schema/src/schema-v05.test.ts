import assert from 'node:assert'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'
import {
  ATTESTATION_PAYLOAD_TYPE_V0_4,
  ATTESTATION_PAYLOAD_TYPE_V0_5,
  AUTH_GATED_CHECK_IDS,
  AUTH_GATED_SIGNED_CHECK_IDS_BY_PAYLOAD_TYPE,
  AUTH_GATED_SIGNED_CHECK_IDS_V0_5,
  attestationSchemaForPayloadType,
  authGatedSignedCheckIds,
} from './index.ts'

let pass = 0, fail = 0
function t(name: string, fn: () => void) {
  try { fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), 'utf8')
const schema = JSON.parse(read('../schema/attestation.schema.json'))
const schemaV04 = JSON.parse(read('../schema/attestation-payload-v0.4.json'))
const sampleFull = JSON.parse(read('../test/fixtures/attestation.sample.json'))
const sampleAuthGated = JSON.parse(read('../test/fixtures/attestation-auth-gated.sample.json'))
const sampleGatedV05 = JSON.parse(read('../test/fixtures/attestation-auth-gated-v0.5.sample.json'))

function compile(s: object) {
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  addFormats(ajv)
  return ajv.compile(s)
}
const validate = compile(schema)
const validateV04 = compile(schemaV04)
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v))
const RETIRED = 'tls_certificate_auth_gated_scope'

function accepts(v: ReturnType<typeof compile>, payload: unknown, why: string) {
  assert.equal(v(payload), true, `${why}: should validate, got ${JSON.stringify(v.errors)}`)
}
function rejects(v: ReturnType<typeof compile>, payload: unknown, why: string) {
  assert.equal(v(payload), false, `${why}: should be rejected, but validated`)
}
/** `base` with its tls_certificate row (appended when absent) replaced by `row`. */
function withTls(base: Record<string, unknown>, row: Record<string, unknown>): Record<string, unknown> {
  const out = clone(base) as { assertions: Array<{ check_id: string }> }
  const rest = out.assertions.filter((a) => a.check_id !== 'tls_certificate')
  out.assertions = [...rest, { check_id: 'tls_certificate', docs_version: 'v0.1.0', evidence_provenance: 'INDEPENDENTLY_OBSERVED', reason: null, unverified_reason: null, ...row } as { check_id: string }]
  return out
}
const gatedEnum = (s: { allOf: Array<{ then?: { properties?: { assertions?: { items?: { if?: { properties?: { check_id?: { not?: { enum?: unknown } } } } } } } } }> }) =>
  s.allOf[1]?.then?.properties?.assertions?.items?.if?.properties?.check_id?.not?.enum

console.log('attestation-payload-v0.4.json：归档就是 v0.5 之前的 attestation.schema.json，一个字节都没改')

t('归档文件的 sha256 等于 v0.5 之前最后一版 schema/attestation.schema.json 的 sha256', () => {
  // The sha256 of schema/attestation.schema.json's committed blob as it stood
  // immediately before the v0.5 bump (git show <that commit>:packages/attestation-schema/schema/attestation.schema.json | sha256sum).
  // CRLF is folded to LF first, as schema-v04.test.ts does for the v0.3 archive.
  const bytes = read('../schema/attestation-payload-v0.4.json').replace(/\r\n/g, '\n')
  assert.equal(createHash('sha256').update(bytes, 'utf8').digest('hex'), '5ea41f3a3be9c7f374b622e52560c9fcf10a51600de0ebe04a87f9c690ece692')
})

console.log('\nv0.5 相对 v0.4：只改了 $id、说明文字、auth_gated 的签名清单，另加一条禁用 reason key 的 allOf')

t('删去这几处改动后，v0.5 与 v0.4 整体全等', () => {
  const a = clone(schema), b = clone(schemaV04)
  for (const s of [a, b]) {
    delete s.$id
    delete s.description
    delete s.allOf[1].description
    delete s.allOf[1].then.properties.assertions.items.if.properties.check_id.not.enum
  }
  assert.equal(a.allOf.length, 3)
  assert.equal(b.allOf.length, 2)
  const added = a.allOf.pop()
  assert.deepStrictEqual(a, b)
  assert.deepStrictEqual(Object.keys(added).sort(), ['description', 'not'])
  assert.equal(schema.$id, 'https://mcpcheckup.com/schema/attestation-payload-v0.5.json')
  assert.ok(schema.description.includes(`'${ATTESTATION_PAYLOAD_TYPE_V0_5}'`))
})

t('v0.5 的 auth_gated 清单就是 AUTH_GATED_SIGNED_CHECK_IDS_V0_5（逐字、同序）= v0.4 的四项加 tls_certificate', () => {
  assert.deepStrictEqual(gatedEnum(schema), [...AUTH_GATED_SIGNED_CHECK_IDS_V0_5])
  assert.deepStrictEqual(gatedEnum(schemaV04), [...AUTH_GATED_CHECK_IDS])
  assert.deepStrictEqual([...AUTH_GATED_SIGNED_CHECK_IDS_V0_5], [...AUTH_GATED_CHECK_IDS, 'tls_certificate'])
})

t('按 payloadType 查签名清单：每一项都等于该 payloadType 派发到的 schema 自己的清单；有 coverage 的版本恰好就是这两个', () => {
  assert.deepStrictEqual([...AUTH_GATED_SIGNED_CHECK_IDS_BY_PAYLOAD_TYPE.keys()], [ATTESTATION_PAYLOAD_TYPE_V0_4, ATTESTATION_PAYLOAD_TYPE_V0_5])
  for (const [payloadType, ids] of AUTH_GATED_SIGNED_CHECK_IDS_BY_PAYLOAD_TYPE) {
    assert.deepStrictEqual([...ids], gatedEnum(attestationSchemaForPayloadType(payloadType) as never), payloadType)
    assert.equal(authGatedSignedCheckIds(payloadType), ids)
  }
  for (const v of ['0.1', '0.2', '0.3', '0.6']) {
    const payloadType = `application/vnd.mcpcheckup.attestation+json;version=${v}`
    assert.equal(authGatedSignedCheckIds(payloadType), null, payloadType)
    if (v !== '0.6') assert.equal(Object.hasOwn((attestationSchemaForPayloadType(payloadType) as { properties: object }).properties, 'coverage'), false, payloadType)
  }
  for (const odd of ['', '__proto__', 'constructor', `${ATTESTATION_PAYLOAD_TYPE_V0_5} `]) assert.equal(authGatedSignedCheckIds(odd), null, JSON.stringify(odd))
})

console.log('\nv0.5：auth_gated 下 tls_certificate 可以是任何状态；其余四项以外的检查仍须 UNVERIFIED')

t('v0.5 的 auth_gated 样例通过 v0.5；同一载荷（tls_certificate VERIFIED）被 v0.4 归档拒绝', () => {
  accepts(validate, sampleGatedV05, 'v0.5 auth_gated sample')
  rejects(validateV04, sampleGatedV05, 'the v0.5 sample under the v0.4 archive')
})

t('auth_gated 下 tls_certificate 为 VERIFIED / FAILED / OBSERVED_RISK / UNVERIFIED（带原因）都通过 v0.5；前三者被 v0.4 拒绝', () => {
  const expired = { key: 'tls_certificate_expired', params: { not_after: '2026-08-01T00:00:00.000Z' } }
  const cases: Array<[string, Record<string, unknown>]> = [
    ['VERIFIED', { execution_status: 'COMPLETED', assertion_status: 'VERIFIED' }],
    ['FAILED', { execution_status: 'COMPLETED', assertion_status: 'FAILED', reason: expired }],
    ['OBSERVED_RISK', { execution_status: 'COMPLETED', assertion_status: 'OBSERVED_RISK' }],
  ]
  for (const [status, row] of cases) {
    accepts(validate, withTls(sampleAuthGated, row), `tls_certificate ${status} under auth_gated (v0.5)`)
    rejects(validateV04, withTls(sampleAuthGated, row), `tls_certificate ${status} under auth_gated (v0.4)`)
  }
  const unavailable = withTls(sampleAuthGated, { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', unverified_reason: { key: 'tls_observer_unavailable' } })
  accepts(validate, unavailable, 'tls_certificate UNVERIFIED tls_observer_unavailable under auth_gated (v0.5)')
  accepts(validateV04, unavailable, 'the same under v0.4')
})

t('auth_gated 下第六项（tools_list）VERIFIED 仍被 v0.5 拒绝；UNVERIFIED 带原因通过', () => {
  const tools = (row: Record<string, unknown>) => {
    const out = clone(sampleGatedV05)
    out.assertions.push({ check_id: 'tools_list', docs_version: 'v0.1.0', evidence_provenance: 'INDEPENDENTLY_OBSERVED', reason: null, unverified_reason: null, ...row })
    return out
  }
  rejects(validate, tools({ execution_status: 'COMPLETED', assertion_status: 'VERIFIED' }), 'tools_list VERIFIED under auth_gated')
  accepts(validate, tools({ execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', unverified_reason: { key: 'credential_required', params: { scheme: 'bearer' } } }), 'tools_list UNVERIFIED')
})

console.log('\nv0.5：reason key tls_certificate_auth_gated_scope 在任何 coverage 下都被拒绝')

t('v0.5 auth_gated 载荷带这个 key（unverified_reason 或 reason）→ 拒绝；v0.4 归档照收同一载荷', () => {
  const inUnverified = withTls(sampleAuthGated, { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', unverified_reason: { key: RETIRED } })
  const inReason = withTls(sampleAuthGated, { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: RETIRED }, unverified_reason: { key: 'tls_observer_unavailable' } })
  for (const [name, payload] of [['unverified_reason', inUnverified], ['reason', inReason]] as const) {
    rejects(validate, payload, `${RETIRED} in ${name} (v0.5)`)
    accepts(validateV04, payload, `${RETIRED} in ${name} (v0.4: the shape v0.4 gated payloads are signed with)`)
  }
})

t('full 载荷带这个 key（任一检查）→ v0.5 拒绝；换一个 key 就通过', () => {
  const full = (key: string) => {
    const out = clone(sampleFull)
    out.assertions.push({ check_id: 'tls_certificate', docs_version: 'v0.1.0', execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', evidence_provenance: 'INDEPENDENTLY_OBSERVED', reason: null, unverified_reason: { key } })
    return out
  }
  rejects(validate, full(RETIRED), `${RETIRED} under full`)
  accepts(validate, full('tls_observer_unavailable'), 'another key under full')
  const other = clone(sampleFull)
  other.assertions[0].reason = { key: RETIRED }
  rejects(validate, other, `${RETIRED} on another check's reason`)
})

t('v0.4 的两份样例（full、auth_gated）仍然通过 v0.5：它们不含被禁的 key，auth_gated 样例也没有 tls_certificate 行', () => {
  accepts(validate, sampleFull, 'v0.4 full sample')
  accepts(validate, sampleAuthGated, 'v0.4 auth_gated sample')
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
