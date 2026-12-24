import type { Assertion } from '@mcpcheckup/attestation-schema'
import type { TlsObserveLike } from './types.ts'

/** Suite 0.21.0 (tls_certificate docs v0.2.0): the check is judged from one TLS
 *  observation of the endpoint's host, made for this run by the caller's
 *  ProbeInput.tlsObserveImpl, a TLS-terminating executor outside this package.
 *  This package opens no socket and sends no request for it; it only reads the
 *  answer. probe.ts starts the call before its first request and reads the
 *  answer once, at the end of the run, through startTlsObservation and
 *  judgeTlsCertificate.
 *
 *  The answer is that executor's per-target observation, parsed strictly here
 *  (parseTlsObservation): exactly the eight fields below, an outcome from
 *  TLS_OUTCOMES, every fact null unless the outcome is 'ok', and each fact of an
 *  'ok' answer in its own shape. A rejected call, a call that throws, null, and
 *  anything else are no observation at all. */
export const TLS_OUTCOMES = ['ok', 'handshake_failed', 'timeout', 'dns_failed', 'blocked_by_policy', 'not_443'] as const
export type TlsOutcome = (typeof TLS_OUTCOMES)[number]

/** The facts this check reads. issuer_cn, issuer_o and protocol are checked for
 *  shape but not kept: no verdict depends on them. */
export interface TlsObservation {
  outcome: TlsOutcome
  /** The leaf certificate's notAfter as an ISO instant (Date.prototype.toISOString());
   *  null on 'ok' when no leaf certificate could be read. */
  not_after: string | null
  /** The leaf certificate names the host (Node.js's tls.checkServerIdentity passed). */
  san_match: boolean | null
  /** The chain verifies to Node.js's bundled Mozilla root list. */
  chain_verified: boolean | null
  /** Node.js's error code when the chain does not verify, else null. */
  authorization_error: string | null
}

const FIELDS = ['authorization_error', 'chain_verified', 'issuer_cn', 'issuer_o', 'not_after', 'outcome', 'protocol', 'san_match']
const PROTOCOLS: ReadonlySet<string> = new Set(['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'])
/** The executor keeps an error code only in this shape; it also bounds the code
 *  before it may enter params, a signed payload and a public page. */
const ERROR_CODE = /^[A-Z0-9_]{1,64}$/
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

const isInstant = (v: unknown): v is string => typeof v === 'string' && ISO_INSTANT.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v
const isIssuerText = (v: unknown): boolean => v === null || (typeof v === 'string' && v.length >= 1 && v.length <= 256 && !/[\u0000-\u001f\u007f]/.test(v))

/** The observation `value` is, or null when it is not exactly one. Never throws. */
export function parseTlsObservation(value: unknown): TlsObservation | null {
  try {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
    const keys = Object.keys(value).sort()
    if (keys.length !== FIELDS.length || keys.some((k, i) => k !== FIELDS[i])) return null
    const v = value as Record<string, unknown>
    const outcome = v.outcome
    if (typeof outcome !== 'string' || !(TLS_OUTCOMES as readonly string[]).includes(outcome)) return null
    if (outcome !== 'ok') {
      if (FIELDS.some((k) => k !== 'outcome' && v[k] !== null)) return null
      return { outcome: outcome as TlsOutcome, not_after: null, san_match: null, chain_verified: null, authorization_error: null }
    }
    const { not_after, san_match, chain_verified, authorization_error, protocol } = v
    if (not_after !== null && !isInstant(not_after)) return null
    if (typeof san_match !== 'boolean' || typeof chain_verified !== 'boolean') return null
    if (authorization_error !== null && !(typeof authorization_error === 'string' && ERROR_CODE.test(authorization_error))) return null
    // The executor reports a code only for a chain that does not verify.
    if (chain_verified && authorization_error !== null) return null
    if (typeof protocol !== 'string' || !PROTOCOLS.has(protocol)) return null
    if (!isIssuerText(v.issuer_cn) || !isIssuerText(v.issuer_o)) return null
    return { outcome: 'ok', not_after, san_match, chain_verified, authorization_error }
  } catch {
    return null
  }
}

/** Calls `observe` for `endpointUrl` at once and returns the parsed answer,
 *  null when there is none. The returned promise never rejects, so a run that
 *  ends on any path can await it. No time bound is applied here: the caller's
 *  tlsObserveImpl bounds its own call. */
export function startTlsObservation(observe: TlsObserveLike, endpointUrl: string): Promise<TlsObservation | null> {
  let pending: Promise<unknown>
  try {
    pending = Promise.resolve(observe(endpointUrl))
  } catch {
    return Promise.resolve(null)
  }
  return pending.then(parseTlsObservation, () => null)
}

export interface TlsVerdict {
  execution_status: Assertion['execution_status']
  assertion_status: Assertion['assertion_status']
  reason: { key: string; params?: Record<string, string | number> } | null
}

/** Each outcome but 'ok': its key, and whether the observer tried to connect.
 *  timeout, dns_failed and handshake_failed are attempts that read no
 *  certificate (COMPLETED); blocked_by_policy and not_443 mean the observer never
 *  connected, so the check did not run on anything (SKIPPED, as probe.ts's
 *  NOTHING_TO_OBSERVE_KEYS rows are). */
const NOT_READ: Record<Exclude<TlsOutcome, 'ok'>, { key: string; execution_status: Assertion['execution_status'] }> = {
  timeout: { key: 'tls_timeout', execution_status: 'COMPLETED' },
  dns_failed: { key: 'tls_dns_failed', execution_status: 'COMPLETED' },
  handshake_failed: { key: 'tls_handshake_failed', execution_status: 'COMPLETED' },
  blocked_by_policy: { key: 'tls_blocked_by_policy', execution_status: 'SKIPPED' },
  not_443: { key: 'tls_not_443', execution_status: 'SKIPPED' },
}
const UNAVAILABLE: TlsVerdict = { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_observer_unavailable' } }

/** tls_certificate for one run whose caller supplied tlsObserveImpl. In order:
 *  - the handshake stopped at a credential gate (`credentialGated`, the one gate
 *    an auth_gated payload signs, which requires every row outside its four
 *    checks to be UNVERIFIED): SKIPPED/UNVERIFIED tls_certificate_auth_gated_scope,
 *    whatever the observation says;
 *  - no observation: SKIPPED/UNVERIFIED tls_observer_unavailable (our side did
 *    not get a result: nothing was observed and nothing is said about the
 *    endpoint);
 *  - any outcome but 'ok': UNVERIFIED with that outcome's key, COMPLETED when
 *    the observer tried to connect and SKIPPED when it never did (NOT_READ). No
 *    certificate was read, so no conclusion about one is drawn;
 *  - 'ok' with no leaf (not_after null): COMPLETED/UNVERIFIED tls_no_leaf;
 *  - not_after at or before `observedAt()` (the run's own clock): FAILED
 *    tls_certificate_expired;
 *  - the chain does not verify: FAILED tls_certificate_chain_invalid;
 *  - the certificate does not name the host: FAILED tls_certificate_san_mismatch;
 *  - otherwise VERIFIED, with no reason.
 *  A FAILED reason carries not_after, and code (Node.js's error code) only when
 *  there is one: params hold strings and numbers only, never null. */
export function judgeTlsCertificate(observation: TlsObservation | null, credentialGated: boolean, observedAt: () => string): TlsVerdict {
  if (credentialGated) return { execution_status: 'SKIPPED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_certificate_auth_gated_scope' } }
  if (observation === null) return structuredClone(UNAVAILABLE)
  if (observation.outcome !== 'ok') {
    const { key, execution_status } = NOT_READ[observation.outcome]
    return { execution_status, assertion_status: 'UNVERIFIED', reason: { key } }
  }
  const notAfter = observation.not_after
  if (notAfter === null) return { execution_status: 'COMPLETED', assertion_status: 'UNVERIFIED', reason: { key: 'tls_no_leaf' } }
  const at = Date.parse(observedAt())
  // The run's clock is ours: an unreadable one is our side's failure, never a verdict.
  if (!Number.isFinite(at)) return structuredClone(UNAVAILABLE)
  const params = { ...(observation.authorization_error !== null ? { code: observation.authorization_error } : {}), not_after: notAfter }
  const failed = (key: string): TlsVerdict => ({ execution_status: 'COMPLETED', assertion_status: 'FAILED', reason: { key, params } })
  if (Date.parse(notAfter) <= at) return failed('tls_certificate_expired')
  if (!observation.chain_verified) return failed('tls_certificate_chain_invalid')
  if (!observation.san_match) return failed('tls_certificate_san_mismatch')
  return { execution_status: 'COMPLETED', assertion_status: 'VERIFIED', reason: null }
}
