import { canonicalBytes } from '@mcpcheckup/canonicalizer'
import { signDsseEnvelope, type DsseEnvelope } from './dsse.ts'
import type { AttestationPayload } from './generated-types.ts'

/**
 * The DSSE payloadType for a v0.3 attestation payload. Encodes both the
 * encoding (JSON) and the schema version, per the DSSE spec's own guidance for
 * PAYLOAD_TYPE — see dsse.ts.
 *
 * v0.3 is the shape signAttestationPayload below takes, and the one this label
 * stamps. Attestations are signed as v0.5 (ATTESTATION_PAYLOAD_TYPE_V0_5) since
 * suite 0.22.0, and were signed as v0.4 (ATTESTATION_PAYLOAD_TYPE_V0_4) by suites
 * 0.14.0 to 0.21.0; envelopes signed as v0.3 before that stay verifiable.
 */
export const ATTESTATION_PAYLOAD_TYPE = 'application/vnd.mcpcheckup.attestation+json;version=0.3'

/**
 * The payloadType for the v0.4 payload shape (schema/attestation-payload-v0.4.json:
 * `coverage`, `run_id`, `auth_observation`), the one suites 0.14.0 to 0.21.0
 * signed attestations under. No longer produced; those envelopes stay verifiable.
 */
export const ATTESTATION_PAYLOAD_TYPE_V0_4 = 'application/vnd.mcpcheckup.attestation+json;version=0.4'

/**
 * The payloadType for the v0.5 payload shape (schema/attestation.schema.json;
 * v0.4 is archived as schema/attestation-payload-v0.4.json), the one attestations
 * are signed under since suite 0.22.0. The same fields as v0.4. Two rules differ:
 * an 'auth_gated' payload may also report tls_certificate as observed
 * (AUTH_GATED_SIGNED_CHECK_IDS_V0_5), and no assertion carries the reason key
 * tls_certificate_auth_gated_scope.
 */
export const ATTESTATION_PAYLOAD_TYPE_V0_5 = 'application/vnd.mcpcheckup.attestation+json;version=0.5'

/**
 * The four checks an 'auth_gated' run must complete, in the schema's order,
 * and the checks a v0.4 'auth_gated' payload may report as observed: every
 * other assertion in such a payload is UNVERIFIED with an unverified_reason
 * (schema/attestation-payload-v0.4.json, the second `allOf` entry, which lists
 * the same four; schema-v04.test.ts holds the two equal).
 */
export const AUTH_GATED_CHECK_IDS = ['reachability', 'redirect_policy', 'transport_type', 'auth_metadata'] as const

/**
 * The checks a v0.5 'auth_gated' payload may report as observed: the four
 * above and tls_certificate, which such a payload carries with whatever status
 * its own observation gave it (schema/attestation.schema.json, the second
 * `allOf` entry; schema-v05.test.ts holds the two equal).
 */
export const AUTH_GATED_SIGNED_CHECK_IDS_V0_5 = [...AUTH_GATED_CHECK_IDS, 'tls_certificate'] as const

/**
 * The checks an 'auth_gated' signature vouches for, by the payloadType of the
 * envelope that carries it. Only v0.4 and v0.5 have a coverage field; any other
 * payloadType has no entry. A Map, for the reason SCHEMA_BY_PAYLOAD_TYPE is one
 * (index.ts).
 */
export const AUTH_GATED_SIGNED_CHECK_IDS_BY_PAYLOAD_TYPE: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  [ATTESTATION_PAYLOAD_TYPE_V0_4, AUTH_GATED_CHECK_IDS],
  [ATTESTATION_PAYLOAD_TYPE_V0_5, AUTH_GATED_SIGNED_CHECK_IDS_V0_5],
])

/** AUTH_GATED_SIGNED_CHECK_IDS_BY_PAYLOAD_TYPE's entry for `payloadType`, passed verbatim; null when it has none. */
export function authGatedSignedCheckIds(payloadType: string): readonly string[] | null {
  return AUTH_GATED_SIGNED_CHECK_IDS_BY_PAYLOAD_TYPE.get(payloadType) ?? null
}

/** AttestationPayload's named fields, without the `[k: string]: unknown` index
 *  signature json-schema-to-typescript adds next to an allOf (see README). */
type NamedFields<T> = { [K in keyof T as string extends K ? never : number extends K ? never : K]: T[K] }

/** A v0.4 or v0.5 payload (the two have the same fields; schema/attestation.schema.json
 *  is v0.5): AttestationPayload's named fields only, so an unknown key is a type
 *  error rather than an index-signature member. */
export type AttestationPayloadV0_4 = NamedFields<AttestationPayload>

/**
 * A v0.3 payload (schema/attestation-payload-v0.3.json), the shape signed under
 * ATTESTATION_PAYLOAD_TYPE. Written as v0.4 with coverage 'full' minus
 * the two fields v0.4 added, which is exactly the relation the schemas state:
 * the same fields, with protocol_revision and both fingerprints non-null.
 */
export type AttestationPayloadV0_3 = Omit<
  NamedFields<AttestationPayload>,
  'coverage' | 'run_id' | 'auth_observation' | 'protocol_revision' | 'toolset_fingerprint' | 'schema_fingerprint'
> & {
  protocol_revision: string
  toolset_fingerprint: string
  schema_fingerprint: string
}

/**
 * Canonicalize `payload` under nfc-jcs/v1 (@mcpcheckup/canonicalizer) and produce a
 * DSSE envelope over the result. Signing the canonical bytes — not whatever a naive
 * JSON.stringify would produce — is what makes `payload.canonicalization: "nfc-jcs/v1"`
 * a true statement instead of a label nobody enforced.
 */
export async function signAttestationPayload(
  payload: AttestationPayloadV0_3,
  privateKey: CryptoKey,
  opts?: { keyid?: string },
): Promise<DsseEnvelope> {
  const bytes = canonicalBytes(payload)
  return signDsseEnvelope(ATTESTATION_PAYLOAD_TYPE, bytes, privateKey, opts)
}
