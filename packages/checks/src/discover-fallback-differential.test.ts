/**
 * T96 differential (suite 0.10.0) — the evidence that letting a 2xx
 * server/discover answer fall back to the legacy initialize handshake changed
 * nothing but the runs it was meant to change.
 *
 * T96 rule: for the answer to server/discover, a 2xx and a
 * 4xx are read alike —
 *   - a 2xx carrying a usable discover result ⇒ modern (a 4xx never is);
 *   - a recognized modern JSON-RPC error (-32020 / -32021 / -32022) ⇒ FAILED
 *     handshake_discover_rejected { status, jsonrpc_error_code };
 *   - anything else ⇒ performLegacyHandshake.
 * 3xx and 5xx are untouched. Suite 0.9.0 read the body of a 200 only, never
 * fell back on one, and recorded every other 2xx as handshake_discover_http_error.
 *
 * Two parties, both the real orchestrator:
 *
 *   1. The implementation: runProbe (./probe.ts).
 *   2. FROZEN 0.9.0 — ./frozen/suite-0.9.0/{probe,protocol,auth,error-taxonomy}.ts,
 *      byte for byte the suite 0.9.0 (16941d1) files apart from a four-line
 *      `// FROZEN:` header and `../../` import paths (the first test below
 *      recomputes each git blob id). auth.ts and error-taxonomy.ts are frozen
 *      too, only so that nothing the frozen probe.ts reaches reads the live
 *      protocol.ts. Everything else it reaches is shared with the live code
 *      and pinned by the second test (CLOSURE_090_BLOBS).
 *
 * Inputs:
 *   A. The T86b input set: the whole fixture corpus crossed with
 *      its budget / GuardSignals / baseline / GET-redirect variants (harness
 *      and variants verbatim from guard-error-classification-differential.test.ts,
 *      minus its throwAt).
 *   B. The T73 discover stage (statuses, content-types, corpus bodies and
 *      discover-specific bodies verbatim from failed-reasons-differential.test.ts),
 *      plus NEW_2XX and MORE_5XX statuses; the legacy stages pinned to a
 *      success, and — for PINNED_STATUSES — also to a modern-only server's
 *      -32601 answer to initialize and to a 401 credential gate on initialize.
 *
 * Each input's class is read off the frozen 0.9.0 run (never the
 * implementation's): the status of the one server/discover answer, and the
 * reason 0.9.0 gave discovery_handshake (for a 2xx other than 200, which
 * 0.9.0 never parsed, the reason 0.9.0 gives the same input with the discover
 * status set to 200):
 *   - no 2xx discover answer, or the handshake never returned ⇒ UNAFFECTED;
 *   - a 200 carrying a usable discover result ⇒ UNAFFECTED;
 *   - FALLBACK — 0.9.0 said handshake_discover_{not_jsonrpc,jsonrpc_error
 *     (unrecognized code),no_supported_versions}, at 200 or (read at 200) at
 *     another 2xx;
 *   - REJECTED — handshake_discover_jsonrpc_error with a recognized code;
 *   - MODERN — a usable discover result on a 2xx other than 200.
 * Input set B's class is also predicted from the script alone by the T73b
 * ORACLE's reading (verbatim), and must agree; input set A's affected fixtures
 * are listed by name (T96_AFFECTED_FIXTURES).
 *
 * Invariant, for every input:
 *   - UNAFFECTED ⇒ the two ProbeResults are identical (same own keys in the
 *     same order at every level, Object.is on every leaf) and so is the
 *     request sequence the target sees (method, URL, headers, body).
 *   - FALLBACK ⇒ the implementation's run is identical, ProbeResult and
 *     request sequence, to 0.9.0's run of the same input with only the
 *     discover answer's status replaced by 404 (a 4xx, which 0.9.0 already
 *     fell back on, and whose body is by class not a recognized modern
 *     error): discover, then initialize (+ ack), then the legacy judgment.
 *     Its first request is 0.9.0's discover request and, whenever it sends a
 *     second, that second one is initialize.
 *   - REJECTED ⇒ the request sequence is identical and so is the ProbeResult,
 *     except that discovery_handshake's reason is handshake_discover_rejected
 *     { status: <the 2xx>, jsonrpc_error_code: <the code> }.
 *   - MODERN ⇒ identical, ProbeResult and requests, to 0.9.0's run of the
 *     same input with only the discover status replaced by 200.
 *
 * Suite 0.13.0 (TODO 217) changes the legacy initialize offer (2025-06-18 ->
 * 2025-11-25) and records the offer. Every 0.9.0 run here (the run of the same
 * input, the run at 200, the counterfactual) goes through
 * suite-0130-remap.ts's offerAsLive, guided by the implementation's run of the
 * same input: the target is handed the implementation's request wherever
 * 0.9.0's differs only by the old offer. Each 0.9.0 result compared above is
 * remapped by suite0130Remap after suite0120Remap (probeOfferedRevision
 * inserted, nothing else), and a replaced header is allowed only on a run whose
 * server declared no version. The offer change itself is proved against frozen
 * 0.12.0 by suite-0130-differential.test.ts.
 */
import assert from 'node:assert'
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { posix } from 'node:path'
import ts from 'typescript'
import { DEFAULT_PROBE_BUDGET } from '@mcpcheckup/ssrf-guard'
import type { ProbeBudget } from '@mcpcheckup/ssrf-guard'
import { FIXTURE_CORPUS } from '@mcpcheckup/fixtures'
import { runProbe } from './probe.ts'
import { recordToolsCallStatus, suite0120Remap } from './suite-0120-remap.ts'
import { offerAsLive, offerSubstitutionProblem, normalizeFollowUpVersion, suite0130Remap } from './suite-0130-remap.ts'
// Suite 0.14.0: the live result's authObservation is set aside before every comparison with the frozen result
// (suite-0140-remap.ts); suite-0140-differential.test.ts proves that key against frozen 0.13.0.
import { withoutAuthObservation } from './suite-0140-remap.ts'
import { pagedToolsList } from './suite-0150-remap.ts'
import { recordSuite0190, suite0190Remap } from './suite-0190-remap.ts'
import type { Suite0190Observed } from './suite-0190-remap.ts'
import { runProbe as frozen090RunProbe } from './frozen/suite-0.9.0/probe.ts'
import { CHECKS_REGISTRY } from './registry.ts'
import type { ApprovedBaseline, GuardSignals, FetchLike, ProbeResult } from './types.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

// ---------------------------------------------------------------------------
// The frozen copies are what they say they are, and so is everything they reach.
// ---------------------------------------------------------------------------

/** `git rev-parse 16941d1:packages/checks/src/<name>.ts` (suite 0.9.0). */
const FROZEN_090_BLOBS: Record<string, string> = {
  'probe': '1c8c875c67a12946f86f9dd5688ac32d7dd04555',
  'protocol': 'e66f8fdddbd0e945bd30487e1b23a3d17aa56745',
  'auth': 'f8b78f074b997b38e39319d97ec93807f73a0c65',
  'error-taxonomy': '93d0c1862dc60a690dbf15c7feb4a10f135a8945',
  'hygiene': '1120712366d47ee75588280a9967ea758f5a943d', // TODO 1301: the hygiene.ts this suite shipped with, frozen beside probe.ts (see the frozen file's header)
}

/** The in-repo import closure of frozen/suite-0.9.0 outside that directory
 *  (importClosure090; imports read off the TypeScript AST), each file pinned
 *  to `git rev-parse 16941d1:<path>`, except checks.json, pinned to its
 *  no-baseline-reason-copy blob (registry_version 0.8.0; earlier pins were 0.7.0 and 0.6.0).
 *  That change cannot alter what the frozen files compute: they reach
 *  checks.json only through type-only imports (types.ts, registry.ts), erased
 *  at run time, and every run below passes the registry in as input to both
 *  sides. If this test goes red for any other file, freeze its 0.9.0 version
 *  into frozen/suite-0.9.0 first.
 *
 *  Suite 0.11.0 re-pins three files to their 0.11.0 blob (git hash-object
 *  <path> at that change): checks.json (registry_version 0.9.0, nothing
 *  else), wire.ts (a GET redirect hop to another
 *  host drops authorization / proxy-authorization / cookie) and ssrf-guard's
 *  guarded-fetch.ts (the followRedirects option, default unchanged). None
 *  changes what this differential computes: checks.json is reached type-only;
 *  both parties run the same live wire.ts (frozen/suite-0.9.0 imports it
 *  through ../../wire.ts), and the only GET either sends — auth.ts's metadata
 *  fetch — carries no headers, so no hop has anything to drop; and no run here
 *  calls guardedFetch (ssrf-guard is reached for its error classes). The
 *  0.11.0 change itself is carried by declined-host-differential.test.ts
 *  (live vs frozen 0.10.0).
 *
 *  Suite 0.12.0 re-pins checks.json alone (registry 0.11.0; git hash-object at that change): the docs_version
 *  (v0.2.0) and copy of latency_profile, auth_metadata and error_taxonomy, nothing else. Same type-only reach, so
 *  it cannot alter what this differential computes: every run passes the registry in as input to both sides. The
 *  suite 0.12.0 verdict change itself is carried by the remap every comparison in this file applies to the frozen 0.9.0 result (suite-0120-remap.ts),
 *  and proved against the frozen 0.11.0 suite by suite-0120-differential.test.ts.
 *
 *  Suite 0.13.0 (TODO 217) re-pins two files to their 0.13.0 blob (git hash-object <path> at that change):
 *  checks.json (registry 0.12.0: registry_version, nothing else) and types.ts (ProbeResult gains the optional
 *  probeOfferedRevision, and its doc). Both are reached type-only — the frozen files, and the shared wire.ts and
 *  fingerprint.ts, import types.ts with `import type`, erased at run time — and every run passes the registry in
 *  as input to both sides, so neither can alter what this differential computes; freezing types.ts here would
 *  not take it out of this closure, since the shared wire.ts and fingerprint.ts still reach it. The frozen 0.9.0
 *  protocol.ts is its own copy, so the live file's new offer does not reach it.
 *
 *  Suite 0.14.0 (auth-gated signing) re-pins the same two files to their 0.14.0 blob (git hash-object <path>):
 *  checks.json (registry 0.13.0: registry_version, nothing else) and types.ts (ProbeResult gains the optional
 *  authObservation, and its doc). Same type-only reach, so neither can alter what this differential computes.
 *  The live auth.ts and the new auth-observation.ts it adds are not in this closure. The live result's new
 *  authObservation key is set aside before each comparison (suite-0140-remap.ts); suite-0140-differential.test.ts
 *  proves it against frozen 0.13.0.
 *
 *  Registry 0.10.0 re-pins checks.json alone (git hash-object at that change):
 *  redirect_policy's how_en/how_zh copy and its docs_version v0.2.0, nothing
 *  else; same type-only reach, so it cannot alter what this differential
 *  computes.
 *
 *  The special-purpose address change re-pins two ssrf-guard files to their
 *  blob at that change (git hash-object <path>): ip-policy.ts (the IANA
 *  special-purpose address tables) and url-target.ts (host name rules, before
 *  any lookup). Neither can alter what this differential computes: the files
 *  in this closure reach ssrf-guard only for its error classes and the
 *  ProbeBudget type, and nothing they run calls guardedFetch, classifyIp or
 *  parseGuardedTarget. The IPv6 allow-list change (2000::/3) and the ISATAP check (TODO 1905) re-pin
 *  ip-policy.ts once more, for the same reason. TODO 1902 (the caller signal; the
 *  deadline checked again before sending) re-pins guarded-fetch.ts and
 *  response-view.ts, for the same reason: nothing they run calls guardedFetch or
 *  createSafeResponseHandle.
 *
 *  Suite 0.15.0 re-pins three files to their 0.15.0 blob (git hash-object <path>): checks.json (registry 0.14.0:
 *  the new budget.max_tools_list_pages, copy and docs_version of ten checks), registry.ts (the type of that field)
 *  and wire.ts (a GET hop's Location is read, and a cross-host one recorded, before the hop budget is checked).
 *  checks.json and registry.ts are reached type-only and every run passes the registry in as input. The frozen
 *  probe.ts reads redirectCrossHostObserved only on a run that finishes, and the hop over budget always ends
 *  the run (ProbeAborted MAX_REDIRECTS, as before, also for a Location that does not parse), so the new order
 *  cannot alter what the frozen files compute. The suite 0.15.0 changes themselves are carried by the remap
 *  (suite-0150-remap.ts) and proved against frozen 0.14.0 by suite-0150-differential.test.ts.
 *
 *  Suite 0.16.0 (latency_profile measured) re-pins three files to their 0.16.0 blob (git hash-object <path>) and
 *  adds one: checks.json (registry 0.15.0: copy and docs_version v0.3.0 of latency_profile), types.ts
 *  (GuardSignals gains the optional responseHeadersMs, and its doc), wire.ts (sendRequest keeps the time a
 *  FetchLike reports for a POST in the new ProbeContext.latency) and the new latency.ts it imports
 *  (isLatencySampleMs, a pure test of that number, and the LatencyObservations type). The frozen files never read
 *  ProbeContext.latency or a responseHeadersMs; wire.ts keeping it sends no request, throws nothing and changes no
 *  field they read (requestCount, redirectCrossHostObserved, dnsAnswerChangedObserved), and checks.json is
 *  reached type-only with the registry passed in as input. So none of the four can alter what the frozen files
 *  compute. The suite 0.16.0 change itself is carried by the remap (suite-0160-remap.ts) and proved against
 *  frozen 0.15.0 by suite-0160-differential.test.ts.
 *
 *  Suite 0.17.0 (tool_description_hygiene narrowed) re-pins two files: checks.json (registry 0.16.0: copy and
 *  docs_version v0.3.0 of tool_description_hygiene), still reached type-only with the registry passed in as
 *  input, and hygiene.ts (the narrowed zero_width_chars and injection_imperative rules). The frozen probe calls
 *  the live runHygieneCheck, so both sides here compute the suite 0.17.0 hygiene row from the same tools and the
 *  comparison this file makes is unchanged; the frozen side no longer reproduces its own suite's hygiene row,
 *  which this file never tested. The suite 0.17.0 change itself is carried by the remap (suite-0170-remap.ts) and proved against frozen 0.16.0 by
 *  suite-0170-differential.test.ts.
 *
 *  Suite 0.18.0 (tool_description_hygiene adds unconfirmed_spending and restores some injection_imperative forms)
 *  re-pins the same two files: checks.json (registry 0.17.0: copy and docs_version v0.4.0 of
 *  tool_description_hygiene), still reached type-only with the registry passed in as input, and hygiene.ts. Both
 *  sides here still call the live runHygieneCheck, so the comparison this file makes is unchanged. The suite 0.18.0
 *  change itself is carried by the remap (suite-0180-remap.ts) and proved against frozen 0.17.0 by
 *  suite-0180-differential.test.ts.
 *
 *  TODO 1301 supersedes the two paragraphs above on one point: the frozen probe.ts no longer calls the live
 *  runHygieneCheck. Each frozen suite directory carries its own hygiene.ts (the git blob the suite shipped with, pinned
 *  in the frozen-file map above), so hygiene.ts is no longer part of the closure below, and the frozen side computes
 *  its own suite's tool_description_hygiene row. The remaps leave that row unchanged on these inputs, so the
 *  comparison now checks that the live row equals the frozen suite's row; before, both sides read the same code.
 *
 *  Suite 0.19.0 (tool_description_hygiene: length alone no longer counts, unprompted_continuation, one more
 *  unconfirmed_spending form, TODO 1316 boundaries) re-pins checks.json (registry 0.18.0: copy and docs_version
 *  v0.5.0 of tool_description_hygiene), still reached type-only with the registry passed in as input. hygiene.ts
 *  stays out of this closure (TODO 1301). On these inputs suite 0.19.0 computes the same hygiene row as the frozen
 *  suite: suite-0190-differential.test.ts proves no corpus tool gains or loses a flag and none is flagged
 *  excessive_length alone, so the remap (suite-0190-remap.ts) changes no row and the comparison is unchanged.
 *
 *  Suite 0.19.3 (TODO 1902: sendRequest aborts the signal it handed a call once its own timer has put that call
 *  down) re-pins wire.ts and types.ts (FetchCallOptions gains the optional signal, and its doc; reached type-only).
 *  Both parties here run the same live wire.ts. The signal is aborted only after the step has already ended with
 *  ProbeAborted MAX_DURATION, it decides no outcome, and no FetchLike in this file reads the fourth argument, so the
 *  comparison this file makes is unchanged. suite-0193-differential.test.ts proves the change against suite 0.19.2's
 *  wire.ts.
 *
 *  Suite 0.20.0 (auth.ts judges a metadata document that is a JSON array as not a JSON object) re-pins checks.json
 *  (registry 0.19.0: registry_version is the only field that moves, still reached type-only with the registry passed
 *  in as input). auth.ts is not in this closure (the frozen probe.ts imports its own frozen copy) and no fixture's
 *  metadata document is an array, so the comparison this file makes is unchanged. suite-0200-differential.test.ts
 *  proves the change against suite 0.19.3's auth.ts.
 *
 *  Suite 0.21.0 (tls_certificate judged from a TLS observation the caller supplies through ProbeInput.tlsObserveImpl)
 *  re-pins checks.json (registry 0.20.0: registry_version and tls_certificate's docs_version move) and types.ts (the
 *  optional tlsObserveImpl field and its TlsObserveLike type), both still reached type-only, with the registry passed in
 *  as input. Neither the frozen probe.ts nor these runs pass a TLS observer, so the comparison this file makes is
 *  unchanged. suite-0210-differential.test.ts proves the change against suite 0.20.0.
 *
 *  Suite 0.22.0 (tls_certificate on a credential-gated run judged like any other) re-pins checks.json (registry
 *  0.21.0: registry_version is the only field that moves), still reached type-only with the registry passed in as
 *  input. No run here passes a TLS observer, so the comparison this file makes is unchanged.
 *  suite-0220-differential.test.ts proves the change against suite 0.21.0. */
const CLOSURE_090_BLOBS: Record<string, string> = {
  // Re-pinned for the attestation-schema v0.4 dispatch, and again for suite 0.14.0's v0.4 amendments and credential-shapes.ts; the frozen suites use only assertUnverifiedHasReason and type Assertion, both unchanged.
  'packages/attestation-schema/schema/attestation-payload-v0.1.json': 'afc710ab67f95d2559b87699dab7d46c2a10ed84',
  'packages/attestation-schema/schema/attestation-payload-v0.2.json': '66f835a57afb80ac24f8e9f56ef360fbb45993f4',
  'packages/attestation-schema/schema/attestation-payload-v0.3.json': 'e530a30f249389a72c1370c6d114bc0bd81ad66a',
  'packages/attestation-schema/schema/attestation-payload-v0.4.json': 'd8d2d203b834a554ffbdc9e2dd3bbe8e968515d6',
  // Re-pinned for TODO 1208 (A3): only protocol_revision.description changed (here and in generated-types.ts); the frozen suites use only assertUnverifiedHasReason
  'packages/attestation-schema/schema/attestation.schema.json': '67223f2186d1eb1f416632e907e66420cb9aac75',
  'packages/attestation-schema/src/attestation.ts': '8af0eed51e77696bfd08ec7bc5959df07c94a055',
  'packages/attestation-schema/src/credential-shapes.ts': '4e1957c82d8797c7db68371a9770fac348a1fe8c',
  // Re-pinned: verifyDsseEnvelope now rejects an envelope with a malformed signature; the frozen suites never reach it (they use only assertUnverifiedHasReason, credentialShapes and the Assertion / AuthObservation types)
  'packages/attestation-schema/src/dsse.ts': 'eabc711eceea254200bf071d6b339a9fb898b527',
  'packages/attestation-schema/src/generated-types.ts': '2c9855b59db71b4adb7a9e21b4bf7a952745315a', // re-pinned with the schema line above (TODO 1208)
  'packages/attestation-schema/src/index.ts': '87e0ba3662c2004e453d7a652e8f47d3f62765fa',
  'packages/attestation-schema/src/invariants.ts': '78c4296f187921cf90b19686fe95fbfc61abba8e',
  'packages/canonicalizer/src/canonicalize.ts': '45e467e746de5fa2ba40cae72af915eafdceb27b',
  'packages/canonicalizer/src/digest.ts': '037a30ced41ba496f49b4b0643c181dd60c3bc68',
  'packages/canonicalizer/src/errors.ts': 'cc3295b8b3e6f8c6c5f694137a418458956926a2',
  'packages/canonicalizer/src/index.ts': 'a5873c1742ec25f74ef3354490b46af9af097fe7',
  'packages/canonicalizer/src/projections.ts': 'd4fa9c9067ace15b893842696300b704980ef0ed',
  'packages/checks/checks.json': '982cadfdcec26bda24ba2d20b77bc99fb822a35b', // registry 0.21.0 (suite 0.22.0: registry_version alone; see above) — git hash-object packages/checks/checks.json
  'packages/checks/src/fingerprint.ts': 'a523c95151b1bcae036c9c97f6c80d2c69b12470',
  // hygiene.ts is no longer in this closure: the frozen probe.ts imports its own frozen copy (TODO 1301).
  'packages/checks/src/latency.ts': '64947a43c414ded3590e599a7f08569391da6bef', // suite 0.16.0, reached from wire.ts (see above) — git hash-object packages/checks/src/latency.ts
  'packages/checks/src/registry.ts': '6f610be98235985b0a27d4cfac5ba805b6a3f51b', // suite 0.15.0 (type-only; see above) — git hash-object packages/checks/src/registry.ts
  'packages/checks/src/types.ts': '42b0e24efb2dd5ab7d17aa9c044e335c8adeeb66', // suite 0.21.0 (type-only; see above) — git hash-object packages/checks/src/types.ts
  'packages/checks/src/wire.ts': '4057b3771d2b4cdbd0822f02750daf5578811dba', // suite 0.19.3 (see above) — git hash-object packages/checks/src/wire.ts
  'packages/ssrf-guard/src/audit.ts': 'c2f08ab05e4bdb6425c5feba789d19e0c7293073',
  'packages/ssrf-guard/src/budget.ts': 'c920ff71d6e0477fd22ef79c0077973227cbb74f',
  'packages/ssrf-guard/src/dns-wire.ts': '8b3a68df760a366844fa9eb3bea021842a607d1b', // TODO 2391 (the over-long label error no longer names the host; its class is unchanged): re-pinned to git hash-object packages/ssrf-guard/src/dns-wire.ts
  'packages/ssrf-guard/src/errors.ts': '43ed217d85c0c2093ef3bf2ef0fbb1ec0f5652a8', // TODO 2390/2391 (UpstreamFetchFailed's fixed message reworded, doc comments; the classes are unchanged): re-pinned to git hash-object packages/ssrf-guard/src/errors.ts
  'packages/ssrf-guard/src/guarded-fetch.ts': '51ab7a7ca11aab5fa0df1493b36b00c816895625', // TODO 2388/2389 (an onAudit's returned native promise is handled through the built-in then, falling back to its own then, the brand check in its own try; a comment): re-pinned to git hash-object packages/ssrf-guard/src/guarded-fetch.ts; the frozen copy reaches ssrf-guard only for its error classes and the ProbeBudget type, and never calls guardedFetch, createSafeResponseHandle or onAudit
  'packages/ssrf-guard/src/index.ts': '9d301879dc35ac0a85a2cd5005d70f2e75406755',
  'packages/ssrf-guard/src/ip-policy.ts': '4de0a34679f66825645d514469c075309143f97f', // IPv6 allow-list change and ISATAP check (see above) — git hash-object packages/ssrf-guard/src/ip-policy.ts
  'packages/ssrf-guard/src/rate-limit.ts': '20f0e9e542de6708411456c0a46d7fdad77e0773',
  'packages/ssrf-guard/src/resolve.ts': '8ba7ae7c4a97c0589fbb8da1166de89f36bdb5d0',
  'packages/ssrf-guard/src/response-view.ts': 'f590dc09a1099287011eea1a548f01e002b9606e', // TODO 2391 (json() on a body that is not JSON throws a SyntaxError with fixed text): re-pinned to git hash-object packages/ssrf-guard/src/response-view.ts; the frozen copy reaches ssrf-guard only for its error classes and the ProbeBudget type, and never calls guardedFetch or createSafeResponseHandle
  'packages/ssrf-guard/src/url-target.ts': 'c1d8f47ef7b0402b45bd9f555cd82fd0f0ec103a', // special-purpose address change (see above) — git hash-object packages/ssrf-guard/src/url-target.ts
}
const CLOSURE_090_THIRD_PARTY: string[] = []

const REPO_ROOT = new URL('../../../', import.meta.url)
const FROZEN_090_DIR = 'packages/checks/src/frozen/suite-0.9.0'
const readRepo = (path: string) => readFileSync(new URL(path, REPO_ROOT), 'utf8')
const blobId = (text: string) => {
  const bytes = Buffer.from(text.split('\r\n').join('\n'), 'utf8')
  return createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex')
}

/** Verbatim from probe-tool-name-differential.test.ts. */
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

/** importClosure071 from probe-tool-name-differential.test.ts (via importClosure090 in
 *  guard-error-classification-differential.test.ts), verbatim but for the entry point. */
function importClosure090(): { files: string[]; thirdParty: string[] } {
  const packagesByName = new Map<string, string>()
  for (const dir of readdirSync(new URL('packages/', REPO_ROOT))) {
    const pj = new URL(`packages/${dir}/package.json`, REPO_ROOT)
    if (existsSync(pj)) packagesByName.set((JSON.parse(readFileSync(pj, 'utf8')) as { name: string }).name, `packages/${dir}`)
  }
  const seen = new Set<string>(), thirdParty = new Set<string>()
  const queue = [`${FROZEN_090_DIR}/probe.ts`]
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
  return { files: [...seen].filter((f) => !f.startsWith(`${FROZEN_090_DIR}/`)).sort(), thirdParty: [...thirdParty].sort() }
}

await t('the frozen suite-0.9.0 files are the 16941d1 blobs: header dropped, import paths restored, git blob id recomputed', () => {
  for (const [name, blob] of Object.entries(FROZEN_090_BLOBS)) {
    const lines = readRepo(`${FROZEN_090_DIR}/${name}.ts`).replace(/\r\n/g, '\n').split('\n')
    let header = 0
    while (lines[header]!.startsWith('// FROZEN:')) header++
    assert.equal(header, 4, `${name}: expected the four-line FROZEN header`)
    const restored = lines.slice(header).map((l) => (l.startsWith('import ') ? l.replace("from '../../", "from './") : l)).join('\n')
    assert.equal(blobId(restored), blob, `${name}.ts is not the 0.9.0 file`)
  }
})

await t('the in-repo import closure of frozen/suite-0.9.0 is exactly the pinned list, and every pinned file hashes to its pinned blob (git blob id recomputed)', () => {
  const closure = importClosure090()
  assert.deepStrictEqual(closure.files, Object.keys(CLOSURE_090_BLOBS).sort(), 'the pinned list is not the import closure: recompute it (see CLOSURE_090_BLOBS)')
  assert.deepStrictEqual(closure.thirdParty, CLOSURE_090_THIRD_PARTY, 'the closure reaches a new out-of-repo import')
  for (const [path, blob] of Object.entries(CLOSURE_090_BLOBS)) assert.equal(blobId(readRepo(path)), blob, `${path} changed: freeze its 0.9.0 version into frozen/suite-0.9.0 first`)
})

// ---------------------------------------------------------------------------
// Harness — runOnce, identical() and variants() from
// guard-error-classification-differential.test.ts, minus `throwAt`, plus the
// status of the server/discover answer and an optional replacement for it.
// ---------------------------------------------------------------------------

type Probe = typeof runProbe
type Handler = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>

const ENDPOINT = 'https://notes-mcp.example.com/mcp'

interface Variant {
  budget: ProbeBudget
  approvedBaseline?: ApprovedBaseline
  /** 1-based request positions on which the transport reports GuardSignals. */
  signalOn?: { position: number; signals: GuardSignals }[]
  /** Every GET is answered with this many 302s before reaching the fixture. */
  getRedirects?: { hops: number; crossHost: boolean }
}

/** `discoverStatus`: the status of the answer to the (only) server/discover
 *  request, or undefined when none came back. */
interface Run { result: ProbeResult; requests: string[]; discoverStatus: number | undefined; toolsCallStatus: number | null; substituted: { body: number; header: number }; observed: Suite0190Observed }

const isDiscover = (init?: RequestInit) => {
  if (typeof init?.body !== 'string') return false
  try { return (JSON.parse(init.body) as { method?: unknown }).method === 'server/discover' } catch { return false }
}

/** `live`: the implementation's request sequence for the same input, for 0.9.0's offerAsLive (suite 0.13.0); omitted on the implementation's own run. */
async function runOnce(probe: Probe, createHandler: () => Handler, v: Variant, live?: readonly string[]): Promise<Run> {
  const handler = createHandler()
  const requests: string[] = []
  let position = 0
  let redirectsServed = 0
  let discoverStatus: number | undefined
  const fetchImpl: FetchLike = async (input, init, onGuardSignal) => {
    position++
    const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const method = init?.method ?? 'GET'
    const headers: string[] = []
    new Headers(init?.headers).forEach((value, key) => { headers.push(`${key}: ${value}`) })
    requests.push(normalizeFollowUpVersion(JSON.stringify([method, href, headers, typeof init?.body === 'string' ? init.body : null])))
    for (const s of v.signalOn ?? []) if (s.position === position) onGuardSignal(s.signals)
    if (method === 'GET' && v.getRedirects && redirectsServed < v.getRedirects.hops) {
      redirectsServed++
      const next = new URL(href)
      if (v.getRedirects.crossHost) next.hostname = `hop${redirectsServed}.example.net`
      next.searchParams.set('hop', String(redirectsServed))
      return new Response('', { status: 302, headers: { location: next.href } })
    }
    if (method === 'GET' && v.getRedirects) {
      // Hand the fixture the URL it was originally asked for.
      const original = new URL(href)
      original.searchParams.delete('hop')
      if (v.getRedirects.crossHost) original.hostname = new URL(ENDPOINT).hostname
      return handler(original.href, init)
    }
    const res = await handler(input, init)
    if (isDiscover(init)) discoverStatus = res.status
    return res
  }
  let seq = 0
  const recorded = recordToolsCallStatus(fetchImpl)
  const offer = offerAsLive(recorded.fetchImpl, live)
  // Suites 0.15.0 to 0.19.0: what suite0190Remap reads off this run's transport.
  const suite0150 = recordSuite0190(offer.fetchImpl)
  const result = await probe({
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: ENDPOINT },
    fetchImpl: suite0150.fetchImpl,
    budget: v.budget,
    now: () => '2026-09-30T00:00:00.000Z',
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
    ...(v.approvedBaseline ? { approvedBaseline: v.approvedBaseline } : {}),
  })
  return { result, requests, discoverStatus, toolsCallStatus: recorded.toolsCallStatus(), substituted: offer.substituted(), observed: suite0150.observed() }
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
    }
  }
}


// ---------------------------------------------------------------------------
// Classification and the one intended difference.
// ---------------------------------------------------------------------------

const RECOGNIZED = [-32020, -32021, -32022]
const is2xx = (s: number | undefined): s is number => s !== undefined && s >= 200 && s <= 299
const row = (r: ProbeResult, id: string) => r.assertions.find((a) => a.check_id === id)!

type Klass = 'UNAFFECTED' | 'FALLBACK' | 'REJECTED' | 'MODERN'
interface Classified { klass: Klass; sub: string; code?: number }

/** What 0.9.0's 200 branch made of a discover body: its handshake row. */
function read200(r: Run): Classified {
  const h = row(r.result, 'discovery_handshake')
  if (h.execution_status !== 'COMPLETED') throw new Error(`0.9.0 at 200: handshake did not return (${h.execution_status})`)
  if (h.assertion_status === 'VERIFIED') return { klass: 'MODERN', sub: 'discover result' }
  const key = h.reason?.key
  const code = h.reason?.params?.jsonrpc_error_code
  if (key === 'handshake_discover_jsonrpc_error' && typeof code === 'number' && RECOGNIZED.includes(code)) return { klass: 'REJECTED', sub: key, code }
  if (key === 'handshake_discover_not_jsonrpc' || key === 'handshake_discover_jsonrpc_error' || key === 'handshake_discover_no_supported_versions') return { klass: 'FALLBACK', sub: key }
  throw new Error(`0.9.0 at 200: unexpected discovery_handshake ${h.assertion_status} ${JSON.stringify(h.reason)}`)
}

/** `then` is 0.9.0's run; `at200` runs 0.9.0 on the same input with the
 *  discover status set to 200 (needed only for a 2xx other than 200). */
async function classify(then: Run, at200: () => Promise<Run>): Promise<Classified> {
  const s = then.discoverStatus
  if (!is2xx(s)) return { klass: 'UNAFFECTED', sub: s === undefined ? 'no discover answer' : `${Math.floor(s / 100)}xx` }
  if (row(then.result, 'discovery_handshake').execution_status !== 'COMPLETED') return { klass: 'UNAFFECTED', sub: '2xx, handshake never returned' }
  if (s === 200) {
    const c = read200(then)
    return c.klass === 'MODERN' ? { klass: 'UNAFFECTED', sub: '200 discover result' } : c
  }
  const h = row(then.result, 'discovery_handshake')
  assert.deepStrictEqual(h.reason, { key: 'handshake_discover_http_error', params: { status: s } }, `0.9.0 at ${s}`)
  const c = read200(await at200())
  return { ...c, sub: `${s}: ${c.sub}` }
}

/** The JSON-RPC method of one recorded request (see runOnce), or null. */
function methodOf(recorded: string): string | null {
  const body = (JSON.parse(recorded) as unknown[])[3]
  return typeof body === 'string' ? String((JSON.parse(body) as { method?: unknown }).method) : null
}

type Stats = Map<string, number>
const bump = (m: Stats, k: string) => m.set(k, (m.get(k) ?? 0) + 1)

/** Asserts the invariant for one input; returns its class. `serve(status)`
 *  builds the input's handler with the discover status replaced (or not). */
async function check(serve: (discoverStatus?: number) => () => Handler, v: Variant, stats: Stats): Promise<Classified> {
  const now = await runOnce(runProbe, serve(), v)
  // Suite 0.15.0: a run whose tools/list paged is set aside (counted in the stats); suite-0150-differential.test.ts proves it.
  if (pagedToolsList(now.requests)) { bump(stats, 'set aside — tools/list paged (suite 0.15.0)'); return { klass: 'UNAFFECTED', sub: 'set aside: tools/list paged' } }
  const then = await runOnce(frozen090RunProbe, serve(), v, now.requests)
  const c = await classify(then, () => runOnce(frozen090RunProbe, serve(200), v, now.requests))
  bump(stats, `${c.klass} — ${c.sub}`)
  if (c.klass === 'UNAFFECTED') {
    assert.deepStrictEqual(now.requests, then.requests, 'unaffected: request sequence identical to 0.9.0')
    assert.equal(offerSubstitutionProblem(then.result, then.substituted), null, 'unaffected: the offer header replaced on a run whose server declared a version')
    assert.ok(identical(withoutAuthObservation(now.result), suite0190Remap(suite0130Remap(suite0120Remap(then.result, then.toolsCallStatus), then.requests), then.observed)), 'unaffected: ProbeResult identical to 0.9.0 (after the suite 0.12.0 and 0.13.0 remaps)')
    return c
  }
  if (c.klass === 'REJECTED') {
    assert.deepStrictEqual(now.requests, then.requests, 'rejected: request sequence identical to 0.9.0')
    const want = { ...then.result, assertions: then.result.assertions.map((a) => (a.check_id === 'discovery_handshake' ? { ...a, reason: { key: 'handshake_discover_rejected', params: { status: then.discoverStatus!, jsonrpc_error_code: c.code! } } } : a)) }
    assert.equal(offerSubstitutionProblem(then.result, then.substituted), null, 'rejected: the offer header replaced on a run whose server declared a version')
    assert.ok(identical(withoutAuthObservation(now.result), suite0190Remap(suite0130Remap(suite0120Remap(want, then.toolsCallStatus), then.requests), then.observed)), `rejected: ProbeResult is 0.9.0's with discovery_handshake reason handshake_discover_rejected {status:${then.discoverStatus}} and nothing else`)
    return c
  }
  const counterfactual = await runOnce(frozen090RunProbe, serve(c.klass === 'FALLBACK' ? 404 : 200), v, now.requests)
  assert.deepStrictEqual(now.requests, counterfactual.requests, `${c.klass}: request sequence is 0.9.0's with discover answered ${c.klass === 'FALLBACK' ? 404 : 200}`)
  assert.equal(offerSubstitutionProblem(counterfactual.result, counterfactual.substituted), null, `${c.klass}: the offer header replaced on a run whose server declared a version`)
  assert.ok(identical(withoutAuthObservation(now.result), suite0190Remap(suite0130Remap(suite0120Remap(counterfactual.result, counterfactual.toolsCallStatus), counterfactual.requests), counterfactual.observed)), `${c.klass}: ProbeResult is 0.9.0's with discover answered ${c.klass === 'FALLBACK' ? 404 : 200} (after the suite 0.12.0 and 0.13.0 remaps)`)
  assert.equal(now.requests[0], then.requests[0], `${c.klass}: the discover request itself is unchanged`)
  if (c.klass === 'FALLBACK') {
    if (now.requests.length > 1) assert.equal(methodOf(now.requests[1]!), 'initialize', 'fallback: the next request is initialize')
  } else {
    assert.ok(!now.requests.map(methodOf).includes('initialize'), 'modern: no initialize')
  }
  return c
}

// ---------------------------------------------------------------------------
// A. The fixture corpus × variants.
// ---------------------------------------------------------------------------

/** A Response like `res` but with `status`, same headers and body stream. */
const restatus = (res: Response, status: number) => new Response(res.body, { status, headers: res.headers })

function serveFixture(createHandler: () => Handler): (discoverStatus?: number) => () => Handler {
  return (discoverStatus) => () => {
    const handler = createHandler()
    return async (input, init) => {
      const res = await handler(input, init)
      return discoverStatus !== undefined && isDiscover(init) ? restatus(res, discoverStatus) : res
    }
  }
}

/** Every fixture T96 changes, by class, under the default variant. Written out
 *  here so that a fixture joining (or leaving) the affected set has to be
 *  looked at: the test below compares the observed set with this list. */
const T96_AFFECTED_FIXTURES: Record<string, Klass> = {
  'handshake-discover-jsonrpc-error': 'FALLBACK',
  'handshake-discover-not-jsonrpc': 'FALLBACK',
  'handshake-discover-no-supported-versions': 'FALLBACK',
  'handshake-discover-202-falls-back': 'FALLBACK',
  'handshake-discover-rejected-200': 'REJECTED',
}

const fixtureStats: Stats = new Map()
const affectedByVariant = new Map<string, string[]>()
for (const fixture of FIXTURE_CORPUS) {
  const affected: string[] = []
  await t(`${fixture.id}：T96 对冻结 0.9.0 的差分，全部变体（未受影响的逐字段相同；受影响的恰好多出回退）`, async () => {
    for (const [label, v] of variants()) {
      let c: Classified
      try {
        c = await check(serveFixture(fixture.createHandler), v, fixtureStats)
      } catch (e) {
        throw new Error(`[${label}] ${(e as Error).message}`)
      }
      if (c.klass !== 'UNAFFECTED') affected.push(`${label}: ${c.klass}`)
      if (label === 'default' && c.klass !== 'UNAFFECTED') assert.equal(T96_AFFECTED_FIXTURES[fixture.id], c.klass, `default variant: ${fixture.id} is ${c.klass}, not listed as such in T96_AFFECTED_FIXTURES`)
    }
  })
  if (affected.length > 0) affectedByVariant.set(fixture.id, affected)
}

console.log(`  fixture cells by class (${[...fixtureStats.values()].reduce((a, b) => a + b, 0)} runs):\n    ${[...fixtureStats.entries()].sort().map(([k, n]) => `${k}: ${n}`).join('\n    ')}`)
console.log(`  affected fixtures (${affectedByVariant.size}):\n    ${[...affectedByVariant.entries()].map(([id, cells]) => `${id}: ${cells.length} variant(s), ${[...new Set(cells.map((c) => c.split(': ')[1]))].join(' / ')}`).join('\n    ')}`)

await t('T96 在语料上的受影响 fixture 恰好是 T96_AFFECTED_FIXTURES（默认变体下各自的类别也一致），且每一类至少一条', () => {
  assert.deepStrictEqual([...affectedByVariant.keys()].sort(), Object.keys(T96_AFFECTED_FIXTURES).sort())
  for (const [id, klass] of Object.entries(T96_AFFECTED_FIXTURES)) assert.ok(affectedByVariant.get(id)!.includes(`default: ${klass}`), `${id}: default variant is not ${klass}`)
  assert.ok(Object.values(T96_AFFECTED_FIXTURES).includes('FALLBACK') && Object.values(T96_AFFECTED_FIXTURES).includes('REJECTED'))
})

// ---------------------------------------------------------------------------
// B. The T73 discover stage, with the legacy stages pinned.
// ---------------------------------------------------------------------------

const CANARY = 'CANARYq7Zx'
const VALID_CHALLENGE = 'Bearer realm="mcp"'

/** `challenge` labels a response the generator gave the known-valid
 *  WWW-Authenticate above — the ORACLE's only source for "is there a
 *  structurally valid challenge", so it never parses the header itself. */
interface Resp { status: number; headers: Headers; body: string; challenge: boolean }

function resp(status: number, ct: string | null, body: string, extra: { location?: string; challenge?: boolean } = {}): Resp {
  const headers = new Headers()
  if (ct !== null) headers.set('content-type', ct)
  if (extra.location !== undefined) headers.set('location', extra.location)
  if (extra.challenge) headers.set('www-authenticate', VALID_CHALLENGE)
  return { status, headers, body, challenge: !!extra.challenge }
}

/** Duck-typed on purpose: sendRequest reads only status, headers and text(),
 *  and a real Response refuses a body on 204 — which would silently drop
 *  (204 × body) cells out of the T73 corpus. */
function toResponse(r: Resp): Response {
  return { status: r.status, headers: r.headers, text: async () => r.body } as unknown as Response
}

interface Script { discover: Resp; initialize: Resp; ack: Resp; toolsList: Resp }


const TOOLS_CALL_REPLY = resp(200, 'application/json', '{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Unknown tool"}}')
const NOT_FOUND = resp(404, 'text/plain', 'Not Found')

function serveScript(s: Script): (discoverStatus?: number) => () => Handler {
  return (discoverStatus) => () => async (_input, init) => {
    const method = typeof init?.body === 'string' ? (JSON.parse(init.body) as { method?: unknown }).method : undefined
    const r =
      method === 'server/discover' ? (discoverStatus === undefined ? s.discover : { ...s.discover, status: discoverStatus })
      : method === 'initialize' ? s.initialize
      : method === 'notifications/initialized' ? s.ack
      : method === 'tools/list' ? s.toolsList
      : method === 'tools/call' ? TOOLS_CALL_REPLY
      : NOT_FOUND
    return toResponse(r)
  }
}

/** Line scanner: a line ends at LF, one CR right before it belongs to the
 *  terminator; a blank line ends an event; only `data:` lines count, one
 *  following space dropped; an event whose data is empty yields nothing. */
function oracleSseData(raw: string): string[] {
  const events: string[] = []
  let current: string[] = []
  const endEvent = () => {
    const payload = current.join('\n')
    if (payload !== '') events.push(payload)
    current = []
  }
  let start = 0
  for (let i = 0; i <= raw.length; i++) {
    if (i < raw.length && raw[i] !== '\n') continue
    let line = raw.slice(start, i)
    if (i < raw.length && line.endsWith('\r')) line = line.slice(0, -1)
    start = i + 1
    if (line === '') { endEvent(); continue }
    if (line.slice(0, 5) === 'data:') current.push(line[5] === ' ' ? line.slice(6) : line.slice(5))
  }
  endEvent()
  return events
}

const isPlainObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

type OMessage = { kind: 'result'; result: unknown } | { kind: 'error'; code: number } | null

/** The first candidate that is a JSON-RPC 2.0 message: jsonrpc exactly
 *  "2.0" and either a `result` member (which wins over an error), or an
 *  error object with a numeric code and a string message. */
function oracleRead(r: Resp): OMessage {
  const ct = r.headers.get('content-type')
  const texts = ct !== null && /text\/event-stream/i.test(ct) ? oracleSseData(r.body) : [r.body]
  for (const text of texts) {
    let v: unknown
    try { v = JSON.parse(text) } catch { continue }
    if (!isPlainObject(v) || v.jsonrpc !== '2.0') continue
    if (Object.prototype.hasOwnProperty.call(v, 'result')) return { kind: 'result', result: v.result }
    const e = v.error
    if (isPlainObject(e) && typeof e.code === 'number' && typeof e.message === 'string') return { kind: 'error', code: e.code }
  }
  return null
}

function oracleField(m: OMessage, field: string): unknown {
  if (m === null || m.kind !== 'result') return undefined
  const r = m.result
  return r !== null && typeof r === 'object' && !Array.isArray(r) ? (r as Record<string, unknown>)[field] : undefined
}

/** The class ORACLE predicts from the discover answer alone. */
function oracleClass(d: Resp): Klass {
  if (d.status < 200 || d.status > 299) return 'UNAFFECTED'
  const m = oracleRead(d)
  const sv = oracleField(m, 'supportedVersions')
  if (Array.isArray(sv) && typeof sv[0] === 'string') return d.status === 200 ? 'UNAFFECTED' : 'MODERN'
  if (m !== null && m.kind === 'error' && RECOGNIZED.includes(m.code)) return 'REJECTED'
  return 'FALLBACK'
}

const STATUSES = [200, 202, 204, 400, 401, 403, 404, 405, 406, 415, 429, 500, 503]
const REDIRECTS = [301, 302, 303, 307, 308]
const CONTENT_TYPES: (string | null)[] = [
  null,
  '',
  'application/json',
  'application/json; charset=utf-8',
  'APPLICATION/JSON',
  'text/event-stream',
  'Text/Event-Stream; charset=utf-8',
  'text/html; charset=UTF-8',
  'text/plain',
  'application/problem+json',
  'application/json, text/event-stream',
  '; charset=utf-8',
]

// The T73 corpus bodies, verbatim (error-taxonomy-differential.test.ts).
const ERR_OK = `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Unknown tool ${CANARY}"}}`
const RES_ISERR = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"${CANARY}"}],"isError":true}}`
const RES_OK = '{"jsonrpc":"2.0","id":1,"result":{"content":[]}}'
const NOTIF = '{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}'
const CORPUS_BODIES: string[] = [
  '', ' ', '\n', '\r\n\r\n', '\t\t',
  `Internal Server Error ${CANARY}`,
  `<html><body><h1>Not Found</h1><p>${CANARY}</p></body></html>`,
  `﻿${ERR_OK}`, `﻿${RES_ISERR}`, ERR_OK, `  ${ERR_OK}\n`,
  '{"jsonrpc":"2.0","id":1,"error":{"code":"x","message":"m"}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":-32601}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":5}}',
  '{"jsonrpc":"2.0","id":1,"error":null}',
  '{"jsonrpc":"2.0","id":1,"error":[]}',
  `{"jsonrpc":"2.0","id":1,"error":"${CANARY}"}`,
  '{"jsonrpc":"2.0","id":1,"error":{"code":1.5}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":9007199254740993}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":1e400}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":-0}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":-9007199254740991}}',
  '{"jsonrpc":"2.0","id":1,"error":{"code":1e300,"message":"m"}}',
  '{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32602,"message":"m"}}',
  RES_ISERR,
  '{"jsonrpc":"2.0","id":1,"result":{"isError":"true"}}',
  '{"jsonrpc":"2.0","id":1,"result":{"isError":1}}',
  '{"jsonrpc":"2.0","id":1,"result":{"isError":false}}',
  RES_OK,
  '{"jsonrpc":"2.0","id":1,"result":null}',
  '{"jsonrpc":"2.0","id":1,"result":[{"isError":true}]}',
  '{"jsonrpc":"1.0","id":1,"error":{"code":-32602,"message":"m"}}',
  '{"jsonrpc":2.0,"id":1,"error":{"code":-32602,"message":"m"}}',
  `{"error":"${CANARY}"}`,
  '{}',
  '{"jsonrpc":"2.0"}',
  `[${ERR_OK}]`,
  '42', 'null', 'true', `"${CANARY}"`,
  NOTIF,
  '{"jsonrpc":"2.0","id":1,"err',
  `event: message\ndata: ${ERR_OK}\n\n`,
  `event: message\ndata: ${RES_ISERR}\n\n`,
  `data:${RES_OK}\n\n`,
  `event: message\r\ndata: ${RES_ISERR}\r\n\r\n`,
  'data: {"jsonrpc":"2.0",\ndata: "id":1,\ndata: "result":{"isError":true}}\n\n',
  ': ping\n\n',
  `data: ${NOTIF}\n\ndata: ${RES_ISERR}\n\n`,
  `data: ${NOTIF}\n\ndata: ${ERR_OK}\n\n`,
  `data: ${NOTIF}\n\n`,
  `data: {"jsonrpc":"2.0","id":1,"error":{"code":-32000}}\n\ndata: ${RES_OK}\n\n`,
  `data: [1]\n\ndata: ${NOTIF}\n\n`,
  `data: hello ${CANARY}\n\n`,
  'data: 42\n\n',
  'data:\n\n',
  ` data: ${RES_OK}\n\n`,
  `data:  ${RES_ISERR}\n\n`,
  `data: ${RES_ISERR}`,
  `data: ${RES_OK}\r\r`,
  `\n\n\ndata: ${RES_ISERR}\n\n\n`,
  `data: ${NOTIF}\n\r\ndata: {"jsonrpc":"2.0","id":1,"error":{"code":7}}\r\n\n`,
]

const rpcResult = (result: string) => `{"jsonrpc":"2.0","id":1,"result":${result}}`
const rpcError = (code: string, message = `"m ${CANARY}"`) => `{"jsonrpc":"2.0","id":1,"error":{"code":${code},"message":${message}}}`
const sse = (json: string) => `event: message\ndata: ${json}\n\n`

const DISCOVER_BODIES: string[] = [
  rpcResult('{"supportedVersions":["2026-07-28"],"capabilities":{}}'),
  rpcResult(`{"supportedVersions":["${CANARY}-2026"]}`),
  rpcResult('{"supportedVersions":["2025-06-18","2026-07-28"]}'),
  rpcResult('{"supportedVersions":[""]}'),
  rpcResult('{"capabilities":{}}'),
  rpcResult('{"supportedVersions":[]}'),
  rpcResult('{"supportedVersions":[20260728]}'),
  rpcResult('{"supportedVersions":[null,"2026-07-28"]}'),
  rpcResult('{"supportedVersions":"2026-07-28"}'),
  rpcResult('{"supportedVersions":{"0":"2026-07-28"}}'),
  rpcResult('"2026-07-28"'),
  rpcError('-32020'), rpcError('-32021'), rpcError('-32022'),
  rpcError('-32601'), rpcError('-32000'), rpcError('-0'), rpcError('1.5'), rpcError('-32020.5'), rpcError('1e300'),
  '{"jsonrpc":"2.0","id":1,"error":{"code":-32020}}',
  sse(rpcResult('{"supportedVersions":["2026-07-28"]}')),
  sse(rpcError('-32022')),
  `data: ${NOTIF}\n\n${sse(rpcResult('{"supportedVersions":["2025-11-25"]}'))}`,
]

/** T96's new cells: every other 2xx the rule now reads (every 2xx is judged
 *  like 200), and two more 5xx
 *  it must leave alone. */
const NEW_2XX = [201, 203, 205, 206, 207, 226, 299]
const MORE_5XX = [502, 504]
/** The statuses the two extra legacy-stage pins run over. */
const PINNED_STATUSES = [200, 202, 204, 404]

const VALID_TOOLS = '[{"name":"search_notes","inputSchema":{"type":"object"}},{"name":"get_note","inputSchema":{"type":"object"}}]'
const LEGACY_OK = {
  initialize: resp(200, 'application/json', rpcResult('{"protocolVersion":"2025-06-18","capabilities":{}}')),
  ack: resp(202, null, ''),
  toolsList: resp(200, 'application/json', rpcResult(`{"tools":${VALID_TOOLS}}`)),
}
const PINS: [string, Omit<Script, 'discover'>, number[]][] = [
  ['legacy ok', LEGACY_OK, [...STATUSES, ...REDIRECTS, ...NEW_2XX, ...MORE_5XX]],
  ['initialize -32601', { ...LEGACY_OK, initialize: resp(200, 'application/json', rpcError('-32601')) }, PINNED_STATUSES],
  ['initialize 401 gate', { ...LEGACY_OK, initialize: resp(401, null, '', { challenge: true }) }, PINNED_STATUSES],
]

const scriptStats: Stats = new Map()
const scriptViolations: string[] = []
let scriptTotal = 0
for (const [pinLabel, pin, statuses] of PINS) {
  for (const status of statuses) {
    for (const ct of CONTENT_TYPES) {
      for (const [bi, body] of [...CORPUS_BODIES, ...DISCOVER_BODIES].entries()) {
        const s: Script = { discover: resp(status, ct, body), ...pin }
        const id = `${pinLabel} / ${status} / ${JSON.stringify(ct)} / body ${bi}`
        scriptTotal++
        try {
          const c = await check(serveScript(s), { budget: DEFAULT_PROBE_BUDGET }, scriptStats)
          const predicted = oracleClass(s.discover)
          if (c.klass !== predicted) scriptViolations.push(`${id}: class ${c.klass}, ORACLE says ${predicted}`)
        } catch (e) {
          scriptViolations.push(`${id}: ${(e as Error).message.split('\n')[0]}`)
        }
      }
    }
  }
}

console.log(`  scripted cells by class (${scriptTotal}):\n    ${[...scriptStats.entries()].sort().map(([k, n]) => `${k}: ${n}`).join('\n    ')}`)

await t(`T96 对冻结 0.9.0 的差分，T73 discover 语料（${scriptTotal} 格）：未受影响的逐字段相同；受影响的恰好多出回退 / 记 rejected / 判 modern，类别与 ORACLE 的预测一致`, () => {
  assert.deepStrictEqual(scriptViolations.slice(0, 20), [], `${scriptViolations.length} violation(s)`)
})

await t('T96 的 discover 语料不空泛：四类都出现，200 与 200 以外的 2xx 都有回退格', () => {
  const count = (prefix: string) => [...scriptStats.entries()].filter(([k]) => k.startsWith(prefix)).reduce((a, [, n]) => a + n, 0)
  for (const k of ['UNAFFECTED', 'FALLBACK', 'REJECTED', 'MODERN']) assert.ok(count(k) > 0, `no ${k} cell`)
  assert.ok(count('FALLBACK — handshake_discover_') > 0 && count('FALLBACK — 202: ') > 0, 'fallback cells at 200 and at another 2xx')
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
