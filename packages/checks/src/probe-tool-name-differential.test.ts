/**
 * T86 differential invariant test — the primary evidence that withholding the
 * tools/call carrying the probe's reserved tool name changed nothing else.
 * Since T86b (suite 0.8.0) it also carries the T86b differential over the same
 * inputs; see "T86b" below.
 *
 * Three parties, the same shape as failed-reasons-differential.test.ts (T73b),
 * whose scripted server, T73 corpus, stage generators and oracle reading
 * functions are reused below verbatim (marked):
 *
 *   1. The T86 implementation: runProbe as of suite 0.7.x, end to end. Since
 *      T86b changed probe.ts / protocol.ts / auth.ts, that is
 *      ./frozen/suite-0.7.1/probe.ts (with its frozen protocol.ts, auth.ts and
 *      error-taxonomy.ts, the last frozen so that it reads the frozen
 *      protocol.ts rather than the live one T86b changed): the 0.7.0 and 0.7.1
 *      blobs of probe / protocol / auth are identical (8551e58, 2c99377), so
 *      this is exactly the code T86 shipped, and the first test below
 *      recomputes each blob id to prove it. Everything else the frozen copies
 *      reach — the whole in-repo import closure, workspace packages and
 *      checks.json included — is pinned to its 2c99377b blob by the second
 *      test (CLOSURE_071_BLOBS), because the frozen copies are the 0.7.1
 *      behaviour only while it is.
 *   2. FROZEN 0.6.0 — ./frozen/suite-0.6.0/{probe,protocol,auth,error-taxonomy}.ts,
 *      byte-for-byte the suite 0.6.0 (a05097e) files apart from a four-line
 *      `// FROZEN:` header and `../../` import paths; the first test below
 *      recomputes each file's git blob id to prove it. (auth.ts joined them in
 *      suite 0.12.0, which changed what judgeAuthChallenge says about an answer
 *      that is not a 401: it is the a05097e blob, the same one as
 *      frozen/suite-0.7.1/auth.ts, and the frozen probe.ts now imports it.)
 *      They still import what T86 does not touch (wire.ts, hygiene.ts,
 *      fingerprint.ts, registry.ts, types.ts, checks.json — `git diff a05097e`
 *      on those is empty for T86; the live auth.ts is reached by the frozen
 *      protocol.ts for classifyCredentialChallenge alone, which has not changed). A later change to one of them must freeze the 0.6.0
 *      version first, or this stops being a differential. DO NOT "update" the
 *      frozen copy to match a later implementation. (TODO 458, suite 0.7.1,
 *      changed wire.ts, whose 0.6.0 and 0.7.0 versions are the same blob; it
 *      froze that version as frozen/suite-0.7.0/wire.ts, and
 *      wire-budget-differential.test.ts shows the new wire.ts gives these
 *      frozen files identical results for every in-budget input it tries. Every
 *      input here answers at once, far inside the duration budget.)
 *   3. ORACLE — T73b's independent JSON-RPC / SSE reading and handshake
 *      classification (verbatim), plus the T86 rule as ordered branches. It
 *      imports nothing from ./probe.ts or ./protocol.ts.
 *
 * T86 invariant, for every input (T86 implementation vs 0.6.0):
 *   - ORACLE says the call is sent (a complete first page with no exact
 *     reserved name, or a credential gate with no readable list — T86 R2:
 *     a readable list is judged even behind a gated handshake), or the run aborts before
 *     the call (a 429 / 503 + Retry-After, or 0.6.0's own throw on a null
 *     tool entry) ⇒ the implementation's ProbeResult is identical to 0.6.0's
 *     (same own keys in the same order at every level, Object.is on every
 *     leaf — stricter than equal JSON bytes), and so is the request sequence.
 *     Nothing is normalized: ProbeResult carries no suite version.
 *   - ORACLE says the call is withheld (exact name on the first page ⇒
 *     probe_tool_name_collision; a nextCursor, or tools/list failed ⇒
 *     probe_tool_name_unverifiable) ⇒ no tools/call is on the wire, the
 *     request sequence is 0.6.0's up to that call, error_taxonomy and
 *     auth_metadata are SKIPPED / UNVERIFIED with reason and unverified_reason
 *     exactly `{ key }` (no params member), and every other row and
 *     ProbeResult field is identical to 0.6.0's run against the same server
 *     answering tools/call with the ordinary unknown-tool error (0.6.0 would
 *     have sent the call; an aborting reply there would cascade rows the new
 *     code legitimately judges, so the comparison fixes a non-aborting one).
 *
 * T86b invariant, for the same inputs (runProbe as of suite 0.9.0 vs the
 * frozen 0.7.1 run above; since T96, suite 0.10.0, changed which 2xx discover
 * answers fall back, that is ./frozen/suite-0.9.0/probe.ts, blob-checked by
 * discover-fallback-differential.test.ts, which carries live vs 0.9.0). A credential gate is what T86b's ORACLE (t86bGated) reads
 * off the script: the handshake credential-gated, or a completed handshake
 * whose tools/list is a 401 carrying the valid challenge, with no 429 / 503 +
 * Retry-After before the decision.
 *   - Not gated ⇒ ProbeResult and request sequence identical to 0.7.1's.
 *   - Gated ⇒ no tools/call on the wire; the request sequence is 0.7.1's up
 *     to its tools/call (all of it, where 0.7.1 withheld too); error_taxonomy
 *     SKIPPED / UNVERIFIED with { key: 'credential_required', params: { scheme:
 *     'bearer' } }; auth_metadata COMPLETED with exactly what 0.7.1's
 *     judgeAuthMetadata returns for a 401 carrying the gate's header (every gate
 *     here carries VALID_CHALLENGE, which names no metadata document, so no GET
 *     follows); every other row and ProbeResult field identical to 0.7.1's run
 *     against the same server answering tools/call with CALL_DEFAULT.
 */
import assert from 'node:assert'
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { posix } from 'node:path'
import ts from 'typescript'
import { DEFAULT_PROBE_BUDGET } from '@mcpcheckup/ssrf-guard'
import { runProbe } from './frozen/suite-0.9.0/probe.ts'
import { runProbe as frozenRunProbe } from './frozen/suite-0.6.0/probe.ts'
import { runProbe as frozen071RunProbe } from './frozen/suite-0.7.1/probe.ts'
import { judgeAuthMetadata as frozen071JudgeAuthMetadata } from './frozen/suite-0.7.1/auth.ts'
import { createProbeContext } from './wire.ts'
import { CHECKS_REGISTRY } from './registry.ts'
import type { FetchLike, ProbeResult } from './types.ts'
import { RUNS_ONCE_ONLY, HAS_FULL_SET, IS_MERGE, keepThisShard, writeShardOut, readShardIns, mergeCountMaps, SHARD_COUNT, SHARD_INDEX } from './differential-shard.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

// ---------------------------------------------------------------------------
// The frozen copy is what it says it is.
// ---------------------------------------------------------------------------

/** Blob ids of packages/checks/src/{name}.ts at a05097e (suite 0.6.0),
 *  from `git rev-parse a05097e:packages/checks/src/<name>.ts`. */
const FROZEN_BLOBS: Record<string, string> = {
  'probe': 'fb4a0e8666d4afe32d96c2e4ea46b4541867ceaa',
  'auth': '926a95cf8753f79c1d7085589f836bcde857b534',
  'protocol': '8edaf3a8dd2c2af90e9702425557ca9601fe0342',
  'error-taxonomy': '93d0c1862dc60a690dbf15c7feb4a10f135a8945',
  'hygiene': '1120712366d47ee75588280a9967ea758f5a943d', // TODO 1301: the hygiene.ts this suite shipped with, frozen beside probe.ts (see the frozen file's header)
}

/** Blob ids of packages/checks/src/{name}.ts at 2c99377 (suite 0.7.1; the
 *  same blobs as at 8551e58, suite 0.7.0), from `git rev-parse`. */
const FROZEN_071_BLOBS: Record<string, string> = {
  'probe': 'e5eba03ee610e76d9f637207ca2c69809c5f5de2',
  'auth': '926a95cf8753f79c1d7085589f836bcde857b534',
  'protocol': '5f246eb66fa9397bcfc3c0779c5551761fdc56b5',
  'error-taxonomy': '93d0c1862dc60a690dbf15c7feb4a10f135a8945',
  'hygiene': '1120712366d47ee75588280a9967ea758f5a943d', // TODO 1301: the hygiene.ts this suite shipped with, frozen beside probe.ts (see the frozen file's header)
}

/** The in-repo import closure of frozen/suite-0.7.1, pinned to its blobs at
 *  2c99377b. Starting from the four frozen files, every import is followed —
 *  value and type-only, relative, `@mcpcheckup/*` workspace packages (through
 *  their package.json `exports`), and JSON such as checks.json — down to leaf
 *  files in this repo (importClosure071 below, reading each file's imports off
 *  the TypeScript AST, never off a text pattern; the frozen files themselves are
 *  checked by the blob test above and are not in this list). Each value is the
 *  output of
 *    git rev-parse 2c99377b:<path>
 *  for the repo-relative path it is keyed by. Imports that leave the repo
 *  (node:*, npm packages) are listed in CLOSURE_071_THIRD_PARTY and not pinned;
 *  today there are none (runtime globals such as fetch and crypto.subtle are
 *  not imports).
 *
 *  Why: the frozen copies are the suite 0.7.1 behaviour only while every file
 *  they reach is byte-identical to 2c99377b — a change anywhere in this
 *  closure changes what "0.7.1" computes without touching the frozen files.
 *  If this test goes red, copy the 2c99377b version of that file into
 *  frozen/suite-0.7.1 (and point the frozen imports at it) BEFORE changing the
 *  file, then recompute this list. The test asserts both halves: the pinned
 *  list is exactly the closure computed from the working tree, and every
 *  pinned file still hashes to its 2c99377b blob, so no file in the closure
 *  other than the frozen copies differs from 2c99377b.
 *
 *  T85 (suite 0.8.0 -> 0.9.0) re-pin — reason: RESOLVER_UNAVAILABLE code change /
 *  upstream-failure class, plus checks.json's reachability
 *  cannot_en/zh and docs_version (TODO 571, R13 ⑤); round 2: the guard's hop field, queryOne's DoH body read, registry_version 0.5.0; round 4: resolveHost's A/AAAA precedence; T85 PR-1b: the DoH request timeout (R16), resolve.ts pinned to the PR-1b commit; TODO 591: the post-fetch re-check rethrows RESOLVER_UNAVAILABLE (R20), guarded-fetch.ts pinned to that commit. The six entries marked
 *  "T85 re-pin" are pinned to the T85 PR-1 blob instead, each the output of
 *  the `git rev-parse <commit>:<path>` in its comment (the T85 PR-1 commit that
 *  last changed the file; the blob is the same at the PR-1 head). Why this keeps the
 *  differential sound rather than freezing them: the frozen 0.7.1 files reach
 *  ssrf-guard and checks.json only through type-only imports (types.ts,
 *  registry.ts), which are erased at run time, and every run below passes the
 *  registry in as input to both sides — so neither change can alter what the
 *  frozen code computes. Every other entry is still its 2c99377b blob.
 *
 *  Suite 0.11.0 re-pins three files to their 0.11.0 blob (git hash-object
 *  <path> at that change) instead of freezing them, because freezing wire.ts
 *  here would mean editing the frozen files' imports: checks.json
 *  (registry_version 0.9.0, nothing else; reached type-only), ssrf-guard's
 *  guarded-fetch.ts (the followRedirects option, default unchanged; no run
 *  here calls guardedFetch) and wire.ts (a GET
 *  redirect hop to another host drops authorization / proxy-authorization /
 *  cookie). The wire.ts change cannot alter what the frozen 0.7.1 files
 *  compute in this differential: both parties run the same live wire.ts, and
 *  the only GET either sends — auth.ts's metadata fetch — carries no headers,
 *  so no hop has anything to drop. The 0.11.0 change itself is carried by
 *  declined-host-differential.test.ts (live vs frozen 0.10.0).
 *
 *  Suite 0.12.0 re-pins checks.json alone (registry 0.11.0; git hash-object at that change): the docs_version
 *  (v0.2.0) and copy of latency_profile, auth_metadata and error_taxonomy, nothing else. Same type-only reach, so
 *  it cannot alter what this differential computes: every run passes the registry in as input to both sides. The
 *  suite 0.12.0 verdict change itself is proved against the frozen 0.11.0 suite by suite-0120-differential.test.ts; this file compares
 *  the frozen 0.6.0 / 0.7.1 / 0.9.0 suites with each other and is not changed by it.
 *
 *  Suite 0.13.0 (TODO 217) re-pins two files to their 0.13.0 blob (git hash-object <path> at that change):
 *  checks.json (registry 0.12.0: registry_version, nothing else) and types.ts (ProbeResult gains the optional
 *  probeOfferedRevision, and its doc). Both are reached type-only — the frozen files, and the shared wire.ts and
 *  fingerprint.ts, import types.ts with `import type`, erased at run time — and every run below passes the registry
 *  in as input to both sides, so neither can alter what this differential computes; freezing types.ts here would
 *  not take it out of this closure, since the shared wire.ts and fingerprint.ts still reach it. This file compares
 *  frozen suites with each other; the 0.13.0 change itself is proved against frozen 0.12.0 by
 *  suite-0130-differential.test.ts.
 *
 *  Suite 0.14.0 (auth-gated signing) re-pins the same two files to their 0.14.0 blob (git hash-object <path>):
 *  checks.json (registry 0.13.0: registry_version, nothing else) and types.ts (ProbeResult gains the optional
 *  authObservation, and its doc). Same type-only reach, so neither can alter what this differential computes.
 *  This file compares frozen suites with each other; the 0.14.0 change is proved against frozen 0.13.0 by
 *  suite-0140-differential.test.ts.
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
const CLOSURE_071_BLOBS: Record<string, string> = {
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
  'packages/ssrf-guard/src/index.ts': '9d301879dc35ac0a85a2cd5005d70f2e75406755', // T85 re-pin: git rev-parse 3696518:packages/ssrf-guard/src/index.ts
  'packages/ssrf-guard/src/ip-policy.ts': '4de0a34679f66825645d514469c075309143f97f', // IPv6 allow-list change and ISATAP check (see above) — git hash-object packages/ssrf-guard/src/ip-policy.ts
  'packages/ssrf-guard/src/rate-limit.ts': '20f0e9e542de6708411456c0a46d7fdad77e0773',
  'packages/ssrf-guard/src/resolve.ts': '8ba7ae7c4a97c0589fbb8da1166de89f36bdb5d0', // T85 re-pin, PR-1b (DoH timeout, R16) — git rev-parse "$(git log -n1 --format=%h -G'DOH_TIMEOUT_MS' -- packages/ssrf-guard/src/resolve.ts)":packages/ssrf-guard/src/resolve.ts
  'packages/ssrf-guard/src/response-view.ts': 'f590dc09a1099287011eea1a548f01e002b9606e', // TODO 2391 (json() on a body that is not JSON throws a SyntaxError with fixed text): re-pinned to git hash-object packages/ssrf-guard/src/response-view.ts; the frozen copy reaches ssrf-guard only for its error classes and the ProbeBudget type, and never calls guardedFetch or createSafeResponseHandle
  'packages/ssrf-guard/src/url-target.ts': 'c1d8f47ef7b0402b45bd9f555cd82fd0f0ec103a', // special-purpose address change (see above) — git hash-object packages/ssrf-guard/src/url-target.ts
}
const CLOSURE_071_THIRD_PARTY: string[] = []

const REPO_ROOT = new URL('../../../', import.meta.url)
const FROZEN_071_DIR = 'packages/checks/src/frozen/suite-0.7.1'
const readRepo = (path: string) => readFileSync(new URL(path, REPO_ROOT), 'utf8')

/** Module specifiers of one source file, read off the TypeScript AST (the
 *  whole tree, via ts.forEachChild): import declarations (value, type-only
 *  and side-effect), export … from, import x = require('…'), dynamic
 *  import('…'), import('…') types, and /// <reference path> /
 *  /// <reference types> directives. A specifier that is not a string literal
 *  (a computed dynamic import, a template literal) cannot be followed, so it
 *  THROWS rather than being skipped: a closure that silently lost an edge
 *  would pin less than the frozen files reach. */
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

/** Follows every import from the four frozen files to in-repo leaves. */
function importClosure071(): { files: string[]; thirdParty: string[] } {
  const packagesByName = new Map<string, string>()
  for (const dir of readdirSync(new URL('packages/', REPO_ROOT))) {
    const pj = new URL(`packages/${dir}/package.json`, REPO_ROOT)
    if (existsSync(pj)) packagesByName.set((JSON.parse(readFileSync(pj, 'utf8')) as { name: string }).name, `packages/${dir}`)
  }
  const seen = new Set<string>(), thirdParty = new Set<string>()
  const queue = ['probe', 'auth', 'protocol', 'error-taxonomy'].map((n) => `${FROZEN_071_DIR}/${n}.ts`)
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
  return { files: [...seen].filter((f) => !f.startsWith(`${FROZEN_071_DIR}/`)).sort(), thirdParty: [...thirdParty].sort() }
}

// Static/file-hash checks, unaffected by input sharding — run exactly once
// (shard 0, or the single unsharded process), never in the merge process
// (which already got them from that one shard) and never in shard 1+ (see
// differential-shard.ts's own doc for why "exactly once" matters for AC2
// parity).
if (RUNS_ONCE_ONLY) {
for (const [dir, blobs] of [['suite-0.6.0', FROZEN_BLOBS], ['suite-0.7.1', FROZEN_071_BLOBS]] as const)
await t(`the frozen ${dir} files are the ${dir === 'suite-0.6.0' ? 'a05097e' : '2c99377'} blobs: header dropped, import paths restored, git blob id recomputed`, () => {
  for (const [name, blob] of Object.entries(blobs)) {
    const raw = readFileSync(new URL(`./frozen/${dir}/${name}.ts`, import.meta.url), 'utf8').replace(/\r\n/g, '\n')
    const lines = raw.split('\n')
    let header = 0
    while (lines[header]!.startsWith('// FROZEN:')) header++
    assert.equal(header, 4, `${name}: expected the four-line FROZEN header`)
    const restored = lines.slice(header).map((l) => (l.startsWith('import ') ? l.replace("from '../../", "from './") : l)).join('\n')
    const bytes = Buffer.from(restored, 'utf8')
    const id = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex')
    assert.equal(id, blob, `${dir}/${name}.ts is not the file it claims to be`)
  }
})

await t('the in-repo import closure of frozen/suite-0.7.1 is exactly the pinned list, and every pinned file is still its 2c99377b blob (git blob id recomputed)', () => {
  const closure = importClosure071()
  assert.deepStrictEqual(closure.files, Object.keys(CLOSURE_071_BLOBS).sort(), 'the pinned list is not the import closure: recompute it (see CLOSURE_071_BLOBS)')
  assert.deepStrictEqual(closure.thirdParty, CLOSURE_071_THIRD_PARTY, 'the closure reaches a new out-of-repo import')
  for (const [path, blob] of Object.entries(CLOSURE_071_BLOBS)) {
    const bytes = Buffer.from(readRepo(path).split('\r\n').join('\n'), 'utf8')
    const id = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex')
    assert.equal(id, blob, `${path} changed since 2c99377b: freeze its 2c99377b version into frozen/suite-0.7.1 first`)
  }
})
}

// ---------------------------------------------------------------------------
// The scripted server — verbatim from failed-reasons-differential.test.ts (T73b).
// ---------------------------------------------------------------------------

const ENDPOINT = 'https://notes-mcp.example.com/mcp'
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

// ---------------------------------------------------------------------------
// T86 additions to the scripted server: a scripted tools/call reply, the
// resource_metadata document a challenged tools/call points at, and a record
// of every request.
// ---------------------------------------------------------------------------

const RESERVED = '__mcpcheckup_probe_nonexistent_tool__'
const METADATA_PATH = '/.well-known/oauth-protected-resource'
const METADATA_CHALLENGE = `Bearer realm="mcp", resource_metadata="https://notes-mcp.example.com${METADATA_PATH}"`

interface T86Script extends Script { toolsCall: Resp }

/** 0.6.0's pinned unknown-tool reply (T73b's TOOLS_CALL_REPLY): an ordinary JSON-RPC error. */
const CALL_DEFAULT = resp(200, 'application/json', '{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Unknown tool"}}')
/** A server that would run the tool: a successful result. */
const CALL_RUNS = resp(200, 'application/json', '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}')
/** Gated invocation: 401 + a challenge whose metadata document is served. */
const CALL_GATED = (() => {
  const r = resp(401, null, '')
  r.headers.set('www-authenticate', METADATA_CHALLENGE)
  return r
})()
/** Rate-limited invocation: aborts the round at tools/call. */
const CALL_429 = resp(429, null, '')
const TOOLS_CALL_REPLIES: [string, Resp][] = [['default', CALL_DEFAULT], ['runs', CALL_RUNS], ['gated', CALL_GATED], ['429', CALL_429]]
const METADATA_DOC = resp(200, 'application/json', '{"resource":"https://notes-mcp.example.com","authorization_servers":["https://notes-mcp.example.com/oauth"]}')

function recordingFetch(s: T86Script, calls: string[]): FetchLike {
  return async (input, init) => {
    const method = typeof init?.body === 'string' ? (JSON.parse(init.body) as { method?: unknown }).method : undefined
    const path = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).pathname
    calls.push(typeof method === 'string' ? method : `${init?.method ?? 'GET'} ${path}`)
    const r =
      method === 'server/discover' ? s.discover
      : method === 'initialize' ? s.initialize
      : method === 'notifications/initialized' ? s.ack
      : method === 'tools/list' ? s.toolsList
      : method === 'tools/call' ? s.toolsCall
      : path === METADATA_PATH ? METADATA_DOC
      : resp(404, 'text/plain', 'Not Found')
    return toResponse(r)
  }
}

async function run(probe: typeof runProbe, s: T86Script): Promise<{ result: ProbeResult; calls: string[] }> {
  const calls: string[] = []
  let seq = 0
  const result = await probe({
    target: { slug: 'example/notes-mcp', transport: 'remote', endpointUrl: ENDPOINT },
    fetchImpl: recordingFetch(s, calls),
    budget: DEFAULT_PROBE_BUDGET,
    now: () => '2026-09-23T00:00:00.000Z',
    newId: () => `probe-${++seq}`,
    provenance: 'INDEPENDENTLY_OBSERVED',
    registry: CHECKS_REGISTRY,
  })
  return { result, calls }
}

// ---------------------------------------------------------------------------
// ORACLE — verbatim from failed-reasons-differential.test.ts (T73b): reason
// constructor, SSE / JSON-RPC reading, handshake classification.
// ---------------------------------------------------------------------------

type OReason = { key: string; params?: Record<string, number> }
const K = (key: string, params: Record<string, number> = {}): OReason => (Object.keys(params).length > 0 ? { key, params } : { key })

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

function oracleCode(m: OMessage): Record<string, number> {
  if (m === null || m.kind !== 'error' || !Number.isSafeInteger(m.code)) return {}
  return { jsonrpc_error_code: Object.is(m.code, -0) ? 0 : m.code }
}

const rateLimited = (r: Resp) => r.status === 429 || (r.status === 503 && r.headers.has('retry-after'))
const challenged = (r: Resp) => r.status === 401 && r.challenge

type OHandshake = { aborted: true } | { aborted: false; ok: boolean; gated: boolean; declared: string | null; fail?: OReason }

function oracleHandshake(s: Script): OHandshake {
  const d = s.discover
  if (rateLimited(d)) return { aborted: true }
  if (d.status === 200) {
    const m = oracleRead(d)
    const sv = oracleField(m, 'supportedVersions')
    if (Array.isArray(sv) && typeof sv[0] === 'string') return { aborted: false, ok: true, gated: false, declared: sv[0] }
    const fail = m === null ? K('handshake_discover_not_jsonrpc') : m.kind === 'error' ? K('handshake_discover_jsonrpc_error', oracleCode(m)) : K('handshake_discover_no_supported_versions')
    return { aborted: false, ok: false, gated: false, declared: null, fail }
  }
  if (d.status >= 400 && d.status <= 499) {
    const m = oracleRead(d)
    if (m !== null && m.kind === 'error' && [-32020, -32021, -32022].includes(m.code)) {
      return { aborted: false, ok: false, gated: false, declared: null, fail: K('handshake_discover_rejected', { status: d.status, jsonrpc_error_code: m.code }) }
    }
    const i = s.initialize
    if (rateLimited(i)) return { aborted: true }
    if (i.status !== 200) return { aborted: false, ok: false, gated: challenged(i), declared: null, fail: K('handshake_initialize_http_error', { status: i.status }) }
    const im = oracleRead(i)
    const pv = oracleField(im, 'protocolVersion')
    if (typeof pv !== 'string') {
      const fail = im === null ? K('handshake_initialize_not_jsonrpc') : im.kind === 'error' ? K('handshake_initialize_jsonrpc_error', oracleCode(im)) : K('handshake_initialize_no_protocol_version')
      return { aborted: false, ok: false, gated: false, declared: null, fail }
    }
    const a = s.ack
    if (rateLimited(a)) return { aborted: true }
    if (a.status < 200 || a.status > 299) return { aborted: false, ok: false, gated: challenged(a), declared: pv, fail: K('handshake_ack_http_error', { status: a.status }) }
    return { aborted: false, ok: true, gated: false, declared: pv }
  }
  return { aborted: false, ok: false, gated: false, declared: null, fail: K('handshake_discover_http_error', { status: d.status }) }
}

// ---------------------------------------------------------------------------
// ORACLE — the T86 rule, as ordered branches over the reading above.
// ---------------------------------------------------------------------------

type Decision = 'abort' | 'send' | OReason

const branchCounts = new Map<string, number>()

function oracleDecision(s: Script): Decision {
  const branch = (name: string, d: Decision): Decision => {
    branchCounts.set(name, (branchCounts.get(name) ?? 0) + 1)
    return d
  }
  const hs = oracleHandshake(s)
  if (hs.aborted) return branch('abort (handshake)', 'abort')
  const tl = s.toolsList
  if (rateLimited(tl)) return branch('abort (tools/list)', 'abort')
  const challenge = challenged(tl)
  const m = oracleRead(tl)
  const tools = oracleField(m, 'tools')
  const readable = Array.isArray(tools) && !challenge
  /** a / b on a readable first page (T86 R2: on every branch, gated or not). */
  const listVerdict = (list: unknown[], where: string): Decision | null => {
    if (list.some((tool) => isPlainObject(tool) && tool.name === RESERVED)) return branch(`a (collision${where})`, K('probe_tool_name_collision'))
    const result = (m as { result: Record<string, unknown> }).result
    if (Object.prototype.hasOwnProperty.call(result, 'nextCursor') && result.nextCursor !== null) return branch(`b (nextCursor${where})`, K('probe_tool_name_unverifiable'))
    return null
  }
  if (hs.gated) {
    // The handshake-gated branch never runs the hygiene check, so a null entry does not throw there.
    if (readable) return listVerdict(tools as unknown[], ', handshake gated') ?? branch('send (handshake gated, readable, no collision)', 'send')
    return branch('c1 (handshake gated, no readable list)', 'send')
  }
  if (hs.ok && challenge) return branch('c1 (tools/list gated)', 'send')
  if (!readable) return branch('c2 (tools/list failed)', K('probe_tool_name_unverifiable'))
  const list = tools as unknown[]
  // Unchanged since 0.6.0: a null entry makes the hygiene check throw, and the
  // catch cascades every check not yet written, these two rows included.
  if (list.includes(null)) return branch('abort (null tool entry)', 'abort')
  return listVerdict(list, '') ?? branch('send (complete, no collision)', 'send')
}

// ---------------------------------------------------------------------------
// The per-input check.
// ---------------------------------------------------------------------------

const T86_ROWS = ['error_taxonomy', 'auth_metadata']
const failures: string[] = []
let violations = 0
const decisionCounts = new Map<string, number>()

function violation(id: string, what: string) {
  violations++
  if (failures.length < 200) failures.push(`${id}: ${what}`)
}

/** Identical own keys in identical order at every level, Object.is on every
 *  leaf (iterative: some tool arrays are deep). */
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

const withoutT86Rows = (r: ProbeResult) => ({ ...r, assertions: r.assertions.filter((a) => !T86_ROWS.includes(a.check_id)) })

async function checkInput(id: string, s: T86Script): Promise<void> {
  const want = oracleDecision(s)
  const label = typeof want === 'string' ? want : want.key
  decisionCounts.set(label, (decisionCounts.get(label) ?? 0) + 1)
  const now = await run(frozen071RunProbe, s)
  await checkT86b(id, s, now)
  const sent = now.calls.includes('tools/call')

  if (typeof want === 'string') {
    const then = await run(frozenRunProbe, s)
    if (want === 'send' && !sent) violation(id, 'oracle says send, implementation withheld tools/call')
    if (want === 'abort' && sent) violation(id, 'oracle says the round aborts before the decision, but tools/call was sent')
    if (!identical(now.calls, then.calls)) violation(id, `requests ${JSON.stringify(now.calls)} vs 0.6.0 ${JSON.stringify(then.calls)}`)
    if (!identical(now.result, then.result)) violation(id, 'ProbeResult differs from 0.6.0')
    return
  }

  const then = await run(frozenRunProbe, { ...s, toolsCall: CALL_DEFAULT })
  if (sent) violation(id, `oracle says withhold (${want.key}), tools/call was sent`)
  const cut = then.calls.indexOf('tools/call')
  if (cut < 0 || !identical(now.calls, then.calls.slice(0, cut))) violation(id, `requests ${JSON.stringify(now.calls)} vs 0.6.0 ${JSON.stringify(then.calls)}`)
  for (const check_id of T86_ROWS) {
    const a = now.result.assertions.find((x) => x.check_id === check_id)!
    if (a.execution_status !== 'SKIPPED' || a.assertion_status !== 'UNVERIFIED' || !identical(a.reason, want) || !identical(a.unverified_reason, want)) {
      violation(id, `${check_id} = ${a.execution_status}/${a.assertion_status} ${JSON.stringify(a.reason)} / ${JSON.stringify(a.unverified_reason)}, oracle ${JSON.stringify(want)}`)
    }
  }
  if (!identical(withoutT86Rows(now.result), withoutT86Rows(then.result))) violation(id, 'outside error_taxonomy / auth_metadata, the result differs from 0.6.0')
}

// ---------------------------------------------------------------------------
// T86b: runProbe (suite 0.9.0, frozen) against the frozen 0.7.1 run of the same input.
// ---------------------------------------------------------------------------

/** T86b ORACLE: is the run behind a credential gate when the call would be
 *  decided? Reads the script only, through the T73b handshake reading above. */
function t86bGated(s: Script): boolean {
  const hs = oracleHandshake(s)
  if (hs.aborted || rateLimited(s.toolsList)) return false
  return hs.gated || (hs.ok && challenged(s.toolsList))
}

const GATE_REASON = { key: 'credential_required', params: { scheme: 'bearer' } }
/** 0.7.1's own auth_metadata judgment for a 401 carrying VALID_CHALLENGE. It
 *  names no metadata document, so it fetches nothing. */
const GATE_AUTH = await frozen071JudgeAuthMetadata({
  fetchImpl: async () => { throw new Error('VALID_CHALLENGE names no metadata document; nothing may be fetched') },
  budget: DEFAULT_PROBE_BUDGET,
  ctx: createProbeContext(Date.now()),
  callResult: { status: 401, headers: new Headers({ 'www-authenticate': VALID_CHALLENGE }), bodyText: '', currentEndpoint: ENDPOINT },
})
const t86b = { gated: 0, notGated: 0, oneFewer: 0, alsoWithheldBy071: 0, status403: 0 }

async function checkT86b(id: string, s: T86Script, then: { result: ProbeResult; calls: string[] }): Promise<void> {
  const now = await run(runProbe, s)
  if (s.initialize.status === 403 || s.ack.status === 403 || s.toolsList.status === 403) t86b.status403++
  if (!t86bGated(s)) {
    t86b.notGated++
    if (!identical(now.calls, then.calls)) violation(id, `T86b not gated: requests ${JSON.stringify(now.calls)} vs 0.7.1 ${JSON.stringify(then.calls)}`)
    if (!identical(now.result, then.result)) violation(id, 'T86b not gated: ProbeResult differs from 0.7.1')
    return
  }
  t86b.gated++
  const base = s.toolsCall === CALL_DEFAULT ? then : await run(frozen071RunProbe, { ...s, toolsCall: CALL_DEFAULT })
  const cut = base.calls.indexOf('tools/call')
  if (cut < 0) t86b.alsoWithheldBy071++
  else if (now.calls.length === base.calls.length - 1) t86b.oneFewer++
  if (now.calls.includes('tools/call')) violation(id, 'T86b gated: tools/call was sent')
  if (!identical(now.calls, cut < 0 ? base.calls : base.calls.slice(0, cut))) violation(id, `T86b gated: requests ${JSON.stringify(now.calls)} vs 0.7.1 ${JSON.stringify(base.calls)}`)
  const et = now.result.assertions.find((x) => x.check_id === 'error_taxonomy')!
  if (et.execution_status !== 'SKIPPED' || et.assertion_status !== 'UNVERIFIED' || !identical(et.reason, GATE_REASON) || !identical(et.unverified_reason, GATE_REASON)) {
    violation(id, `T86b gated: error_taxonomy = ${et.execution_status}/${et.assertion_status} ${JSON.stringify(et.reason)}`)
  }
  const auth = now.result.assertions.find((x) => x.check_id === 'auth_metadata')!
  const authReason = GATE_AUTH.status === 'VERIFIED' ? null : GATE_AUTH.reason
  if (auth.execution_status !== 'COMPLETED' || auth.assertion_status !== GATE_AUTH.status || !identical(auth.reason, authReason)) {
    violation(id, `T86b gated: auth_metadata = ${auth.execution_status}/${auth.assertion_status} ${JSON.stringify(auth.reason)}, 0.7.1 on the gate header ${JSON.stringify(GATE_AUTH)}`)
  }
  if (!identical(withoutT86Rows(now.result), withoutT86Rows(base.result))) violation(id, 'T86b gated: outside error_taxonomy / auth_metadata, the result differs from 0.7.1')
}

// ---------------------------------------------------------------------------
// The input set — verbatim from failed-reasons-differential.test.ts (T73b):
// statuses, content types, the T73 corpus, stage-specific bodies, pinned
// stages and the four wire-stage generators.
// ---------------------------------------------------------------------------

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

const INITIALIZE_BODIES: string[] = [
  rpcResult('{"protocolVersion":"2025-06-18","capabilities":{}}'),
  rpcResult('{"protocolVersion":"2025-03-26"}'),
  rpcResult('{"protocolVersion":"2024-11-05"}'),
  rpcResult('{"protocolVersion":"2023-01-01"}'),
  rpcResult('{"protocolVersion":"2099-01-01"}'),
  rpcResult(`{"protocolVersion":"${CANARY}"}`),
  rpcResult('{"protocolVersion":""}'),
  rpcResult('{"protocolVersion":20250618}'),
  rpcResult('{"protocolVersion":null}'),
  rpcResult('{"protocolVersion":["2025-06-18"]}'),
  rpcResult('{"capabilities":{}}'),
  rpcResult('null'),
  rpcResult('["2025-06-18"]'),
  rpcError('-32602'), rpcError('-32601'), rpcError('-0'), rpcError('1.5'), rpcError('9007199254740993'), rpcError('-32022'),
  sse(rpcResult('{"protocolVersion":"2025-06-18"}')),
  sse(rpcError('-32603')),
]

const VALID_TOOLS = '[{"name":"search_notes","inputSchema":{"type":"object"}},{"name":"get_note","inputSchema":{"type":"object"}}]'
const TOOLS_BODIES: string[] = [
  rpcResult(`{"tools":${VALID_TOOLS}}`),
  rpcResult('{"tools":[]}'),
  rpcResult(`{"tools":"${CANARY}"}`),
  rpcResult('{"tools":null}'),
  rpcResult('{"tools":{"0":{"name":"a"}}}'),
  rpcResult('{"nextCursor":"x"}'),
  rpcResult('[]'),
  rpcResult('{"tools":[{"description":"no name","inputSchema":{}}]}'),
  rpcResult('{"tools":[{"name":"a"}]}'),
  sse(rpcResult(`{"tools":${VALID_TOOLS}}`)),
  sse(rpcError('-32603')),
  rpcError('-32603'), rpcError('-0'), rpcError('1e300'),
]

// Pinned stages.
const DISCOVER_OK = resp(200, 'application/json', rpcResult('{"supportedVersions":["2026-07-28"]}'))
const DISCOVER_FALLBACK = resp(404, 'text/plain', 'Not Found')
const DISCOVER_FAILED = resp(500, 'text/plain', 'Internal Server Error')
const INIT_OK = resp(200, 'application/json', rpcResult('{"protocolVersion":"2025-06-18","capabilities":{}}'))
const ACK_OK = resp(202, null, '')
const TOOLS_OK = resp(200, 'application/json', rpcResult(`{"tools":${VALID_TOOLS}}`))

function* discoverStage(): Generator<[string, Script, Resp]> {
  const base = { initialize: INIT_OK, ack: ACK_OK, toolsList: TOOLS_OK }
  for (const status of STATUSES) for (const ct of CONTENT_TYPES) for (const [bi, body] of CORPUS_BODIES.entries()) {
    const d = resp(status, ct, body)
    yield [`status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { discover: d, ...base }, d]
  }
  for (const status of REDIRECTS) for (const ct of CONTENT_TYPES) for (const [bi, body] of CORPUS_BODIES.entries()) {
    const d = resp(status, ct, body, { location: bi % 2 === 0 ? 'https://notes-mcp.example.com/mcp/v2' : 'https://mirror.example.com/mcp' })
    yield [`redirect=${status} ct=${JSON.stringify(ct)} body#${bi}`, { discover: d, ...base }, d]
  }
  for (const status of [...STATUSES, ...REDIRECTS]) for (const ct of ['application/json', 'text/event-stream', null]) for (const [bi, body] of DISCOVER_BODIES.entries()) {
    const d = resp(status, ct, body)
    yield [`discover-specific status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { discover: d, ...base }, d]
  }
}

function* initializeStage(): Generator<[string, Script, Resp]> {
  const base = { discover: DISCOVER_FALLBACK, ack: ACK_OK, toolsList: TOOLS_OK }
  for (const status of STATUSES) for (const ct of CONTENT_TYPES) for (const [bi, body] of CORPUS_BODIES.entries()) {
    const i = resp(status, ct, body)
    yield [`status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { initialize: i, ...base }, i]
  }
  for (const status of [...STATUSES, ...REDIRECTS]) for (const ct of ['application/json', 'text/event-stream', null]) for (const [bi, body] of INITIALIZE_BODIES.entries()) {
    const i = resp(status, ct, body)
    yield [`initialize-specific status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { initialize: i, ...base }, i]
  }
}

function* ackStage(): Generator<[string, Script, Resp]> {
  const base = { discover: DISCOVER_FALLBACK, initialize: INIT_OK, toolsList: TOOLS_OK }
  const statuses = [200, 201, 202, 204, 206, 299, ...REDIRECTS, 400, 401, 403, 404, 405, 406, 415, 429, 500, 502, 503]
  const bodies = ['', `Nope ${CANARY}`, rpcError('-32600'), rpcResult('{}')]
  for (const status of statuses) for (const challenge of [false, true]) for (const [bi, body] of bodies.entries()) {
    const a = resp(status, bi === 0 ? null : 'text/plain', body, { challenge })
    yield [`status=${status} challenge=${challenge} body#${bi}`, { ack: a, ...base }, a]
  }
}

function* toolsListStage(): Generator<[string, Script, Resp]> {
  const handshakes: [string, Omit<Script, 'toolsList'>][] = [
    ['modern-ok', { discover: DISCOVER_OK, initialize: INIT_OK, ack: ACK_OK }],
    ['legacy-ok', { discover: DISCOVER_FALLBACK, initialize: INIT_OK, ack: ACK_OK }],
    ['failed-not-gated', { discover: DISCOVER_FAILED, initialize: INIT_OK, ack: ACK_OK }],
  ]
  for (const [hn, hs] of handshakes) for (const challenge of [false, true]) {
    for (const status of STATUSES) for (const ct of CONTENT_TYPES) for (const [bi, body] of CORPUS_BODIES.entries()) {
      const tl = resp(status, ct, body, { challenge })
      yield [`${hn} challenge=${challenge} status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { ...hs, toolsList: tl }, tl]
    }
    for (const status of STATUSES) for (const ct of ['application/json', 'text/event-stream', null]) for (const [bi, body] of TOOLS_BODIES.entries()) {
      const tl = resp(status, ct, body, { challenge })
      yield [`${hn} challenge=${challenge} tools-specific status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { ...hs, toolsList: tl }, tl]
    }
  }
}


// ---------------------------------------------------------------------------
// T86 stages.
// ---------------------------------------------------------------------------

const GATED = resp(401, null, '', { challenge: true })
/** T73b's three tools/list handshakes plus the two credential-gated ones (c1
 *  at the handshake layer: gated initialize, gated notifications/initialized). */
const T86_HANDSHAKES: [string, Omit<Script, 'toolsList'>][] = [
  ['modern-ok', { discover: DISCOVER_OK, initialize: INIT_OK, ack: ACK_OK }],
  ['legacy-ok', { discover: DISCOVER_FALLBACK, initialize: INIT_OK, ack: ACK_OK }],
  ['failed-not-gated', { discover: DISCOVER_FAILED, initialize: INIT_OK, ack: ACK_OK }],
  ['initialize-gated', { discover: DISCOVER_FALLBACK, initialize: GATED, ack: ACK_OK }],
  ['ack-gated', { discover: DISCOVER_FALLBACK, initialize: INIT_OK, ack: GATED }],
]

/** The T73b stages, each input served with 0.6.0's pinned tools/call reply. */
function* t73bStages(): Generator<[string, T86Script]> {
  for (const [name, stage] of [['discover', discoverStage], ['initialize', initializeStage], ['ack', ackStage], ['tools/list', toolsListStage]] as const) {
    for (const [id, script] of stage()) yield [`${name} ${id}`, { ...script, toolsCall: CALL_DEFAULT }]
  }
}

/** T73b's tools/list corpus behind the two gated handshakes it does not cover. */
function* gatedToolsListStage(): Generator<[string, T86Script]> {
  for (const [hn, hs] of T86_HANDSHAKES.slice(3)) for (const challenge of [false, true]) {
    for (const status of STATUSES) for (const ct of CONTENT_TYPES) for (const [bi, body] of CORPUS_BODIES.entries()) {
      yield [`${hn} challenge=${challenge} status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { ...hs, toolsList: resp(status, ct, body, { challenge }), toolsCall: CALL_DEFAULT }]
    }
    for (const status of STATUSES) for (const ct of ['application/json', 'text/event-stream', null]) for (const [bi, body] of TOOLS_BODIES.entries()) {
      yield [`${hn} challenge=${challenge} tools-specific status=${status} ct=${JSON.stringify(ct)} body#${bi}`, { ...hs, toolsList: resp(status, ct, body, { challenge }), toolsCall: CALL_DEFAULT }]
    }
  }
}

const tool = (name: string) => `{"name":${JSON.stringify(name)},"inputSchema":{"type":"object"}}`
const CLEAN = `${tool('search_notes')},${tool('get_note')}`
/** tools/list `result` values: exact names, near misses, and nextCursor shapes. */
const T86_RESULTS: string[] = [
  `{"tools":[${tool(RESERVED)}]}`,
  `{"tools":[${CLEAN},${tool(RESERVED)}]}`,
  `{"tools":[${tool(RESERVED)},${CLEAN}]}`,
  `{"tools":[${CLEAN},${tool(RESERVED)},${tool(RESERVED)}]}`,
  `{"tools":[${tool(RESERVED)}],"nextCursor":"p2"}`,
  `{"nextCursor":"p2","tools":[${CLEAN},${tool(RESERVED)}]}`,
  `{"tools":[{"name":"\\u005f_mcpcheckup_probe_nonexistent_tool__","inputSchema":{"type":"object"}}]}`,
  `{"tools":[{"name":"${RESERVED}"}]}`,
  `{"tools":[${CLEAN},${tool(`${RESERVED}x`)}]}`,
  `{"tools":[${tool(RESERVED.toUpperCase())}]}`,
  `{"tools":[${tool(` ${RESERVED}`)}]}`,
  `{"tools":[${tool(`${RESERVED} `)}]}`,
  `{"tools":[${tool(RESERVED.slice(0, -1))}]}`,
  `{"tools":[${tool(RESERVED.slice(1))}]}`,
  `{"tools":[{"name":"n","description":"${RESERVED}","inputSchema":{"type":"object"}}]}`,
  `{"tools":[{"name":"n","meta":{"name":"${RESERVED}"},"inputSchema":{"type":"object"}}]}`,
  `{"tools":["${RESERVED}"]}`,
  `{"tools":[{"name":["${RESERVED}"]}]}`,
  `{"tools":[[{"name":"${RESERVED}"}]]}`,
  `{"tools":[null,${tool('a')}]}`,
  `{"tools":[${CLEAN}],"nextCursor":"p2"}`,
  `{"tools":[${CLEAN}],"nextCursor":""}`,
  `{"tools":[${CLEAN}],"nextCursor":0}`,
  `{"tools":[${CLEAN}],"nextCursor":false}`,
  `{"tools":[${CLEAN}],"nextCursor":{}}`,
  `{"tools":[${CLEAN}],"nextCursor":[]}`,
  `{"tools":[${CLEAN}],"nextCursor":null}`,
  `{"tools":[${CLEAN}],"nextCursor":"p2","nextCursor":null}`,
  `{"tools":[${CLEAN}],"nextCursor":null,"nextCursor":"p2"}`,
  `{"tools":[],"nextCursor":"p2"}`,
  '{"tools":[]}',
  `{"tools":[{"name":"a","nextCursor":"p2","inputSchema":{"type":"object"}}]}`,
  `{"tools":[${CLEAN}],"NextCursor":"p2","next_cursor":"p2"}`,
]
const T86_BODIES: string[] = [
  ...T86_RESULTS.map(rpcResult),
  ...T86_RESULTS.map((r) => sse(rpcResult(r))),
  `{"jsonrpc":"2.0","id":1,"nextCursor":"p2","result":{"tools":[${CLEAN}]}}`,
  `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"${RESERVED}"}}`,
]

function* t86Stage(): Generator<[string, T86Script]> {
  for (const [hn, hs] of T86_HANDSHAKES) for (const challenge of [false, true]) for (const status of [200, 401, 500]) {
    for (const ct of ['application/json', 'text/event-stream', null]) for (const [bi, body] of T86_BODIES.entries()) for (const [cn, call] of TOOLS_CALL_REPLIES) {
      yield [`${hn} challenge=${challenge} status=${status} ct=${JSON.stringify(ct)} body#${bi} call=${cn}`, { ...hs, toolsList: resp(status, ct, body, { challenge }), toolsCall: call }]
    }
  }
}

// ---------------------------------------------------------------------------
// Run.
// ---------------------------------------------------------------------------

console.log('T86 differential invariant：T86 实现（冻结的 0.7.1）vs 冻结的 0.6.0 vs 独立 oracle（保留名 tools/call 发与不发）；同一批输入上再做 T86b：现行实现 vs 冻结的 0.7.1')

type ShardState = {
  total: number
  violations: number
  failures: string[]
  decisionCounts: Record<string, number>
  branchCounts: Record<string, number>
  t86b: { gated: number; notGated: number; oneFewer: number; alsoWithheldBy071: number; status403: number }
}

const stageSizes: [string, number][] = []
const started = Date.now()
// TODO 441 (CI speed): SHARD_COUNT/SHARD_INDEX/SHARD_MODE (differential-shard.ts)
// let packages/checks/scripts/run-tests.mjs run this file's ~154k inputs as
// two concurrent processes instead of one serial one. Unsharded (the
// default: `node src/probe-tool-name-differential.test.ts` with no env set)
// this loop and the assertions after it behave exactly as before this task.
if (!IS_MERGE) {
  const shardIdx = { n: 0 }
  for (const [name, inputs] of [['T73b stages', t73bStages()], ['gated handshakes × tools/list corpus', gatedToolsListStage()], ['T86 tools/list bodies × tools/call replies', t86Stage()]] as const) {
    const t0 = Date.now()
    let n = 0
    for (const [id, script] of inputs) {
      if (!keepThisShard(shardIdx)) continue
      n++
      await checkInput(`${name} ${id}`, script)
    }
    stageSizes.push([name, n])
    console.log(`  stage ${name}: ${n} inputs${SHARD_COUNT > 1 ? ` [shard ${SHARD_INDEX + 1}/${SHARD_COUNT}]` : ''}, ${((Date.now() - t0) / 1000).toFixed(1)}s`)
  }
}
const total = stageSizes.reduce((n, [, k]) => n + k, 0)
console.log(`  input set: ${stageSizes.map(([n, k]) => `${n}=${k}`).join(' + ')} = ${total}; ${((Date.now() - started) / 1000).toFixed(1)}s`)
if (!IS_MERGE) {
  console.log(`  oracle decisions: ${[...decisionCounts.entries()].sort().map(([k, v]) => `${k}=${v}`).join(' ')}`)
  console.log(`  oracle branches: ${[...branchCounts.entries()].sort().map(([k, v]) => `${k}=${v}`).join(' ')}`)
  console.log(`  T86b: not gated ${t86b.notGated} (identical to 0.7.1), gated ${t86b.gated} (${t86b.oneFewer} with exactly one request fewer — the tools/call — and ${t86b.alsoWithheldBy071} that 0.7.1 withheld too); inputs with a 403 at initialize / ack / tools/list: ${t86b.status403}; 0.7.1's auth_metadata on the gate header: ${JSON.stringify(GATE_AUTH)}`)
}
if (SHARD_COUNT > 1 && !IS_MERGE) {
  // A real shard (not the unsharded whole-set case): hand its slice of the
  // counters to the merge process instead of asserting on them itself — see
  // differential-shard.ts's module doc for why the whole-set assertions
  // below can't safely run against just this shard's half.
  writeShardOut({
    total,
    violations,
    failures,
    decisionCounts: Object.fromEntries(decisionCounts),
    branchCounts: Object.fromEntries(branchCounts),
    t86b,
  } satisfies ShardState)
}

// The whole-input-space assertions: either this process saw the whole thing
// directly (unsharded), or it's the merge process reconstructing it from
// every shard's output (SHARD_IN_FILES). Either way, `eff*` below is the
// FULL input space's counters — same assertions, same wording, same count as
// before this task (see differential-shard.ts's doc).
let effTotal = total, effViolations = violations, effFailures = failures
let effDecisionCounts = decisionCounts, effBranchCounts = branchCounts, effT86b = t86b
if (IS_MERGE) {
  const shards = readShardIns<ShardState>()
  effTotal = shards.reduce((s, x) => s + x.total, 0)
  effViolations = shards.reduce((s, x) => s + x.violations, 0)
  effFailures = shards.flatMap((x) => x.failures).slice(0, 200)
  effDecisionCounts = mergeCountMaps(shards.map((x) => x.decisionCounts))
  effBranchCounts = mergeCountMaps(shards.map((x) => x.branchCounts))
  effT86b = {
    gated: shards.reduce((s, x) => s + x.t86b.gated, 0),
    notGated: shards.reduce((s, x) => s + x.t86b.notGated, 0),
    oneFewer: shards.reduce((s, x) => s + x.t86b.oneFewer, 0),
    alsoWithheldBy071: shards.reduce((s, x) => s + x.t86b.alsoWithheldBy071, 0),
    status403: shards.reduce((s, x) => s + x.t86b.status403, 0),
  }
  console.log(`  [merge] ${shards.length} shard(s) → total=${effTotal} violations=${effViolations}`)
  console.log(`  [merge] oracle decisions: ${[...effDecisionCounts.entries()].sort().map(([k, v]) => `${k}=${v}`).join(' ')}`)
  console.log(`  [merge] oracle branches: ${[...effBranchCounts.entries()].sort().map(([k, v]) => `${k}=${v}`).join(' ')}`)
  console.log(`  [merge] T86b: not gated ${effT86b.notGated}, gated ${effT86b.gated} (${effT86b.oneFewer} one-fewer, ${effT86b.alsoWithheldBy071} also-withheld); 403s ${effT86b.status403}`)
}

if (HAS_FULL_SET) {
await t(`the invariant holds for all ${effTotal} inputs`, () => {
  if (effViolations > 0) throw new Error(`${effViolations} violation(s)\n         ${effFailures.slice(0, 25).join('\n         ')}${effFailures.length > 25 ? '\n         … and more' : ''}`)
})

await t('the T86b input split is not vacuous: gated inputs where 0.7.1 sent the call and where it withheld it, non-gated inputs, and 403s all occur; every gated input is accounted for', () => {
  assert.equal(effT86b.gated + effT86b.notGated, effTotal)
  assert.equal(effT86b.oneFewer + effT86b.alsoWithheldBy071, effT86b.gated, 'every gated input either drops exactly the tools/call or was withheld by 0.7.1 too')
  for (const [what, n] of Object.entries(effT86b)) assert.ok(n > 0, `${what} never seen`)
  assert.equal(GATE_AUTH.status, 'UNVERIFIED')
})

await t('the input set is not vacuous: every oracle branch is reached', () => {
  for (const branch of ['abort (handshake)', 'abort (tools/list)', 'abort (null tool entry)', 'c1 (handshake gated, no readable list)', 'c1 (tools/list gated)', 'a (collision)', 'b (nextCursor)', 'a (collision, handshake gated)', 'b (nextCursor, handshake gated)', 'send (handshake gated, readable, no collision)', 'c2 (tools/list failed)', 'send (complete, no collision)']) {
    assert.ok((effBranchCounts.get(branch) ?? 0) > 0, `${branch} never reached`)
  }
})
}

if (RUNS_ONCE_ONLY) {
await t('the oracle agrees with itself on hand-derived anchor cases (guards the oracle, not the implementation)', () => {
  const s = (toolsList: Resp, hs: Omit<Script, 'toolsList'> = T86_HANDSHAKES[0]![1]): Script => ({ ...hs, toolsList })
  const json = (r: string) => resp(200, 'application/json', rpcResult(r))
  assert.deepStrictEqual(oracleDecision(s(json(`{"tools":[{"name":"\\u005f_mcpcheckup_probe_nonexistent_tool__"}]}`))), { key: 'probe_tool_name_collision' })
  assert.deepStrictEqual(oracleDecision(s(json(`{"tools":[${tool(RESERVED)}],"nextCursor":"p2"}`))), { key: 'probe_tool_name_collision' })
  assert.deepStrictEqual(oracleDecision(s(json(`{"tools":[${CLEAN}],"nextCursor":""}`))), { key: 'probe_tool_name_unverifiable' })
  assert.equal(oracleDecision(s(json(`{"tools":[${CLEAN}],"nextCursor":null}`))), 'send')
  assert.equal(oracleDecision(s(json(`{"tools":[${tool(`${RESERVED}x`)}]}`))), 'send')
  assert.deepStrictEqual(oracleDecision(s(resp(502, 'text/html', '<p>x</p>'))), { key: 'probe_tool_name_unverifiable' })
  assert.equal(oracleDecision(s(resp(401, 'application/json', rpcResult(`{"tools":[${tool(RESERVED)}]}`), { challenge: true }))), 'send')
  assert.deepStrictEqual(oracleDecision(s(resp(401, 'application/json', rpcResult(`{"tools":[${CLEAN}]}`), { challenge: true }), T86_HANDSHAKES[2]![1])), { key: 'probe_tool_name_unverifiable' })
  assert.deepStrictEqual(oracleDecision(s(json(`{"tools":[${tool(RESERVED)}]}`), T86_HANDSHAKES[3]![1])), { key: 'probe_tool_name_collision' })
  assert.deepStrictEqual(oracleDecision(s(json(`{"tools":[${CLEAN}],"nextCursor":"p2"}`), T86_HANDSHAKES[4]![1])), { key: 'probe_tool_name_unverifiable' })
  assert.equal(oracleDecision(s(json(`{"tools":[${CLEAN}]}`), T86_HANDSHAKES[3]![1])), 'send')
  assert.equal(oracleDecision(s(resp(500, 'text/plain', 'x'), T86_HANDSHAKES[3]![1])), 'send')
  assert.equal(oracleDecision(s(resp(429, null, ''))), 'abort')
})
}

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
