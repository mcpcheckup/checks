export { runHygieneCheck, checkTool } from './hygiene.ts'
export type { HygieneHit, HygieneFlag, HygieneResult } from './hygiene.ts'

export { CHECKS_REGISTRY, getCheckIds, isKnownCheckId, getCheckDefinition } from './registry.ts'
export type { ChecksRegistry, CheckDefinition } from './registry.ts'

export { runProbe } from './probe.ts'
export { MAX_TOOLS_LISTED } from './protocol.ts'
export { isCalendarDate } from './calendar-date.ts'
export { OtherHostDeclined } from './other-host-declined.ts'
export type {
  ProbeInput,
  ProbeResult,
  ProbeTarget,
  RemoteProbeTarget,
  StdioProbeTarget,
  ApprovedBaseline,
  ToolSnapshot,
  ToolSnapshotEntry,
  DriftEvent,
  EvidenceProvenance,
  FetchLike,
  FetchCallOptions,
  ProbeBudget,
  TlsObserveLike,
} from './types.ts'
