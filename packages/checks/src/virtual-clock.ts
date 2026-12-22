/**
 * A virtual clock for tests (TODO 2830): replaces globalThis.Date.now,
 * setTimeout and clearTimeout so that "how long did this take" and "which timer
 * fired first" depend on the code under test only, never on how loaded the
 * machine is. Used by the wall-clock-sensitive cases of wire.test.ts,
 * wire-budget-differential.test.ts and suite-0193-differential.test.ts; used
 * by no production code.
 *
 * Time moves only when the event loop is otherwise idle: a timer registered
 * through the fake setTimeout schedules one real setImmediate; when that runs
 * (after every pending microtask), the earliest timer fires and the virtual
 * clock jumps to its due time. Timers fire in (due time, registration order).
 * A call chain that only awaits fake timers and promises therefore replays
 * the same timeline on every run, however long the real machine stalls. Code
 * that waits on real I/O or on a native timer (AbortSignal.timeout, a socket)
 * is NOT covered: do not run it under this clock.
 */

export interface VirtualClock {
  /** The virtual Date.now(). */
  now(): number
  /** Jumps the clock forward without firing anything (as a synchronous spin would; due timers fire at the next idle turn). */
  advanceTo(atMs: number): void
  /** Timers registered and not yet fired or cleared. */
  pending(): number
  /** Restores the real Date.now / setTimeout / clearTimeout. Timers still pending are dropped. */
  uninstall(): void
}

interface FakeTimer { seq: number; at: number; fn: (...args: unknown[]) => void; args: unknown[] }

const realSetImmediate = globalThis.setImmediate
let installed = false

export function installVirtualClock(startMs = 1_800_000_000_000): VirtualClock {
  if (installed) throw new Error('virtual clock already installed')
  installed = true
  const real = { now: Date.now, setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout }
  let nowMs = startMs
  let seq = 0
  let live = true
  let pumpScheduled = false
  const timers = new Map<object, FakeTimer>()

  const pump = () => {
    pumpScheduled = false
    if (!live) return
    let next: [object, FakeTimer] | undefined
    for (const entry of timers) {
      if (next === undefined || entry[1].at < next[1].at || (entry[1].at === next[1].at && entry[1].seq < next[1].seq)) next = entry
    }
    if (next === undefined) return
    timers.delete(next[0])
    if (next[1].at > nowMs) nowMs = next[1].at
    next[1].fn(...next[1].args)
    if (timers.size > 0) schedulePump()
  }
  const schedulePump = () => {
    if (pumpScheduled) return
    pumpScheduled = true
    realSetImmediate(pump)
  }

  Date.now = () => nowMs
  globalThis.setTimeout = ((fn: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) => {
    const handle = { unref() { return handle }, ref() { return handle }, hasRef() { return true } }
    timers.set(handle, { seq: seq++, at: nowMs + Math.max(0, Number(ms) || 0), fn, args })
    schedulePump()
    return handle
  }) as unknown as typeof setTimeout
  globalThis.clearTimeout = ((handle?: object) => { if (handle !== undefined) timers.delete(handle) }) as typeof clearTimeout

  return {
    now: () => nowMs,
    advanceTo(atMs) { if (atMs > nowMs) nowMs = atMs },
    pending: () => timers.size,
    uninstall() {
      live = false
      timers.clear()
      Date.now = real.now
      globalThis.setTimeout = real.setTimeout
      globalThis.clearTimeout = real.clearTimeout
      installed = false
    },
  }
}

/** Runs `body` under a fresh virtual clock and always restores the real one. */
export async function withVirtualClock<T>(body: (clock: VirtualClock) => Promise<T>): Promise<T> {
  const clock = installVirtualClock()
  try { return await body(clock) } finally { clock.uninstall() }
}
