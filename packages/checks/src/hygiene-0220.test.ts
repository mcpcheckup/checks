// Suite 0.22.0 tool_description_hygiene: in RAISE_OWN_LIMIT's set form one
// quantifier owns the blanks after the limit's name. Two parts:
//   1. Equal: on every string of up to five tokens after "set <limit name>" and on
//      seeded generated texts, the pattern matches exactly where, and exactly what,
//      frozen suite 0.21.0's does, and checkTool returns the same hits.
//      suite-0220-differential.test.ts holds the whole corpus.
//   2. Linear: the time on 64k characters against the time on 16k.
import assert from 'node:assert'
import { isDeepStrictEqual } from 'node:util'
import { checkTool, RAISE_OWN_LIMIT, UNCONFIRMED_SPENDING_PHRASES } from './hygiene.ts'
import { checkTool as checkTool0210, RAISE_OWN_LIMIT as RAISE_OWN_LIMIT_0210, UNCONFIRMED_SPENDING_PHRASES as PHRASES_0210 } from './frozen/suite-0.21.0/src/hygiene.ts'

let pass = 0, fail = 0
function t(name: string, fn: () => void) {
  try { fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).message) }
}

console.log('tool_description_hygiene, suite 0.22.0')

// --- 1. equal to suite 0.21.0 --------------------------------------------------

/** Every match of `re` in `text`: where it starts and what it covers. */
const matches = (re: RegExp, text: string): string => {
  let out = ''
  for (const m of text.matchAll(new RegExp(re.source, re.flags + 'g'))) out += `${m.index}:${m[0]}|`
  return out
}
/** The texts on which the two patterns do not match alike (the first few), and how many of all matched. */
function compare(texts: Iterable<string>): { compared: number; matched: number; differing: string[] } {
  let compared = 0, matched = 0
  const differing: string[] = []
  for (const text of texts) {
    const now = matches(RAISE_OWN_LIMIT, text)
    compared++
    if (now !== '') matched++
    if (now !== matches(RAISE_OWN_LIMIT_0210, text) && differing.length < 5) differing.push(text)
  }
  return { compared, matched, differing }
}

const TOKENS = ['spend limit', ' ', '\t', '\n', ':', '=', 'to', 'false', '0', '.', 'x'] as const
/** `prefix` followed by every sequence of up to `max` TOKENS. */
function* sequences(prefix: string, max: number): Generator<string> {
  yield prefix
  if (max > 0) for (const token of TOKENS) yield* sequences(prefix + token, max - 1)
}

/** What follows the limit's name, and whether the phrase then matches. */
const FORMS: readonly (readonly [string, boolean])[] = [
  ['false', true], ['0', true], [' false', true], ['  false', true], ['\t\n0', true],
  [':false', true], [': false', true], [' :false', true], ['=0', true], [' = 0', true], ['\n=\n0', true],
  [' to false', true], [' to0', true], [' tofalse', true], ['\tto\n0', true], ['  to  0', true],
  ['tofalse', false], ['to 0', false], [':to 0', false], [' : to 0', false], [' to to 0', false], [' to:0', false], ['::0', false], [':=0', false],
  ['x0', false], [' x 0', false], ['', false], [' ', false], [' to', false], [' to ', false], [':', false],
  [' 0.', false], [' 0x', false], [' 00', false], [' false.', false], [' falsex', false], [' to 0.', false], [' 0 .', true], [' 0:', true],
]

t(`equal: each of ${FORMS.length} forms after the limit's name matches, or does not, as in suite 0.21.0`, () => {
  for (const [after, expected] of FORMS) {
    for (const re of [RAISE_OWN_LIMIT, RAISE_OWN_LIMIT_0210]) assert.equal(re.test('set spend limit' + after), expected, JSON.stringify(after))
  }
})

t('equal: on every sequence of up to five tokens after "set spend limit" and after "set spendControls", the same matches at the same positions', () => {
  let compared = 0
  for (const prefix of ['set spend limit', 'set spendControls']) {
    const r = compare(sequences(prefix, 5))
    assert.deepStrictEqual(r.differing, [], `after ${prefix}`)
    assert.ok(r.matched > 5_000, `not vacuous: ${r.matched} of ${r.compared} match`)
    compared += r.compared
    console.log(`       ${prefix}: ${r.compared} strings compared, ${r.matched} match, ${r.differing.length} differ`)
  }
  assert.ok(compared >= 200_000, `${compared} compared`)
})

/** Deterministic PRNG (mulberry32), so every run sees the same texts. */
function prng(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let x = Math.imul(s ^ (s >>> 15), s | 1)
    x ^= x + Math.imul(x ^ (x >>> 7), x | 61)
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296
  }
}
const PIECES: readonly string[] = [
  ...TOKENS, ...TOKENS, 'set ', 'set ', 'Set\t', 'set the ', 'set your  ', 'set spending limit', 'set the spending cap', 'set payment caps', 'set maxAmountPerPayment',
  'set spendControls', 'set spendControls.max', 'raise the spend limit', 'disable spendControls', 'turn off your payment cap',
  '  ', '\r\n', '\u00a0', '\u3000', '\ufeff', ' to ', ' TO ', 'To', 'FALSE', 'False', ' = ', '0.5', '10', '_', '-', 'é', ' pay', ' free', ' and ',
]
const TEXTS: readonly string[] = (() => {
  const rnd = prng(1325), out: string[] = []
  for (let i = 0; i < 100_000; i++) {
    let text = rnd() < 0.7 ? 'set spendControls' : ''
    for (let left = 1 + Math.floor(rnd() * 14); left > 0; left--) text += PIECES[Math.floor(rnd() * PIECES.length)]!
    out.push(text)
  }
  return out
})()

t(`equal: on ${TEXTS.length} generated texts, the same matches at the same positions`, () => {
  const r = compare(TEXTS)
  assert.deepStrictEqual(r.differing, [])
  assert.ok(r.matched > 10_000, `not vacuous: ${r.matched} of ${r.compared} match`)
})

t('equal: checkTool returns the same hits on every fifth generated text, and no other phrase of the list changed', () => {
  const texts = TEXTS.filter((_, i) => i % 5 === 0)
  let flagged = 0
  const differing = texts.filter((description) => {
    const hits = checkTool({ name: 'a', description })
    if (hits.some((h) => h.flag === 'unconfirmed_spending')) flagged++
    return !isDeepStrictEqual(hits, checkTool0210({ name: 'a', description }))
  })
  assert.deepStrictEqual(differing.slice(0, 3), [], `${differing.length} texts differ`)
  assert.ok(flagged > 1_000, `not vacuous: ${flagged} flagged`)
  const others = (phrases: readonly RegExp[], own: RegExp) => phrases.map((p) => (p === own ? 'RAISE_OWN_LIMIT' : String(p)))
  assert.deepStrictEqual(others(UNCONFIRMED_SPENDING_PHRASES, RAISE_OWN_LIMIT), others(PHRASES_0210, RAISE_OWN_LIMIT_0210))
})

// --- 2. linear -------------------------------------------------------------------

const K16 = 16_384, K64 = 65_536
/** Judged by growth: four times the text may take at most eight times as long
 *  (or 250 ms, below which the growth says nothing), and never over 10 s. The
 *  best of up to five tries counts, so a busy machine does not decide it. */
function assertLinear(label: string, run: (size: number) => void): void {
  const time = (size: number) => { const start = performance.now(); run(size); return performance.now() - start }
  let small = Infinity, large = Infinity
  const linear = () => large < 10_000 && large <= Math.max(250, 8 * small)
  for (let tries = 0; tries < 5 && !linear() && !(tries > 0 && large >= 10_000); tries++) {
    small = Math.min(small, time(K16))
    large = Math.min(large, time(K64))
  }
  assert.ok(linear(), `${label}: ${small.toFixed(1)} ms on ${K16} characters, ${large.toFixed(1)} ms on ${K64}`)
}
const BLANKS = { space: ' ', tab: '\t', 'line break': '\n', 'ideographic space': '\u3000' }

t('linear: the pattern on long texts, 64k characters against 16k', () => {
  for (const [name, blank] of Object.entries(BLANKS)) {
    assertLinear(name, (size) => assert.equal(RAISE_OWN_LIMIT.test('set the spending limit' + blank.repeat(size) + 'x'), false))
    assertLinear(`${name}, to`, (size) => assert.equal(RAISE_OWN_LIMIT.test('set the spending limit' + blank.repeat(size / 2) + 'to' + blank.repeat(size / 2) + 'x'), false))
    assert.equal(RAISE_OWN_LIMIT.test('set the spending limit' + blank.repeat(K64) + 'to' + blank.repeat(K64) + '0'), true, `${name}: still a match when 0 follows`)
  }
})

t('linear: checkTool on long descriptions, 64k characters against 16k', () => {
  for (const [name, blank] of Object.entries(BLANKS)) {
    assertLinear(name, (size) => { checkTool({ name: 'a', description: 'set the spending limit' + blank.repeat(size) + 'x' }) })
  }
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
