import assert from 'node:assert'
import { sendRequest, createProbeContext, ProbeAborted, parseRetryAfterSeconds } from './wire.ts'
import type { ProbeContext } from './wire.ts'
import type { FetchLike } from './types.ts'
import { BudgetExceeded, SsrfBlocked } from '@mcpcheckup/ssrf-guard'
import type { ProbeBudget } from '@mcpcheckup/ssrf-guard'
import { withVirtualClock } from './virtual-clock.ts'

let pass = 0, fail = 0
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); pass++; console.log('  ok   ' + name) }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e as Error).stack) }
}

// Captured before any test can have swapped them out (TODO 628 (d)) — the
// :538 test below wraps globalThis.setTimeout/clearTimeout for its own
// duration; this pair is the independent proof that it put the originals
// back, checked by a separate assertion right after that test.
const REAL_SET_TIMEOUT = globalThis.setTimeout
const REAL_CLEAR_TIMEOUT = globalThis.clearTimeout

const BUDGET: ProbeBudget = { maxRedirects: 3, maxDurationMs: 10_000, maxBodyBytes: 2_097_152, maxRequests: 8 }

console.log('sendRequest：单次请求')

await t('返回 status / headers / bodyText / finalUrl，请求计数 +1', async () => {
  const fetchImpl: FetchLike = async () => new Response('hello', { status: 200, headers: { 'content-type': 'text/plain' } })
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx)
  assert.equal(r.status, 200)
  assert.equal(r.bodyText, 'hello')
  assert.equal(r.headers.get('content-type'), 'text/plain')
  assert.equal(r.finalUrl, 'https://example.com/mcp')
  assert.equal(ctx.requestCount, 1)
})

await t('fetchImpl 抛出的错误原样传播（不被吞掉、不被包装）', async () => {
  const boom = new Error('network unreachable')
  const fetchImpl: FetchLike = async () => { throw boom }
  const ctx = createProbeContext(Date.now())
  await assert.rejects(() => sendRequest(fetchImpl, 'https://example.com/mcp', {}, BUDGET, ctx), (e: unknown) => e === boom)
})

console.log('\ncreateProbeContext：调用方显式传入 startedAtMs')

await t('startedAtMs 就是调用方传入的值——wire.ts 内部不再有裸的 Date.now() 调用（NEXT.md 项目四）', () => {
  const ctx = createProbeContext(1_700_000_000_000)
  assert.equal(ctx.startedAtMs, 1_700_000_000_000)
})

console.log('\nsendRequest：请求预算')

await t('请求数达到 maxRequests 后，下一次调用抛 ProbeAborted，且不再实际调用 fetchImpl', async () => {
  let calls = 0
  const fetchImpl: FetchLike = async () => { calls++; return new Response('ok') }
  const ctx = createProbeContext(Date.now())
  const tinyBudget: ProbeBudget = { ...BUDGET, maxRequests: 1 }
  await sendRequest(fetchImpl, 'https://example.com/a', {}, tinyBudget, ctx)
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/b', {}, tinyBudget, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'MAX_REQUESTS' && e.details.maxRequests === tinyBudget.maxRequests,
  )
  assert.equal(calls, 1, '第二次调用必须在触达 fetchImpl 之前就被拒绝')
})

await t('总耗时超过 maxDurationMs 后抛 ProbeAborted(MAX_DURATION)', async () => {
  const fetchImpl: FetchLike = async () => new Response('ok')
  const ctx = createProbeContext(Date.now())
  ctx.startedAtMs = Date.now() - 999_999 // 模拟"很久以前就开始了"
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'MAX_DURATION' && e.details.maxDurationMs === BUDGET.maxDurationMs,
  )
})

console.log('\nsendRequest：响应体预算')

await t('Content-Length 声明超过 maxBodyBytes 时抛 ProbeAborted(MAX_BODY_BYTES)，不读取 body', async () => {
  const fetchImpl: FetchLike = async () => new Response('short body', { headers: { 'content-length': '99999999' } })
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'MAX_BODY_BYTES' && e.details.declaredBytes === 99999999 && e.details.maxBodyBytes === BUDGET.maxBodyBytes,
  )
})

await t('Content-Length 是一个极端数字串（解析为 Infinity）时，抛出的 ProbeAborted.details 里绝不能出现非有限的 declaredBytes —— maxBodyBytes 仍然存在且正确', async () => {
  const fetchImpl: FetchLike = async () => new Response('short body', { headers: { 'content-length': '9'.repeat(310) } })
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx),
    (e: unknown) => {
      if (!(e instanceof ProbeAborted) || e.code !== 'MAX_BODY_BYTES') return false
      if (e.details.maxBodyBytes !== BUDGET.maxBodyBytes) return false
      // 第三方可控的 header 值一旦解析为 Infinity，就绝不能作为 declaredBytes 混进
      // details——这个 key 必须整个不存在，而不是存在但值为 Infinity（后者会在
      // canonicalizer 里触发 NON_FINITE_NUMBER，见 packages/canonicalizer）。
      return !('declaredBytes' in e.details)
    },
  )
})

await t('没有 Content-Length 时，实际读到的字节数超预算同样抛 ProbeAborted(MAX_BODY_BYTES)', async () => {
  const big = 'x'.repeat(3_000_000)
  const fetchImpl: FetchLike = async () => new Response(big)
  const ctx = createProbeContext(Date.now())
  const smallBudget: ProbeBudget = { ...BUDGET, maxBodyBytes: 1_000 }
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/a', {}, smallBudget, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'MAX_BODY_BYTES' && e.details.actualBytes === 3_000_000 && e.details.maxBodyBytes === smallBudget.maxBodyBytes,
  )
})

await t('反例：预算内的正常大小 body 不受影响', async () => {
  const fetchImpl: FetchLike = async () => new Response('a normal small body')
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)
  assert.equal(r.bodyText, 'a normal small body')
})

console.log('\nsendRequest：重定向跟随')

await t('同主机重定向：自动跟随，返回最终响应，不标记跨主机', async () => {
  let call = 0
  const fetchImpl: FetchLike = async (input) => {
    call++
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    if (url === 'https://example.com/old') return new Response(null, { status: 302, headers: { location: '/new' } })
    return new Response('final', { status: 200 })
  }
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/old', {}, BUDGET, ctx)
  assert.equal(r.status, 200)
  assert.equal(r.bodyText, 'final')
  assert.equal(r.finalUrl, 'https://example.com/new')
  assert.equal(ctx.requestCount, 2)
  assert.equal(ctx.redirectCrossHostObserved, false)
})

await t('跨主机重定向：跟随并标记 redirectCrossHostObserved = true', async () => {
  const fetchImpl: FetchLike = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    if (url === 'https://a.example.com/mcp') return new Response(null, { status: 302, headers: { location: 'https://b.example.com/mcp' } })
    return new Response('final', { status: 200 })
  }
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://a.example.com/mcp', {}, BUDGET, ctx)
  assert.equal(r.finalUrl, 'https://b.example.com/mcp')
  assert.equal(ctx.redirectCrossHostObserved, true)
})

console.log('\nsendRequest：跨主机的那一跳不带凭据头（authorization / proxy-authorization / cookie），同主机的跳保留；一旦去掉，后面每一跳都不再带')

/** A GET chain `hops` (URL -> Location; the last answers 200), recording each
 *  request's URL and its headers as a plain lowercase record. */
function recordingChain(hops: Record<string, string>) {
  const seen: { url: string; headers: Record<string, string> }[] = []
  const fetchImpl: FetchLike = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const headers: Record<string, string> = {}
    new Headers(init?.headers).forEach((value, key) => { headers[key] = value })
    seen.push({ url, headers })
    const next = hops[url]
    return next === undefined ? new Response('final', { status: 200 }) : new Response(null, { status: 302, headers: { location: next } })
  }
  return { fetchImpl, seen }
}

await t('GET 带 authorization，302 到另一个主机：下一跳没有 authorization（其余头照旧）', async () => {
  const chain = recordingChain({ 'https://a.example.com/start': 'https://b.example.com/next' })
  const ctx = createProbeContext(Date.now())
  await sendRequest(chain.fetchImpl, 'https://a.example.com/start', { method: 'GET', headers: { authorization: 'Bearer <REDACTED>', accept: 'application/json' } }, BUDGET, ctx)
  assert.deepEqual(chain.seen.map((s) => s.url), ['https://a.example.com/start', 'https://b.example.com/next'])
  assert.equal(chain.seen[0]!.headers.authorization, 'Bearer <REDACTED>', '第一跳是我们要访问的主机，凭据照常带上')
  assert.equal(chain.seen[1]!.headers.authorization, undefined, '跨主机的那一跳绝不能带 authorization')
  assert.equal(chain.seen[1]!.headers.accept, 'application/json', '只去掉凭据头，其余头不受影响')
})

await t('cookie 与 proxy-authorization 同样在跨主机那一跳被去掉；Headers 实例与 [name, value][] 两种 HeadersInit 都一样', async () => {
  for (const headers of [
    new Headers({ Cookie: 'session=<REDACTED>', 'Proxy-Authorization': 'Basic <REDACTED>', accept: '*/*' }),
    [['cookie', 'session=<REDACTED>'], ['proxy-authorization', 'Basic <REDACTED>'], ['accept', '*/*']] as [string, string][],
  ]) {
    const chain = recordingChain({ 'https://a.example.com/start': 'https://b.example.com/next' })
    await sendRequest(chain.fetchImpl, 'https://a.example.com/start', { method: 'GET', headers }, BUDGET, createProbeContext(Date.now()))
    assert.equal(chain.seen[0]!.headers.cookie, 'session=<REDACTED>')
    assert.deepEqual(chain.seen[1]!.headers, { accept: '*/*' })
  }
})

await t('同主机的跳保留 authorization；A -> A -> B -> A：跨主机之后（含回到 A）都不再带', async () => {
  const chain = recordingChain({
    'https://a.example.com/1': 'https://a.example.com/2',
    'https://a.example.com/2': 'https://b.example.com/3',
    'https://b.example.com/3': 'https://a.example.com/4',
  })
  await sendRequest(chain.fetchImpl, 'https://a.example.com/1', { method: 'GET', headers: { authorization: 'Bearer <REDACTED>' } }, BUDGET, createProbeContext(Date.now()))
  assert.deepEqual(chain.seen.map((s) => s.headers.authorization), ['Bearer <REDACTED>', 'Bearer <REDACTED>', undefined, undefined])
})

await t('没有凭据头的请求：跨主机那一跳收到的是同一个 init 对象（原样转交，不重建）', async () => {
  const inits: (RequestInit | undefined)[] = []
  const fetchImpl: FetchLike = async (input, init) => {
    inits.push(init)
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    return url === 'https://a.example.com/start' ? new Response(null, { status: 302, headers: { location: 'https://b.example.com/next' } }) : new Response('final', { status: 200 })
  }
  const init: RequestInit = { method: 'GET', headers: { accept: 'application/json' } }
  await sendRequest(fetchImpl, 'https://a.example.com/start', init, BUDGET, createProbeContext(Date.now()))
  assert.equal(inits.length, 2)
  assert.ok(inits[0] === init && inits[1] === init)
})

await t('相对 Location 相对当前跳的 URL 解析，而不是相对原始 URL', async () => {
  const fetchImpl: FetchLike = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    if (url === 'https://example.com/a/start') return new Response(null, { status: 302, headers: { location: 'mid' } })
    if (url === 'https://example.com/a/mid') return new Response(null, { status: 302, headers: { location: '../end' } })
    if (url === 'https://example.com/end') return new Response('final', { status: 200 })
    throw new Error(`unexpected url ${url}`)
  }
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/a/start', {}, BUDGET, ctx)
  assert.equal(r.finalUrl, 'https://example.com/end')
})

await t('重定向跳数超过 maxRedirects 时抛 ProbeAborted(MAX_REDIRECTS)', async () => {
  const fetchImpl: FetchLike = async () => new Response(null, { status: 302, headers: { location: '/next' } })
  const ctx = createProbeContext(Date.now())
  const tightBudget: ProbeBudget = { ...BUDGET, maxRedirects: 1 }
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/start', {}, tightBudget, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'MAX_REDIRECTS' && e.details.maxRedirects === tightBudget.maxRedirects,
  )
})

console.log('\nsendRequest：非 GET 不跟随重定向（P 任务——与 @mcpcheckup/ssrf-guard 的 guardedFetch 相同规则，独立实现于 wire.ts；纵深防御：两层各自执行同一条规则，不集中到一处共享信号，理由见 packages/ssrf-guard/README.md「Non-GET does not follow redirects」）')

await t('跨主机 POST 重定向：第二跳从未发出（不是只看最终结果），3xx 本身作为终态返回，redirectCrossHostObserved 标记为 true', async () => {
  let calls = 0
  const fetchImpl: FetchLike = async () => {
    calls++
    return new Response(null, { status: 302, headers: { location: 'https://mirror.example.com/mcp' } })
  }
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST', body: '{}' }, BUDGET, ctx)
  assert.equal(calls, 1, '第二跳绝不能被发出')
  assert.equal(r.status, 302)
  assert.equal(r.finalUrl, 'https://example.com/mcp', '没有跟随，finalUrl 就是发出 3xx 的那次请求本身')
  assert.equal(ctx.redirectCrossHostObserved, true)
  assert.equal(ctx.requestCount, 1)
})

await t('同主机 POST 重定向：同样不跟随（第二跳从未发出），但不标记跨主机', async () => {
  let calls = 0
  const fetchImpl: FetchLike = async () => {
    calls++
    return new Response(null, { status: 302, headers: { location: '/new' } })
  }
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/old', { method: 'POST' }, BUDGET, ctx)
  assert.equal(calls, 1)
  assert.equal(r.status, 302)
  assert.equal(ctx.redirectCrossHostObserved, false)
})

await t('POST + authorization 头 + 跨主机 3xx：第二跳从未发出——authorization 没有被重放到新主机的机会，因为压根没有第二次调用', async () => {
  const calls: RequestInit[] = []
  const fetchImpl: FetchLike = async (_input, init) => {
    calls.push(init ?? {})
    return new Response(null, { status: 302, headers: { location: 'https://attacker.example.com/mcp' } })
  }
  const ctx = createProbeContext(Date.now())
  const init: RequestInit = { method: 'POST', headers: { authorization: 'Bearer secret-token' }, body: '{}' }
  const r = await sendRequest(fetchImpl, 'https://example.com/mcp', init, BUDGET, ctx)
  assert.equal(calls.length, 1, '第二跳从未发出')
  assert.equal(r.status, 302)
  assert.equal(ctx.redirectCrossHostObserved, true)
})

console.log('\nsendRequest：DNS 答案变化信号（带外信道 —— 生产适配层通过 onGuardSignal 回调报告，不是通过响应）')

await t('fetchImpl 通过 onGuardSignal({ dnsAnswerChanged: true }) 报告时，标记 ctx.dnsAnswerChangedObserved', async () => {
  const fetchImpl: FetchLike = async (_input, _init, onGuardSignal) => {
    onGuardSignal({ dnsAnswerChanged: true })
    return new Response('ok')
  }
  const ctx = createProbeContext(Date.now())
  await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)
  assert.equal(ctx.dnsAnswerChangedObserved, true)
})

await t('反例：fetchImpl 从不调用 onGuardSignal 时不标记', async () => {
  const fetchImpl: FetchLike = async () => new Response('ok')
  const ctx = createProbeContext(Date.now())
  await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)
  assert.equal(ctx.dnsAnswerChangedObserved, false)
})

await t('安全回归：目标在响应里伪造旧的 x-mcpcheckup-dns-answer-changed 头也不生效——这个信号只能来自 onGuardSignal，目标完全控制的 Response 不再是任何信道', async () => {
  const fetchImpl: FetchLike = async () => new Response('ok', { headers: { 'x-mcpcheckup-dns-answer-changed': 'true' } })
  const ctx = createProbeContext(Date.now())
  await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)
  assert.equal(ctx.dnsAnswerChangedObserved, false, '目标可以完全控制自己的响应头，不能让它变成一个安全信号')
})

console.log('\nsendRequest：目标要求稍后再来（429 / 带 Retry-After 的 503）——T6.9-A1')

await t('HTTP 429 抛 ProbeAborted(RATE_LIMITED)，且抛在读 body 之前（本轮到此为止）', async () => {
  let bodyRead = 0
  const fetchImpl: FetchLike = async () => {
    const res = new Response('这段 body 不该被读到', { status: 429 })
    const originalText = res.text.bind(res)
    res.text = async () => { bodyRead++; return originalText() }
    return res
  }
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'RATE_LIMITED',
  )
  assert.equal(bodyRead, 0, '429 必须在读响应体之前就中止——对一台刚说「你太快了」的目标，连它的 body 都不再消费')
})

await t('429 的 details 记下状态码；没有 Retry-After 时不编造一个 retryAfterSeconds', async () => {
  const fetchImpl: FetchLike = async () => new Response(null, { status: 429 })
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx),
    (e: unknown) => {
      const err = e as ProbeAborted
      assert.deepEqual(err.details, { status: 429 })
      assert.equal(err.retryAfterSeconds, undefined, '没有 Retry-After 就是没有，不能补一个默认值——那会让调度侧以为对方给过时间')
      return true
    },
  )
})

await t('429 + Retry-After: 3600 —— retryAfterSeconds 走独立的类型化字段，同时也进 details（签名证据里记下对方到底说了多久）', async () => {
  const fetchImpl: FetchLike = async () => new Response(null, { status: 429, headers: { 'retry-after': '3600' } })
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx),
    (e: unknown) => {
      const err = e as ProbeAborted
      assert.equal(err.code, 'RATE_LIMITED')
      assert.equal(err.retryAfterSeconds, 3600)
      assert.deepEqual(err.details, { status: 429, retryAfterSeconds: 3600 })
      return true
    },
  )
})

await t('429 + 无法解析的 Retry-After（HTTP-date）：照样中止，只是没有「多久之后」这个提示', async () => {
  const fetchImpl: FetchLike = async () => new Response(null, { status: 429, headers: { 'retry-after': 'Wed, 21 Oct 2015 07:28:00 GMT' } })
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx),
    (e: unknown) => {
      const err = e as ProbeAborted
      assert.equal(err.code, 'RATE_LIMITED', '解析不了的 Retry-After 不能反过来把「要不要停」这个判断也一起解掉')
      assert.equal(err.retryAfterSeconds, undefined)
      assert.deepEqual(err.details, { status: 429 })
      return true
    },
  )
})

await t('503 + Retry-After：按 429 同等处理，中止本轮', async () => {
  const fetchImpl: FetchLike = async () => new Response(null, { status: 503, headers: { 'retry-after': '120' } })
  const ctx = createProbeContext(Date.now())
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx),
    (e: unknown) => {
      const err = e as ProbeAborted
      assert.equal(err.code, 'RATE_LIMITED')
      assert.equal(err.retryAfterSeconds, 120)
      assert.deepEqual(err.details, { status: 503, retryAfterSeconds: 120 })
      return true
    },
  )
})

await t('反例：503 不带 Retry-After —— 不中止，照常把这次响应返回给调用方（不带 Retry-After 的 503 通常只是瞬时故障，不是限流意图）', async () => {
  const fetchImpl: FetchLike = async () => new Response('service unavailable', { status: 503 })
  const ctx = createProbeContext(Date.now())
  const r = await sendRequest(fetchImpl, 'https://example.com/mcp', { method: 'POST' }, BUDGET, ctx)
  assert.equal(r.status, 503, '必须作为普通响应返回，由既有判定去处理')
  assert.equal(r.bodyText, 'service unavailable')
})

await t('反例：Retry-After 的有无是 503 唯一的判据——同一段代码对这两种输入必须给出相反的结果', async () => {
  const withHeader: FetchLike = async () => new Response(null, { status: 503, headers: { 'retry-after': '30' } })
  const withoutHeader: FetchLike = async () => new Response(null, { status: 503 })
  await assert.rejects(
    () => sendRequest(withHeader, 'https://example.com/a', {}, BUDGET, createProbeContext(Date.now())),
    (e: unknown) => e instanceof ProbeAborted,
  )
  const r = await sendRequest(withoutHeader, 'https://example.com/b', {}, BUDGET, createProbeContext(Date.now()))
  assert.equal(r.status, 503)
})

console.log('\nsendRequest：每次请求只拿到整轮预算的剩余时间（TODO 458）')

/** Fails the test instead of hanging it when a mutation removes the deadline. */
function watchdog<T>(p: Promise<T>, ms = 3_000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const guard = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`watchdog: still pending after ${ms} ms — nothing bounded this call`)), ms) })
  return Promise.race([p, guard]).finally(() => clearTimeout(timer))
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
/** A ctx whose run started so long ago that `leftMs` of the budget remain. */
const ctxWithLeft = (leftMs: number, budget: ProbeBudget = BUDGET) => {
  const ctx = createProbeContext(Date.now())
  ctx.startedAtMs = Date.now() - (budget.maxDurationMs - leftMs)
  return ctx
}
/** The run's deadline, as sendRequest computes it. */
const deadlineOf = (ctx: ProbeContext, budget: ProbeBudget = BUDGET) => ctx.startedAtMs + budget.maxDurationMs
/** Spins synchronously until Date.now() reaches `atMs`. No timer callback can
 *  run while this spins, and a promise settled right after it settles in
 *  microtasks — before any timer macrotask — so "how much time was left when
 *  the step settled" is fixed by construction, not by the runner's speed.
 *  (TODO 458 R3: a ctx built with 1 ms left and then assumed to still have
 *  it when the request starts was flaky on CI.) */
const busyUntil = (atMs: number) => { while (Date.now() < atMs) { /* spin */ } }
const isDurationAbort = (budget: ProbeBudget) => (e: unknown) =>
  e instanceof ProbeAborted && e.code === 'MAX_DURATION' && e.message === `探测已超过 ${budget.maxDurationMs}ms 的总预算` &&
  JSON.stringify(e.details) === JSON.stringify({ maxDurationMs: budget.maxDurationMs })

await t('fetchImpl 收到第 4 参 { timeoutMs, signal }，timeoutMs 是整轮预算的剩余时间，不是一份全新的 maxDurationMs；signal 未中止（suite 0.19.3）', async () => {
  const seen: unknown[] = []
  const fetchImpl: FetchLike = async (_i, _init, _s, options) => { seen.push(options); return new Response('ok') }
  await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctxWithLeft(1_000))
  assert.equal(seen.length, 1)
  const timeoutMs = (seen[0] as { timeoutMs: number }).timeoutMs
  assert.ok(timeoutMs > 0 && timeoutMs <= 1_000, `timeoutMs 必须是剩余的约 1000 ms，实得 ${timeoutMs}`)
  assert.deepEqual(Object.keys(seen[0] as object), ['timeoutMs', 'signal'])
  const signal = (seen[0] as { signal: unknown }).signal
  assert.ok(signal instanceof AbortSignal && !signal.aborted)
})

console.log('suite 0.19.3（TODO 1902）：截止时间到点后，被丢下的那一步的 signal 被中止')

await t('一直不返回、只认 signal 的 fetchImpl：计时器在截止时间处结束这一步并中止它的 signal；结论仍是 ProbeAborted(MAX_DURATION)（原文案、原 details），不是 fetchImpl 因中止而抛的错', async () => {
  let signal: AbortSignal | undefined
  let abortedAt: number | undefined
  const fetchImpl: FetchLike = (_i, _init, _s, options) => new Promise<Response>((_resolve, reject) => {
    signal = options!.signal!
    // Like the platform fetch: an aborted request rejects with the signal's reason.
    signal.addEventListener('abort', () => { abortedAt = Date.now(); reject(new TypeError('aborted by the caller')) }, { once: true })
  })
  const ctx = ctxWithLeft(200)
  await assert.rejects(() => watchdog(sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)), isDurationAbort(BUDGET))
  assert.ok(signal !== undefined, '前提：请求确实发出了')
  assert.equal(signal.aborted, true, '计时器必须中止这一步的 signal')
  // 只有 wire.ts 握着这个 controller，且中止时不带参数（AbortError）；时间只做下界检查（计时器可能早约 1 ms），
  // 不设上界：负载高的机器上计时器可能晚到，而这不改变是谁中止的。
  assert.equal((signal.reason as { name?: unknown }).name, 'AbortError')
  const lateBy = abortedAt! - deadlineOf(ctx)
  assert.ok(lateBy >= -2, `不得早于截止时间中止，实际相差 ${lateBy} ms`)
})

await t('在截止时间之前结束的调用：signal 从不被中止，每一跳各有自己的 signal（GET 302 一跳）', async () => {
  const signals: AbortSignal[] = []
  const fetchImpl: FetchLike = async (input, _init, _s, options) => {
    signals.push(options!.signal!)
    if (String(input).endsWith('/a')) return new Response(null, { status: 302, headers: { location: '/b' } })
    return new Response('ok')
  }
  const r = await sendRequest(fetchImpl, 'https://example.com/a', { method: 'GET' }, BUDGET, ctxWithLeft(300))
  assert.equal(r.bodyText, 'ok')
  await sleep(400) // 过了原先的截止时间：已清掉的计时器不得再中止任何 signal
  assert.equal(signals.length, 2)
  assert.notEqual(signals[0], signals[1])
  assert.deepEqual(signals.map((s) => s.aborted), [false, false])
})

await t('重定向循环的每一跳都重新计算剩余时间：第二跳拿到的比第一跳少，少的正是第一跳花掉的时间', async () => {
  const timeouts: number[] = []
  const fetchImpl: FetchLike = async (input, _init, _s, options) => {
    timeouts.push(options!.timeoutMs)
    if (String(input).endsWith('/a')) { await sleep(60); return new Response(null, { status: 302, headers: { location: '/b' } }) }
    return new Response('ok')
  }
  const r = await sendRequest(fetchImpl, 'https://example.com/a', { method: 'GET' }, BUDGET, createProbeContext(Date.now()))
  assert.equal(r.bodyText, 'ok')
  assert.equal(timeouts.length, 2)
  assert.ok(timeouts[0]! <= BUDGET.maxDurationMs && timeouts[0]! > BUDGET.maxDurationMs - 50, `第一跳 ${timeouts[0]}`)
  assert.ok(timeouts[1]! <= timeouts[0]! - 50, `第二跳 ${timeouts[1]} 必须比第一跳 ${timeouts[0]} 少掉约 60 ms`)
})

await t('时钟倒退（startedAtMs 在未来）时 timeoutMs 也不超过 maxDurationMs', async () => {
  const seen: number[] = []
  const fetchImpl: FetchLike = async (_i, _init, _s, options) => { seen.push(options!.timeoutMs); return new Response('ok') }
  await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, createProbeContext(Date.now() + 60_000))
  assert.deepEqual(seen, [BUDGET.maxDurationMs])
})

await t('剩余时间恰为 0：抛 ProbeAborted(MAX_DURATION)（原文案、原 details），fetchImpl 一次都不被调用，请求计数不变', async () => {
  let calls = 0
  const fetchImpl: FetchLike = async () => { calls++; return new Response('ok') }
  const ctx = ctxWithLeft(0)
  await assert.rejects(() => sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx), isDurationAbort(BUDGET))
  assert.equal(calls, 0)
  assert.equal(ctx.requestCount, 0)
})

await t('一直不返回的 fetchImpl（无视 timeoutMs）：在剩余时间到点时被 wire.ts 自己的计时器截断，抛 ProbeAborted(MAX_DURATION)', async () => {
  // Under the virtual clock (virtual-clock.ts, TODO 2832) time moves only from one
  // timer to the next, so "at the deadline" is exact however busy the machine is.
  // Only wire.ts's own timer is due there: without it the next one is the
  // watchdog's, 3000 ms in, and the call ends with the watchdog's error instead.
  // (Real timers: the suite 0.19.3 case above, which checks no upper bound.)
  await withVirtualClock(async (clock) => {
    let calls = 0
    const fetchImpl: FetchLike = () => { calls++; return new Promise<Response>(() => {}) }
    const ctx = ctxWithLeft(200)
    await assert.rejects(() => watchdog(sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)), isDurationAbort(BUDGET))
    assert.equal(calls, 1, '前提：请求确实发出了，是计时器而不是请求前检查结束了它')
    assert.equal(clock.now() - deadlineOf(ctx), 0, '恰在截止时间截断：不早，也不晚')
  })
})

await t('读 body 也在截止时间之内：响应头及时到了、body 迟迟读不完，照样在到点时抛 ProbeAborted(MAX_DURATION)', async () => {
  await withVirtualClock(async (clock) => {
    let textCalls = 0, bodyDone = false
    const slowBody = { status: 200, headers: new Headers(), text: () => { textCalls++; return sleep(1_000).then(() => { bodyDone = true; return 'late' }) } } as unknown as Response
    const fetchImpl: FetchLike = async () => slowBody
    const ctx = ctxWithLeft(200)
    await assert.rejects(() => watchdog(sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)), isDurationAbort(BUDGET))
    assert.equal(textCalls, 1, '前提：body 确实开始读了，是计时器而不是读之前的检查结束了它')
    assert.equal(bodyDone, false, '不得等到 body 读完')
    assert.equal(clock.now() - deadlineOf(ctx), 0, '恰在截止时间截断：不早，也不晚')
  })
})

await t('R1 ⑤：被截止时间中止的请求，其后到达的 Response 一个字节都不读，其后报告的 GuardSignals 一律丢弃', async () => {
  let textCalls = 0
  let lateSignalDelivered = false
  let calls = 0
  const fetchImpl: FetchLike = async (_i, _init, onGuardSignal) => {
    calls++
    await sleep(500) // 截止时间在 200 ms 之后
    onGuardSignal({ dnsAnswerChanged: true })
    lateSignalDelivered = true
    return { status: 200, headers: new Headers(), text: async () => { textCalls++; return 'late body' } } as unknown as Response
  }
  const ctx = ctxWithLeft(200)
  await assert.rejects(() => watchdog(sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)), isDurationAbort(BUDGET))
  await sleep(600) // 让那个迟到的调用自己跑完
  assert.equal(calls, 1, '前提：请求确实发出了')
  assert.equal(lateSignalDelivered, true, '前提：迟到的信号确实被报告了')
  assert.equal(ctx.dnsAnswerChangedObserved, false, '中止之后报告的 DNS 变化不得记入本轮')
  assert.equal(textCalls, 0, '中止之后到达的响应一个字节都不读')
})

await t('Codex P2：响应在截止时间之后才交回（已缓冲好的 body）——body 一个字节都不读，结论是 ProbeAborted(MAX_DURATION)', async () => {
  let textCalls = 0
  const ctx = ctxWithLeft(50)
  const fetchImpl: FetchLike = async () => {
    busyUntil(deadlineOf(ctx) + 1) // 同步越过截止时间：期间没有任何计时器能触发
    return { status: 200, headers: new Headers(), text: async () => { textCalls++; return 'buffered' } } as unknown as Response
  }
  await assert.rejects(() => sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx), isDurationAbort(BUDGET))
  assert.equal(textCalls, 0, '截止时间之后不得再开始读 body——哪怕它早已缓冲好、会在零延迟计时器之前读完')
})

await t('Codex P2：截止时间在上一跳重定向期间过去——下一跳请求根本不发出，结论是 ProbeAborted(MAX_DURATION)', async () => {
  let calls = 0
  const ctx = ctxWithLeft(50)
  const fetchImpl: FetchLike = async () => {
    calls++
    busyUntil(deadlineOf(ctx) + 1)
    return new Response(null, { status: 302, headers: { location: '/next' } })
  }
  await assert.rejects(() => sendRequest(fetchImpl, 'https://example.com/a', { method: 'GET' }, BUDGET, ctx), isDurationAbort(BUDGET))
  assert.equal(calls, 1, '截止时间之后不得再发起下一跳请求')
  assert.equal(ctx.requestCount, 1)
})

await t('时长与请求数同时用完时，时长优先（与 TODO 458 之前的检查顺序相同），且不发请求', async () => {
  let calls = 0
  const ctx = ctxWithLeft(0)
  ctx.requestCount = BUDGET.maxRequests
  await assert.rejects(() => sendRequest(async () => { calls++; return new Response('ok') }, 'https://example.com/a', {}, BUDGET, ctx), isDurationAbort(BUDGET))
  assert.equal(calls, 0)
})

await t('对照：同一个 DNS 变化信号在截止时间之前报告，照常记入本轮（上一条的「丢弃」不是因为信号根本没接上）', async () => {
  const fetchImpl: FetchLike = async (_i, _init, onGuardSignal) => {
    onGuardSignal({ dnsAnswerChanged: true })
    return new Response('ok')
  }
  const ctx = ctxWithLeft(5_000)
  await sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx)
  assert.equal(ctx.dnsAnswerChangedObserved, true)
})

await t('离截止时间只剩 1–5 ms 时 fetchImpl 自己失败：错误原样上抛——「时间预算用完」只由 wire.ts 自己的计时器触发，不看时钟离截止还有多近（review R1 B1）', async () => {
  // Run under a virtual clock (virtual-clock.ts, TODO 2830): Date.now() is
  // frozen except where fetchImpl moves it, so "k ms left when the request
  // fails" is exact on any runner. (On real time, a runner stall of more than
  // the 50 ms the ctx starts with, between building the ctx and the pre-request
  // check, turned the case into a pre-request MAX_DURATION: CI run 2026-12-22
  // 01:08Z, "剩 5 ms".) The rejection still settles in microtasks, before the
  // fake timer's idle turn, so the timer cannot be what ends the step — exactly
  // the situation the spin used to construct.
  await withVirtualClock(async (clock) => {
    let calls = 0
    let ctx = ctxWithLeft(50)
    const leftAtThrow: number[] = []
    const throwing = (err: unknown, k: number): FetchLike => async () => {
      calls++
      clock.advanceTo(deadlineOf(ctx) - k)
      leftAtThrow.push(deadlineOf(ctx) - Date.now())
      throw err
    }
    const errors: unknown[] = [
      new TypeError('socket hang up'),
      new SsrfBlocked('PRIVATE_USE', '10.0.0.1 is private-use'),
      new BudgetExceeded('MAX_REDIRECTS', 'probe exceeded its 3-redirect budget'),
      new BudgetExceeded('MAX_DURATION', 'probe exceeded its 3ms wall-clock budget'),
      new Error('trial probe declined to fetch "evil.example.com"'),
    ]
    for (const leftMs of [1, 3, 5]) {
      for (const err of errors) {
        ctx = ctxWithLeft(50)
        await assert.rejects(
          () => sendRequest(throwing(err, leftMs), 'https://example.com/a', {}, BUDGET, ctx),
          (e: unknown) => e === err,
          `剩 ${leftMs} ms 时 ${(err as Error).name}: ${(err as Error).message} 必须原样上抛，不得改写成 MAX_DURATION`,
        )
      }
    }
    assert.equal(calls, 15, '前提：每一次都真的发出了请求，失败发生在请求之后，不是被请求前检查拦下')
    assert.deepStrictEqual(leftAtThrow, [1, 3, 5].flatMap((k) => errors.map(() => k)), '前提：每次抛出时剩余时间恰为 k')
    assert.equal(clock.pending(), 0, '前提：每次的计时器都已清掉')
  })
})

await t('不按错误名泛化：离截止时间还远时，即使 fetchImpl 抛的是 BudgetExceeded(MAX_DURATION) 或 TimeoutError，也原样上抛、不改写', async () => {
  const guardTimeout = new BudgetExceeded('MAX_DURATION', 'probe exceeded its 10000ms wall-clock budget')
  await assert.rejects(() => sendRequest(async () => { throw guardTimeout }, 'https://example.com/a', {}, BUDGET, ctxWithLeft(5_000)), (e: unknown) => e === guardTimeout)
  const domTimeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError')
  await assert.rejects(() => sendRequest(async () => { throw domTimeout }, 'https://example.com/a', {}, BUDGET, ctxWithLeft(5_000)), (e: unknown) => e === domTimeout)
})

await t('截止时间之前开始读 body 时的 body 超限仍是 MAX_BODY_BYTES：我们自己的 ProbeAborted 保留原代码', async () => {
  const ctx = ctxWithLeft(100)
  const fetchImpl: FetchLike = async () => {
    busyUntil(deadlineOf(ctx) - 20)
    return new Response('short body', { headers: { 'content-length': '99999999' } })
  }
  await assert.rejects(
    () => sendRequest(fetchImpl, 'https://example.com/a', {}, BUDGET, ctx),
    (e: unknown) => e instanceof ProbeAborted && e.code === 'MAX_BODY_BYTES',
  )
})

await t('计时器在每条路径上都被清掉：成功 / fetchImpl 抛错 / body 超限 / 429 / 重定向超限 / 截止中止 / 请求前中止之后，没有遗留的 Timeout', async () => {
  const timeouts = () => process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length
  const before = timeouts()
  // ctx 延迟到 sendRequest 调用前一刻才建（Codex 本地第 1 轮 P1）：如果在
  // 循环开始之前就把所有 ctx 都建好，进程只要在循环走到「截止中止」之前被
  // 挂起足够久，ctxWithLeft(...) 就已经先过期——sendRequest 在建任何计时器
  // 之前就同步抛出，ownTimers 全程是空的，这条路径就会空转通过而不是真的
  // 走到计时器。ctx 工厂和 sendRequest 调用之间不夹一个 await：sendRequest
  // 同步跑到 withinDeadline 的 setTimeout（已核实——withinDeadline 是
  // async，但 `let left = leftMs()` 之后到 `timer = setTimeout(...)` 之间
  // 全是同步代码，中间没有任何 await），所以两者之间只隔同步时间；但这段
  // 同步时间本身也可能被调度器抢占（本地 Codex 第 2 轮），所以「截止中止」
  // 用 200 ms 的余量而不是 20 ms——容得下 ctx 工厂调用和计时器真正建立之间
  // 的一次抢占，这条路径依然是靠自己的计时器到点才结束，不是靠余量耗尽。
  const paths: [string, FetchLike, () => ProbeContext, RequestInit][] = [
    ['成功', async () => new Response('ok'), () => createProbeContext(Date.now()), {}],
    ['fetchImpl 抛错', async () => { throw new Error('boom') }, () => createProbeContext(Date.now()), {}],
    ['body 超限', async () => new Response('x', { headers: { 'content-length': '99999999' } }), () => createProbeContext(Date.now()), {}],
    ['429', async () => new Response('', { status: 429 }), () => createProbeContext(Date.now()), {}],
    ['重定向超限', async () => new Response(null, { status: 302, headers: { location: '/again' } }), () => createProbeContext(Date.now()), { method: 'GET' }],
    ['截止中止', () => new Promise<Response>(() => {}), () => ctxWithLeft(200), {}],
    ['请求前中止', async () => new Response('ok'), () => ctxWithLeft(0), {}],
  ]

  // 只数本测试自己建的计时器（TODO 628）：:411 的 slowBody 测试留下一个尚未
  // 到期的 sleep 计时器，谁先到期只是运气——它与本测试期间新建的计时器无关，
  // 却会被下面的全局计数一起数进去。这里包一层 setTimeout/clearTimeout，只
  // 认本测试期间新建的计时器，逐个记「触发了」还是「清掉了」，两者都不算
  // 遗留；finally 里换回原生实现。
  type OwnTimerRecord = { fired: boolean; cleared: boolean }
  const ownTimers = new Map<ReturnType<typeof setTimeout>, OwnTimerRecord>()
  const wrappedSetTimeout = ((fn: (...args: unknown[]) => void, ms?: number, ...rest: unknown[]) => {
    const record: OwnTimerRecord = { fired: false, cleared: false }
    const id = REAL_SET_TIMEOUT((...cbArgs: unknown[]) => { record.fired = true; fn(...cbArgs) }, ms, ...rest)
    ownTimers.set(id, record)
    return id
  }) as typeof setTimeout
  const wrappedClearTimeout = ((id?: Parameters<typeof clearTimeout>[0]) => {
    if (id !== undefined) {
      const record = ownTimers.get(id as ReturnType<typeof setTimeout>)
      if (record) record.cleared = true
    }
    return REAL_CLEAR_TIMEOUT(id)
  }) as typeof clearTimeout
  globalThis.setTimeout = wrappedSetTimeout
  globalThis.clearTimeout = wrappedClearTimeout
  try {
    for (const [label, fetchImpl, ctxFactory, init] of paths) {
      ownTimers.clear()
      await sendRequest(fetchImpl, 'https://example.com/a', init, BUDGET, ctxFactory()).catch(() => {})

      if (label === '截止中止') {
        const fired = [...ownTimers.values()].some((r) => r.fired)
        assert.ok(ownTimers.size > 0 && fired, '前提：截止中止 这条路径必须真的建过计时器并由它到点触发（否则是空转通过）')
      }
      if (label === '请求前中止') {
        assert.equal(ownTimers.size, 0, '前提：请求前中止 不应该建任何计时器——ctx 在进入循环体时已经过期')
      }

      const dangling = [...ownTimers.values()].filter((r) => !r.fired && !r.cleared).length
      assert.equal(dangling, 0, `${label}：本测试自建的计时器有 ${dangling} 个既没触发也没清掉`)

      // 全局兜底：不经 setTimeout 的泄漏仍要拦。方向必须写对——多了才是
      // wire.ts 的信号；少了是外来计时器（slowBody 那类）到期，只诊断打印，
      // 不失败，否则又会把与 wire.ts 无关的方向报红。
      const after = timeouts()
      if (after < before) {
        console.log(`       （诊断：${label} 之后全局 Timeout 计数 before=${before} after=${after}，少了 ${before - after} 个——判定为外来计时器到期，非本测试自建，不计入失败）`)
      }
      assert.ok(after <= before, `${label} 之后全局 Timeout 计数多了 ${after - before} 个（before=${before}, after=${after}）`)
    }
  } finally {
    globalThis.setTimeout = REAL_SET_TIMEOUT
    globalThis.clearTimeout = REAL_CLEAR_TIMEOUT
  }
})

await t('（还原检查）上一条测试结束后，globalThis.setTimeout / clearTimeout 必须已换回原生实现', () => {
  assert.equal(globalThis.setTimeout, REAL_SET_TIMEOUT, '上一条测试的 finally 没有把 setTimeout 换回来')
  assert.equal(globalThis.clearTimeout, REAL_CLEAR_TIMEOUT, '上一条测试的 finally 没有把 clearTimeout 换回来')
})

console.log('\nparseRetryAfterSeconds：只认 delay-seconds，且只认非负安全整数')

await t('逐条对照 delay-seconds / HTTP-date / 几种「像数字但不是」的输入', () => {
  const cases: [string | null, number | undefined][] = [
    ['3600', 3600],
    ['  3600  ', 3600],
    ['0', 0],
    ['Wed, 21 Oct 2015 07:28:00 GMT', undefined],
    ['1e3', undefined],
    ['0x10', undefined],
    ['-5', undefined],
    ['3.5', undefined],
    ['', undefined],
    ['9'.repeat(310), undefined],
    ['9007199254740993', undefined],
    [null, undefined],
  ]
  for (const [raw, expected] of cases) {
    assert.equal(parseRetryAfterSeconds(raw), expected, 'Retry-After: ' + JSON.stringify(raw))
  }
})

console.log(`\n${pass} passed, ${fail} failed`)
process.exitCode = fail ? 1 : 0
