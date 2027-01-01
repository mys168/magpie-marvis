// tests/protocol-businfo.test.mjs —— 校验星迹 bus_info、追踪 ID 与 MarvisExt 协议字段

import test from "node:test"
import assert from "node:assert/strict"

import { buildBusInfo, newTrackingId, marvisExt, llmHeaders } from "../src/marvis/protocol.mjs"
import { loaderHook } from "../src/hooks/loader.mjs"
import { mintUskey } from "../src/marvis/local-uskey.mjs"
import { setQimeiGeneratorForTest, clearQimeiCacheForTest } from "../src/marvis/fingerprint.mjs"

const CHAT_URL = "https://yybadaccess.3g.qq.com/v1/chat/completions"

const AUTH = Object.freeze({
  access: "mv_test_offline_only",
  uid: "openid_test_123",
  metadata: {
    openid: "openid_test_123",
    guid: "0123456789abcdef0123456789abcdef",
    loginType: "2",
  },
})

test("buildBusInfo 按字母序拼接非空字段，跳过空串与 null", () => {
  const s = buildBusInfo({
    agentTag: "auto_discovery",
    conversationId: "conv_1_abc",
    responseId: "resp_2_def",
    scene: "preload_summary",
    model: "main-auto",
    nonce: "nonce-uuid",
    originOpenId: "openid_1",
  })
  assert.equal(
    s,
    "marvisAgentTag=auto_discovery&marvisConversationID=conv_1_abc&marvisResponseID=resp_2_def&marvisScene=preload_summary&model=main-auto&nonce=nonce-uuid&originOpenID=openid_1",
  )

  const partial = buildBusInfo({
    agentTag: "",
    conversationId: null,
    responseId: undefined,
    scene: "preload_summary",
    model: "",
    nonce: "n1",
    originOpenId: "o1",
  })
  assert.equal(partial, "marvisScene=preload_summary&nonce=n1&originOpenID=o1")
})

test("newTrackingId 生成合法的 conv_ / resp_ 追踪 ID", () => {
  const conv = newTrackingId("conv")
  const resp = newTrackingId("resp")
  assert.match(conv, /^conv_[0-9a-f]+_[0-9a-f]{12}$/)
  assert.match(resp, /^resp_[0-9a-f]+_[0-9a-f]{12}$/)
  assert.notEqual(conv, newTrackingId("conv"))
})

test("llmHeaders 自动补齐非空会话/响应 ID、Requestid 与 originOpenID", async () => {
  const headers = await llmHeaders(
    {
      openid: "openid_test",
      accessToken: "mv_test",
      guid: "0123456789abcdef0123456789abcdef",
      loginType: "2",
    },
    { model: "main-auto" },
  )
  assert.equal(headers["Marvis-AgentTag"], "main")
  assert.equal(headers["Marvis-Scene"], "agent_chat")
  assert.match(headers["Marvis-Conversation-ID"], /^conv_[0-9a-f]+_[0-9a-f]{12}$/)
  assert.match(headers["Marvis-Response-ID"], /^resp_[0-9a-f]+_[0-9a-f]{12}$/)
  assert.equal(headers["Ual-Access-Requestid"], headers["Marvis-Response-ID"])

  const ext = JSON.parse(headers["Ual-Access-MarvisExt"])
  assert.equal(ext.originOpenID, "openid_test")
  assert.equal(ext.guid, "0123456789abcdef0123456789abcdef")
  assert.equal(ext.reqScene, 0)
  assert.equal(ext.taskType, "user")
  assert.ok(typeof ext.nonce === "string" && ext.nonce.length > 0)
  assert.ok(typeof ext.uskey === "string" && ext.uskey.length > 0)
})

test("marvisExt 显式传入 busInfo 仍受支持", async () => {
  const raw = await marvisExt(
    { openid: "o1", guid: "g1" },
    { nonce: "n1", busInfo: "nonce=n1&originOpenID=o1" },
  )
  const ext = JSON.parse(raw)
  assert.equal(ext.nonce, "n1")
  assert.equal(ext.originOpenID, "o1")
  assert.ok(ext.uskey.length > 0)
})

test("loaderHook 每次请求与 403 兜底重试都生成全新的追踪 ID 与 uskey", async () => {
  const calls = []
  const realFetch = globalThis.fetch
  let attempt = 0
  globalThis.fetch = async (url, init) => {
    attempt += 1
    calls.push({ url, init })
    if (attempt === 1) {
      return new Response(JSON.stringify({ code: 403, msg: "非法请求", type: "permission_error" }), {
        status: 403,
        headers: { "content-type": "application/json" },
      })
    }
    return new Response(
      JSON.stringify({
        id: "chatcmpl-test",
        object: "chat.completion",
        model: "deepseek-v4-1-flash-261017",
        choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    )
  }

  try {
    const input = { magpie: { option: () => undefined } }
    const describe = await loaderHook(input, {})(async () => AUTH)
    const res = await describe.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "deepseek-v4-1-flash-261017",
        stream: false,
        messages: [
          { role: "system", content: "You are an AI agent powered by DeepSeek Harness.\nStay concise." },
          { role: "user", content: "hi" },
        ],
      }),
    })
    assert.equal(res.status, 200)
    assert.equal(calls.length, 2)

    const h1 = calls[0].init.headers
    const h2 = calls[1].init.headers
    assert.match(h1["Marvis-Conversation-ID"], /^conv_/)
    assert.match(h1["Marvis-Response-ID"], /^resp_/)
    assert.notEqual(h1["Marvis-Conversation-ID"], h2["Marvis-Conversation-ID"])
    assert.notEqual(h1["Marvis-Response-ID"], h2["Marvis-Response-ID"])
    assert.equal(h1["Ual-Access-Requestid"], h1["Marvis-Response-ID"])
    assert.equal(h2["Ual-Access-Requestid"], h2["Marvis-Response-ID"])

    const e1 = JSON.parse(h1["Ual-Access-MarvisExt"])
    const e2 = JSON.parse(h2["Ual-Access-MarvisExt"])
    assert.notEqual(e1.nonce, e2.nonce)
    assert.notEqual(e1.uskey, e2.uskey)
    assert.equal(JSON.parse(calls[1].init.body).model, "main-auto")
  } finally {
    globalThis.fetch = realFetch
  }
})

test("403 兜底重试若返回 4130001 无效模型id，应归类为 404 model_unavailable 而非误报 content_filtered", async () => {
  const realFetch = globalThis.fetch
  let attempt = 0
  globalThis.fetch = async () => {
    attempt += 1
    if (attempt === 1) {
      return new Response(JSON.stringify({ code: 403, msg: "非法请求", type: "permission_error" }), {
        status: 403,
        headers: { "content-type": "application/json" },
      })
    }
    return new Response(JSON.stringify({ code: 4130001, msg: "客户端AI业务错误: 无效模型id" }), {
      status: 400,
      headers: { "content-type": "application/json" },
    })
  }
  try {
    const input = { magpie: { option: () => undefined } }
    const describe = await loaderHook(input, {})(async () => AUTH)
    const res = await describe.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "deepseek-v4-1-flash-261017",
        stream: false,
        messages: [
          { role: "system", content: "You are an AI agent powered by DeepSeek Harness.\nLine 2." },
          { role: "user", content: "hi" },
        ],
      }),
    })
    assert.equal(res.status, 404)
    const body = await res.json()
    assert.equal(body.error.code, "model_unavailable")
  } finally {
    globalThis.fetch = realFetch
  }
})

test("mintUskey 对 36 位十六进制 qimei36 + busInfo 生成 504 字符 uskey", () => {
  const q = "ae4d11adae8bf584ed1aed8730001911ac06"
  const bus = "marvisAgentTag=main&marvisScene=agent_chat&model=main-auto&nonce=n1&originOpenID=o1"
  const u1 = mintUskey(q, bus)
  const u2 = mintUskey(q, bus)
  assert.equal(u1.length, 504)
  assert.equal(u2.length, 504)
  assert.notEqual(u1, u2)
})

test("loaderHook 遇到 4100404 自动轮换 qimei36 并重签 uskey 重试一次后成功", async () => {
  const realFetch = globalThis.fetch
  const calls = []
  let qSeq = 0
  setQimeiGeneratorForTest(async () => {
    qSeq += 1
    return String(qSeq).padStart(36, "a")
  })
  clearQimeiCacheForTest()
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init })
    if (calls.length === 1) {
      return new Response(JSON.stringify({ code: 4100404, msg: "客户端通用错误:请求被风控拦截" }), {
        status: 403,
        headers: { "content-type": "application/json" },
      })
    }
    return new Response(JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content: "ok" } }] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })
  }
  try {
    const input = { magpie: { option: () => undefined } }
    const describe = await loaderHook(input, {})(async () => AUTH)
    const res = await describe.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "main-auto", stream: false, messages: [{ role: "user", content: "hi" }] }),
    })
    assert.equal(res.status, 200)
    assert.equal(calls.length, 2)
    const e1 = JSON.parse(calls[0].init.headers["Ual-Access-MarvisExt"])
    const e2 = JSON.parse(calls[1].init.headers["Ual-Access-MarvisExt"])
    assert.notEqual(e1.qimei36, e2.qimei36, "风控重试必须使用轮换后的新 qimei36")
    assert.notEqual(e1.uskey, e2.uskey, "新 qimei36 必须重签新的 uskey")
    assert.equal(e2.uskey.length, 504)
  } finally {
    globalThis.fetch = realFetch
    setQimeiGeneratorForTest(null)
    clearQimeiCacheForTest()
  }
})

test("loaderHook 遇到持续 4100404 轮换到上限后返回 503 risk_blocked", async () => {
  const realFetch = globalThis.fetch
  let count = 0
  let qSeq = 0
  setQimeiGeneratorForTest(async () => {
    qSeq += 1
    return String(qSeq).padStart(36, "b")
  })
  clearQimeiCacheForTest()
  globalThis.fetch = async () => {
    count += 1
    return new Response(JSON.stringify({ code: 4100404, msg: "客户端通用错误:请求被风控拦截" }), {
      status: 403,
      headers: { "content-type": "application/json" },
    })
  }
  try {
    const input = { magpie: { option: () => undefined } }
    const describe = await loaderHook(input, {})(async () => AUTH)
    const res = await describe.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "main-auto", stream: false, messages: [{ role: "user", content: "hi" }] }),
    })
    // 2026-12-29：重试链变长（4100404 → 换码 → 4100406 → system 降级 → 200），
    // 每次 qimei36 只认 2 次请求，所以一次请求内允许多轮换几次，但仍有上限（4 次 → 共 5 次出网）。
    assert.equal(count, 5, "最多自动换设备码 4 次（5 次出网）后停止")
    assert.equal(res.status, 503)
    const out = await res.json()
    assert.equal(out.error.code, "risk_blocked")
  } finally {
    globalThis.fetch = realFetch
    setQimeiGeneratorForTest(null)
    clearQimeiCacheForTest()
  }
})
