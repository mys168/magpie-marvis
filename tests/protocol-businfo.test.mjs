// tests/protocol-businfo.test.mjs —— 校验星迹 bus_info、追踪 ID 与 MarvisExt 协议字段

import test from "node:test"
import assert from "node:assert/strict"

import { buildBusInfo, newTrackingId, marvisExt, llmHeaders } from "../src/marvis/protocol.mjs"
import { loaderHook } from "../src/hooks/loader.mjs"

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

test("llmHeaders 自动补齐非空会话/响应 ID、Requestid 与 originOpenID", () => {
  const headers = llmHeaders(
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

test("marvisExt 显式传入 busInfo 仍受支持", () => {
  const raw = marvisExt(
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
