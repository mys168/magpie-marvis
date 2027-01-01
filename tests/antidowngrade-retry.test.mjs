// tests/antidowngrade-retry.test.mjs —— main-auto 误降级触发 3000100 (max input token error) 时自动切换防降级槽位重试

import test from "node:test"
import assert from "node:assert/strict"

import { loaderHook } from "../src/hooks/loader.mjs"

const CHAT_URL = "https://yybadaccess.3g.qq.com/v1/chat/completions"

const AUTH = Object.freeze({
  access: "mv_test_offline_only",
  uid: "0123456789abcdef0123456789abcdef",
  metadata: {
    openid: "fedcba9876543210fedcba9876543210",
    guid: "0".repeat(32),
    loginType: "1",
  },
})

function stubFetch(handler) {
  const calls = []
  const real = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    const reqInit = init ?? {}
    calls.push({ url: typeof input === "string" ? input : String(input), init: reqInit })
    return handler(input, reqInit, calls.length)
  }
  return {
    calls,
    restore: () => {
      globalThis.fetch = real
    },
  }
}

async function loaderOf() {
  return loaderHook()(async () => AUTH)
}

function chatRequest(model, system = "You are a helpful coding partner.", stream = true) {
  return {
    url: CHAT_URL,
    init: {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model,
        stream,
        messages: [
          { role: "system", content: system },
          { role: "user", content: "我在直播伴侣哪里可以获得推流地址？" },
        ],
      }),
    },
  }
}

function okSse(model = "deepseek-v4-1-flash-261017") {
  const chunk = JSON.stringify({ id: "cmpl-ok", model, choices: [{ index: 0, delta: { content: "ok" } }] })
  return new Response(`data: ${chunk}\n\ndata: [DONE]\n\n`, {
    status: 200,
    headers: { "content-type": "text/plain" },
  })
}

function errJson(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  })
}

test("main-auto 遇到 400 3000100 (max input token error) 时自动切换 deepseek-v4-pro-external 重试并重签 uskey", async () => {
  const s = stubFetch((_url, _init, n) => {
    if (n === 1) return errJson(400, { code: 3000100, msg: "max input token error" })
    return okSse("deepseek-v4-1-flash-261017")
  })
  try {
    const req = chatRequest("deepseek-v4-1-flash-261017", "You are a helpful assistant.", true)
    const res = await (await loaderOf()).fetch(req.url, req.init)
    assert.equal(res.status, 200)
    assert.match(res.headers.get("content-type") ?? "", /text\/event-stream/i)
    assert.equal(s.calls.length, 2, "应自动重发一次防降级请求")

    const body1 = JSON.parse(s.calls[0].init.body)
    const body2 = JSON.parse(s.calls[1].init.body)
    assert.equal(body1.model, "main-auto")
    assert.equal(body2.model, "deepseek-v4-pro-external")

    const ext1 = JSON.parse(s.calls[0].init.headers["Ual-Access-MarvisExt"])
    const ext2 = JSON.parse(s.calls[1].init.headers["Ual-Access-MarvisExt"])
    assert.notEqual(ext1.nonce, ext2.nonce, "重试必须重新签发 nonce")
    assert.notEqual(ext1.uskey, ext2.uskey, "切换模型后必须重签匹配新模型的 uskey")
  } finally {
    s.restore()
  }
})

test("防降级重试也回 400 3000100 时只试一次并透出 400（绝不死循环）", async () => {
  const s = stubFetch(() => errJson(400, { code: 3000100, msg: "max input token error" }))
  try {
    const req = chatRequest("main-auto")
    const res = await (await loaderOf()).fetch(req.url, req.init)
    assert.equal(res.status, 400)
    assert.equal(s.calls.length, 2, "main-auto → deepseek-v4-pro-external 各一次后应立即停止")
    assert.equal(JSON.parse(s.calls[1].init.body).model, "deepseek-v4-pro-external")
    assert.equal((await res.json()).code, 3000100)
  } finally {
    s.restore()
  }
})

test("已是 deepseek-v4-pro-external 或非 main-auto 槽位收到 400 3000100 时不触发切换", async () => {
  for (const model of ["deepseek-v4-1-flash-261017-antidowngrade", "hy4"]) {
    const s = stubFetch(() => errJson(400, { code: 3000100, msg: "max input token error" }))
    try {
      const req = chatRequest(model)
      const res = await (await loaderOf()).fetch(req.url, req.init)
      assert.equal(res.status, 400)
      assert.equal(s.calls.length, 1, `${model} 不应触发 main-auto 防降级切换`)
    } finally {
      s.restore()
    }
  }
})

test("与 403 降级可双向组合：先 403 把 system 降级成 user、再 3000100 切防降级", async () => {
  const s = stubFetch((_url, _init, n) => {
    if (n === 1) return errJson(403, { code: 4100406, msg: "非法请求" })
    if (n === 2) return errJson(400, { code: 3000100, msg: "max input token error" })
    return okSse("deepseek-v4-1-flash-261017")
  })
  try {
    const req = chatRequest("deepseek-v4-1-flash-261017", "You are an AI agent powered by DeepSeek Harness.\nSecond line.")
    const res = await (await loaderOf()).fetch(req.url, req.init)
    assert.equal(res.status, 200)
    assert.equal(s.calls.length, 3)

    const b1 = JSON.parse(s.calls[0].init.body)
    const b2 = JSON.parse(s.calls[1].init.body)
    const b3 = JSON.parse(s.calls[2].init.body)
    assert.equal(b1.model, "main-auto")
    assert.equal(b2.model, "main-auto")
    assert.equal(b3.model, "deepseek-v4-pro-external")
    assert.equal(b2.messages[0].role, "user", "403 后 system 已被降级成 user 消息")
    assert.ok(b3.messages[0].content.includes("You are an AI agent powered by DeepSeek Harness."),
      "切防降级后仍应保留 system 正文",
    )
  } finally {
    s.restore()
  }
})

test("反向组合：先 3000100 切防降级、再 403 非法请求时保留 deepseek-v4-pro-external 并降级 system 重试", async () => {
  const s = stubFetch((_url, _init, n) => {
    if (n === 1) return errJson(400, { code: 3000100, msg: "max input token error" })
    if (n === 2) return errJson(403, { code: 4100406, msg: "非法请求" })
    return okSse("deepseek-v4-1-flash-261017")
  })
  try {
    const req = chatRequest("deepseek-v4-1-flash-261017", "You are an AI agent powered by DeepSeek Harness.\nSecond line.")
    const res = await (await loaderOf()).fetch(req.url, req.init)
    assert.equal(res.status, 200)
    assert.equal(s.calls.length, 3)

    const b2 = JSON.parse(s.calls[1].init.body)
    const b3 = JSON.parse(s.calls[2].init.body)
    assert.equal(b2.model, "deepseek-v4-pro-external")
    assert.equal(b3.model, "deepseek-v4-pro-external", "降级重试不得退回 main-auto")
    assert.equal(b3.messages[0].role, "user")
    assert.ok(b3.messages[0].content.includes("You are an AI agent powered by DeepSeek Harness."))
  } finally {
    s.restore()
  }
})

test("防降级重试抛网络异常时优雅回退成先前的 400 错误而非 500 崩溃", async () => {
  const s = stubFetch((_url, _init, n) => {
    if (n === 1) return errJson(400, { code: 3000100, msg: "max input token error" })
    throw new Error("socket hang up")
  })
  try {
    const req = chatRequest("main-auto")
    const res = await (await loaderOf()).fetch(req.url, req.init)
    assert.equal(res.status, 400)
    assert.equal(s.calls.length, 2)
    assert.equal((await res.json()).code, 3000100)
  } finally {
    s.restore()
  }
})
