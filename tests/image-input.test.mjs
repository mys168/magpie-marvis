// issue #8 回归锁：main-auto 能力声明 + 三种图片输入归一。
// 全部离线；远程图片与 Marvis 网关都用 stub，不需要凭据。

import test from "node:test"
import assert from "node:assert/strict"

import { providerModels, staticModels } from "../src/context.mjs"
import { loaderHook } from "../src/hooks/loader.mjs"
import {
  InvalidImageError,
  PRUNED_IMAGE_PLACEHOLDER,
  normalizeMessages,
  pruneHistoricalImages,
} from "../src/marvis/images.mjs"

const PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9Zq3cAAAAASUVORK5CYII="
const DATA_URI = `data:image/png;base64,${PNG}`
const CHAT_URL = "https://yybadaccess.3g.qq.com/v1/chat/completions"
const PUBLIC_IP_URL = "https://93.184.216.34/a.png"
const PUBLIC_LOOKUP = async () => [{ address: "93.184.216.34", family: 4 }]
const PRIVATE_LOOKUP = async () => [{ address: "127.0.0.1", family: 4 }]
const AUTH = Object.freeze({
  access: "mv_test_offline_only",
  uid: "0123456789abcdef0123456789abcdef",
  metadata: {
    openid: "fedcba9876543210fedcba9876543210",
    guid: "0".repeat(32),
    loginType: "1",
  },
})

test("main-auto 在 config 与 provider.models 两种形状里都声明可收图", () => {
  const id = "deepseek-v4-1-flash-261017"
  const staticModel = staticModels()[id]
  assert.equal(staticModel.apiId, "main-auto")
  assert.equal(staticModel.attachment, true)
  assert.deepEqual(staticModel.modalities.input, ["text", "image"])

  const providerModel = providerModels()[id]
  assert.equal(providerModel.api.id, "main-auto")
  assert.equal(providerModel.capabilities.attachment, true)
  assert.equal(providerModel.capabilities.input.image, true)
  assert.equal(providerModel.capabilities.input.audio, false)
  assert.equal(providerModel.capabilities.input.video, false)
  assert.equal(providerModel.capabilities.input.pdf, false)
})

test("已是 data URI 的图片与纯文本消息保持原样", async () => {
  const messages = [
    { role: "user", content: "text only" },
    {
      role: "user",
      content: [
        { type: "text", text: "看图" },
        { type: "image_url", image_url: { url: DATA_URI, detail: "high" } },
      ],
    },
  ]
  const normalized = await normalizeMessages(messages, async () => {
    throw new Error("data URI 不应触发下载")
  })
  assert.equal(normalized, messages)
  assert.equal(normalized[1].content[1].image_url.url, DATA_URI)
  assert.equal(normalized[1].content[1].image_url.detail, "high")
})

test("裸 base64 按图片头补成 data URI", async () => {
  const [message] = await normalizeMessages([
    { role: "user", content: [{ type: "image_url", image_url: { url: PNG } }] },
  ])
  assert.equal(message.content[0].image_url.url, DATA_URI)
})

test("Anthropic base64 image 显式转成 OpenAI image_url，不静默丢图", async () => {
  const [message] = await normalizeMessages([
    {
      role: "user",
      content: [
        { type: "text", text: "这是什么颜色？" },
        { type: "image", source: { type: "base64", media_type: "image/png", data: PNG } },
      ],
    },
  ])
  assert.deepEqual(message.content[0], { type: "text", text: "这是什么颜色？" })
  assert.deepEqual(message.content[1], { type: "image_url", image_url: { url: DATA_URI } })
  assert.equal(message.content[1].source, undefined)
})

test("http(s) 图片 URL 下载后转 data URI，下载请求不带 Marvis 鉴权头", async () => {
  const calls = []
  const messages = await normalizeMessages(
    [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://example.com/a.png" } }] }],
    async (url, init) => {
      calls.push({ url, init })
      return new Response(Buffer.from(PNG, "base64"), {
        status: 200,
        headers: { "content-type": "image/png" },
      })
    },
    PUBLIC_LOOKUP,
  )
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, "https://example.com/a.png")
  assert.equal(calls[0].init.headers, undefined)
  assert.equal(calls[0].init.redirect, "error")
  assert.equal(messages[0].content[0].image_url.url, DATA_URI)
})

test("无法转换的 Anthropic image 显式报错", async () => {
  await assert.rejects(
    () => normalizeMessages([{ role: "user", content: [{ type: "image", source: { type: "unknown" } }] }]),
    InvalidImageError,
  )
})

test("loader 将远程图片归一后再发聊天请求，并移除旧 content-length", async () => {
  const calls = []
  const real = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    const url = String(input)
    calls.push({ url, init })
    if (url === PUBLIC_IP_URL) {
      return new Response(Buffer.from(PNG, "base64"), {
        status: 200,
        headers: { "content-type": "image/png" },
      })
    }
    return new Response(JSON.stringify({ id: "chatcmpl-test", choices: [] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })
  }
  try {
    const loader = await loaderHook()(async () => AUTH)
    const originalBody = JSON.stringify({
      model: "deepseek-v4-1-flash-261017",
      stream: false,
      messages: [
        { role: "user", content: [{ type: "image_url", image_url: { url: PUBLIC_IP_URL } }] },
      ],
    })
    const response = await loader.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": String(originalBody.length) },
      body: originalBody,
    })
    assert.equal(response.status, 200)
    assert.equal(calls.length, 2)
    assert.equal(calls[0].url, PUBLIC_IP_URL)
    assert.equal(calls[1].url, CHAT_URL)
    const sent = JSON.parse(calls[1].init.body)
    assert.equal(sent.model, "main-auto")
    assert.equal(sent.messages[0].content[0].image_url.url, DATA_URI)
    assert.equal(calls[1].init.headers["content-length"], undefined)
    assert.equal(calls[1].init.headers["Content-Length"], undefined)
  } finally {
    globalThis.fetch = real
  }
})

test("loader 对无法转换的图片本地 400，聊天请求不出网", async () => {
  const calls = []
  const real = globalThis.fetch
  globalThis.fetch = async (...args) => {
    calls.push(args)
    throw new Error("不应出网")
  }
  try {
    const loader = await loaderHook()(async () => AUTH)
    const response = await loader.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "main-auto",
        messages: [{ role: "user", content: [{ type: "image", source: { type: "unknown" } }] }],
      }),
    })
    assert.equal(response.status, 400)
    const body = await response.json()
    assert.equal(body.error.code, "invalid_image")
    assert.match(body.error.message, /静默丢图|图片输入无效/)
    assert.equal(calls.length, 0)
  } finally {
    globalThis.fetch = real
  }
})

test("明确不可用模型不会先下载图片", async () => {
  const calls = []
  const real = globalThis.fetch
  globalThis.fetch = async (...args) => {
    calls.push(args)
    throw new Error("不应出网")
  }
  try {
    const loader = await loaderHook()(async () => AUTH)
    const response = await loader.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "kimi-k2.5",
        messages: [
          { role: "user", content: [{ type: "image_url", image_url: { url: PUBLIC_IP_URL } }] },
        ],
      }),
    })
    assert.equal(response.status, 404)
    assert.equal((await response.json()).error.code, "model_unavailable")
    assert.equal(calls.length, 0)
  } finally {
    globalThis.fetch = real
  }
})

test("loopback / 私网 / 云元数据地址在出网前拦截", async () => {
  for (const url of ["http://127.0.0.1/a.png", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5/a.png", "http://192.168.1.1/a.png", "http://[::1]/a.png"]) {
    const calls = []
    await assert.rejects(
      () => normalizeMessages(
        [{ role: "user", content: [{ type: "image_url", image_url: { url } }] }],
        async () => { calls.push(1); throw new Error("不应出网") },
      ),
      InvalidImageError,
    )
    assert.equal(calls.length, 0, url)
  }
})

test("域名解析到内网同样拦截（DNS 预检）", async () => {
  const calls = []
  await assert.rejects(
    () => normalizeMessages(
      [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://example.com/a.png" } }] }],
      async () => { calls.push(1); throw new Error("不应出网") },
      PRIVATE_LOOKUP,
    ),
    InvalidImageError,
  )
  assert.equal(calls.length, 0)
})

test("携带账号信息的图片 URL 拒绝", async () => {
  await assert.rejects(
    () => normalizeMessages([{ role: "user", content: [{ type: "image_url", image_url: { url: "https://user:pass@93.184.216.34/a.png" } }] }]),
    InvalidImageError,
  )
})

test("下载禁止重定向，重定向按失败处理", async () => {
  let seen
  await assert.rejects(
    () => normalizeMessages(
      [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://example.com/a.png" } }] }],
      async (url, init) => { seen = init; throw new TypeError("redirect mode is set to error") },
      PUBLIC_LOOKUP,
    ),
    InvalidImageError,
  )
  assert.equal(seen.redirect, "error")
})

test("合法 data URI 重编码后值不变；非 base64 data URI 拒绝", async () => {
  const [message] = await normalizeMessages([
    { role: "user", content: [{ type: "image_url", image_url: { url: DATA_URI } }] },
  ])
  assert.equal(message.content[0].image_url.url, DATA_URI)
  await assert.rejects(
    () => normalizeMessages([{ role: "user", content: [{ type: "image_url", image_url: { url: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'/>" } }] }]),
    InvalidImageError,
  )
})

test("超过 20 MiB 的 data URI 同样被上限拦截", async () => {
  const huge = "A".repeat(Math.ceil((20 * 1024 * 1024) / 3) * 4 + 8)
  await assert.rejects(
    () => normalizeMessages([{ role: "user", content: [{ type: "image_url", image_url: { url: `data:image/png;base64,${huge}` } }] }]),
    InvalidImageError,
  )
})

// issue #34：DNS 过滤 / sinkhole 会把同一域名解析成「N 条公网 + 若干条 0.0.0.0」。
// 逐条否决会把完全正常的外链图一起拦掉，所以只在**一条公网记录都没有**时才拒。

test("解析结果混进 0.0.0.0（DNS sinkhole）时放行 —— 只要还有一条公网记录", async () => {
  const mixedLookup = async () => [
    { address: "2606:4700::6810:84e5", family: 6 },
    { address: "0.0.0.0", family: 4 },
  ]
  const calls = []
  const messages = await normalizeMessages(
    [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://cdn.example.com/a.png" } }] }],
    async (url) => {
      calls.push(url)
      return new Response(Buffer.from(PNG, "base64"), {
        status: 200,
        headers: { "content-type": "image/png" },
      })
    },
    mixedLookup,
  )
  assert.equal(calls.length, 1, "有公网记录就该照常下载")
  assert.equal(messages[0].content[0].image_url.url, DATA_URI)
})

test("解析结果全是保留地址时仍然拒（SSRF 面不变）", async () => {
  const calls = []
  await assert.rejects(
    () => normalizeMessages(
      [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://example.com/a.png" } }] }],
      async () => { calls.push(1); throw new Error("不应出网") },
      async () => [
        { address: "0.0.0.0", family: 4 },
        { address: "127.0.0.1", family: 4 },
      ],
    ),
    InvalidImageError,
  )
  assert.equal(calls.length, 0)
})

function bigPngDataUri(rawBytes) {
  const header = Buffer.from(PNG, "base64")
  const payload = Buffer.alloc(rawBytes, 0x41)
  return `data:image/png;base64,${Buffer.concat([header, payload]).toString("base64")}`
}

test("pruneHistoricalImages：总大小未超阈值时原样返回原数组引用", () => {
  const messages = [
    { role: "user", content: [{ type: "image_url", image_url: { url: "data:image/png;base64," + "A".repeat(100) } }] },
    { role: "tool", tool_call_id: "c1", content: [{ type: "image_url", image_url: { url: "data:image/png;base64," + "B".repeat(100) } }] },
  ]
  const out = pruneHistoricalImages(messages, { triggerBytes: 500, targetBytes: 300 })
  assert.equal(out, messages)
})

test("pruneHistoricalImages：多轮超限只保留连续最新历史并保留 tool_call_id 与消息顺序", () => {
  const mk = (ch) => `data:image/png;base64,${ch.repeat(100)}` // 122 bytes each
  const img1 = mk("1")
  const img2 = mk("2")
  const img3 = mk("3")
  const img4 = mk("4")
  const messages = [
    { role: "user", content: [{ type: "text", text: "m0" }, { type: "image_url", image_url: { url: img1 } }] },
    { role: "tool", tool_call_id: "call_1", content: [{ type: "image_url", image_url: { url: img2 } }] },
    { role: "user", content: [{ type: "text", text: "m2" }] },
    { role: "tool", tool_call_id: "call_2", content: [{ type: "image_url", image_url: { url: img3 } }] },
    { role: "user", content: [{ type: "image_url", image_url: { url: img4 } }] },
  ]
  // total = 488 > 350; target = 260 fits img4 (122) + img3 (122) = 244, stops before img2
  const out = pruneHistoricalImages(messages, { triggerBytes: 350, targetBytes: 260 })
  assert.equal(out.length, 5)
  assert.equal(out[2], messages[2], "无图消息应保留原引用")
  assert.deepEqual(out[0].content[0], { type: "text", text: "m0" })
  assert.deepEqual(out[0].content[1], { type: "text", text: PRUNED_IMAGE_PLACEHOLDER })
  assert.equal(out[1].tool_call_id, "call_1")
  assert.deepEqual(out[1].content, [{ type: "text", text: PRUNED_IMAGE_PLACEHOLDER }])
  assert.equal(out[3].tool_call_id, "call_2")
  assert.equal(out[3].content[0].image_url.url, img3)
  assert.equal(out[4].content[0].image_url.url, img4)
})

test("pruneHistoricalImages：最新带图消息内的多张附件在 triggerBytes 内全部保留", () => {
  const mk = (ch) => `data:image/png;base64,${ch.repeat(100)}` // 122 bytes each
  const oldImg = mk("0")
  const latestA = mk("a")
  const latestB = mk("b")
  const latestC = mk("c")
  const messages = [
    { role: "user", content: [{ type: "image_url", image_url: { url: oldImg } }] },
    {
      role: "user",
      content: [
        { type: "image_url", image_url: { url: latestA } },
        { type: "image_url", image_url: { url: latestB } },
        { type: "image_url", image_url: { url: latestC } },
      ],
    },
  ]
  // total = 488 > 400; target = 200 (< 366), latest message sum 366 <= 400 -> keep all 3 latest, prune oldImg
  const out = pruneHistoricalImages(messages, { triggerBytes: 400, targetBytes: 200 })
  assert.deepEqual(out[0].content, [{ type: "text", text: PRUNED_IMAGE_PLACEHOLDER }])
  assert.equal(out[1].content[0].image_url.url, latestA)
  assert.equal(out[1].content[1].image_url.url, latestB)
  assert.equal(out[1].content[2].image_url.url, latestC)
})

test("pruneHistoricalImages：单张大于 triggerBytes 的合法图片不裁剪；超过 20 MiB 仍报 InvalidImageError", async () => {
  const singleOver4M = bigPngDataUri(4 * 1024 * 1024)
  assert.ok(singleOver4M.length > 4 * 1024 * 1024)
  const messages = [{ role: "user", content: [{ type: "image_url", image_url: { url: singleOver4M } }] }]
  assert.equal(pruneHistoricalImages(messages), messages)

  const huge = "A".repeat(Math.ceil((20 * 1024 * 1024) / 3) * 4 + 8)
  await assert.rejects(
    () => normalizeMessages([{ role: "user", content: [{ type: "image_url", image_url: { url: `data:image/png;base64,${huge}` } }] }]),
    InvalidImageError,
  )
})

test("loader：超过 4 MiB 的多轮历史图片会自动裁剪并移除旧 content-length", async () => {
  const calls = []
  const real = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    calls.push({ url: String(input), init })
    return new Response(JSON.stringify({ id: "chatcmpl-pruned", choices: [] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })
  }
  try {
    // 每张约 1.13 MB data URI，4 张共约 4.52 MB > 4 MiB；裁剪后保留最新 2 张（约 2.26 MB <= 2.5 MiB）
    const img1 = bigPngDataUri(850_000)
    const img2 = bigPngDataUri(850_000)
    const img3 = bigPngDataUri(850_000)
    const img4 = bigPngDataUri(850_000)
    const originalBody = JSON.stringify({
      model: "hy4",
      stream: false,
      messages: [
        { role: "tool", tool_call_id: "t1", content: [{ type: "image_url", image_url: { url: img1 } }] },
        { role: "tool", tool_call_id: "t2", content: [{ type: "image_url", image_url: { url: img2 } }] },
        { role: "tool", tool_call_id: "t3", content: [{ type: "image_url", image_url: { url: img3 } }] },
        { role: "tool", tool_call_id: "t4", content: [{ type: "image_url", image_url: { url: img4 } }] },
      ],
    })
    assert.ok(originalBody.length > 4 * 1024 * 1024)

    const loader = await loaderHook()(async () => AUTH)
    const response = await loader.fetch(CHAT_URL, {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": String(originalBody.length) },
      body: originalBody,
    })
    assert.equal(response.status, 200)
    assert.equal(calls.length, 1)
    assert.ok(calls[0].init.body.length < 4 * 1024 * 1024, "出站体积应降到 4 MiB 以下")
    assert.equal(calls[0].init.headers["content-length"], undefined)
    assert.equal(calls[0].init.headers["Content-Length"], undefined)

    const sent = JSON.parse(calls[0].init.body)
    // flattenToolHistory：role:"tool" 换成 user，content 数组保留，前后各包一个文本块
    assert.equal(sent.messages[0].role, "user")
    assert.equal(sent.messages[0].content[0].text, "<tool_result id=t1>")
    assert.deepEqual(sent.messages[0].content[1], { type: "text", text: PRUNED_IMAGE_PLACEHOLDER })
    assert.equal(sent.messages[0].content[2].text, "</tool_result>")
    assert.equal(sent.messages[1].content[0].text, "<tool_result id=t2>")
    assert.deepEqual(sent.messages[1].content[1], { type: "text", text: PRUNED_IMAGE_PLACEHOLDER })
    assert.match(sent.messages[2].content[1].image_url.url, /^data:image\/png;base64,/)
    assert.match(sent.messages[3].content[1].image_url.url, /^data:image\/png;base64,/)
  } finally {
    globalThis.fetch = real
  }
})
