// ④ auth.loader —— 接管所有出站请求
//
// 这里只做四件事：
//   1. 每次请求**现签一个 uskey**（同一 uskey 只给 2 次，第 3 次 403）
//   2. 换成这个账号的 Ual-Access-* 头（模型网关不认 Bearer，只认这套）
//   3. 把「模型不可用」翻成 404、「登录失效」翻成 401 + X-Magpie-Sign-In: expired
//   4. **把 Response 原样交回去** —— 绝不在 fetch 里读流（读了就是「只有第一段就结束」）
//
// ⚠ 实测：把 UAL 签名头（md5 body+ts+accessKey+nonce）加到模型网关上是**错的** ——
//   会从 403 风控变成 401 登录态过期。那套只用于 /v3/*。

import { BASE_V1, DEFAULT_MODEL, DISPLAY_BY_SLOT, PROVIDER, canonicalModelId, isUnavailableModel, FIRST_LINE_OPTION_KEY } from "../context.mjs"
import { llmHeaders } from "../marvis/protocol.mjs"
import { rotateQimei } from "../marvis/fingerprint.mjs"
import { normalizeTools } from "../marvis/tool-schema.mjs"
import { InvalidImageError, normalizeMessages, pruneHistoricalImages } from "../marvis/images.mjs"
import { randomBytes } from "node:crypto"

/**
 * 上游说「模型不行」的信号 —— 只收**模型级**的，映射成 404（搁置这个模型，不打死账号）。
 *
 * ⚠ `4130001` = `无效模型id`（请求体里的 model 不是注册表里的槽位）。
 * ⚠ `5104002` 是 **RPC 500**，这个业务码本身不等于模型失效 —— 不能加进来：
 *   把 5104002 全局映射成 404 会把正常模型的上游抖动误判成「模型不可用」，
 *   能用的模型和账号都会被标成失效。
 */
const MODEL_ISSUE =
  /model.*not (found|exist|allowed|available)|no such model|不支持.*模型|模型.*(不存在|未开通|不可用)|无效模型\s*id|4130001|4100402/i

/** 风控（uskey 配额用完 / 缺 MarvisExt）—— 可重试，但要换新 uskey */
const RISK_BLOCK = /4100404|风控拦截/

/** 登录态过期 */
const AUTH_EXPIRED = /4100403|登录态过期|未登录/

/** `main-auto` 在简单/闲聊轮次会路由到小窗口的 `default`（Hy4）并触发 3000100；切到此防降级槽位重试一次 */
const MAIN_AUTO_SLOT = "main-auto"
const ANTIDOWNGRADE_SLOT = "deepseek-v4-pro-external"
const DOWNGRADE_INPUT_ERROR = /\b3000100\b|max input token error/i

/** 一次请求最多打几次上游（防呆；正常路径最多 3 次：4100404 → 换 qimei → 4100406 → 降级 → 200） */
const MAX_UPSTREAM_ATTEMPTS = 8
/** 一次请求最多轮换几次 qimei36（上游对同一个 qimei36 只认 2 次请求，重试链上会被用光） */
const MAX_QIMEI_ROTATIONS = 4
/** 撞到 4100406 之后多久之内直接按「system 会被拦」处理（毫秒） */
const SYSTEM_BLOCKED_TTL_MS = 10 * 60 * 1000
/** 4100404 风控后的本地冷却：冷却期内不再打上游（每打一次都可能续期风控） */
const RISK_COOLDOWN_MS = 5 * 60 * 1000

/**
 * Marvis 的内容过滤拦的是「**system 首行 + 词对 + 单个空格**」（issue #22 / #26）。
 *
 * 2026-11-15 首次定位 + 2026-11-16 复测（直打上游，只换 system prompt 第一句）：
 *
 *   `You are an AI agent powered by DeepSeek Harness.`      → 403 非法请求
 *   中文写法（由 DeepSeek Harness 驱动…）                    → 403 非法请求
 *   全小写同一句                                             → 403（大小写不敏感）
 *   句末加 ! 或 ,                                            → 403（句末符号无效）
 *   同一句放第 2 行 / 行内带前缀 / user 或 assistant 角色     → 200
 *   `DeepSeek-Harness` / `DeepSeek — Harness`               → 200（词间插字符放行）
 *
 * ⇒ 判据是「首行里的词对」，不是「整句模板」。只认英文整句会漏掉中文与本地化写法 ——
 *   它们照样 403，而且因为不命中模板，连 content_filtered 诊断都不会触发，
 *   用户看到的仍是宿主那句「API 密钥无效」。
 */
/**
 * 上游内容过滤拦截时的**统一**提示（本插件自己的 403 文案，不发给上游）。
 *
 * ⚠ 措辞必须同时成立三件事：
 *   ① 性质是内容过滤，不是密钥或登录（否则用户去重登，白折腾）；
 *   ② 说明**怎么自己解决** —— 首行是用户自己的事，插件只负责把它写进去；
 *   ③ 给出「还是被拦」时的上报动作（把首行带到群里）。
 * ⚠ 不要把「改哪一句」写死成唯一修法：不同客户端首句不同（issue #38 的 ZCode 提示词不可配置，
 *   用户侧根本没有可改的地方），写死一家会在别家命中时把人带偏。
 */
const CONTENT_FILTER_HINT =
  "上游内容过滤拦截（403 非法请求，不是密钥或登录问题）。" +
  "2026-12-29 起上游不再只拦「首行身份句」—— 任何非空的 system / developer 消息都会被拦" +
  "（与内容无关），插件已自动把 system 降级成 user 消息重发；若仍被拦，把 system 首行原样带到 QQ 群 451129479。" +
  "也可以继续在设置 → 插件 → 本插件「选项」的「提示词首行替换」里写自己的首句。"

// ── 首行兜底（插件选项 firstLine）────────────────────────────────────
//
// 为什么要有它：上游拦的是「system 首行里的身份词对」，而**哪句能过一直在变** ——
// 我们把一句句首行加进白名单，换来的是它们很快也被拦。所以不再替用户猜：
// 首行由用户自己写（选项「提示词首行替换」），插件只负责把它写进去。
// 兜底句不含任何 agent 产品名（`You are Marvis, Tencent's AI assistant.` 实测 200），
// 它能过；代价是模型不知道自己是哪个客户端，所以**默认只在被拦之后才用**（mode=blocked）。
//
// 两个开关由 **magpie 渲染在供应商卡片里**（`auth.options`，见 context.mjs 的 PLUGIN_OPTIONS），
// 用户在编辑器里点 Off/On 即生效，插件用 `input.magpie.option("marvis", key)` 读，
// **不用重启**（magpie 每次调用都现读）：
//
//   first_line_fallback（默认开）被拦时换兜底句重试一次 → blocked
//   first_line_always  （默认关）每个请求都换首行        → always
//   两个都关                                            → off（一个字节都不改）
//
// 首行文本来自插件选项的 JSON，**就一个键**（`magpie.options` = `{"text": "…"}`）：
// 设置 → 插件 → 本插件那一行的「选项」框里直接改那句话。只留一个键是有意的 ——
// 那个框是 magpie 的通用 JSON 编辑器（值必须是对象，写字符串会被拒），键越少越好改。
// 老版本存下的 `{ "firstLine": { "text": "…", "mode": "…" } }` 仍然读。
// 留空 = 内置兜底句。整行替换：只换 system 消息的第一行，第二行起原样。

/** 内置兜底首行：不含任何 agent 产品名（实测 200） */
const FALLBACK_FIRST_LINE = "You are Marvis, Tencent's AI assistant."


/**
 * 读一次「首行改写」配置。
 *
 * 开关从 magpie 现读（`input.magpie.option(provider, key)`，用户点一下就到，不用重启）；
 * 文本从插件选项的 JSON 读（`magpie.options.firstLine.text`）。任何形状不对的值都退回默认
 * （fallback 开 + 内置兜底句），绝不因为配置写错而让请求失败。
 *
 * @param {unknown} input   magpie 给插件的 input（`input.magpie.option` 在里面）
 * @param {unknown} options 插件选项（设置页那个 JSON）
 * @returns {{ mode: "off" | "blocked" | "always", text: string }}
 */
function firstLineOption(input, options) {
  let opts = options
  if (typeof opts === "string") {
    try {
      opts = JSON.parse(opts)
    } catch {
      opts = {}
    }
  }
  // 新形状：{"提示词首行替换": "…"}（键名就是给人看的字段名）；
  // 0.2.50 用的是 {"text": "…"}，0.2.49 及以前是 {"firstLine": {"text": "…"}} —— 都还读
  const raw =
    typeof opts?.[FIRST_LINE_OPTION_KEY] === "string"
      ? { text: opts[FIRST_LINE_OPTION_KEY] }
      : typeof opts?.text === "string"
        ? opts
        : opts?.firstLine
  const text =
    typeof raw?.text === "string" && raw.text.trim()
      ? raw.text.trim().replace(/\s*\n\s*/g, " ")
      : FALLBACK_FIRST_LINE
  // 开关：用户的值 → 插件默认。读不到（老 magpie / 抛错）就当默认
  const switched = (key, fallback) => {
    try {
      const v = input?.magpie?.option?.(PROVIDER, key)
      return typeof v === "boolean" ? v : fallback
    } catch {
      return fallback
    }
  }
  const always = switched("first_line_always", false)
  const blocked = switched("first_line_fallback", true)
  const mode = always ? "always" : blocked ? "blocked" : "off"
  return { mode, text }
}

/**
 * 把 system 消息的**第一行**整行换掉（第二行起原样）。
 *
 * 只动第一条 system 消息 —— 再往后的 system 不是身份句的常见位置，改了反而多余。
 * 没有 system 消息时原样返回（调用方据此判断有没有改动）。
 *
 * @param {unknown} messages
 * @param {string} text
 * @returns {unknown}
 */
function withFirstLine(messages, text) {
  if (!Array.isArray(messages)) return messages
  let touched = false
  const out = messages.map((message) => {
    if (touched) return message
    if (!message || typeof message !== "object") return message
    if (message.role !== "system" || typeof message.content !== "string") return message
    touched = true
    const line = firstLineOf(message.content)
    return { ...message, content: text + message.content.slice(line.length) }
  })
  return touched ? out : messages
}

/**
 * 把 system 提示词的**第一行**换成 `text` —— 三种协议一次覆盖。
 *
 *   chat（/v1/chat/completions）        `messages[]` 里第一条 `role: "system"`
 *   responses（/v1/responses）          顶层 `instructions`（字符串）
 *   anthropic（/v1/messages）           顶层 `system`：字符串，或 `[{type:"text", text}]` 数据块
 *
 * 为什么三处都要看：magpie 会把客户的协议折成 provider 的 chat 上游，但**折法不止一种**
 * （issue #62：Claude Desktop 走 /v1/messages 时 always 选项等于空操作）。
 * 抓到哪处换哪处，其余字段一个字节不动；都没命中就把原对象原样返回（调用方靠引用判「有没有改」）。
 *
 * 来历：#62 由 @zhey80 定位（同一模型只改首行长度，比对 usage.jsonl 的 up_bytes 差值 = 多加的字符数，
 * 证明首行没被替换）。
 *
 * @param {object} json  请求体
 * @param {string} text  要写进去的第一行（整行替换，行内其余内容与后续行不动）
 * @returns {object} 改过的**新对象**，或原对象（没得改）
 */
function withFirstLineInBody(json, text) {
  if (!json || typeof json !== "object") return json
  let out = json
  let changed = false

  const messages = withFirstLine(out.messages, text)
  if (messages !== out.messages) {
    out = { ...out, messages }
    changed = true
  }

  if (typeof out.instructions === "string" && out.instructions.trim()) {
    const line = firstLineOf(out.instructions)
    const next = text + out.instructions.slice(line.length)
    if (next !== out.instructions) {
      out = { ...out, instructions: next }
      changed = true
    }
  }

  if (typeof out.system === "string" && out.system.trim()) {
    const line = firstLineOf(out.system)
    const next = text + out.system.slice(line.length)
    if (next !== out.system) {
      out = { ...out, system: next }
      changed = true
    }
  } else if (Array.isArray(out.system)) {
    let done = false
    const blocks = out.system.map((block) => {
      if (done || !block || typeof block !== "object") return block
      if (block.type !== "text" || typeof block.text !== "string") return block
      done = true
      const line = firstLineOf(block.text)
      return { ...block, text: text + block.text.slice(line.length) }
    })
    if (done) {
      out = { ...out, system: blocks }
      changed = true
    }
  }

  return changed ? out : json
}

/**
 * 请求体里**当前**那行 system 首行（三处协议都看）。
 *
 * 403 兜底重试要先问一句「是不是已经是用户那句了」—— 已经是就别再白打一次。
 *
 * @param {object} json
 * @returns {string}
 */
function firstLineInBody(json) {
  if (!json || typeof json !== "object") return ""
  const messages = Array.isArray(json.messages) ? json.messages : []
  for (const message of messages) {
    if (!message || message.role !== "system") continue
    const text = typeof message.content === "string" ? message.content : ""
    if (text.trim()) return firstLineOf(text).trim()
  }
  if (typeof json.instructions === "string" && json.instructions.trim()) {
    return firstLineOf(json.instructions).trim()
  }
  if (typeof json.system === "string" && json.system.trim()) return firstLineOf(json.system).trim()
  if (Array.isArray(json.system)) {
    for (const block of json.system) {
      if (!block || typeof block !== "object" || block.type !== "text") continue
      if (typeof block.text === "string" && block.text.trim()) return firstLineOf(block.text).trim()
    }
  }
  return ""
}

// ── system → user 降级（2026-12-29 上游 4100406 新规）──────────────────
//
// 2026-12-29 直打上游实测（只改 messages 的 role，其余一个字节不动）：
//   system 非空（任意文字，"hi" 也算）      → 403 {"code":4100406,"msg":"非法请求"}
//   developer 非空                          → 403 {"code":4100406,"msg":"非法请求"}
//   system 为空串 / 只有空白                 → 200
//   user 角色里的同一段文字（含身份句）        → 200
// ⇒ 上游不再看「首行词对」，而是只要消息里有非空的 system / developer 就拒。
//   被拦后把 system 正文并进第一条 user 消息（保持 user/assistant 交替）再重试一次。

/** 把 content（字符串或 content-block 数组）里的文本抽出来 */
function textOfContent(content) {
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return ""
  return content
    .map((block) => (block && typeof block === "object" && typeof block.text === "string" ? block.text : ""))
    .filter((t) => t !== "")
    .join("\n")
}

/** 把 sysText 并进第一条 user 消息（没有 user 消息就补一条在最前面）；返回新数组 */
function mergeSystemIntoFirstUser(messages, sysText, blockType = "text") {
  const out = messages.slice()
  const i = out.findIndex((m) => m && typeof m === "object" && m.role === "user")
  if (i < 0) {
    out.unshift({ role: "user", content: sysText })
    return out
  }
  const user = out[i]
  if (typeof user.content === "string") {
    out[i] = { ...user, content: sysText + "\n\n" + user.content }
  } else if (Array.isArray(user.content)) {
    out[i] = { ...user, content: [{ type: blockType, text: sysText }, ...user.content] }
  } else {
    out[i] = { ...user, content: sysText }
  }
  return out
}

/**
 * 把 system / developer 消息降级成 user 消息（三种协议都处理）。
 *
 *   chat（messages[]）          role=system / developer 的消息并进第一条 user
 *   Anthropic（顶层 system）     字符串或 text 数据块数组并进第一条 user
 *   responses（顶层 instructions）并进 input（字符串 / 数组第一条 user）
 *
 * @param {object} json 请求体
 * @returns {object} 改过的**新对象**，或原对象（没得改）
 */
function demoteSystemToUser(json) {
  if (!json || typeof json !== "object") return json
  let out = json
  let changed = false

  // chat: messages[] 里的 system / developer
  if (Array.isArray(out.messages)) {
    const sysTexts = []
    const rest = []
    for (const m of out.messages) {
      if (m && typeof m === "object" && (m.role === "system" || m.role === "developer")) {
        const text = textOfContent(m.content)
        if (text.trim()) sysTexts.push(text)
      } else {
        rest.push(m)
      }
    }
    if (sysTexts.length > 0) {
      out = { ...out, messages: mergeSystemIntoFirstUser(rest, sysTexts.join("\n\n"), "text") }
      changed = true
    }
  }

  // Anthropic：顶层 system（字符串或 text 数据块数组）
  if (typeof out.system === "string" && out.system.trim()) {
    const sysText = out.system
    const { system: _drop, ...rest } = out
    out = Array.isArray(rest.messages)
      ? { ...rest, messages: mergeSystemIntoFirstUser(rest.messages, sysText, "text") }
      : { ...rest, messages: [{ role: "user", content: sysText }] }
    changed = true
  } else if (Array.isArray(out.system)) {
    const sysText = textOfContent(out.system)
    if (sysText.trim()) {
      const { system: _drop, ...rest } = out
      out = Array.isArray(rest.messages)
        ? { ...rest, messages: mergeSystemIntoFirstUser(rest.messages, sysText, "text") }
        : { ...rest, messages: [{ role: "user", content: sysText }] }
      changed = true
    }
  }

  // Responses：顶层 instructions
  if (typeof out.instructions === "string" && out.instructions.trim()) {
    const sysText = out.instructions
    const { instructions: _drop, ...rest } = out
    if (typeof rest.input === "string") {
      out = { ...rest, input: sysText + "\n\n" + rest.input }
    } else if (Array.isArray(rest.input)) {
      out = { ...rest, input: mergeSystemIntoFirstUser(rest.input, sysText, "input_text") }
    } else {
      out = { ...rest, input: [{ role: "user", content: sysText }] }
    }
    changed = true
  }

  return changed ? out : json
}

// ── tools → 提示词文本模拟（2027-01-01 上游 4100406 新规）────────────────
//
// 2027-01-01 直打上游实测（其它字段一个字节不动，所有模型都一样）：
//   tools 非空（任意 schema）              → 403 {"code":4100406,"msg":"非法请求"}
//   tools: []（空数组）                     → 200
//   "Tools"（大写键）                       → 200，但模型收不到工具（只是绕过了检查）
//   functions / extra_body.tools            → 200，同样不生效
//   system 为空 + tools 非空                → 仍 403
// ⇒ 上游把「带工具定义的请求」整类拒了。做法：把工具定义写进提示词文本，
//   模型用 <tool_call>{...}</tool_call> 输出调用，插件再把响应翻译回 OpenAI 的 tool_calls。

/** <tool_call>…</tool_call> 块（全局正则；用前记得把 lastIndex 归零） */
const TOOL_CALL_RE = /<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/g

/** 从请求体里取出工具定义（兼容 chat 的 tools[].function 与扁平写法） */
function toolDefsOf(tools) {
  if (!Array.isArray(tools)) return []
  const defs = []
  for (const t of tools) {
    if (!t || typeof t !== "object") continue
    const fn = t.function && typeof t.function === "object" ? t.function : t
    if (typeof fn.name !== "string" || !fn.name) continue
    defs.push({
      name: fn.name,
      description: typeof fn.description === "string" ? fn.description : "",
      parameters: fn.parameters ?? { type: "object", properties: {} },
    })
  }
  return defs
}

/** 把工具定义写成提示词里的一段协议说明 */
function toolInstruction(defs) {
  return [
    "# Tools",
    "You can call the following tools. Their definitions (JSON Schema) are:",
    JSON.stringify(defs),
    "",
    "When you decide to call a tool, output ONLY one or more tool calls in exactly this format, with no other text:",
    "<tool_call>",
    '{"name": "tool_name", "arguments": {"arg": "value"}}',
    "</tool_call>",
    "",
    "Rules:",
    '- "arguments" must be a JSON object matching the tool\'s parameters schema.',
    "- You may output multiple <tool_call> blocks, one per call.",
    "- Do not wrap the blocks in code fences. Do not add explanations around them.",
    "- If no tool is needed, reply normally as text.",
  ].join("\n")
}

/** 把一段文本插到第一条 user 消息的最前面（没有 user 消息就补一条） */
function injectTextIntoFirstUser(messages, text, blockType = "text") {
  const out = messages.slice()
  const i = out.findIndex((m) => m && typeof m === "object" && m.role === "user")
  if (i < 0) {
    out.unshift({ role: "user", content: text })
    return out
  }
  const u = out[i]
  if (typeof u.content === "string") out[i] = { ...u, content: text + "\n\n" + u.content }
  else if (Array.isArray(u.content)) out[i] = { ...u, content: [{ type: blockType, text }, ...u.content] }
  else out[i] = { ...u, content: text }
  return out
}

/**
 * 把 chat 请求里的 tools 改写成提示词文本（返回新对象；没有 tools 或形状不认识时原样返回）。
 * 同时去掉 tools / tool_choice / parallel_tool_calls / functions / function_call ——
 * 上游只要看到非空 tools 就回 4100406。
 */
function emulateTools(json) {
  if (!json || typeof json !== "object") return json
  const defs = toolDefsOf(json.tools)
  if (!defs.length || !Array.isArray(json.messages)) return json
  const instr = toolInstruction(defs)
  const {
    tools: _t,
    tool_choice: _c,
    parallel_tool_calls: _p,
    functions: _f,
    function_call: _fc,
    ...rest
  } = json
  return { ...rest, messages: injectTextIntoFirstUser(json.messages, instr, "text") }
}

// ── 工具历史摊平（4100406 续：历史里的 tool_calls / role:"tool" 也拦）────────
//
// loader-debug.log：403 的请求全是 payloadHasTools=false、payloadHasToolCall=true。
// tools 已由 emulateTools 转成提示词、system 已由 demoteSystemToUser 降级，
// 但 assistant.tool_calls 与 role:"tool" 原样留在 messages 里。
// 上游只收 system/user/assistant，且 assistant 上不许有 tool_calls 字段。
// 做法：tool_calls 摊成 <tool_call> 文本（与响应端 parseToolCallsFromText 同格式），
//       role:"tool" 改成 user 的 <tool_result> 文本。

function flattenToolHistory(json) {
  if (!json || typeof json !== "object" || !Array.isArray(json.messages)) return json
  let changed = false
  const messages = json.messages.map((m) => {
    if (!m || typeof m !== "object") return m
    const rawCalls =
      Array.isArray(m.tool_calls) && m.tool_calls.length
        ? m.tool_calls
        : m.function_call && typeof m.function_call === "object"
          ? [{ function: m.function_call }]
          : null
    if (rawCalls) {
      const blocks = rawCalls
        .map((c) => {
          const fn = c && typeof c === "object" ? (c.function && typeof c.function === "object" ? c.function : c) : {}
          let args = fn.arguments ?? {}
          if (typeof args === "string") {
            try {
              args = JSON.parse(args)
            } catch {
              args = { input: args }
            }
          }
          return "<tool_call>\n" + JSON.stringify({ name: fn.name ?? "", arguments: args }) + "\n</tool_call>"
        })
        .join("\n")
      const { tool_calls: _tc, function_call: _fc, ...rest } = m
      if (Array.isArray(rest.content)) {
        rest.content = [...rest.content, { type: "text", text: blocks }]
      } else {
        const prev = typeof rest.content === "string" ? rest.content : ""
        rest.content = prev ? prev + "\n" + blocks : blocks
      }
      changed = true
      return rest
    }
    if (m.role === "tool" || m.role === "function") {
      const id = m.tool_call_id || m.name || ""
      const open = `<tool_result${id ? ` id=${id}` : ""}>`
      const close = "</tool_result>"
      changed = true
      // content 是数组（可能带图片）时保留块结构，只把角色换成 user 并包上文本标签
      if (Array.isArray(m.content)) {
        return { role: "user", content: [{ type: "text", text: open }, ...m.content, { type: "text", text: close }] }
      }
      const body = textOfContent(m.content)
      return { role: "user", content: `${open}\n${body}\n${close}` }
    }
    return m
  })
  return changed ? { ...json, messages } : json
}

/** 从模型输出文本里解析出工具调用（<tool_call> 块 / 整段 JSON）；没有返回 null */
function parseToolCallsFromText(text) {
  if (typeof text !== "string") return null
  const calls = []
  const pushObj = (obj) => {
    if (!obj) return
    if (Array.isArray(obj)) {
      for (const x of obj) pushObj(x)
      return
    }
    if (typeof obj !== "object") return
    if (Array.isArray(obj.tool_calls)) {
      for (const c of obj.tool_calls) pushObj(c)
      return
    }
    if (Array.isArray(obj.calls)) {
      for (const c of obj.calls) pushObj(c)
      return
    }
    const name = typeof obj.name === "string" ? obj.name : typeof obj.tool === "string" ? obj.tool : ""
    if (!name) return
    let args = obj.arguments ?? obj.parameters ?? obj.args ?? obj.input ?? {}
    if (typeof args === "string") {
      try {
        args = JSON.parse(args)
      } catch {
        args = { input: args }
      }
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) args = {}
    calls.push({ name, arguments: args })
  }
  let m
  TOOL_CALL_RE.lastIndex = 0
  while ((m = TOOL_CALL_RE.exec(text))) {
    const body = m[1].trim()
    try {
      pushObj(JSON.parse(body))
    } catch {
      /* 块里的 JSON 坏了就跳过 */
    }
  }
  if (calls.length) return calls
  // 整段就是一个 JSON（可能被 ``` 包着）
  let t = text.trim()
  if (t.startsWith("```")) t = t.replace(/^```[a-zA-Z]*\s*/, "").replace(/\s*```$/, "").trim()
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      pushObj(JSON.parse(t))
    } catch {
      /* ignore */
    }
  }
  return calls.length ? calls : null
}

/** 去掉文本里的 <tool_call> 块后剩下的部分（没有就返回空串） */
function textWithoutToolCalls(text) {
  if (typeof text !== "string") return ""
  TOOL_CALL_RE.lastIndex = 0
  return text.replace(TOOL_CALL_RE, "").trim()
}

function newToolCallId() {
  return "call_" + randomBytes(12).toString("hex")
}

/** 非流式：把 choices[0].message.content 里的 <tool_call> 块翻成 message.tool_calls */
function rewriteToolCallJson(text) {
  let j
  try {
    j = JSON.parse(text)
  } catch {
    return text
  }
  const ch = j?.choices?.[0]
  const msg = ch?.message
  if (!msg || typeof msg.content !== "string") return text
  const calls = parseToolCallsFromText(msg.content)
  if (!calls || !calls.length) return text
  const left = textWithoutToolCalls(msg.content)
  msg.content = left || null
  msg.tool_calls = calls.map((c) => ({
    id: newToolCallId(),
    type: "function",
    function: { name: c.name, arguments: JSON.stringify(c.arguments ?? {}) },
  }))
  ch.finish_reason = "tool_calls"
  return JSON.stringify(j)
}

/** 把解析出来的工具调用合成一段 OpenAI SSE 流（delta.tool_calls + finish_reason=tool_calls） */
function synthesizeToolCallSse(calls, content, meta, usage) {
  const base = {
    id: meta.id || "chatcmpl-" + randomBytes(8).toString("hex"),
    object: "chat.completion.chunk",
    created: meta.created || Math.floor(Date.now() / 1000),
    model: meta.model || "",
  }
  const out = []
  const left = textWithoutToolCalls(content)
  if (left) out.push({ ...base, choices: [{ index: 0, delta: { content: left }, finish_reason: null }] })
  calls.forEach((c, i) => {
    out.push({
      ...base,
      choices: [
        {
          index: 0,
          delta: { tool_calls: [{ index: i, id: newToolCallId(), type: "function", function: { name: c.name, arguments: "" } }] },
          finish_reason: null,
        },
      ],
    })
    out.push({
      ...base,
      choices: [
        {
          index: 0,
          delta: { tool_calls: [{ index: i, function: { arguments: JSON.stringify(c.arguments ?? {}) } }] },
          finish_reason: null,
        },
      ],
    })
  })
  const fin = { ...base, choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }] }
  if (usage) fin.usage = usage
  out.push(fin)
  return out.map((c) => `data: ${JSON.stringify(c)}\n\n`).join("") + "data: [DONE]\n\n"
}

/**
 * 流式：把上游 SSE 里的 <tool_call> 文本翻成 delta.tool_calls。
 *
 * 普通文本回复照旧流式透传（看到第一个非空白字符不是 `<` / `{` 就切回透传）；
 * 只有看起来像工具调用的回复才会整段缓冲到结束再合成。
 */
function rewriteToolCallStream(response) {
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  const encoder = new TextEncoder()
  const stream = new ReadableStream({
    async start(controller) {
      const emit = (s) => controller.enqueue(encoder.encode(s))
      let pending = ""
      let mode = "undecided" // undecided | passthrough | buffered
      const lines = []
      let content = ""
      const meta = { id: "", model: "", created: 0 }
      let usage = null

      const handleLine = (line) => {
        if (mode === "passthrough") {
          emit(line + "\n")
          return
        }
        lines.push(line)
        if (!line.startsWith("data:")) return
        const payload = line.slice(5).trim()
        if (!payload || payload === "[DONE]") return
        let ev = null
        try {
          ev = JSON.parse(payload)
        } catch {
          return
        }
        if (!meta.id && ev.id) {
          meta.id = ev.id
          meta.model = ev.model || ""
          meta.created = ev.created || 0
        }
        if (ev.usage) usage = ev.usage
        const ch = ev.choices?.[0]
        const delta = ch?.delta || {}
        if (typeof delta.content === "string" && delta.content.length > 0) {
          content += delta.content
          if (mode === "undecided") {
            const t = content.trimStart()
            if (t.length > 0) {
              if (t[0] === "<" || t[0] === "{") {
                mode = "buffered"
              } else {
                mode = "passthrough"
                for (const l of lines) emit(l + "\n")
                lines.length = 0
              }
            }
          }
        }
      }

      try {
        for (;;) {
          const { done, value } = await reader.read()
          if (done) break
          pending += decoder.decode(value, { stream: true })
          let idx
          while ((idx = pending.indexOf("\n")) >= 0) {
            const line = pending.slice(0, idx)
            pending = pending.slice(idx + 1)
            handleLine(line)
          }
        }
        pending += decoder.decode()
        if (pending.length) handleLine(pending)
      } catch (err) {
        controller.error(err)
        return
      }

      if (mode === "buffered") {
        const calls = parseToolCallsFromText(content)
        if (calls && calls.length) {
          // 原样保留非正文行（role 块 / reasoning_content 块 / 空行等），正文行与 finish 块换成合成的
          for (const l of lines) {
            if (!l.startsWith("data:")) {
              emit(l + "\n")
              continue
            }
            const payload = l.slice(5).trim()
            if (!payload || payload === "[DONE]") continue
            let ev = null
            try {
              ev = JSON.parse(payload)
            } catch {
              emit(l + "\n")
              continue
            }
            const ch = ev.choices?.[0]
            const delta = ch?.delta || {}
            const isContent = typeof delta.content === "string" && delta.content.length > 0
            if (!isContent && !(ch && ch.finish_reason)) emit(l + "\n")
          }
          emit(synthesizeToolCallSse(calls, content, meta, usage))
        } else {
          for (const l of lines) emit(l + "\n")
        }
      } else if (mode === "undecided") {
        for (const l of lines) emit(l + "\n")
      }
      controller.close()
    },
  })
  const headers = new Headers(response.headers)
  headers.delete("content-length")
  headers.delete("content-encoding")
  return new Response(stream, { status: response.status, headers })
}

/** 上游 200 之后：如果这次请求用了工具模拟，就把响应里的 <tool_call> 翻回 tool_calls */
async function rewriteEmulatedToolResponse(response) {
  const ct = response.headers.get("content-type") ?? ""
  if (/event-stream/i.test(ct) && response.body) return rewriteToolCallStream(response)
  const text = await response.text()
  return new Response(rewriteToolCallJson(text), { status: response.status, headers: response.headers })
}


/**
 * 构造一个错误 Response。
 * @param {number} status
 * @param {string} code
 * @param {string} message
 * @param {Record<string, string>} [headers]
 */
/** 请求头构造失败（uskey 现签）—— 与「连不上上游」不是一类故障，别混成同一个 503 */
class HeaderUnavailable extends Error {}

function errorResponse(status, code, message, headers = {}) {
  return new Response(JSON.stringify({ error: { type: "upstream_error", code, message } }), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}

/**
 * 把会被上游内容过滤拦下的身份句改写成能放行的形态。
 *
 * ⚠ 只改 system 消息**第一行**里的身份短语 —— 那是上游唯一会拦的位置；
 *   user / assistant 里的同一句上游本来就放行，改了反而是多余改动。
 * ⚠ 门禁不变：只把词间那一个空格换成连字符，其余字符一个都不碰；
 *   已经写成连字符 / 破折号的形态没有空格可换，仍然原样发出（0.2.30 的用例继续守着）。
 * ⚠ 返回**新数组**才表示改过 —— 调用方据此决定要不要重新序列化 body（并去掉 content-length）。
 *
 * @param {unknown} messages
 * @returns {unknown}
 */
function firstLineOf(text) {
  const cut = text.indexOf("\n")
  return cut < 0 ? text : text.slice(0, cut)
}

/**
 * 这次请求里的 system 首行 —— 403 兜底重试拿它跟用户自己那句比：一样就不再白试一次。
 *
 * @param {unknown} bodyString
 * @returns {string}
 */
function systemFirstLineOf(bodyString) {
  if (typeof bodyString !== "string") return ""
  let json = null
  try {
    json = JSON.parse(bodyString)
  } catch {
    return ""
  }
  return firstLineInBody(json)
}

// ⚠ 不要用 TABLE（`DISPLAY_BY_SLOT`）当准入集合。
//   TABLE 是**对外展示目录**，不是「上游可用集合」：`app-auto` / `file-auto` /
//   `computer-auto` / `browser-auto` 这类旧真实槽位不在 TABLE 里，上游却仍然 200。
//   拿 TABLE 做 allowlist 会把它们本地 404 掉（0.2.21 的事故）。
//   准入只查 `isUnavailableModel`（明确不可用名单，当前只有 `kimi-k2.5`），其余交给上游判。

/** 请求体里到底有没有指定模型（空 / null 的交回上游判） */
function hasModelId(value) {
  return value != null && String(value) !== ""
}

/**
 * 明确不可用的模型：**本地** 404，不出网、不 fallback。
 *
 * 只对 `isUnavailableModel` 命中名单的模型生效（当前只有 `kimi-k2.5`）。
 * TABLE 外的旧真实槽位不归这里管 —— 它们照常出网，可用性由上游响应决定。
 *
 * 为什么是 404 而不是 401/500（AGENTS 坑 6）：
 *   · 401 会被宿主当登录问题，failover 到**每一个账号**；
 *   · 500 会被当可重试的上游故障，同一个请求连打 8 次（kimi-k2.5 的 5104002 现场）；
 *   · 404 只搁置这个模型，文案把用户引导回模型列表里**真实模型名**的条目。
 */
function modelUnavailableResponse(id) {
  const example = DISPLAY_BY_SLOT[DEFAULT_MODEL] ?? DEFAULT_MODEL
  return errorResponse(
    404,
    "model_unavailable",
    `模型「${String(id).slice(0, 120)}」已被标记为持续不可用（上游稳定失败），` +
      `这次请求没有发往上游。请在模型列表里重新选择一个真实模型名条目（例如 ${example}）。`,
  )
}

/** 从账号凭据里取模型网关要的四件套 */
function credsOf(auth) {
  const meta = auth?.metadata ?? {}
  return {
    openid: String(meta.openid ?? auth?.uid ?? ""),
    accessToken: String(auth?.access ?? auth?.key ?? ""),
    guid: String(meta.guid ?? ""),
    loginType: String(meta.loginType ?? "1"),
  }
}

export function loaderHook(input, options = {}) {
  // 2026-12-29：上游 4100406 会拦下任何非空的 system / developer 消息（与内容无关）。
  // 撞上一次之后，在 SYSTEM_BLOCKED_TTL_MS 内直接把 system 降级成 user 再发 ——
  // 省掉一次必输的 403 往返（也省 qimei36 的 2 次配额）。每个 loaderHook 实例各一份，
  // 不跨实例串状态（测试里每个用例都新建 loader，不会互相影响）。
  let systemBlockedUntil = 0
  let riskBlockedUntil = 0
  return async (getAuth) => {
    const auth = await getAuth()
    const initialCreds = credsOf(auth)
    if (!initialCreds.accessToken || !initialCreds.openid) {
      return {}
    }

    return {
      baseURL: BASE_V1,
      apiKey: "placeholder",
      fetch: async (target, init) => {
        // ⚠ 每次请求都现读开关：magpie 的 option() 本来就是现查的，改了立刻生效
        const firstLine = firstLineOption(input, options)
        const url = typeof target === "string" ? target : target instanceof URL ? target.href : target.url

        // 非补全请求（/models 之类）原样放行 —— 上游没有这个端点，交给上层兜底。
        // 三种补全协议都要进来：/chat/completions、/messages（Anthropic）、/responses，
        // 否则那两种协议下「每个请求都改写首行」等于空操作（issue #62）。
        if (!/\/(?:chat\/completions|messages|responses)\b(?!\/)/.test(url)) {
          return fetch(target, init)
        }

        // 4100404 风控冷却：冷却期内直接回 503，不再打上游（风控按设备/出口判，打了只会续期）
        if (Date.now() < riskBlockedUntil) {
          const left = Math.ceil((riskBlockedUntil - Date.now()) / 1000)
          return errorResponse(
            503,
            "risk_blocked",
            `上游风控冷却中（4100404），${left} 秒后再试。风控按设备 / 出口判，期间打上游只会续期。`,
          )
        }

        /**
         * 发一次上游请求。**每次都重新签 uskey** —— 它是一次性的：
         * 403 兜底重试若复用上一次的 uskey，会直接撞风控（`risk_blocked`），
         * 看起来像另一个故障，排查时会被带偏。
         */
        let creds = initialCreds
        try {
          const fresh = credsOf(await getAuth())
          if (fresh.accessToken && fresh.openid) creds = fresh
        } catch {
          /* keep initialCreds */
        }

        let requestModel = ""
        const callUpstream = async (payload, model = requestModel) => {
          let headers
          try {
            headers = await llmHeaders(creds, {
              scene: "agent_chat",
              agentTag: "main",
              reqScene: 0,
              model,
            })
          } catch (err) {
            throw new HeaderUnavailable(err?.message ?? String(err))
          }
          let usedQimei = ""
          try {
            usedQimei = String(JSON.parse(headers["Ual-Access-MarvisExt"] || "{}").qimei36 || "")
          } catch {
            usedQimei = ""
          }
          // 保留调用方传的 stream / 业务体，只换鉴权头。
          // ⚠ 必须**按小写判重**：magpie 传进来的头是普通对象、键的大小写不固定
          //   （`user-agent` 与 `User-Agent` 同时存在时，Headers 会把两条**用逗号连起来**，
          //   于是上游收到 `magpie/0.1.4342, AsyncOpenAI/Python 2.32.0` —— 既不是官方 UA，
          //   也可能被当成伪造头触发 4100404 风控）。
          const oursLower = new Set(Object.keys(headers).map((k) => k.toLowerCase()))
          const merged = {}
          const incoming = init?.headers
          if (incoming && typeof incoming.forEach === "function" && !Array.isArray(incoming)) {
            // Headers 实例
            incoming.forEach((value, key) => {
              if (!oursLower.has(String(key).toLowerCase())) merged[key] = value
            })
          } else if (Array.isArray(incoming)) {
            for (const [key, value] of incoming) {
              if (!oursLower.has(String(key).toLowerCase())) merged[key] = value
            }
          } else {
            for (const [key, value] of Object.entries(incoming ?? {})) {
              if (!oursLower.has(String(key).toLowerCase())) merged[key] = value
            }
          }
          Object.assign(merged, headers)
          if (payload !== init?.body) {
            // body 变了，长度 / 压缩头必须去掉，让 fetch 重新算
            delete merged["content-length"]
            delete merged["Content-Length"]
            delete merged["content-encoding"]
            delete merged["Content-Encoding"]
          }
          const response = await fetch(url, { ...init, body: payload, headers: merged })
          return { response, usedQimei }
        }

        /** 上游给流式响应时带的是 text/plain，但 body 是标准 SSE —— 归一化 content-type */
        const normalizeStreaming = (res) => {
          const ct = res.headers.get("content-type") ?? ""
          if (res.body && !/event-stream/i.test(ct)) {
            const headers = new Headers(res.headers)
            headers.set("content-type", "text/event-stream; charset=utf-8")
            return new Response(res.body, { status: res.status, headers })
          }
          return res
        }

        /** 读取非 2xx 响应体文本（读不出来就回空串，交给状态码兜底） */
        const readErrorText = async (res) => {
          try {
            return await res.clone().text()
          } catch {
            return ""
          }
        }

        /** 是否命中上游 403 内容过滤拦截（排除鉴权/风控/模型错误） */
        const isContentFiltered = (res, errText) =>
          res.status === 403 &&
          !AUTH_EXPIRED.test(errText) &&
          !RISK_BLOCK.test(errText) &&
          !MODEL_ISSUE.test(errText) &&
          /非法请求|permission_error/i.test(errText)

        /** 把上游非 2xx 响应归类为网关语义错误（401 / 503 / 404 / 403 content_filtered / 原样透出） */
        const classifyUpstreamError = (res, errText) => {
          if (AUTH_EXPIRED.test(errText) || res.status === 401) {
            return errorResponse(401, "sign_in_expired", "Marvis 登录态已过期，请重新登录。", {
              "X-Magpie-Sign-In": "expired",
            })
          }
          if (RISK_BLOCK.test(errText)) {
            // 风控可重试：先自动换设备码（qimei36）并重签 uskey 重试一次，仍被拦再交给宿主
            return errorResponse(
              503,
              "risk_blocked",
              "上游风控拦截（4100404）：这是 Marvis 按设备指纹 / 出口判的风控（不是登录失效、也不是密钥错）。"
                + "签名已由本机 Beacon SDK 现签（设备码固定，换不了）；如果连续每次都是这句，说明这台机器 / 出口被盯上了 —— "
                + "停几分钟、别并发打，或换个网络出口（换账号没用：实测同一设备的多个账号会一起被拦）。"
                + `原始返回：${errText.slice(0, 300)}`,
            )
          }
          if (MODEL_ISSUE.test(errText) || res.status === 404) {
            // 模型级错误 → 404，只搁置这个模型，不打死账号（AGENTS 坑 6）
            return errorResponse(404, "model_unavailable", `该模型在当前账号不可用：${errText.slice(0, 300)}`)
          }
          if (isContentFiltered(res, errText)) {
            return errorResponse(403, "content_filtered", CONTENT_FILTER_HINT)
          }
          return new Response(errText || null, {
            status: res.status,
            headers: res.headers,
          })
        }

        // ⚠ 旧路由里模型 ID 是数组下标 `"0"…"7"`，上游只认槽位名。
        //   在这里做一次归一，旧路由不改配置也能继续用。
        let body = init?.body
        /** 改写前的原始请求体 —— 403 诊断要靠它判断上游拦的是哪句身份声明（body 可能已被改写） */
        const originalBody = typeof body === "string" ? body : ""
        /** @type {string | null} 命中「明确不可用」名单的模型 ID */
        let unavailableModel = null
        /** 请求体里的 system 首行 —— 403 兜底重试拿它比「是不是已经是用户那句」 */
        let systemFirstLine = ""
        /** 解析后的请求体 —— 403 兜底重试要用它重建 body */
        let requestJson = null
        if (typeof body === "string") {
          // 只做标记，不改 body —— 命中与否只影响错误文案
          systemFirstLine = systemFirstLineOf(originalBody)
          let json = null
          try {
            json = JSON.parse(body)
          } catch {
            /* 不是 JSON 就原样转发 */
          }
          if (json && typeof json === "object") {
            requestJson = json
            let changed = false
            const canonical = canonicalModelId(json.model)
            if (canonical !== json.model) {
              json.model = canonical
              changed = true
            }
            requestModel = hasModelId(json.model) ? String(json.model) : ""
            if (hasModelId(json.model) && isUnavailableModel(json.model)) {
              // 明确不可用名单（当前只有 kimi-k2.5）：本地挡掉，不出网、不 fallback。
              unavailableModel = String(json.model)
            }
            if (unavailableModel === null) {
              // Marvis 要求每个工具 parameters 显式 type:"object"；
              // DSH 的部分工具省略了它，缺一个就 400 invalid parameter。
              const tools = normalizeTools(json.tools)
              if (tools !== json.tools) {
                json.tools = tools
                changed = true
              }
              // 先裁剪已积压的历史 base64 图片，避免反复校验/重编码几十 MB 的旧图。
              const prePruned = pruneHistoricalImages(json.messages)
              if (prePruned !== json.messages) {
                json.messages = prePruned
                changed = true
              }
              try {
                // 图片 URL / 裸 base64 / Anthropic image 显式归一为 data URI；
                // 转换不了就本地 400，不再静默丢图或把无效输入交给上游。
                const messages = await normalizeMessages(json.messages)
                if (messages !== json.messages) {
                  json.messages = messages
                  changed = true
                }
              } catch (err) {
                if (err instanceof InvalidImageError) {
                  return errorResponse(400, "invalid_image", `图片输入无效：${err.message}`)
                }
                throw err
              }
              // 远程 http(s) 图片下载展开为 data URI 后再兜底裁剪一次（对已裁剪的 base64 幂等）。
              const postPruned = pruneHistoricalImages(json.messages)
              if (postPruned !== json.messages) {
                json.messages = postPruned
                changed = true
              }
              // mode=always：用户明确要求「每个请求都换成我填的那句」
              if (firstLine.mode === "always") {
                const forced = withFirstLineInBody(json, firstLine.text)
                if (forced !== json) {
                  json = forced
                  requestJson = json
                  changed = true
                }
              }
            }
            if (changed) body = JSON.stringify(json)
          }
        }

        // 明确不可用模型：本地 404，一次 fetch 都不发
        if (unavailableModel !== null) {
          return modelUnavailableResponse(unavailableModel)
        }

        // 2027-01-01：上游把带 tools 的请求整类拒了（4100406 非法请求）。
        // 把工具定义改写成提示词文本再发，响应里的 <tool_call> 块翻译回 tool_calls。
        let emulatedTools = false
        if (requestJson) {
          const emu = emulateTools(requestJson)
          if (emu !== requestJson) {
            requestJson = emu
            body = JSON.stringify(emu)
            emulatedTools = true
          }
          // 2027-01-01 续：tools 转成提示词后仍然 403，且 403 的请求都带 tool_calls 历史。
          // 把 assistant.tool_calls / role:"tool" 摊平成 <tool_call> / <tool_result> 文本。
          const flat = flattenToolHistory(requestJson)
          if (flat !== requestJson) {
            requestJson = flat
            body = JSON.stringify(flat)
            emulatedTools = true
          }
        }

        // 已经知道上游会拦 system / developer 消息（4100406）：这次直接降级后再发。
        // 只在 TTL 内这么做；过了 TTL 再按原样试，万一上游把这条规则撤了能自动恢复。
        if (requestJson && firstLine.mode !== "off" && Date.now() < systemBlockedUntil) {
          const demoted = demoteSystemToUser(requestJson)
          if (demoted !== requestJson) {
            requestJson = demoted
            body = JSON.stringify(demoted)
          }
        }

        // ── 出站执行 + 受控兜底重试（每次循环重新签发一次性 uskey）──
        let activeJson = requestJson
        let activeBody = body
        let activeModel = requestModel
        let triedFirstLine = false
        let triedDemote = false
        let triedAntidowngrade = false
        let rotateCount = 0
        let attempts = 0
        let usedQimei = ""
        let previousFailure = null

        while (attempts < MAX_UPSTREAM_ATTEMPTS) {
          attempts += 1
          let response
          try {
            const out = await callUpstream(activeBody, activeModel)
            response = out.response
            usedQimei = out.usedQimei
          } catch (err) {
            if (previousFailure) return previousFailure
            if (err instanceof HeaderUnavailable) {
              return errorResponse(503, "header_unavailable", `请求头构造失败：${err.message}`)
            }
            return errorResponse(503, "upstream_unreachable", `连不上 Marvis 网关：${err?.message ?? err}`)
          }

          if (response.ok) {
            const ok = normalizeStreaming(response)
            return emulatedTools ? rewriteEmulatedToolResponse(ok) : ok
          }

          // —— 错误分流：只读 **错误** 的 body（成功响应绝不读，见文件头 ⚠）——
          const text = await readErrorText(response)
          const classified = classifyUpstreamError(response, text)

          // 2026-12-29 实测：上游 403 `4100406 非法请求` 不再看 system 首行写的是什么 ——
          // 只要带**非空的 system / developer 消息**就拦（"hi" 也一样）；同一段文字放进 user 消息就 200。
          // 被拦时把 system 降级成 user 消息重试一次，并记下「system 会被拦」一段时间。
          if (isContentFiltered(response, text) && !triedDemote && activeJson) {
            const demoted = demoteSystemToUser(activeJson)
            if (demoted !== activeJson) {
              triedDemote = true
              systemBlockedUntil = Date.now() + SYSTEM_BLOCKED_TTL_MS
              previousFailure = classified
              activeJson = demoted
              activeBody = JSON.stringify(demoted)
              continue
            }
          }

          // ⚠ 403 +「非法请求」一律按内容过滤处理，**不再看是否命中已知指纹**。
          //   理由：上游的指纹在持续扩大（英文 → 中文 → 还没见过的写法），按指纹判定永远漏；
          //   而 403 + 这个组合目前只出现在内容过滤上（模型无权限是 400「无效模型id」）。
          //   兜底：把 system 首行换成**用户自己写的那句**（选项「提示词首行替换」；留空 = 内置兜底句）
          //   重试一次。已经是那句就不白试（省一次请求，也不掩盖真问题）。
          if (
            isContentFiltered(response, text) &&
            !triedFirstLine &&
            firstLine.mode === "blocked" &&
            activeJson &&
            systemFirstLine !== firstLine.text
          ) {
            const next = withFirstLineInBody(activeJson, firstLine.text)
            if (next !== activeJson) {
              triedFirstLine = true
              previousFailure = classified
              activeJson = next
              activeBody = JSON.stringify(next)
              continue
            }
          }

          if (RISK_BLOCK.test(text) && rotateCount < MAX_QIMEI_ROTATIONS) {
            rotateCount += 1
            const nextQimei = await rotateQimei(creds.openid, { failedQimei: usedQimei, budgetMs: 10_000 })
            if (nextQimei) {
              previousFailure = classified
              continue
            }
          }

          // `main-auto` 遇到非代码/闲聊轮次会降级到小窗口的 `default`（Hy4）并回 400 3000100（max input token error）；
          // 切换到防降级槽位 `deepseek-v4-pro-external` 并重新签发匹配的 `uskey` 重试一次。
          if (
            response.status === 400 &&
            !triedAntidowngrade &&
            activeJson &&
            activeModel === MAIN_AUTO_SLOT &&
            DOWNGRADE_INPUT_ERROR.test(text)
          ) {
            triedAntidowngrade = true
            previousFailure = classified
            activeModel = ANTIDOWNGRADE_SLOT
            activeJson = { ...activeJson, model: activeModel }
            activeBody = JSON.stringify(activeJson)
            continue
          }

          if (RISK_BLOCK.test(text)) riskBlockedUntil = Date.now() + RISK_COOLDOWN_MS
          return classified
        }

        return previousFailure ?? errorResponse(503, "upstream_unreachable", "上游重试次数用尽")
      },
    }
  }
}

export { DEFAULT_MODEL, credsOf, demoteSystemToUser }