// Marvis 上游协议 —— 请求头与签名
//
// 两个上游，两套鉴权，**不能混**：
//   /v1/chat/completions  模型网关 → 只要 Ual-Access-Openid/Access-Token/Login-Type/Guid
//                                       + Ual-Access-MarvisExt（uskey 指纹）。**不要**签名。
//   /v3/*                 业务接口 → 要 md5(query + timestamp + accessKey + nonce) 签名。
//
// 把签名头加到模型网关上是**错**的：会从 403 风控变成 401 登录态过期（实测）。
//
// ⚠ 模型网关的 UA 必须是 `AsyncOpenAI/Python 2.32.0`（Marvis agent 自己的）。
//   换成浏览器 UA 或 magpie 自己的 UA 都会被风控拦（4100404）。

import { createHash, randomBytes, randomUUID } from "node:crypto"
import { release } from "node:os"
import { ACCESS_KEY, BUSINESS_ID, CLIENT, BROWSER_UA, BASE } from "../context.mjs"
import { uskeyOf, qimei36, pairOf } from "./fingerprint.mjs"

const CLIENT_VERSION = "1.60.3400.795"
/** 星迹协议 uskey 使用的业务 ID（MarvisAgent `client_env.uskey.busiid`） */
const USKEY_BUSIID = "7800255"

function osVersionString() {
  return process.platform === "win32" ? `Windows-10-${release()}-SP0` : `${process.platform}-${release()}`
}

/**
 * 统一追踪 ID（与 MarvisAgent `IDGenerator.generate` 同构）：
 * `{prefix}_{timestamp_hex}_{12_hex}`，例如 `conv_1a1eac76a00_499dc0fbae42`。
 *
 * @param {string} prefix `conv` / `resp`
 * @returns {string}
 */
export function newTrackingId(prefix) {
  return `${prefix}_${Date.now().toString(16)}_${randomBytes(6).toString("hex")}`
}

/**
 * 构造星迹协议 `bus_info` 字符串（与 `ai_agent.services.client_env.uskey.build_bus_info` 一致）。
 * 服务端会校验 Beacon SDK 签出的 `uskey` 内的字段与请求头/请求体是否一致。
 *
 * @param {{ agentTag?: string, conversationId?: string, responseId?: string, scene?: string, model?: string, nonce?: string, originOpenId?: string }} ctx
 * @returns {string}
 */
export function buildBusInfo(ctx = {}) {
  const pairs = [
    ["marvisAgentTag", ctx.agentTag],
    ["marvisConversationID", ctx.conversationId],
    ["marvisResponseID", ctx.responseId],
    ["marvisScene", ctx.scene],
    ["model", ctx.model],
    ["nonce", ctx.nonce],
    ["originOpenID", ctx.originOpenId],
  ]
  return pairs
    .filter(([, v]) => v !== undefined && v !== null && String(v) !== "")
    .map(([k, v]) => `${k}=${v}`)
    .join("&")
}

/**
 * 模型网关要求的 `Ual-Access-MarvisExt` 值。
 *
 * 字段来源（照抄 Marvis agent 的 `MarvisExtInfo.to_header_json`）：
 *   qimei36 / osVersion / guid / originOpenID / uskey（用 bus_info 现签）/ nonce（uuid）/ reqScene / taskType / clientVersion / isIoa
 *
 * @param {{ openid?: string, guid: string, clientVersion?: string }} acct
 * @param {{ agentTag?: string, scene?: string, conversationId?: string, responseId?: string, model?: string, nonce?: string, reqScene?: number, busInfo?: string }} [opts]
 * @returns {string} 紧凑 JSON（不能有空格，服务端按原文字符串校验）
 */
export async function marvisExt(acct, opts = {}) {
  const nonce = opts.nonce || randomUUID()
  const busInfo =
    opts.busInfo ??
    buildBusInfo({
      agentTag: opts.agentTag ?? "main",
      conversationId: opts.conversationId,
      responseId: opts.responseId,
      scene: opts.scene ?? "agent_chat",
      model: opts.model,
      nonce,
      originOpenId: acct.openid,
    })
  const pair = await pairOf(busInfo, { openid: acct.openid, businessId: USKEY_BUSIID })
  const qimei = pair.qimei36 || qimei36()
  const uskey = pair.uskey || uskeyOf(USKEY_BUSIID, busInfo)
  return JSON.stringify({
    ...(qimei ? { qimei36: qimei } : {}),
    osVersion: osVersionString(),
    guid: acct.guid ?? "",
    ...(acct.openid ? { originOpenID: acct.openid } : {}),
    uskey,
    nonce,
    reqScene: opts.reqScene ?? 0,
    taskType: "user",
    clientVersion: acct.clientVersion ?? CLIENT_VERSION,
    isIoa: false,
  })
}

/**
 * 模型网关的完整请求头。
 *
 * @param {{ openid: string, accessToken: string, guid: string, loginType?: string, clientVersion?: string }} acct
 * @param {{ scene?: string, agentTag?: string, conversationId?: string, responseId?: string, model?: string, nonce?: string, reqScene?: number }} [opts]
 * @returns {Record<string, string>}
 */
export async function llmHeaders(acct, opts = {}) {
  const agentTag = opts.agentTag ?? "main"
  const scene = opts.scene ?? "agent_chat"
  const conversationId = opts.conversationId || newTrackingId("conv")
  const responseId = opts.responseId || newTrackingId("resp")
  const nonce = opts.nonce || randomUUID()
  const ext = await marvisExt(acct, {
    agentTag,
    scene,
    conversationId,
    responseId,
    model: opts.model,
    nonce,
    reqScene: opts.reqScene,
  })
  return {
    Accept: "application/json",
    "Content-Type": "application/json",
    "User-Agent": CLIENT,
    "X-Stainless-Lang": "python",
    "X-Stainless-Package-Version": "2.32.0",
    "X-Stainless-OS": "Windows",
    "X-Stainless-Arch": "other:amd64",
    "X-Stainless-Runtime": "CPython",
    "X-Stainless-Runtime-Version": "3.11.9",
    "X-Stainless-Async": "async:asyncio",
    "X-Stainless-Raw-Response": "true",
    Authorization: "Bearer placeholder",
    "Ual-Access-Openid": acct.openid,
    "Ual-Access-Access-Token": acct.accessToken,
    "Ual-Access-Login-Type": acct.loginType ?? "1",
    "Ual-Access-Guid": acct.guid ?? "",
    "Marvis-AgentTag": agentTag,
    "Marvis-Conversation-ID": conversationId,
    "Marvis-Response-ID": responseId,
    "Marvis-Scene": scene,
    "Ual-Access-Requestid": responseId,
    "Marvis-Protocol-Version": "1000",
    "X-Device-GUID": acct.guid ?? "",
    "Ual-Access-MarvisExt": ext,
  }
}

/**
 * `/v3/*` 业务接口的签名。
 *
 * 逆向自 Marvis 主进程：`md5(query + timestamp + accessKey + nonce)`，
 * accessKey 硬编码在渲染层（`fpzkeTlcGLVP37qiOWd29MyaOqaJYxMi`）。
 * 实测重放真实请求返回 200。
 *
 * @param {string} query 签名原文 —— GET 是查询串（不含 `?`），POST 是 JSON body
 * @param {string} timestamp 毫秒时间戳
 * @param {string} nonce 4 位随机数
 * @returns {string} 32 位小写 hex
 */
export function ualSignature(query, timestamp, nonce) {
  return createHash("md5").update(query + timestamp + ACCESS_KEY + nonce).digest("hex")
}

/**
 * `/v3/*` 业务接口的完整请求头。
 *
 * @param {{ openid: string, accessToken: string, guid: string, loginType?: string }} acct
 * @param {{ query: string, method?: string }} opts
 * @returns {Record<string, string>}
 */
export function businessHeaders(acct, { query, method = "GET" }) {
  const timestamp = String(Date.now())
  const nonce = String(1000 + Math.floor(Math.random() * 9000))
  return {
    Accept: "*/*",
    "Content-Type": "application/json; charset=utf-8",
    "User-Agent": BROWSER_UA,
    "Ual-Access-Businessid": BUSINESS_ID,
    "Ual-Access-Timestamp": timestamp,
    "Ual-Access-Nonce": nonce,
    "Ual-Access-Signature": ualSignature(query, timestamp, nonce),
    "Ual-Access-Guid": acct.guid ?? "",
    "Ual-Access-Access-Token": acct.accessToken,
    "Ual-Access-Login-Type": acct.loginType ?? "1",
    "Ual-Access-Openid": acct.openid,
    ...(method === "POST" ? {} : {}),
  }
}

/** 模型网关地址 */
export const CHAT_URL = `${BASE}/v1/chat/completions`
