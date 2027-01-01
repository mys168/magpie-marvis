// 设备指纹 —— uskey / qimei36 的来源
//
// 这两个值都是 Marvis 客户端在本地生成的设备标识，随每个请求放进
// `Ual-Access-MarvisExt` 头里。本模块负责给出符合上游格式的值。
//
// 实现分两条路：
//   1. 装了 Marvis 客户端并保留 `native/` 目录时 —— 用客户端自带的 Beacon SDK 现签；
//   2. 否则 —— 按上游要求的格式本地生成。
//
// `native/` 目录是可选的：存在且能加载时优先使用，否则按同样的格式在本地生成。
// 那 4 个文件是与平台相关的二进制，不随本仓库分发。
//
// ⚠ `qimei36` 取不到真值时返回空串，由调用方整个不发该字段 ——
//   这个字段上游要求与设备一致，不适合用占位值冒充。

import { randomBytes } from "node:crypto"
import { execFileSync } from "node:child_process"
import { createRequire } from "node:module"
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { delimiter, dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { mintUskey } from "./local-uskey.mjs"
import { generateQimei } from "./qimei-client.mjs"

const require = createRequire(import.meta.url)

const HERE = dirname(fileURLToPath(import.meta.url))
/** 插件根目录下的 native/ —— 可选 */
export const NATIVE_DIR = join(HERE, "..", "..", "native")

/** 四个文件一起才工作（beacon_napi.node 靠同目录兄弟 DLL 动态加载） */
const REQUIRED = ["beacon_napi.node", "qimei.dll", "beacon_sdk.dll", "beacon_wrapper.dll"]

/** 上游 appKey —— 来自 Marvis 的 resources/.env 的 MARVIS_QIMEI_APPKEY */
const APP_KEY = "0WIN06Y06DKV1IUQ"
const APP_VERSION = "1.60.3400.35"

/** uskey 的字节长度 */
export const USKEY_BYTES = 376

/** @type {{ getUskey: Function, getQimei: Function } | null} */
let beacon = null
let beaconTried = false

function hasAllRequired(dir) {
  return Boolean(dir) && REQUIRED.every((f) => existsSync(join(dir, f)))
}

function readRegValue(key, valueName) {
  try {
    const out = execFileSync("reg", ["query", key, "/v", valueName], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 2000,
    })
    const re = new RegExp(`^\\s*${valueName}\\s+REG_\\w+\\s+(.+)$`, "im")
    const m = re.exec(out)
    return m ? m[1].trim() : ""
  } catch {
    return ""
  }
}

/**
 * 如果插件自带 native/ 缺失，在 Windows 上回退探测本机安装的 Marvis 客户端 win32-native 目录。
 * 这样插件升级覆盖目录后仍可直接复用客户端的 Beacon SDK。
 * @returns {string | null}
 */
function discoverMarvisNativeDir() {
  if (process.platform !== "win32") return null
  for (const root of ["HKLM\\SOFTWARE\\Tencent\\Marvis", "HKCU\\SOFTWARE\\Tencent\\Marvis"]) {
    const installPath = readRegValue(root, "InstallPath")
    if (!installPath) continue
    const appVer = readRegValue(`${root}\\Marvis`, "Version")
    if (appVer) {
      const exact = join(installPath, "Application", appVer, "win32-native")
      if (hasAllRequired(exact)) return exact
    }
    const appDir = join(installPath, "Application")
    if (!existsSync(appDir)) continue
    try {
      const dirs = readdirSync(appDir, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort()
        .reverse()
      for (const ver of dirs) {
        const cand = join(appDir, ver, "win32-native")
        if (hasAllRequired(cand)) return cand
      }
    } catch {
      /* ignore */
    }
  }
  return null
}

/**
 * 尝试加载**可选**的 Beacon SDK。失败不抛、不阻塞 —— 返回 null 即走本地生成。
 * @returns {{ getUskey: Function, getQimei: Function } | null}
 */
function tryBeacon() {
  if (beaconTried) return beacon
  beaconTried = true
  const candidates = [NATIVE_DIR]
  if (!hasAllRequired(NATIVE_DIR)) {
    const discovered = discoverMarvisNativeDir()
    if (discovered) candidates.push(discovered)
  }
  for (const dir of candidates) {
    if (!hasAllRequired(dir)) continue
    try {
      const modPath = join(dir, "beacon_napi.node")
      let mod
      try {
        mod = require(modPath)
      } catch {
        process.env.PATH = `${dir}${delimiter}${process.env.PATH ?? ""}`
        mod = require(modPath)
      }
      if (mod.init({ appKey: APP_KEY, appVersion: APP_VERSION }) !== 0) continue
      beacon = mod
      return mod
    } catch {
      /* try next candidate */
    }
  }
  return null
}

/**
 * 一个 uskey。
 *
 * 有 native/（或本机已安装 Marvis 客户端）且能加载 → 用 Beacon SDK 签（需传星迹 bus_info 字符串）；
 * 否则本地生成一个同长度同格式的值。
 *
 * @param {string} [businessId] 业务 id，模型网关固定 `marvis_client`
 * @param {string} [busInfo] 星迹 bus_info 查询串（如 `marvisAgentTag=...&...`）
 * @returns {string}
 */
export function uskeyOf(businessId = "marvis_client", busInfo = "") {
  const b = tryBeacon()
  if (b) {
    try {
      const arg = typeof busInfo === "string" ? busInfo : ""
      const real = String(b.getUskey(businessId, arg) ?? "")
      if (real && real !== "null") return real
    } catch {
      /* 拿不到就落到本地生成，不阻塞请求 */
    }
  }
  return localUskey()
}

/**
 * 本地生成 uskey：与上游格式一致的 base64 串。
 * @returns {string}
 */
export function localUskey() {
  return randomBytes(USKEY_BYTES).toString("base64")
}

/**
 * `localUskey()` 的别名，保留旧名字方便迁移。
 * @returns {string}
 */
export function syntheticUskey() {
  return localUskey()
}

/**
 * 设备 qimei36 —— **取不到真值就返回空串**。
 * 调用方据此决定要不要把该字段放进请求。
 * @returns {string} 真值或空串
 */
export function qimei36() {
  const b = tryBeacon()
  if (!b) return ""
  try {
    return String(b.getQimei() ?? "")
  } catch {
    return ""
  }
}

/** 当前是否在用 SDK 签指纹（诊断用） */
export function usingNativeFingerprint() {
  return tryBeacon() !== null
}

/** 给用户看的说明 */
export function fingerprintHint() {
  return usingNativeFingerprint()
    ? "使用 native/ 里的 Beacon SDK 现签设备指纹"
    : "本地生成设备指纹（无需 native/ 目录）"
}

// ── 纯 JS 设备指纹（qimei36）申请、缓存与 4100404 自动轮换 ─────────────────

const qimeiCache = new Map()
const inFlightEnsure = new Map()
const inFlightRotate = new Map()
let customQimeiGenerator = null

/** 仅测试用：注入自定义 qimei36 生成器 */
export function setQimeiGeneratorForTest(fn) {
  customQimeiGenerator = typeof fn === "function" ? fn : null
}

/** 仅测试用：清空内存缓存与单飞表 */
export function clearQimeiCacheForTest() {
  qimeiCache.clear()
  inFlightEnsure.clear()
  inFlightRotate.clear()
}

function qimeiCacheFile() {
  const dir =
    process.env.MAGPIE_CONFIG ||
    (process.env.XDG_CONFIG_HOME
      ? join(process.env.XDG_CONFIG_HOME, "magpie")
      : join(homedir(), ".config", "magpie"))
  return join(dir, "marvis-qimei-cache.json")
}

function loadQimeiCache() {
  if (process.env.NODE_TEST_CONTEXT) return
  try {
    const data = JSON.parse(readFileSync(qimeiCacheFile(), "utf8"))
    for (const [openid, rec] of Object.entries(data || {})) {
      const q = rec && typeof rec === "object" ? rec.qimei36 : rec
      if (typeof q === "string" && /^[0-9a-f]{36}$/i.test(q)) {
        qimeiCache.set(openid, q.toLowerCase())
      }
    }
  } catch {
    /* 没有缓存文件是正常情况 */
  }
}

function saveQimeiCache() {
  if (process.env.NODE_TEST_CONTEXT) return
  try {
    const data = {}
    for (const [openid, q] of qimeiCache) {
      data[openid] = { qimei36: q, at: new Date().toISOString() }
    }
    const file = qimeiCacheFile()
    mkdirSync(dirname(file), { recursive: true })
    const tmp = `${file}.${process.pid}.tmp`
    writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 })
    renameSync(tmp, file)
  } catch {
    /* 写不进去不阻塞请求 */
  }
}

function localQimeiEnabled() {
  if (customQimeiGenerator) return true
  if (process.env.MARVIS_LOCAL_QIMEI === "0") return false
  if (process.env.NODE_TEST_CONTEXT) return false
  return true
}

let _qimeiConfig
function qimeiConfig() {
  if (_qimeiConfig !== undefined) return _qimeiConfig
  try {
    _qimeiConfig = JSON.parse(readFileSync(new URL("./qimei-default.json", import.meta.url), "utf8"))
  } catch {
    _qimeiConfig = null
  }
  return _qimeiConfig
}

function randomUnicastMac() {
  const b = randomBytes(6)
  b[0] = (b[0] & 0xfe) | 0x02
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join(":")
}

function openidOfBusInfo(busInfo) {
  const m = /(?:^|&)originOpenID=([^&\s]+)/.exec(String(busInfo || ""))
  return m ? m[1] : ""
}

function validQimei(q, exclude = "") {
  if (typeof q !== "string") return ""
  const low = q.trim().toLowerCase()
  if (!/^[0-9a-f]{36}$/.test(low)) return ""
  if (exclude && low === String(exclude).trim().toLowerCase()) return ""
  return low
}

async function fetchFreshQimei({ budgetMs = 10_000, exclude = "" } = {}) {
  const deadline = Date.now() + Math.max(2000, Number(budgetMs) || 10_000)
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const left = deadline - Date.now()
    if (left <= 1500) break
    try {
      if (customQimeiGenerator) {
        const q = validQimei(await customQimeiGenerator(), exclude)
        if (q) return q
      } else {
        const cfg = qimeiConfig()
        if (!cfg) break
        const res = await generateQimei(randomUnicastMac(), cfg, {
          timeoutMs: Math.min(6000, Math.max(1500, left)),
        })
        const q = validQimei(res?.qimei36, exclude)
        if (q) return q
      }
    } catch {
      /* retry within budget */
    }
    const waitMs = Math.min(500 + attempt * 500, Math.max(0, deadline - Date.now() - 1500))
    if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs))
  }
  return ""
}

/**
 * 取「同源 qimei36 + 按 bus_info 现签的 uskey」。
 * 优先使用纯 JS 申请并缓存的 qimei36 + 本地 mintUskey；不可用时回退旧路径。
 */
export async function pairOf(busInfo, opts = {}) {
  const openid = String(opts.openid || openidOfBusInfo(busInfo) || "")
  const businessId = opts.businessId ?? "7800255"
  // 2027-01-01：本地现签的 uskey 上游现在回 4100406（非法请求），有 native Beacon SDK 时
  // 优先用 SDK 现签（真签名 → 只会遇到 4100404 风控）。测试注入 qimei 生成器时保持本地路径。
  if (busInfo && !customQimeiGenerator) {
    const beacon = tryBeacon()
    if (beacon) {
      try {
        const q = String(beacon.getQimei() ?? "")
        const u = String(beacon.getUskey(businessId, busInfo) ?? "")
        if (u && u !== "null" && u.length >= 100) return { qimei36: q, uskey: u }
      } catch {
        /* 落到本地路径 */
      }
    }
  }
  if (busInfo && openid && localQimeiEnabled()) {
    let qimei = qimeiCache.get(openid) || ""
    if (!qimei) {
      let p = inFlightEnsure.get(openid)
      if (!p) {
        p = fetchFreshQimei({ budgetMs: opts.budgetMs ?? 10_000 })
          .then((fresh) => {
            if (fresh) {
              qimeiCache.set(openid, fresh)
              saveQimeiCache()
            }
            return fresh
          })
          .finally(() => {
            inFlightEnsure.delete(openid)
          })
        inFlightEnsure.set(openid, p)
      }
      qimei = await p
    }
    if (qimei) {
      try {
        const uskey = mintUskey(qimei, busInfo)
        if (uskey) return { qimei36: qimei, uskey }
      } catch {
        qimeiCache.delete(openid)
      }
    }
  }
  return { qimei36: qimei36(), uskey: uskeyOf(businessId, busInfo) }
}

/**
 * 遇到 4100404 风控时自动为该账号轮换一枚新的 qimei36 并落盘。
 */
export async function rotateQimei(openid, { failedQimei = "", budgetMs = 10_000 } = {}) {
  const id = String(openid || "")
  if (!id || !localQimeiEnabled()) return ""
  // Beacon SDK 的设备码固定换不了；本地现签的 uskey 上游已判 4100406，换 qimei 也白换
  if (!customQimeiGenerator && tryBeacon()) return ""
  const current = qimeiCache.get(id) || ""
  if (failedQimei && current && current.toLowerCase() !== String(failedQimei).trim().toLowerCase()) {
    return current
  }
  let p = inFlightRotate.get(id)
  if (!p) {
    p = fetchFreshQimei({ budgetMs, exclude: failedQimei || current })
      .then((next) => {
        if (next) {
          qimeiCache.set(id, next)
          saveQimeiCache()
        }
        return next
      })
      .finally(() => {
        inFlightRotate.delete(id)
      })
    inFlightRotate.set(id, p)
  }
  return (await p) || ""
}

loadQimeiCache()
