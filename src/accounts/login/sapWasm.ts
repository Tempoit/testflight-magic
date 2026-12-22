import { Script } from "scripting"
import type { AbortSignal } from "scripting"
import { createHash } from "node:crypto"
import { createReadStream } from "node:fs"
import { Transform } from "node:stream"
import { createGunzip } from "node:zlib"
import { logStoreLogin } from "./log"
import { createStateSource } from "../../shared/EventBus"

const SAP_WASM_SIZE = 53_890_585
const SAP_WASM_SHA256 = "d5cedb84045079836df67f4708572068a4bd79ddc9b6fff46173d169ad8d43c9"
const SAP_WASM_GZIP_SIZE = 27_724_798
const SAP_WASM_GZIP_SHA256 = "9b6ba54f8a7aa3a6f5b3e34085e9b6f4bf8e858dde74fd9e4aa433a173e631df"
const SAP_WASM_GZIP_URL = "https://github.com/Tempoit/testflight-magic/releases/latest/download/sap.wasm.gz"
const CHUNK_SIZE = 256 * 1024

let pending: Promise<string> | null = null

export type SapWasmProgress = {
  phase: "idle" | "downloading" | "verifying" | "decompressing" | "retrying"
  fraction: number
  message: string
}

const idleProgress: SapWasmProgress = { phase: "idle", fraction: 0, message: "" }
export const sapWasmProgress = createStateSource<SapWasmProgress>(idleProgress)

let lastProgressPercent = -1
const reportProgress = (phase: SapWasmProgress["phase"], fraction: number, message: string): void => {
  const clamped = Math.max(0, Math.min(1, fraction))
  const percent = Math.round(clamped * 100)
  const current = sapWasmProgress.read()
  if (current.phase === phase && current.message === message && percent === lastProgressPercent) return
  lastProgressPercent = percent
  sapWasmProgress.write({ phase, fraction: clamped, message })
}
const resetProgress = (): void => {
  lastProgressPercent = -1
  sapWasmProgress.write(idleProgress)
}

const fileSize = async (path: string): Promise<number> => {
  try {
    const stat = await FileManager.stat(path)
    // Scripting 真机返回 NSFileTypeRegular，不是类型声明里的 "file"。
    return stat.type !== "NSFileTypeDirectory" && stat.type !== "directory" && Number.isSafeInteger(stat.size) ? stat.size : -1
  } catch {
    return -1
  }
}

const hasExpectedSize = async (path: string, size: number): Promise<boolean> =>
  await fileSize(path) === size

const waitForExpectedSize = async (path: string, size: number, signal?: AbortSignal): Promise<number> => {
  const deadline = Date.now() + 15_000
  let actual = await fileSize(path)
  while (actual !== size && Date.now() < deadline) {
    if (signal?.aborted) throw new Error("登录已取消")
    await new Promise(resolve => setTimeout(resolve, 250))
    actual = await fileSize(path)
  }
  return actual
}

type StreamResult = { bytes: number; sha256: string }

const hashFile = (path: string, signal?: AbortSignal, onProgress?: (bytes: number) => void): Promise<StreamResult> => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(new Error("登录已取消"))
  const hash = createHash("sha256")
  const input = createReadStream(path, { highWaterMark: CHUNK_SIZE })
  let bytes = 0
  let settled = false
  const finish = (error?: Error): void => {
    if (settled) return
    settled = true
    signal?.removeEventListener("abort", onAbort)
    if (error) {
      input.destroy()
      reject(error)
    } else {
      resolve({ bytes, sha256: hash.digest("hex") })
    }
  }
  const onAbort = (): void => finish(new Error("登录已取消"))
  signal?.addEventListener("abort", onAbort)
  input.on("data", chunk => {
    const bytesChunk = chunk as Uint8Array
    bytes += bytesChunk.length
    hash.update(bytesChunk)
    onProgress?.(bytes)
  })
  input.on("error", error => finish(error instanceof Error ? error : new Error(String(error))))
  input.on("end", () => finish())
})

// 整包 gunzipSync 会同时持有压缩包、解压结果和多份 Buffer 副本，真机实测会让
// Scripting 崩溃；这里全程分块读、解压、校验和写文件，避免大块内存驻留。
const decompressGzip = (source: string, destination: string, signal?: AbortSignal): Promise<StreamResult> => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(new Error("登录已取消"))
  const hash = createHash("sha256")
  const input = createReadStream(source, { highWaterMark: CHUNK_SIZE })
  const gunzip = createGunzip({ chunkSize: CHUNK_SIZE })
  // node:fs 的写流在 Scripting 里不会落到 FileManager 可见的同一文件；
  // 用原生 FileEntity 分块写入 App Group 缓存文件。
  const output = FileEntity.openNewForWriting(destination)
  let bytes = 0
  let nextLogBytes = 8 * 1024 * 1024
  let settled = false
  const streams = [input, gunzip]
  const finish = (error?: Error): void => {
    if (settled) return
    settled = true
    signal?.removeEventListener("abort", onAbort)
    try { output.close() } catch { /* 关闭失败由外层文件大小校验兜底。 */ }
    if (error) {
      for (const stream of streams) stream.destroy()
      reject(error)
    } else {
      resolve({ bytes, sha256: hash.digest("hex") })
    }
  }
  const onAbort = (): void => finish(new Error("登录已取消"))
  const meter = new Transform({
    highWaterMark: CHUNK_SIZE,
    transform(chunk, _encoding, callback) {
      const bytesChunk = chunk as Uint8Array
      bytes += bytesChunk.length
      if (bytes > SAP_WASM_SIZE) {
        callback(new Error("商店登录组件解压文件长度异常"))
        return
      }
      hash.update(bytesChunk)
      const data = Data.fromUint8Array(bytesChunk)
      if (!data) {
        callback(new Error("商店登录组件缓存写入失败，请重试"))
        return
      }
      output.write(data)
      reportProgress("decompressing", 0.6 + 0.4 * bytes / SAP_WASM_SIZE, `首次登录准备中：正在解压商店登录组件 ${Math.round(bytes / SAP_WASM_SIZE * 100)}%`)
      if (bytes >= nextLogBytes) {
        logStoreLogin("sap-wasm-decompressing", { bytes })
        nextLogBytes += 8 * 1024 * 1024
      }
      callback()
    },
  })
  streams.push(meter)
  signal?.addEventListener("abort", onAbort)
  for (const stream of streams) {
    stream.on("error", error => finish(error instanceof Error ? error : new Error(String(error))))
  }
  meter.on("finish", () => finish())
  input.pipe(gunzip).pipe(meter)
})

const downloadGzip = (destination: string, signal?: AbortSignal): Promise<void> => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(new Error("登录已取消"))
  const task = BackgroundURLSession.startDownload({ url: SAP_WASM_GZIP_URL, destination })
  let settled = false
  let lastProgress = Date.now()
  let lastBytes = 0
  const finish = (error?: Error): void => {
    if (settled) return
    settled = true
    clearInterval(timer)
    signal?.removeEventListener("abort", onAbort)
    task.onProgress = undefined
    task.onFinishDownload = undefined
    task.onComplete = undefined
    if (error) {
      task.cancel()
      reject(error)
    } else {
      resolve()
    }
  }
  const onAbort = (): void => finish(new Error("登录已取消"))
  const timer = setInterval(() => {
    if (signal?.aborted) finish(new Error("登录已取消"))
    else if (Date.now() - lastProgress > 120_000) finish(new Error("下载商店登录组件超时，请检查网络后重试"))
  }, 250)
  signal?.addEventListener("abort", onAbort)
  task.onProgress = details => {
    if (settled) return
    if (details.totalBytesWritten > lastBytes) lastProgress = Date.now()
    lastBytes = details.totalBytesWritten
    reportProgress("downloading", 0.55 * Math.min(lastBytes, SAP_WASM_GZIP_SIZE) / SAP_WASM_GZIP_SIZE, `首次登录准备中：正在下载商店登录组件（约 28 MB）${Math.round(Math.min(lastBytes, SAP_WASM_GZIP_SIZE) / SAP_WASM_GZIP_SIZE * 100)}%`)
    if (lastBytes > SAP_WASM_GZIP_SIZE) finish(new Error("商店登录组件下载文件长度异常"))
  }
  task.onFinishDownload = (error, details) => {
    if (settled) return
    if (error) finish(error)
    else if (!details.destination) finish(new Error("商店登录组件未写入缓存文件"))
    else finish()
  }
  task.onComplete = error => {
    if (error) finish(error)
  }
  task.resume()
})

const findReusableGzip = async (directory: string, signal?: AbortSignal): Promise<string | null> => {
  let names: string[] = []
  try {
    names = await FileManager.readDirectory(directory)
  } catch {
    return null
  }
  names.sort((a, b) => Number(b === "sap.wasm.gz") - Number(a === "sap.wasm.gz"))
  for (const name of names) {
    if (name !== "sap.wasm.gz" && !/^sap\.wasm\.gz\.[0-9a-f-]{36}\.part$/i.test(name)) continue
    const path = `${directory}/${name}`
    if (!await hasExpectedSize(path, SAP_WASM_GZIP_SIZE)) continue
    const result = await hashFile(path, signal)
    if (result.bytes === SAP_WASM_GZIP_SIZE && result.sha256 === SAP_WASM_GZIP_SHA256) return path
  }
  return null
}

const ensureSapWasm = async (signal?: AbortSignal): Promise<string> => {
  if (signal?.aborted) throw new Error("登录已取消")
  const bundled = `${Script.directory}/assets/store-login/sap.wasm`
  if (await hasExpectedSize(bundled, SAP_WASM_SIZE)) return bundled

  const directory = `${FileManager.appGroupDocumentsDirectory}/tf-relay/store-login`
  const cached = `${directory}/sap.wasm`
  if (await hasExpectedSize(cached, SAP_WASM_SIZE)) {
    logStoreLogin("sap-wasm-cache-hit", { bytes: SAP_WASM_SIZE })
    return cached
  }

  reportProgress("downloading", 0, "首次登录准备中：正在下载商店登录组件（约 28 MB）0%")
  await FileManager.createDirectory(directory, true)
  const id = crypto.randomUUID()
  let gzipPartial = await findReusableGzip(directory, signal)
  const gzipCache = `${directory}/sap.wasm.gz`
  const wasmPartial = `${directory}/sap.wasm.${id}.part`
  const startedAt = Date.now()
  let completed = false
  try {
    if (gzipPartial) {
      reportProgress("decompressing", 0.6, "首次登录准备中：正在解压商店登录组件 0%")
      logStoreLogin("sap-wasm-download-reused", { bytes: SAP_WASM_GZIP_SIZE })
    } else {
      let lastError: unknown
      for (let attempt = 1; attempt <= 3 && !gzipPartial; attempt++) {
        const destination = `${directory}/sap.wasm.gz.${crypto.randomUUID()}.part`
        try {
          logStoreLogin("sap-wasm-download-start", { bytes: SAP_WASM_GZIP_SIZE, attempt })
          await downloadGzip(destination, signal)
          if (signal?.aborted) throw new Error("登录已取消")
          reportProgress("verifying", 0.55, "首次登录准备中：正在校验商店登录组件")
          const gzipResult = await hashFile(destination, signal, bytes => {
            reportProgress("verifying", 0.55 + 0.05 * Math.min(bytes, SAP_WASM_GZIP_SIZE) / SAP_WASM_GZIP_SIZE, "首次登录准备中：正在校验商店登录组件")
          })
          if (gzipResult.bytes !== SAP_WASM_GZIP_SIZE || gzipResult.sha256 !== SAP_WASM_GZIP_SHA256) {
            throw new Error("商店登录组件下载校验失败，请重试")
          }
          if (await FileManager.exists(gzipCache)) await FileManager.remove(gzipCache)
          await FileManager.rename(destination, gzipCache)
          gzipPartial = gzipCache
          logStoreLogin("sap-wasm-downloaded", { bytes: gzipResult.bytes, elapsedMs: Date.now() - startedAt, attempt })
        } catch (error) {
          lastError = error
          await FileManager.remove(destination).catch(() => {})
          if (signal?.aborted) throw new Error("登录已取消")
          if (attempt < 3) {
            reportProgress("retrying", 0, `下载中断，正在自动重试（${attempt + 1}/3）…`)
            logStoreLogin("sap-wasm-download-retry", { attempt })
            await new Promise(resolve => setTimeout(resolve, attempt * 3000))
          }
        }
      }
      if (!gzipPartial) throw lastError instanceof Error ? lastError : new Error(String(lastError))
    }
    reportProgress("decompressing", 0.6, "首次登录准备中：正在解压商店登录组件 0%")
    logStoreLogin("sap-wasm-decompress-start", { bytes: SAP_WASM_SIZE })
    const wasmResult = await decompressGzip(gzipPartial, wasmPartial, signal)
    if (wasmResult.bytes !== SAP_WASM_SIZE || wasmResult.sha256 !== SAP_WASM_SHA256) {
      throw new Error("商店登录组件解压校验失败，请重试")
    }
    const writtenBytes = await waitForExpectedSize(wasmPartial, SAP_WASM_SIZE, signal)
    logStoreLogin("sap-wasm-write-check", { bytes: writtenBytes })
    if (writtenBytes !== SAP_WASM_SIZE) throw new Error(`商店登录组件缓存写入失败（实际 ${writtenBytes} 字节），请重试`)
    if (await FileManager.exists(cached)) await FileManager.remove(cached)
    await FileManager.rename(wasmPartial, cached)
    completed = true
    logStoreLogin("sap-wasm-cached", { bytes: SAP_WASM_SIZE, elapsedMs: Date.now() - startedAt })
    return cached
  } catch (error) {
    if (signal?.aborted) throw new Error("登录已取消")
    if (error instanceof Error && error.message.startsWith("商店登录组件")) throw error
    throw new Error(`首次商店登录需要下载约 28 MB 组件，准备失败，请检查网络后重试：${error instanceof Error ? error.message : String(error)}`)
  } finally {
    // 已校验的压缩包在解压失败时保留，下次直接复用；成功缓存后才删除。
    if (completed && gzipPartial) await FileManager.remove(gzipPartial).catch(() => {})
    await FileManager.remove(wasmPartial).catch(() => {})
  }
}

/**
 * Release 包自带 sap.wasm；Script Library 源码安装缺失时，首次商店登录
 * 从本仓库 Release 下载压缩包，流式校验、解压后缓存到 App Group 目录。
 */
export const resolveSapWasmPath = (signal?: AbortSignal): Promise<string> => {
  if (!pending) {
    pending = ensureSapWasm(signal).finally(() => {
      pending = null
      resetProgress()
    })
  }
  return pending
}
