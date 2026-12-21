// RSD 服务连接上的 plist 协议适配层。
//
// 帧格式：u32 BE 长度 + plist 体积（设备回的是 XML plist，也可能遇到 bplist00）。
// 发送复用 developerImage/plist.ts 的 XML 编码，接收用 core/plist.ts 的真解析器。
// 这层替代已移除的 DeviceServices.openRSDSession / DeviceServices.adopt：
// 服务连接一律走 tunnel.resolveService + tunnel.connect。
import { BufferedReader, StreamClosedError, type ByteStream } from "./core/stream"
import { concat, utf8 } from "./core/bytes"
import { decodePlist } from "./core/plist"
import { bounded } from "./lifecycle"
import { imagePlist } from "./developerImage/plist"
import type { RsdTunnel } from "./tunnel"

/** 设备 plist 的取值类型（与原先 DeviceServices.PlistValue 的用法一致）。 */
export type PlistValue = string | number | bigint | boolean | Date | Uint8Array | PlistValue[] | { [key: string]: PlistValue }

const u32be = (value: number): Uint8Array => {
  const out: Uint8Array = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, value >>> 0, false)
  return out
}

export interface PlistConnection {
  writePlist(value: PlistValue): Promise<void>
  readPlist(options?: { timeout?: number }): Promise<PlistValue | null>
  close(): Promise<void>
}

/** 把一条 RSD 服务连接（字节流）包成 plist 通道。 */
export const adoptPlistConnection = (stream: ByteStream): PlistConnection => {
  const reader = new BufferedReader(stream)
  const readOne = async (): Promise<PlistValue | null> => {
    let header: Uint8Array
    try { header = await reader.readExact(4) }
    catch (error: unknown) {
      if (error instanceof StreamClosedError) return null
      throw error
    }
    const length: number = new DataView(header.buffer, header.byteOffset, 4).getUint32(0, false)
    if (length < 1 || length > 16 * 1024 * 1024) throw new Error(`plist 帧长度异常：${length}`)
    const body: Uint8Array = await reader.readExact(length)
    return decodePlist(body) as unknown as PlistValue
  }
  return {
    writePlist: async (value: PlistValue): Promise<void> => {
      const body: Uint8Array = utf8(imagePlist(value))
      await stream.write(concat(u32be(body.length), body))
    },
    readPlist: async (options?: { timeout?: number }): Promise<PlistValue | null> => {
      const timeout: number | undefined = options?.timeout
      if (timeout === undefined) return readOne()
      return await bounded(readOne(), () => false, undefined, timeout)
    },
    close: (): Promise<void> => stream.close(),
  }
}

export interface RsdServiceConnection {
  connection: PlistConnection
  close(): Promise<void>
}

export interface RsdSession {
  openService(options: { serviceName: string; timeout?: number }): Promise<RsdServiceConnection>
  close(): Promise<void>
}

/** 替代已移除的 DeviceServices.openRSDSession：只是 tunnel 的薄封装，无额外状态。 */
export const openRsdSession = async (tunnel: RsdTunnel): Promise<RsdSession> => ({
  openService: async (options: { serviceName: string; timeout?: number }): Promise<RsdServiceConnection> => {
    const service = await tunnel.resolveService({ serviceName: options.serviceName, timeout: options.timeout })
    const stream: ByteStream = await tunnel.connect({ port: service.port, timeout: options.timeout })
    return { connection: adoptPlistConnection(stream), close: (): Promise<void> => stream.close() }
  },
  close: async (): Promise<void> => {},
})
