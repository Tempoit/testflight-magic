// RSD（RemoteServiceDiscovery）握手：拿设备的服务表。
//
// 复用 core/http2.ts 的 Http2Client 与 core/xpc.ts 的 RemoteXPC 编码：
// 根流 1、回复流 3，先互发几个空消息，再发 Handshake 字典；
// 回包里 Services 是「服务名 → { Port, ... }」，Properties 是设备属性。
import { Http2Client, Setting } from "./core/http2"
import type { ByteStream } from "./core/stream"
import { decodeXpcMessage, encodeXpcMessage, XpcUInt64, XpcUuid, type XpcValue } from "./core/xpc"
import { concat, toHex } from "./core/bytes"

const ROOT_CHANNEL = 1
const REPLY_CHANNEL = 3
const ROOT_MESSAGE_ID = 1

/** 对应 idevice 的 XpcFlag。 */
const FLAG_ALWAYS_SET = 0x00000001
const FLAG_DATA = 0x00000100
const FLAG_INIT_HANDSHAKE = 0x00400000
/** idevice 里的 REMOTE_XPC_VERSION_FLAGS。 */
const REMOTE_XPC_VERSION_FLAGS = BigInt("0x0100000000000006")

export interface RsdService {
  name: string
  port: number
}

export interface RsdHandshakeResult {
  services: RsdService[]
  properties: Record<string, unknown>
}

const isEmptyDict = (value: unknown): boolean =>
  typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Uint8Array)
  && Object.keys(value as Record<string, unknown>).length === 0

/** 读到第一条带非空字典的消息为止——空字典是对端的握手占位。 */
const receiveBody = async (client: Http2Client, log: (message: string) => void): Promise<unknown> => {
  let buffer: Uint8Array = new Uint8Array(0)
  for (let count: number = 0;; count++) {
    if (count > 0 && count % 32 === 0) await new Promise<void>(resolve => setTimeout(resolve, 0))
    let decoded: ReturnType<typeof decodeXpcMessage> = null
    if (buffer.length >= 24) {
      try {
        decoded = decodeXpcMessage(buffer)
      } catch (error: unknown) {
        log(`RSD XPC 解析失败：${error instanceof Error ? error.message : String(error)}，缓冲前缀=${toHex(buffer.subarray(0, 32))}`)
        throw error
      }
    }
    if (decoded) {
      buffer = buffer.slice(decoded.consumed)
      const body: unknown = decoded.message.body
      if (body === undefined || isEmptyDict(body)) continue
      return body
    }
    let chunk: Uint8Array
    try {
      chunk = await client.readData(ROOT_CHANNEL)
    } catch (error: unknown) {
      log(`RSD 读取根流失败（已收 ${buffer.length} 字节）：${error instanceof Error ? error.message : String(error)}`)
      throw error
    }
    if (buffer.length + chunk.length > 4 * 1024 * 1024) throw new Error("RSD 消息过大")
    buffer = concat(buffer, chunk)
    if (count === 0) log(`RSD 收到首个响应分片 ${chunk.length} 字节（前缀 ${Array.from(chunk.slice(0, 16)).map((b: number): string => b.toString(16).padStart(2, "0")).join("")}）`)
  }
}

export const rsdHandshake = async (stream: ByteStream, log: (message: string) => void, stop: () => boolean = () => false): Promise<RsdHandshakeResult> => {
  const client: Http2Client = await Http2Client.create(stream, stop)
  log("RSD 发送 HTTP/2 preface 与 SETTINGS")
  await client.sendSettings([[Setting.MaxConcurrentStreams, 100], [Setting.InitialWindowSize, 1048576]])
  await client.sendWindowUpdate(983041, 0)

  await client.openStream(ROOT_CHANNEL)
  await client.sendData(encodeXpcMessage(FLAG_ALWAYS_SET, ROOT_MESSAGE_ID, {}), ROOT_CHANNEL)

  await client.openStream(REPLY_CHANNEL)
  await client.sendData(encodeXpcMessage(FLAG_INIT_HANDSHAKE | FLAG_ALWAYS_SET, ROOT_MESSAGE_ID), REPLY_CHANNEL)

  await client.sendData(encodeXpcMessage(0x201, ROOT_MESSAGE_ID), ROOT_CHANNEL)

  const handshake: XpcValue = {
    MessageType: "Handshake",
    MessagingProtocolVersion: new XpcUInt64(BigInt(7)),
    UUID: XpcUuid.random(),
    Properties: {
      RemoteXPCVersionFlags: new XpcUInt64(REMOTE_XPC_VERSION_FLAGS),
      SensitivePropertiesVisible: true,
    },
    Services: {},
  }
  await client.sendData(encodeXpcMessage(FLAG_DATA | FLAG_ALWAYS_SET, ROOT_MESSAGE_ID, handshake), ROOT_CHANNEL)
  log("RSD 发送 Handshake 字典（MessageType=Handshake，MessagingProtocolVersion=7）")

  const body: unknown = await receiveBody(client, log)
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("RSD 握手响应不是字典")
  const response: Record<string, unknown> = body as Record<string, unknown>

  const rawServices: unknown = response.Services
  if (!rawServices || typeof rawServices !== "object" || Array.isArray(rawServices)) {
    log(`RSD 握手响应键：${Object.keys(response).join(",")}`)
    throw new Error("RSD 握手响应里没有 Services")
  }
  const services: RsdService[] = []
  for (const [name, entry] of Object.entries(rawServices as Record<string, unknown>)) {
    const port: unknown = (entry as Record<string, unknown> | null)?.Port
    const value: number = typeof port === "number" ? port : Number(port)
    if (Number.isInteger(value) && value > 0 && value <= 65535) services.push({ name, port: value })
  }
  if (services.length === 0) throw new Error("RSD 服务表为空")

  const rawProperties: unknown = response.Properties
  const properties: Record<string, unknown> = rawProperties && typeof rawProperties === "object" && !Array.isArray(rawProperties)
    ? rawProperties as Record<string, unknown>
    : {}

  const appService: RsdService | undefined = services.find((service: RsdService): boolean => service.name === "com.apple.coredevice.appservice")
  log(`RSD 服务表 ${services.length} 项；com.apple.coredevice.appservice ${appService ? `在表内，端口 ${appService.port}` : "不在表内"}`)
  log(`RSD 服务表前几项：${services.slice(0, 8).map((service: RsdService): string => `${service.name}:${service.port}`).join(" , ")}`)
  return { services, properties }
}
