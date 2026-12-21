// CDTunnel 握手：TLS 之上的第一层。
//
// 客户端发 "CDTunnel" + u16 BE 长度 + JSON clientHandshakeRequest，
// 服务端以同样帧格式回 serverHandshakeResponse；之后这条流里是裸 IPv6 包。
import { BufferedReader, type ByteStream } from "./stream"
import { concat, fromUtf8, toHex, u16be, utf8 } from "./bytes"

const MAGIC: Uint8Array = utf8("CDTunnel")
export const CDTUNNEL_DEFAULT_MTU: number = 16000

export interface CDTunnelParameters {
  /** 客户端在隧道内使用的 IPv6 地址（clientParameters.address）。 */
  address: string
  /** 服务端 IPv6 地址，RSD 端口就挂在它上面。 */
  serverAddress: string
  /** 服务端 RSD 端口。 */
  serverRSDPort: number
  mtu: number
  /** 解析后的完整响应对象。 */
  response: Record<string, unknown>
  /** 继续读裸 IPv6 包时共用的缓冲读取器（握手可能多读到后续字节）。 */
  reader: BufferedReader
}

const readU16 = (bytes: Uint8Array, offset: number): number => (bytes[offset] << 8) | bytes[offset + 1]

const text = (value: unknown): string => typeof value === "string" ? value : String(value)
const integer = (value: unknown): number => typeof value === "number" && Number.isInteger(value) ? value : Number.NaN

/**
 * 在已加密的流上完成 CDTunnel 握手，返回隧道参数与共用的读取器。
 * 握手失败时把响应的原始头/长度打出来，便于区分是帧格式不对还是服务端拒绝。
 */
export const openCDTunnel = async (stream: ByteStream, log: (message: string) => void, mtu: number = CDTUNNEL_DEFAULT_MTU): Promise<CDTunnelParameters> => {
  const reader = new BufferedReader(stream)
  const request: string = JSON.stringify({ type: "clientHandshakeRequest", mtu })
  const payload: Uint8Array = utf8(request)
  await stream.write(concat(MAGIC, u16be(payload.length), payload))
  log(`CDTunnel 发送 clientHandshakeRequest（${payload.length} 字节）：${request}`)

  const header: Uint8Array = await reader.readExact(8)
  if (fromUtf8(header) !== "CDTunnel") {
    log(`CDTunnel 响应头不是 "CDTunnel"：${toHex(header)}`)
    throw new Error(`CDTunnel 响应头异常：${toHex(header)}`)
  }
  const lengthBytes: Uint8Array = await reader.readExact(2)
  const length: number = readU16(lengthBytes, 0)
  if (length < 2) throw new Error(`CDTunnel 响应长度异常：${length}`)
  const body: Uint8Array = await reader.readExact(length)
  const json: string = fromUtf8(body)
  log(`CDTunnel 收到响应 JSON（${length} 字节）：${json}`)

  let response: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(json)
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("不是 JSON 对象")
    response = parsed as Record<string, unknown>
  } catch (error: unknown) {
    throw new Error(`CDTunnel 响应解析失败：${error instanceof Error ? error.message : String(error)}，原文=${json.slice(0, 200)}`)
  }

  const rawParameters: unknown = response.clientParameters
  const clientParameters: Record<string, unknown> = rawParameters && typeof rawParameters === "object" && !Array.isArray(rawParameters)
    ? rawParameters as Record<string, unknown>
    : {}
  const address: string = typeof clientParameters.address === "string" ? clientParameters.address : ""
  const serverAddress: string = typeof response.serverAddress === "string" ? response.serverAddress : ""
  const serverRSDPort: number = integer(response.serverRSDPort)
  const negotiatedMtu: number = integer(clientParameters.mtu) || integer(response.mtu) || mtu

  log(`CDTunnel 参数：clientParameters.address=${address || "（缺）"} serverAddress=${serverAddress || "（缺）"} serverRSDPort=${Number.isNaN(serverRSDPort) ? "（缺）" : String(serverRSDPort)} mtu=${negotiatedMtu}`)
  if (!serverAddress || Number.isNaN(serverRSDPort))
    throw new Error(`CDTunnel 响应缺少 serverAddress/serverRSDPort：type=${text(response.type)} keys=${Object.keys(response).join(",")}`)

  return { address, serverAddress, serverRSDPort, mtu: negotiatedMtu, response, reader }
}
