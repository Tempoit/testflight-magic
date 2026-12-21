// TLS 1.2 PSK 记录层。
//
// node:tls 不支持 PSK，这里在 ByteStream 上手写：记录层（AES-CBC + HMAC）、
// TLS 1.2 PRF 与 Finished 校验按 RFC 5246 / RFC 4279 实现，密码学原语走
// node:crypto 的同步 API（运行时 WebCrypto 不支持 AES-CBC）。
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { BufferedReader, type ByteStream } from "./stream"
import { concat, toHex, u16be, utf8 } from "./bytes"

type HashName = "sha384" | "sha256"

interface CipherSuite {
  id: number
  name: string
  hash: HashName
  cipher: string
  keyLength: number
  macLength: number
  blockLength: number
}

// 主选 TLS_PSK_WITH_AES_256_CBC_SHA384，备选 TLS_PSK_WITH_AES_128_CBC_SHA。
const SUITES: CipherSuite[] = [
  { id: 0x00af, name: "TLS_PSK_WITH_AES_256_CBC_SHA384", hash: "sha384", cipher: "aes-256-cbc", keyLength: 32, macLength: 48, blockLength: 16 },
  { id: 0x008c, name: "TLS_PSK_WITH_AES_128_CBC_SHA", hash: "sha256", cipher: "aes-128-cbc", keyLength: 16, macLength: 32, blockLength: 16 },
]

const CONTENT_CHANGE_CIPHER_SPEC = 20
const CONTENT_ALERT = 21
const CONTENT_HANDSHAKE = 22
const CONTENT_APPLICATION_DATA = 23

const HS_CLIENT_HELLO = 1
const HS_SERVER_HELLO = 2
const HS_SERVER_KEY_EXCHANGE = 12
const HS_SERVER_HELLO_DONE = 14
const HS_CLIENT_KEY_EXCHANGE = 16
const HS_FINISHED = 20

const TLS_VERSION = 0x0303
const MAX_RECORD = 18432
const MAX_CHUNK = 16384

const ALERT_LEVELS: Record<number, string> = { 1: "warning", 2: "fatal" }
const ALERT_DESCRIPTIONS: Record<number, string> = {
  0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 21: "decryption_failed",
  22: "record_overflow", 30: "decompression_failure", 40: "handshake_failure", 41: "no_certificate",
  42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired",
  46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
  50: "decode_error", 51: "decrypt_error", 60: "export_restriction", 70: "protocol_version",
  71: "insufficient_security", 80: "user_canceled", 86: "no_renegotiation", 100: "no_renegotiation",
  110: "unsupported_extension", 111: "certificate_unobtainable", 112: "unrecognized_name",
  113: "bad_certificate_status_response", 114: "bad_certificate_hash_value", 115: "unknown_psk_identity",
  116: "certificate_required", 120: "no_application_protocol",
}

const u24be = (value: number): Uint8Array =>
  new Uint8Array([(value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff])

/** node:crypto 运行期要 Buffer；当前类型库里 Buffer 的泛型与 node:crypto 形参都对不上，这里显式收敛。 */
const buf = (bytes: Uint8Array): Uint8Array => Buffer.from(bytes) as unknown as Uint8Array

const hmac = (hash: HashName, key: Uint8Array, data: Uint8Array): Uint8Array => {
  const h = createHmac(hash, buf(key))
  h.update(buf(data))
  return new Uint8Array(h.digest())
}

const digest = (hash: HashName, data: Uint8Array): Uint8Array =>
  new Uint8Array(createHash(hash).update(buf(data)).digest())

/** RFC 5246 第 5 节 PRF：P_hash(secret, label + seed)。 */
const pHash = (hash: HashName, secret: Uint8Array, seed: Uint8Array, length: number): Uint8Array => {
  const parts: Uint8Array[] = []
  let a: Uint8Array = hmac(hash, secret, seed)
  let produced: number = 0
  while (produced < length) {
    const block: Uint8Array = hmac(hash, secret, concat(a, seed))
    parts.push(block)
    produced += block.length
    a = hmac(hash, secret, a)
  }
  return concat(...parts).slice(0, length)
}

const prf = (hash: HashName, secret: Uint8Array, label: string, seed: Uint8Array, length: number): Uint8Array =>
  pHash(hash, secret, concat(utf8(label), seed), length)

/** 记录 MAC 的输入：seq_num(8) || type(1) || version(2) || length(2) || content。 */
const recordMac = (hash: HashName, macKey: Uint8Array, seq: number, type: number, version: number, content: Uint8Array): Uint8Array => {
  const header: Uint8Array = new Uint8Array(13)
  const view: DataView = new DataView(header.buffer)
  view.setBigUint64(0, BigInt(seq), false)
  header[8] = type
  view.setUint16(9, version, false)
  view.setUint16(11, content.length, false)
  return hmac(hash, macKey, concat(header, content))
}

const frameRecord = (type: number, fragment: Uint8Array): Uint8Array => {
  const header: Uint8Array = new Uint8Array(5)
  header[0] = type
  const view: DataView = new DataView(header.buffer)
  view.setUint16(1, TLS_VERSION, false)
  view.setUint16(3, fragment.length, false)
  return concat(header, fragment)
}

const suiteText = (id: number): string => {
  const suite: CipherSuite | undefined = SUITES.find((value: CipherSuite): boolean => value.id === id)
  const hex: string = `0x${id.toString(16).padStart(4, "0")}`
  return suite ? `${hex} ${suite.name}` : `${hex}（未支持套件）`
}

const alertText = (fragment: Uint8Array): { level: number; description: number; text: string } => {
  const level: number = fragment.length > 0 ? fragment[0] : -1
  const description: number = fragment.length > 1 ? fragment[1] : -1
  const levelName: string = ALERT_LEVELS[level] ?? "unknown"
  const descriptionName: string = ALERT_DESCRIPTIONS[description] ?? "unknown"
  return { level, description, text: `level=${level}(${levelName}) description=${description}(${descriptionName})` }
}

const describeBytes = (bytes: Uint8Array): string => {
  if (bytes.length === 0) return "（空）"
  const text: string = new TextDecoder().decode(bytes)
  return /^[\x20-\x7e]+$/.test(text) ? `"${text}"` : toHex(bytes)
}

interface CipherState {
  suite: CipherSuite
  key: Uint8Array
  macKey: Uint8Array
}

interface HandshakeMessage {
  type: number
  body: Uint8Array
  raw: Uint8Array
}

class TlsPskConnection implements ByteStream {
  private readonly reader: BufferedReader
  private handshakeBuffer: Uint8Array = new Uint8Array(0)
  private applicationBuffer: Uint8Array = new Uint8Array(0)
  private transcript: Uint8Array = new Uint8Array(0)
  private readCipher: CipherState | null = null
  private writeCipher: CipherState | null = null
  private readSeq: number = 0
  private writeSeq: number = 0
  private closed: boolean = false
  private eof: boolean = false

  constructor(private readonly stream: ByteStream, private readonly log: (message: string) => void) {
    this.reader = new BufferedReader(stream)
  }

  // ---------------- 记录层 ----------------

  private decryptRecord = (state: CipherState, type: number, version: number, fragment: Uint8Array): Uint8Array => {
    const suite: CipherSuite = state.suite
    if (fragment.length < 16 + suite.blockLength) throw new Error(`TLS-PSK 加密记录过短：${fragment.length} 字节`)
    const iv: Uint8Array = fragment.subarray(0, 16)
    const body: Uint8Array = fragment.subarray(16)
    const decipher = createDecipheriv(suite.cipher, buf(state.key), buf(iv))
    decipher.setAutoPadding(false)
    const plain: Uint8Array = concat(new Uint8Array(decipher.update(buf(body))), new Uint8Array(decipher.final()))
    const padLength: number = plain[plain.length - 1]
    const contentLength: number = plain.length - padLength - 1 - suite.macLength
    if (contentLength < 0) throw new Error(`TLS-PSK 填充长度异常：记录 ${plain.length} 字节，pad=${padLength}`)
    for (let i: number = contentLength + suite.macLength; i < plain.length - 1; i++) {
      if (plain[i] !== padLength) throw new Error("TLS-PSK 填充字节不一致")
    }
    const content: Uint8Array = plain.subarray(0, contentLength)
    const received: Uint8Array = plain.subarray(contentLength, contentLength + suite.macLength)
    const expected: Uint8Array = recordMac(suite.hash, state.macKey, this.readSeq, type, version, content)
    this.readSeq += 1
    if (received.length !== expected.length || !timingSafeEqual(buf(received), buf(expected)))
      throw new Error(`TLS-PSK 记录 MAC 校验失败：type=${type} length=${contentLength}`)
    return content
  }

  private readRecord = async (): Promise<{ type: number; version: number; content: Uint8Array }> => {
    const header: Uint8Array = await this.reader.readExact(5)
    const type: number = header[0]
    const version: number = (header[1] << 8) | header[2]
    const length: number = (header[3] << 8) | header[4]
    if (length > MAX_RECORD) throw new Error(`TLS-PSK 记录超长：${length} 字节`)
    const fragment: Uint8Array = length === 0 ? new Uint8Array(0) : await this.reader.readExact(length)
    const state: CipherState | null = this.readCipher
    if (!state) return { type, version, content: fragment }
    return { type, version, content: this.decryptRecord(state, type, version, fragment) }
  }

  private encodeRecord = (type: number, content: Uint8Array): Uint8Array => {
    const state: CipherState | null = this.writeCipher
    if (!state) return frameRecord(type, content)
    const suite: CipherSuite = state.suite
    const macValue: Uint8Array = recordMac(suite.hash, state.macKey, this.writeSeq, type, TLS_VERSION, content)
    this.writeSeq += 1
    const raw: Uint8Array = concat(content, macValue)
    const padLength: number = (suite.blockLength - ((raw.length + 1) % suite.blockLength)) % suite.blockLength
    const padding: Uint8Array = new Uint8Array(padLength + 1).fill(padLength)
    const iv: Uint8Array = new Uint8Array(randomBytes(16))
    const encipher = createCipheriv(suite.cipher, buf(state.key), buf(iv))
    encipher.setAutoPadding(false)
    const ciphertext: Uint8Array = concat(new Uint8Array(encipher.update(buf(concat(raw, padding)))), new Uint8Array(encipher.final()))
    return frameRecord(type, concat(iv, ciphertext))
  }

  // ---------------- 握手消息 ----------------

  private appendTranscript = (raw: Uint8Array): void => {
    this.transcript = concat(this.transcript, raw)
  }

  private takeHandshake = (): HandshakeMessage | null => {
    if (this.handshakeBuffer.length < 4) return null
    const length: number = (this.handshakeBuffer[1] << 16) | (this.handshakeBuffer[2] << 8) | this.handshakeBuffer[3]
    if (this.handshakeBuffer.length < 4 + length) return null
    const raw: Uint8Array = this.handshakeBuffer.slice(0, 4 + length)
    this.handshakeBuffer = this.handshakeBuffer.slice(4 + length)
    return { type: raw[0], body: raw.slice(4), raw }
  }

  private nextHandshake = async (): Promise<HandshakeMessage> => {
    for (;;) {
      const message = this.takeHandshake()
      if (message) return message
      const record = await this.readRecord()
      if (record.type === CONTENT_HANDSHAKE) {
        this.handshakeBuffer = this.handshakeBuffer.length === 0 ? record.content.slice() : concat(this.handshakeBuffer, record.content)
        continue
      }
      if (record.type === CONTENT_ALERT) throw new Error(`TLS-PSK 收到 Alert：${alertText(record.content).text}`)
      throw new Error(`TLS-PSK 握手阶段收到非预期记录：type=${record.type} length=${record.content.length}`)
    }
  }

  // ---------------- 握手 ----------------

  handshake = async (preSharedKey: Uint8Array): Promise<void> => {
    const clientRandom: Uint8Array = new Uint8Array(randomBytes(32))
    const clientHello: Uint8Array = buildClientHello(clientRandom)
    this.appendTranscript(clientHello)
    await this.stream.write(frameRecord(CONTENT_HANDSHAKE, clientHello))
    this.log(`TLS-PSK 发送 ClientHello：client_version=0x0303 random=${toHex(clientRandom)} 套件=${SUITES.map((suite: CipherSuite): string => suiteText(suite.id)).join(" | ")}`)

    let serverRandom: Uint8Array = new Uint8Array(32)
    let suite: CipherSuite | null = null
    for (;;) {
      const message: HandshakeMessage = await this.nextHandshake()
      this.appendTranscript(message.raw)
      if (message.type === HS_SERVER_HELLO) {
        const body: Uint8Array = message.body
        const version: number = (body[0] << 8) | body[1]
        serverRandom = body.slice(2, 34)
        let offset: number = 34
        const sessionLength: number = body[offset]
        offset += 1 + sessionLength
        const suiteId: number = (body[offset] << 8) | body[offset + 1]
        offset += 2
        const compression: number = body[offset]
        offset += 1
        const extensionLength: number = offset + 2 <= body.length ? (body[offset] << 8) | body[offset + 1] : 0
        suite = SUITES.find((value: CipherSuite): boolean => value.id === suiteId) ?? null
        this.log(`TLS-PSK 收到 ServerHello：server_version=0x${version.toString(16).padStart(4, "0")} 套件=${suiteText(suiteId)} session_id=${sessionLength} 字节 compression=${compression} extensions=${extensionLength} 字节 server_random=${toHex(serverRandom)}`)
        if (version !== TLS_VERSION) throw new Error(`TLS-PSK 服务端协议版本不支持：0x${version.toString(16)}`)
        if (compression !== 0) throw new Error(`TLS-PSK 服务端要求压缩：${compression}`)
        if (!suite) throw new Error(`TLS-PSK 服务端选择了未支持的套件：${suiteText(suiteId)}`)
        if (extensionLength !== 0) this.log(`TLS-PSK ServerHello 扩展原文：${toHex(body.slice(offset + 2, offset + 2 + extensionLength))}`)
      } else if (message.type === HS_SERVER_KEY_EXCHANGE) {
        const hintLength: number = (message.body[0] << 8) | message.body[1]
        const hint: Uint8Array = message.body.slice(2, 2 + hintLength)
        this.log(`TLS-PSK 收到 ServerKeyExchange：psk_identity_hint ${hintLength} 字节 ${describeBytes(hint)}`)
      } else if (message.type === HS_SERVER_HELLO_DONE) {
        this.log("TLS-PSK 收到 ServerHelloDone")
        break
      } else {
        throw new Error(`TLS-PSK 握手收到未预期消息：type=${message.type} length=${message.body.length}`)
      }
    }
    if (!suite) throw new Error("TLS-PSK 未收到带套件的 ServerHello")
    const chosen: CipherSuite = suite

    const identity: Uint8Array = new Uint8Array(0)
    const ckeBody: Uint8Array = concat(u16be(identity.length), identity)
    const clientKeyExchange: Uint8Array = concat(new Uint8Array([HS_CLIENT_KEY_EXCHANGE]), u24be(ckeBody.length), ckeBody)
    this.appendTranscript(clientKeyExchange)
    await this.stream.write(frameRecord(CONTENT_HANDSHAKE, clientKeyExchange))
    this.log(`TLS-PSK 发送 ClientKeyExchange：psk_identity=${identity.length} 字节`)

    // RFC 4279 第 2 节：premaster_secret = uint16(len(other_secret)) || other_secret || uint16(len(psk)) || psk，
    // other_secret 是与 PSK 等长的全零串。两个字段都带 u16 BE 长度前缀（32 字节 PSK 时共 68 字节）。
    const preMaster: Uint8Array = concat(
      u16be(preSharedKey.length), new Uint8Array(preSharedKey.length),
      u16be(preSharedKey.length), preSharedKey
    )
    const master: Uint8Array = prf(chosen.hash, preMaster, "master secret", concat(clientRandom, serverRandom), 48)
    const keyBlock: Uint8Array = prf(chosen.hash, master, "key expansion", concat(serverRandom, clientRandom), 2 * chosen.macLength + 2 * chosen.keyLength)
    let offset: number = 0
    const clientMacKey: Uint8Array = keyBlock.slice(offset, offset + chosen.macLength)
    offset += chosen.macLength
    const serverMacKey: Uint8Array = keyBlock.slice(offset, offset + chosen.macLength)
    offset += chosen.macLength
    const clientKey: Uint8Array = keyBlock.slice(offset, offset + chosen.keyLength)
    offset += chosen.keyLength
    const serverKey: Uint8Array = keyBlock.slice(offset, offset + chosen.keyLength)
    this.log(`TLS-PSK 密钥派生完成：pre_master_secret=${preMaster.length} 字节（u16(${preSharedKey.length}) + ${preSharedKey.length} 字节零 + u16(${preSharedKey.length}) + PSK）→ master_secret=48 字节，client_write_key=${clientKey.length} 字节，server_write_key=${serverKey.length} 字节，MAC=${chosen.macLength} 字节`)

    await this.stream.write(frameRecord(CONTENT_CHANGE_CIPHER_SPEC, new Uint8Array([1])))
    this.log("TLS-PSK 发送 ChangeCipherSpec")
    this.writeCipher = { suite: chosen, key: clientKey, macKey: clientMacKey }
    this.writeSeq = 0

    const clientVerify: Uint8Array = prf(chosen.hash, master, "client finished", digest(chosen.hash, this.transcript), 12)
    const clientFinished: Uint8Array = concat(new Uint8Array([HS_FINISHED]), u24be(clientVerify.length), clientVerify)
    this.appendTranscript(clientFinished)
    await this.stream.write(this.encodeRecord(CONTENT_HANDSHAKE, clientFinished))
    this.log(`TLS-PSK 发送 Finished：verify_data=${toHex(clientVerify)}`)

    let serverChangeCipherSpec: boolean = false
    for (;;) {
      const record = await this.readRecord()
      if (record.type === CONTENT_ALERT) throw new Error(`TLS-PSK 收到 Alert：${alertText(record.content).text}`)
      if (record.type === CONTENT_CHANGE_CIPHER_SPEC) {
        if (record.content.length !== 1 || record.content[0] !== 1) throw new Error(`TLS-PSK 服务端 ChangeCipherSpec 非法：${toHex(record.content)}`)
        serverChangeCipherSpec = true
        this.readCipher = { suite: chosen, key: serverKey, macKey: serverMacKey }
        this.readSeq = 0
        this.log("TLS-PSK 收到 ChangeCipherSpec（服务端切换到加密）")
        continue
      }
      if (record.type !== CONTENT_HANDSHAKE) throw new Error(`TLS-PSK 等待 Server Finished 时收到非预期记录：type=${record.type} length=${record.content.length}`)
      this.handshakeBuffer = this.handshakeBuffer.length === 0 ? record.content.slice() : concat(this.handshakeBuffer, record.content)
      const message: HandshakeMessage | null = this.takeHandshake()
      if (!message) continue
      if (!serverChangeCipherSpec) {
        this.appendTranscript(message.raw)
        this.log(`TLS-PSK 握手收尾收到明文握手消息：type=${message.type} length=${message.body.length}（已记录并忽略）`)
        continue
      }
      if (message.type !== HS_FINISHED) throw new Error(`TLS-PSK 握手收尾收到未预期消息：type=${message.type}`)
      const expected: Uint8Array = prf(chosen.hash, master, "server finished", digest(chosen.hash, this.transcript), 12)
      if (message.body.length !== expected.length || !timingSafeEqual(buf(message.body), buf(expected))) {
        this.log(`TLS-PSK 服务端 Finished 校验失败：收到 ${toHex(message.body)}，期望 ${toHex(expected)}`)
        throw new Error("TLS-PSK 服务端 Finished 校验失败")
      }
      this.log(`TLS-PSK 服务端 Finished 校验通过：verify_data=${toHex(message.body)}`)
      break
    }
    this.log("TLS-PSK 握手完成")
  }

  // ---------------- ByteStream ----------------

  read = async (max: number): Promise<Uint8Array | null> => {
    if (!Number.isInteger(max) || max <= 0) throw new Error("TLS-PSK read(max) 要求正整数")
    while (this.applicationBuffer.length === 0) {
      if (this.eof) return null
      const record = await this.readRecord()
      if (record.type === CONTENT_APPLICATION_DATA) {
        this.applicationBuffer = record.content
        break
      }
      if (record.type === CONTENT_ALERT) {
        const info = alertText(record.content)
        this.log(`TLS-PSK 收到 Alert：${info.text}`)
        if (info.description === 0) { this.eof = true; return null }
        throw new Error(`TLS-PSK 收到 Alert：${info.text}`)
      }
      if (record.type === CONTENT_HANDSHAKE) {
        this.log(`TLS-PSK 应用数据阶段忽略握手消息：${record.content.length} 字节`)
        continue
      }
      throw new Error(`TLS-PSK 未知记录类型：${record.type}`)
    }
    const out: Uint8Array = this.applicationBuffer.slice(0, Math.min(max, this.applicationBuffer.length))
    this.applicationBuffer = this.applicationBuffer.slice(out.length)
    return out
  }

  write = async (data: Uint8Array): Promise<void> => {
    if (this.closed) throw new Error("TLS-PSK 连接已关闭")
    for (let offset: number = 0; offset < data.length; offset += MAX_CHUNK) {
      await this.stream.write(this.encodeRecord(CONTENT_APPLICATION_DATA, data.subarray(offset, Math.min(offset + MAX_CHUNK, data.length))))
    }
  }

  close = async (): Promise<void> => {
    if (this.closed) return
    this.closed = true
    try { await this.stream.write(this.encodeRecord(CONTENT_ALERT, new Uint8Array([1, 0]))) }
    catch { /* close_notify 发不出去也不影响关闭 */ }
    await this.stream.close()
  }
}

const buildClientHello = (clientRandom: Uint8Array): Uint8Array => {
  const suites: Uint8Array = concat(...SUITES.map((suite: CipherSuite): Uint8Array => u16be(suite.id)))
  const body: Uint8Array = concat(
    u16be(TLS_VERSION),
    clientRandom,
    new Uint8Array([0]), // session_id 为空
    u16be(suites.length), suites,
    new Uint8Array([1, 0]), // compression_methods：仅 null
    u16be(0) // extensions 为空
  )
  return concat(new Uint8Array([HS_CLIENT_HELLO]), u24be(body.length), body)
}

/** 在 ByteStream 上完成一次 TLS 1.2 PSK 客户端握手，返回加密后的流。 */
export const openTlsPsk = async (stream: ByteStream, preSharedKey: Uint8Array, log: (message: string) => void): Promise<ByteStream> => {
  if (preSharedKey.length < 16) throw new Error(`TLS-PSK 预共享密钥过短：${preSharedKey.length} 字节`)
  const connection = new TlsPskConnection(stream, log)
  await connection.handshake(preSharedKey)
  return connection
}
