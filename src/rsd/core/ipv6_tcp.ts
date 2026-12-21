// 用户态 IPv6 + TCP，跑在 CDTunnel 的 TLS 字节流上。
//
// 分帧：流里是裸 IPv6 包（40 字节头 + 头里的 payload length），按长度切包；
// 不假设一条 TLS 记录正好一个包，也不假设一个包不跨记录（读用 BufferedReader）。
//
// 一条隧道上同时跑多条 TCP 连接（RSD 控制连接 + 各 RSD 服务连接）：
// 栈用单个读循环收包，按 TCP 目的端口（本地端口）分发给各自连接对象。
//
// TCP 只做够用的一份：三次握手、seq/ack、校验和（IPv6 伪首部）、窗口通告、
// 按 MSS 分段、超时重传、RST/FIN；对乱序段、重复 ACK、窗口更新都宽容处理，
// 不做拥塞控制、不协商 SACK/时间戳/窗口缩放。
import { BufferedReader, type ByteStream } from "./stream"
import { concat, toHex } from "./bytes"

const IPV6_HEADER_LEN = 40
const IPPROTO_TCP = 6

const FIN = 0x01
const SYN = 0x02
const RST = 0x04
const PSH = 0x08
const ACK = 0x10

const NEXT_HOP_BY_HOP = 0
const NEXT_ROUTING = 43
const NEXT_FRAGMENT = 44
const NEXT_DESTINATION = 60

/** 写缓冲的上限；超过后 write() 会等 ACK 释放窗口。 */
const WRITE_BUFFER_HIGH = 128 * 1024

export interface Ipv6TcpStackOptions {
  /** 本机在隧道内的 IPv6 地址（CDTunnel 的 clientParameters.address）。 */
  localAddress: string
  /** 隧道 MTU，用来限制单个 TCP 段大小。 */
  mtu: number
  log: (message: string) => void
}

export interface Ipv6TcpConnection extends ByteStream {
  /** 对端通告的 MSS（已按 mtu 收敛）。 */
  readonly maxSegmentPayload: number
  readonly localPort: number
  readonly peerPort: number
}

export interface Ipv6TcpStack {
  /** 新建一条到 peerAddress:peerPort 的 TCP 连接。 */
  connect(peerAddress: string, peerPort: number, timeoutMs?: number): Promise<Ipv6TcpConnection>
  /** 关闭所有连接与读循环。 */
  close(): Promise<void>
}

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false
  for (let i: number = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

export const ipv6ToBytes = (text: string): Uint8Array => {
  const clean: string = text.trim()
  if (clean.includes("%")) throw new Error(`不支持带 zone 的 IPv6 地址：${text}`)
  const halves: string[] = clean.split("::")
  if (halves.length > 2) throw new Error(`IPv6 地址无效：${text}`)
  const parse = (chunk: string): number[] => {
    if (chunk.length === 0) return []
    const out: number[] = []
    for (const part of chunk.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) throw new Error(`IPv6 地址分段无效：${part}（${text}）`)
      out.push(parseInt(part, 16))
    }
    return out
  }
  const head: number[] = parse(halves[0])
  const tail: number[] = halves.length === 2 ? parse(halves[1]) : []
  const groups: number[] = halves.length === 2
    ? [...head, ...new Array<number>(Math.max(0, 8 - head.length - tail.length)).fill(0), ...tail]
    : head
  if (groups.length !== 8) throw new Error(`IPv6 地址分组数量不对（${groups.length} 组）：${text}`)
  const out: Uint8Array = new Uint8Array(16)
  for (let i: number = 0; i < 8; i++) {
    out[i * 2] = (groups[i] >> 8) & 0xff
    out[i * 2 + 1] = groups[i] & 0xff
  }
  return out
}

const checksum16 = (data: Uint8Array): number => {
  let sum: number = 0
  for (let i: number = 0; i + 1 < data.length; i += 2) sum += (data[i] << 8) | data[i + 1]
  if (data.length % 2 === 1) sum += data[data.length - 1] << 8
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16)
  return (~sum) & 0xffff
}

/** TCP 校验和输入：IPv6 伪首部（40 字节）+ TCP 段。 */
const tcpChecksum = (src: Uint8Array, dst: Uint8Array, segment: Uint8Array): number => {
  const pseudo: Uint8Array = new Uint8Array(40)
  pseudo.set(src, 0)
  pseudo.set(dst, 16)
  new DataView(pseudo.buffer).setUint32(32, segment.length, false)
  pseudo[39] = IPPROTO_TCP
  return checksum16(concat(pseudo, segment))
}

interface ParsedSegment {
  srcPort: number
  dstPort: number
  seq: number
  ack: number
  flags: number
  window: number
  mss: number | null
  wscale: number | null
  payload: Uint8Array
}

const parseSegment = (bytes: Uint8Array): ParsedSegment | null => {
  if (bytes.length < 20) return null
  const headerLength: number = (bytes[12] >> 4) * 4
  if (headerLength < 20 || headerLength > bytes.length) return null
  const view: DataView = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  let mss: number | null = null
  let wscale: number | null = null
  for (let i: number = 20; i < headerLength;) {
    const kind: number = bytes[i]
    if (kind === 0) break
    if (kind === 1) { i += 1; continue }
    const length: number = bytes[i + 1]
    if (length < 2 || i + length > headerLength) break
    if (kind === 2 && length === 4) mss = view.getUint16(i + 2, false)
    else if (kind === 3 && length === 3) wscale = bytes[i + 2]
    i += length
  }
  return {
    srcPort: view.getUint16(0, false),
    dstPort: view.getUint16(2, false),
    seq: view.getUint32(4, false),
    ack: view.getUint32(8, false),
    flags: ((bytes[12] & 0x0f) << 8) | bytes[13],
    window: view.getUint16(14, false),
    mss,
    wscale,
    payload: bytes.subarray(headerLength),
  }
}

const buildSegment = (src: Uint8Array, dst: Uint8Array, srcPort: number, dstPort: number, seq: number, ack: number, flags: number, window: number, payload: Uint8Array, mss: number | null): Uint8Array => {
  const headerLength: number = mss === null ? 20 : 24
  const out: Uint8Array = new Uint8Array(headerLength + payload.length)
  const view: DataView = new DataView(out.buffer)
  view.setUint16(0, srcPort, false)
  view.setUint16(2, dstPort, false)
  view.setUint32(4, seq >>> 0, false)
  view.setUint32(8, ack >>> 0, false)
  out[12] = ((headerLength / 4) << 4) | ((flags >> 8) & 0x0f)
  out[13] = flags & 0xff
  view.setUint16(14, window, false)
  if (mss !== null) {
    out[20] = 2
    out[21] = 4
    view.setUint16(22, mss, false)
  }
  out.set(payload, headerLength)
  view.setUint16(16, tcpChecksum(src, dst, out), false)
  return out
}

const buildIpv6Packet = (src: Uint8Array, dst: Uint8Array, payload: Uint8Array): Uint8Array => {
  const out: Uint8Array = new Uint8Array(IPV6_HEADER_LEN + payload.length)
  out[0] = 0x60
  new DataView(out.buffer).setUint16(4, payload.length, false)
  out[6] = IPPROTO_TCP
  out[7] = 64
  out.set(src, 8)
  out.set(dst, 24)
  out.set(payload, IPV6_HEADER_LEN)
  return out
}

/** 32 位序号比较（模 2^32）：a 是否在 b 之前。 */
const seqBefore = (a: number, b: number): boolean => ((a - b) | 0) < 0
const addSeq = (a: number, n: number): number => (a + n) >>> 0

interface Unacked {
  seq: number
  flags: number
  payload: Uint8Array
  sentAt: number
  attempts: number
}

class Ipv6TcpStackImpl implements Ipv6TcpStack {
  readonly srcIp: Uint8Array
  readonly mtu: number
  readonly log: (message: string) => void
  private readonly reader: BufferedReader
  private readonly channel: ByteStream
  private readonly connections: Map<number, TcpConnection> = new Map()
  private writeChain: Promise<void> = Promise.resolve()
  private closed: boolean = false
  private lastNoteAt: number = 0

  constructor(reader: BufferedReader, channel: ByteStream, options: Ipv6TcpStackOptions) {
    this.reader = reader
    this.channel = channel
    this.srcIp = ipv6ToBytes(options.localAddress)
    this.mtu = Math.max(1280, options.mtu)
    this.log = options.log
    this.readLoop().catch((error: unknown): void => { this.failAll(error instanceof Error ? error : new Error(String(error))) })
  }

  /** 同一条诊断 500ms 内只打一次，避免重传风暴把日志刷满。 */
  note = (message: string): void => {
    const now: number = Date.now()
    if (now - this.lastNoteAt < 500) return
    this.lastNoteAt = now
    this.log(message)
  }

  sendPacket = (packet: Uint8Array): void => {
    if (this.closed) return
    this.writeChain = this.writeChain.then((): Promise<void> => this.channel.write(packet)).catch((error: unknown): void => {
      this.failAll(error instanceof Error ? error : new Error(String(error)))
    })
  }

  private failAll(error: Error): void {
    for (const connection of [...this.connections.values()]) connection.failPeer(error)
    this.connections.clear()
  }

  private nextPort(): number {
    for (let attempt: number = 0; attempt < 32; attempt++) {
      const port: number = 40000 + Math.floor(Math.random() * 20000)
      if (!this.connections.has(port)) return port
    }
    throw new Error("没有可用的本地端口")
  }

  connect = async (peerAddress: string, peerPort: number, timeoutMs: number = 15000): Promise<Ipv6TcpConnection> => {
    if (this.closed) throw new Error("隧道已关闭")
    const localPort: number = this.nextPort()
    const connection: TcpConnection = new TcpConnection(this, ipv6ToBytes(peerAddress), peerAddress, peerPort, localPort)
    this.connections.set(localPort, connection)
    connection.start()
    let timer: ReturnType<typeof setTimeout> | null = null
    try {
      await new Promise<void>((resolve: () => void, reject: (error: Error) => void): void => {
        timer = setTimeout((): void => {
          const error = new Error(`连接超时：${timeoutMs}ms 内没完成 ${peerAddress}:${peerPort} 的握手（本地端口 ${localPort}）`)
          connection.failPeer(error)
          reject(error)
        }, timeoutMs)
        connection.waitConnected().then(resolve, reject)
      })
      return connection
    } catch (error: unknown) {
      connection.failPeer(error instanceof Error ? error : new Error(String(error)))
      throw error
    } finally {
      if (timer !== null) clearTimeout(timer)
    }
  }

  detach = (localPort: number, connection: TcpConnection): void => {
    if (this.connections.get(localPort) === connection) this.connections.delete(localPort)
  }

  close = async (): Promise<void> => {
    if (this.closed) return
    this.closed = true
    for (const connection of [...this.connections.values()]) await connection.close().catch((): void => {})
    this.connections.clear()
  }

  private readLoop = async (): Promise<void> => {
    for (;;) {
      if (this.closed) return
      const header: Uint8Array = await this.reader.readExact(IPV6_HEADER_LEN)
      if ((header[0] >> 4) !== 6) {
        this.note(`CDTunnel 流里不是 IPv6 包：首字节=0x${header[0].toString(16)} 前缀=${toHex(header.subarray(0, 16))}`)
        continue
      }
      const payloadLength: number = (header[4] << 8) | header[5]
      const payload: Uint8Array = payloadLength > 0 ? await this.reader.readExact(payloadLength) : new Uint8Array(0)
      if (this.closed) return
      this.handlePacket(header, payload)
    }
  }

  private handlePacket(header: Uint8Array, payload: Uint8Array): void {
    const dst: Uint8Array = header.subarray(24, 40)
    if (!bytesEqual(dst, this.srcIp)) return
    let next: number = header[6]
    let offset: number = 0
    while (next !== IPPROTO_TCP) {
      if (next === NEXT_HOP_BY_HOP || next === NEXT_ROUTING || next === NEXT_DESTINATION) {
        if (payload.length < offset + 2) return
        const length: number = (payload[offset + 1] + 1) * 8
        next = payload[offset]
        offset += length
        continue
      }
      if (next === NEXT_FRAGMENT) {
        if (payload.length < offset + 8) return
        const field: number = (payload[offset + 2] << 8) | payload[offset + 3]
        if ((field & 0xfff8) !== 0 || (field & 1) !== 0) { this.note("收到 IPv6 分片（不做重组），丢弃"); return }
        next = payload[offset]
        offset += 8
        continue
      }
      return
    }
    if (offset >= payload.length) return
    const tcp: Uint8Array = payload.subarray(offset)
    if (tcpChecksum(header.subarray(8, 24), header.subarray(24, 40), tcp) !== 0) {
      this.note(`TCP 校验和错误，丢弃（${tcp.length} 字节）`)
      return
    }
    const segment: ParsedSegment | null = parseSegment(tcp)
    if (!segment) return
    const connection: TcpConnection | undefined = this.connections.get(segment.dstPort)
    if (!connection) {
      // 纯 ACK（比如刚关闭连接后的 FIN 确认）不算异常，静默忽略。
      if (segment.payload.length > 0 || (segment.flags & (SYN | FIN | RST)) !== 0)
        this.note(`收到未知本地端口 ${segment.dstPort} 的 TCP 段（${segment.payload.length} 字节），忽略`)
      return
    }
    if (segment.srcPort !== connection.peerPort || !bytesEqual(header.subarray(8, 24), connection.peerIp)) return
    connection.consume(segment)
  }
}

class TcpConnection implements Ipv6TcpConnection {
  readonly localPort: number
  readonly peerPort: number
  private readonly stack: Ipv6TcpStackImpl
  readonly peerIp: Uint8Array
  private readonly peerText: string
  private readonly window: number = 65535

  private state: "syn-sent" | "established" | "closed" = "syn-sent"
  private failure: Error | null = null
  private iss: number = 0
  private sndUna: number = 0
  private sndNxt: number = 0
  private sndWnd: number = 0
  private rcvNxt: number = 0
  private peerMss: number = 536

  private unacked: Unacked[] = []
  private sendQueue: Uint8Array = new Uint8Array(0)
  private outOfOrder: Map<number, Uint8Array> = new Map()
  private recv: Uint8Array = new Uint8Array(0)
  private wake: Array<() => void> = []
  private connectResolve: (() => void) | null = null
  private connectReject: ((error: Error) => void) | null = null

  private peerFin: boolean = false
  private finSent: boolean = false
  private closing: boolean = false
  private drainWaiters: Array<() => void> = []
  private rto: number = 400
  private synAttempts: number = 0
  private synSentAt: number = 0
  private timer: ReturnType<typeof setTimeout> | null = null

  constructor(stack: Ipv6TcpStackImpl, peerIp: Uint8Array, peerText: string, peerPort: number, localPort: number) {
    this.stack = stack
    this.peerIp = peerIp
    this.peerText = peerText
    this.peerPort = peerPort
    this.localPort = localPort
    this.peerMss = this.mss
  }

  private get mtu(): number { return this.stack.mtu }
  private get mss(): number { return Math.max(128, this.stack.mtu - IPV6_HEADER_LEN - 20) }
  get maxSegmentPayload(): number { return this.peerMss }

  private isClosed = (): boolean => this.state === "closed"

  private transmit = (seq: number, flags: number, payload: Uint8Array, mss: number | null): void => {
    const segment: Uint8Array = buildSegment(this.stack.srcIp, this.peerIp, this.localPort, this.peerPort, seq, this.rcvNxt, flags, this.window, payload, mss)
    this.stack.sendPacket(buildIpv6Packet(this.stack.srcIp, this.peerIp, segment))
  }

  start = (): void => {
    this.iss = Math.floor(Math.random() * 0xffffffff) >>> 0
    this.sndUna = this.iss
    this.sndNxt = addSeq(this.iss, 1)
    this.synSentAt = Date.now()
    this.stack.log(`IPv6/TCP 发送 SYN → [${this.peerText}]:${this.peerPort}（本地端口 ${this.localPort}，MSS=${this.mss}，seq=${this.iss}）`)
    this.transmit(this.iss, SYN, new Uint8Array(0), this.mss)
    this.tick()
  }

  consume = (segment: ParsedSegment): void => { this.onSegment(segment) }

  private onSegment(segment: ParsedSegment): void {
    if (this.state === "syn-sent") {
      if ((segment.flags & RST) !== 0) {
        this.fail(new Error(`对端回 RST（SYN 被拒绝）：seq=${segment.seq} ack=${segment.ack}`))
        return
      }
      if ((segment.flags & SYN) === 0 || (segment.flags & ACK) === 0) {
        this.stack.note(`等待 SYN-ACK 时收到无关段：flags=0x${segment.flags.toString(16)} seq=${segment.seq}`)
        return
      }
      if (segment.ack !== this.sndNxt) {
        this.stack.note(`SYN-ACK 的 ack=${segment.ack} 不等于期望的 ${this.sndNxt}，丢弃`)
        return
      }
      this.sndUna = segment.ack
      this.rcvNxt = addSeq(segment.seq, 1)
      this.sndWnd = segment.window
      if (segment.mss !== null) this.peerMss = Math.min(segment.mss, this.mss)
      if (segment.wscale !== null) this.stack.log(`对端 SYN-ACK 带窗口缩放 shift=${segment.wscale}，本端未协商窗口缩放，忽略`)
      this.state = "established"
      this.unacked = []
      this.stack.log(`IPv6/TCP 收到 SYN-ACK：对端窗口=${segment.window} 对端 MSS=${segment.mss ?? "未给"} 生效 MSS=${this.peerMss} seq=${segment.seq} ack=${segment.ack}`)
      this.transmit(this.sndNxt, ACK, new Uint8Array(0), null)
      const resolve: (() => void) | null = this.connectResolve
      this.connectResolve = null
      this.connectReject = null
      resolve?.()
      this.pumpSend()
      return
    }

    if (this.isClosed()) return

    if ((segment.flags & RST) !== 0) {
      this.fail(new Error(`对端发送 RST：seq=${segment.seq} ack=${segment.ack} flags=0x${segment.flags.toString(16)}`))
      return
    }

    if ((segment.flags & ACK) !== 0) this.onAck(segment)
    if (segment.payload.length > 0 || (segment.flags & FIN) !== 0) this.onData(segment)
  }

  private onAck(segment: ParsedSegment): void {
    if (segment.window !== this.sndWnd) this.sndWnd = segment.window
    if (segment.ack === this.sndUna) {
      // 重复 ACK 或纯窗口更新：序号不动，只再试着发数据。
      this.pumpSend()
      this.notifyDrain()
      return
    }
    if (seqBefore(segment.ack, this.sndUna)) return
    if (seqBefore(this.sndNxt, segment.ack)) {
      this.stack.note(`ACK=${segment.ack} 超过 sndNxt=${this.sndNxt}，忽略`)
      return
    }
    this.sndUna = segment.ack
    this.unacked = this.unacked.filter((entry: Unacked): boolean => !seqBefore(entry.seq, this.sndUna))
    this.rto = 400
    this.pumpSend()
    this.notifyDrain()
  }

  private onData(segment: ParsedSegment): void {
    let seq: number = segment.seq
    let payload: Uint8Array = segment.payload
    if (seqBefore(seq, this.rcvNxt)) {
      const overlap: number = (this.rcvNxt - seq) >>> 0
      if (overlap >= payload.length) {
        if (overlap === payload.length && (segment.flags & FIN) !== 0) this.onFin()
        this.transmit(this.sndNxt, ACK, new Uint8Array(0), null)
        return
      }
      payload = payload.subarray(overlap)
      seq = this.rcvNxt
    }
    if (seq !== this.rcvNxt) {
      // 乱序：缓存起来并回重复 ACK，让对端重传缺口；不支持 SACK。
      if (this.outOfOrder.size < 64) this.outOfOrder.set(seq, payload)
      this.stack.note(`乱序段 seq=${seq}（期望 ${this.rcvNxt}，${payload.length} 字节）已缓存`)
      this.transmit(this.sndNxt, ACK, new Uint8Array(0), null)
      return
    }
    this.rcvNxt = addSeq(this.rcvNxt, payload.length)
    if (payload.length > 0) this.deliver(payload)
    if ((segment.flags & FIN) !== 0) { this.rcvNxt = addSeq(this.rcvNxt, 1); this.onFin() }
    this.drainOutOfOrder()
    this.transmit(this.sndNxt, ACK, new Uint8Array(0), null)
  }

  private drainOutOfOrder(): void {
    for (;;) {
      let progressed: boolean = false
      for (const [seq, data] of this.outOfOrder) {
        if (seq !== this.rcvNxt) continue
        this.outOfOrder.delete(seq)
        this.rcvNxt = addSeq(this.rcvNxt, data.length)
        this.deliver(data)
        progressed = true
      }
      if (!progressed) return
    }
  }

  private onFin(): void {
    this.peerFin = true
    this.notify()
  }

  private deliver(data: Uint8Array): void {
    this.recv = this.recv.length === 0 ? data.slice() : concat(this.recv, data)
    this.notify()
  }

  private notify = (): void => {
    const list: Array<() => void> = this.wake.splice(0)
    for (const fn of list) fn()
  }

  /** 写缓冲降到上限以下时叫醒 write() 的背压等待者。 */
  private notifyDrain = (): void => {
    if (this.sendQueue.length > WRITE_BUFFER_HIGH) return
    const list: Array<() => void> = this.drainWaiters.splice(0)
    for (const fn of list) fn()
  }

  private pumpSend(): void {
    if (this.state !== "established") return
    while (this.sendQueue.length > 0) {
      const inFlight: number = (this.sndNxt - this.sndUna) >>> 0
      const available: number = this.sndWnd - inFlight
      if (available <= 0) return
      const size: number = Math.min(this.peerMss, this.sendQueue.length, available)
      if (size <= 0) return
      const chunk: Uint8Array = this.sendQueue.slice(0, size)
      this.sendQueue = this.sendQueue.slice(size)
      const seq: number = this.sndNxt
      this.sndNxt = addSeq(this.sndNxt, size)
      this.unacked.push({ seq, flags: ACK | PSH, payload: chunk, sentAt: Date.now(), attempts: 0 })
      this.transmit(seq, ACK | PSH, chunk, null)
    }
  }

  private tick = (): void => {
    if (this.isClosed()) return
    this.timer = setTimeout(this.tick, 100)
    const now: number = Date.now()
    if (this.state === "syn-sent") {
      if (now - this.synSentAt < this.rto) return
      this.synAttempts += 1
      if (this.synAttempts > 6) {
        this.fail(new Error(`SYN 无响应：重试 ${this.synAttempts} 次仍没收到 SYN-ACK（${this.peerText}:${this.peerPort}）`))
        return
      }
      this.rto = Math.min(4000, this.rto * 2)
      this.synSentAt = now
      this.stack.log(`IPv6/TCP 重发 SYN（第 ${this.synAttempts} 次，RTO=${this.rto}ms，端口 ${this.peerPort}）`)
      this.transmit(this.iss, SYN, new Uint8Array(0), this.mss)
      return
    }
    if (this.unacked.length === 0) return
    const oldest: Unacked = this.unacked[0]
    if (now - oldest.sentAt < this.rto) return
    oldest.attempts += 1
    if (oldest.attempts > 8) {
      this.fail(new Error(`数据重传超时：seq=${oldest.seq} 重试 ${oldest.attempts} 次仍未被确认（端口 ${this.peerPort}）`))
      return
    }
    this.rto = Math.min(4000, this.rto * 2)
    const resend: Unacked[] = this.unacked.slice()
    for (const entry of resend) {
      entry.sentAt = now
      this.transmit(entry.seq, entry.flags, entry.payload, null)
    }
    this.stack.log(`IPv6/TCP 重传 ${resend.length} 段（RTO=${this.rto}ms，最早 seq=${resend[0]?.seq ?? 0}，端口 ${this.peerPort}）`)
  }

  private closeState(): void {
    if (this.state === "closed") return
    this.state = "closed"
    if (this.timer !== null) { clearTimeout(this.timer); this.timer = null }
    this.stack.detach(this.localPort, this)
    this.notify()
    this.notifyDrain()
  }

  private fail(error: Error): void {
    if (this.failure) return
    this.failure = error
    const reject: ((error: Error) => void) | null = this.connectReject
    this.connectResolve = null
    this.connectReject = null
    if (reject) reject(error)
    this.closeState()
  }

  /** 由栈在整条隧道出错时调用。 */
  failPeer = (error: Error): void => { this.fail(error) }

  waitConnected = (): Promise<void> => {
    if (this.state === "established") return Promise.resolve()
    if (this.failure) return Promise.reject(this.failure)
    return new Promise<void>((resolve: () => void, reject: (error: Error) => void): void => {
      this.connectResolve = resolve
      this.connectReject = reject
    })
  }

  read = async (max: number): Promise<Uint8Array | null> => {
    if (!Number.isInteger(max) || max <= 0) throw new Error("read(max) 要求正整数")
    for (;;) {
      if (this.recv.length > 0) {
        const out: Uint8Array = this.recv.slice(0, Math.min(max, this.recv.length))
        this.recv = this.recv.slice(out.length)
        return out
      }
      if (this.failure) throw this.failure
      if (this.peerFin || this.state === "closed") return null
      await new Promise<void>((resolve: () => void): void => { this.wake.push(resolve) })
    }
  }

  write = async (data: Uint8Array): Promise<void> => {
    if (this.failure) throw this.failure
    if (this.state !== "established") throw new Error("IPv6/TCP 连接尚未建立")
    if (this.closing) throw new Error("IPv6/TCP 连接正在关闭")
    if (data.length === 0) return
    this.sendQueue = concat(this.sendQueue, data)
    this.pumpSend()
    // 背压：队列堆到上限就等 ACK 腾出窗口，避免大镜像上传把内存吃满。
    while (this.sendQueue.length > WRITE_BUFFER_HIGH && this.state === "established" && !this.failure) {
      await new Promise<void>((resolve: () => void): void => { this.drainWaiters.push(resolve) })
    }
    if (this.failure) throw this.failure
  }

  close = async (): Promise<void> => {
    if (this.state !== "established") { this.closeState(); return }
    this.closing = true
    this.notifyDrain()
    // 等发送队列与未确认段都清完（最多等 2s），再发 FIN，避免截断最后一批数据。
    const deadline: number = Date.now() + 2000
    while (this.state === "established" && (this.sendQueue.length > 0 || this.unacked.length > 0) && Date.now() < deadline) {
      this.pumpSend()
      await new Promise<void>((resolve: () => void): void => { setTimeout(resolve, 20) })
    }
    if (this.state === "established" && !this.finSent) {
      this.finSent = true
      const seq: number = this.sndNxt
      this.sndNxt = addSeq(this.sndNxt, 1)
      this.transmit(seq, ACK | FIN, new Uint8Array(0), null)
    }
    this.closeState()
  }
}

/** 一条 CDTunnel 流上建一个 IPv6/TCP 栈，可开多条连接（按本地端口分发）。 */
export const createIpv6TcpStack = (reader: BufferedReader, channel: ByteStream, options: Ipv6TcpStackOptions): Ipv6TcpStack =>
  new Ipv6TcpStackImpl(reader, channel, options)
