// RSD 隧道：把 TLS-PSK → CDTunnel → 用户态 IPv6/TCP → RSD 握手 串成与原有调用兼容的接口。
//
// 一条 CDTunnel 流上可以同时开多条 TCP 连接（RSD 控制连接 + 各 RSD 服务连接），
// 由 core/ipv6_tcp.ts 的栈按本地端口分发；服务表在握手时拿到，refresh 时重开控制连接再握一次。
import { type ByteStream } from "./core/stream"
import { createIpv6TcpStack, type Ipv6TcpConnection, type Ipv6TcpStack } from "./core/ipv6_tcp"
import { rsdHandshake, type RsdService } from "./rsdTunnel"
import type { CDTunnelParameters } from "./core/cdtunnel"

export interface RsdTunnel {
  listServices(options?: { refresh?: boolean; timeout?: number }): Promise<RsdService[]>
  resolveService(options: { serviceName: string; timeout?: number }): Promise<RsdService>
  connect(options: { port: number; timeout?: number }): Promise<ByteStream>
  close(): Promise<void>
}

export const createRsdTunnel = async (channel: ByteStream, parameters: CDTunnelParameters, log: (message: string) => void, stop: () => boolean = () => false): Promise<RsdTunnel> => {
  const stack: Ipv6TcpStack = createIpv6TcpStack(parameters.reader, channel, {
    localAddress: parameters.address,
    mtu: parameters.mtu,
    log,
  })

  const fetchServices = async (timeout: number): Promise<RsdService[]> => {
    const connection: Ipv6TcpConnection = await stack.connect(parameters.serverAddress, parameters.serverRSDPort, timeout)
    try {
      const result = await rsdHandshake(connection, log, stop)
      return result.services
    } finally {
      await connection.close().catch((): void => {})
    }
  }

  let cached: RsdService[] = await fetchServices(15000)
  log(`RSD 隧道就绪：服务表 ${cached.length} 项`)

  let closing: Promise<void> | null = null
  const close = (): Promise<void> => closing ??= (async (): Promise<void> => {
    await stack.close().catch((): void => {})
    await channel.close().catch((): void => {})
  })()

  return {
    listServices: async (options?: { refresh?: boolean; timeout?: number }): Promise<RsdService[]> => {
      if (options?.refresh || cached.length === 0) cached = await fetchServices(options?.timeout ?? 10000)
      return cached.map((service: RsdService): RsdService => ({ name: service.name, port: service.port }))
    },
    resolveService: async (options: { serviceName: string; timeout?: number }): Promise<RsdService> => {
      const services: RsdService[] = await (async (): Promise<RsdService[]> => {
        if (cached.length > 0) return cached
        cached = await fetchServices(options.timeout ?? 10000)
        return cached
      })()
      const found: RsdService | undefined = services.find((service: RsdService): boolean => service.name === options.serviceName)
      if (!found) throw new Error(`设备没有提供所需服务：${options.serviceName}（共 ${services.length} 项）`)
      log(`RSD 服务解析：${options.serviceName} → 端口 ${found.port}`)
      return { name: found.name, port: found.port }
    },
    connect: (options: { port: number; timeout?: number }): Promise<ByteStream> => {
      log(`RSD 连接打开：${parameters.serverAddress}:${options.port}`)
      return stack.connect(parameters.serverAddress, options.port, options.timeout ?? 15000)
    },
    close,
  }
}
