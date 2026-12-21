# RSD 隧道（纯 TS 实现）

按 2026-12-21 当前源码核对。

## 背景

Scripting 已移除 `VPN` 全局与 `localDevVPN` 能力（`ScriptingApi` 里也已没有该标识），
`VPN.localDevVPN.openRSDTunnel` 不可用；`DeviceServices.openRSDSession` / `DeviceServices.adopt` 也已移除，
只剩只走明文 TCP 的 `DeviceServices.connect`。
本项目改为在 `node:net` 的 TCP 之上用纯 TypeScript 复刻原生开隧道做的事，接口与旧调用兼容。

## 链路

```text
createTcpListener 返回的 host:port（10.7.0.1 高位端口，远程回环）
  → TLS 1.2 PSK 记录层（core/tls_psk.ts）
  → CDTunnel 握手（core/cdtunnel.ts）
  → 用户态 IPv6/TCP 多连接栈（core/ipv6_tcp.ts）
  → RSD 握手：HTTP/2 + RemoteXPC（rsdTunnel.ts，复用 core/http2.ts 与 core/xpc.ts）
  → 服务连接上的 plist 帧（plistConnection.ts，解析走 core/plist.ts）
```

入口：`src/rsd/device.ts` 的 `openTunnel` 返回 `RsdTunnel`（`src/rsd/tunnel.ts`）。

## 模块

| 文件 | 职责 |
| --- | --- |
| `core/tls_psk.ts` | TLS 1.2 PSK 记录层与握手。套件 0x00AF（AES-256-CBC/SHA384）主选、0x008C（AES-128-CBC/SHA256）备选；PRF 用 `createHmac`；psk_identity 与 hint 按空串；**pre_master_secret = u16(32) ‖ 32 字节零 ‖ u16(PSK 长度) ‖ PSK**（RFC 4279 §2，32 字节 PSK 时 68 字节）。接收 Alert 时打印 level/description 名称。 |
| `core/cdtunnel.ts` | 发 `"CDTunnel"` + u16 BE 长度 + `{"type":"clientHandshakeRequest","mtu":16000}`；解析响应 `clientParameters.address`、`serverAddress`、`serverRSDPort`、`mtu`。返回的 `BufferedReader` 与后续 TCP 栈共用（握手可能多读到字节）。 |
| `core/ipv6_tcp.ts` | 用户态 IPv6/TCP 多连接栈：单读循环按 IPv6 头 payload length 切包（跨 TLS 记录安全），按 TCP 目的端口（本地端口）分发连接；SYN/SYN-ACK/ACK、seq/ack、IPv6 伪首部校验和、窗口通告、MSS 分段、超时重传（RTO 400ms 起退避封顶 4s）、RST/FIN；乱序缓存 + 重复 ACK；写缓冲背压 128 KiB；优雅关闭（最多等 2s 发完队列再 FIN）。不协商 SACK/时间戳/窗口缩放。 |
| `rsdTunnel.ts` | RSD 握手并解析服务表：SETTINGS + WINDOW_UPDATE，根流 1 / 回复流 3，Handshake 字典（`MessageType:"Handshake"`、`MessagingProtocolVersion:7`、`RemoteXPCVersionFlags:0x0100000000000006`、`SensitivePropertiesVisible:true`）。 |
| `tunnel.ts` | `RsdTunnel`：`listServices({refresh,timeout})`、`resolveService({serviceName,timeout})`、`connect({port,timeout})`、`close()`。`refresh` 会重开一条到 `serverRSDPort` 的连接重新握手。一条 CDTunnel 流上可同时跑多条 TCP 连接（RSD 控制 + 各服务）。 |
| `plistConnection.ts` | 替代 `DeviceServices.openRSDSession` / `adopt`：`openRsdSession(tunnel)`、`adoptPlistConnection(stream)`。帧为 u32 BE 长度 + plist；发送复用 `developerImage/plist.ts` 的 XML 编码，接收用 `core/plist.ts` 的 `decodePlist`（XML 与 binary plist 都支持）。 |
| `core/plist.ts` | 完整 XML / 二进制 plist 编解码器（与 `scripts/本机侧载商店/core/plist.ts` 同一实现）。 |

## 类型

- `VPNRSDTunnel` → `RsdTunnel`
- `VPNRSDService` → `RsdService`（`rsdTunnel.ts`）
- `VPNRSDConnection` → `ByteStream`
- `DeviceServices.PlistValue` → `PlistValue`（`plistConnection.ts`）

## 日志与排障

运行面板会按顺序打印：

1. TLS-PSK：ClientHello / ServerHello 套件 / ServerKeyExchange hint / 密钥派生（pre_master_secret 字节数）/ ChangeCipherSpec / Finished 校验；失败会打出 Alert 的 level+description。
2. CDTunnel 参数。
3. IPv6/TCP：SYN 发出、SYN-ACK（窗口/MSS）、连接建立、重传。
4. RSD：Handshake 字典、服务表数量、`com.apple.coredevice.appservice` 是否在表内、前几项服务。
5. 服务解析 `RSD 服务解析：… → 端口 …`、`RSD 连接打开：…`。

常见噪声（非错误）：

- `收到未知本地端口 <旧端口> 的 TCP 段（…），忽略`：旧 RSD 连接关闭后对端发来的残段；纯 ACK 不打印。
- `IPv6/TCP 重传 N 段（RTO 退避…）`：设备忙 ACK 慢，重传兜底，不影响最终成功。

## 已知边界

- 不做 IPv6 分片重组；收到分片直接丢弃并记一条限速日志。
- 不协商窗口缩放，发送窗口由设备通告（通常 65535）；大镜像上传靠 ACK 推进、有背压，但吞吐受 RTT 限制。
- `src/accounts/clientVersion.ts`、`src/relay/launchIntent.ts`、`src/pages/relay/useRelay.ts` 仍保留非致命的
  `Script.requestAccess(["localDevVPN"]).catch(() => [])` 日志检查（该标识已不在 `ScriptingApi` 类型里，运行返回空数组，不阻断流程）。
