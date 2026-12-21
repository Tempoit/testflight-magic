import { Script } from "scripting"
import { readRelayAddress, validateRelayAddress } from "./address"
import { pairingInfo, withTunnel } from "../rsd/device"
import { launchThroughTunnel } from "../rsd/launch"

// 只由主入口执行；与页面共用配对、镜像准备、版本同步和启动协议。
export const launchFromIntent = async (): Promise<string> => {
  let keepingAlive = false
  try {
    if (pairingInfo().state !== "valid") throw new Error("请先在脚本主页面完成设备配对或导入有效配对记录")
    const address = validateRelayAddress(readRelayAddress())
    const granted = await Script.requestAccess(["localDevVPN"]).catch((): string[] => [])
    if (!granted.includes("localDevVPN")) console.log("localDevVPN 未授权，远程回环模式继续尝试")
    keepingAlive = await BackgroundKeeper.keepAlive().catch(() => false)
    const shouldStop = (): boolean => false
    // 原生 console 方法依赖接收者，不能脱离 console 直接作为回调。
    await withTunnel(message => console.log(message), shouldStop, tunnel => launchThroughTunnel(tunnel, address, shouldStop))
    return "TestFlight 启动成功，中转参数已传入"
  } catch (error: unknown) {
    const result = `TestFlight 启动失败：${error instanceof Error ? error.message : String(error)}`
    console.error(result)
    return result
  } finally {
    if (keepingAlive) await BackgroundKeeper.stopKeepAlive().catch(() => {})
  }
}
