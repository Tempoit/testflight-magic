# TestFlight魔法攻击（远程回环改版）

> 原始项目：[ScriptingApp/Community-Scripts](https://github.com/ScriptingApp/Community-Scripts) 中的 `TestFlight魔法攻击.scripting`。
> 本仓库为个人改版备份：Loon 移除本地回环、Scripting 移除 `VPN` 全局后，改为纯 TypeScript RSD 隧道 + Tailscale 远程回环（见[远程回环](#远程回环无本地回环时的部署)），2026-12-21 真机全链路验证通过。上游工作区文档（`docs/`、`design/`、`prototypes/`、`tests/`）未随仓库备份，文中相关引用已标注。

主要通过 RSD `com.apple.coredevice.appservice` 带 `-ServerRoot` 参数重新启动 `com.apple.TestFlight`。不含 AFC、IPA 安装或文件浏览；商店账号管理为上游可选功能（连接 Surge 控制接口，本地完成 Apple 登录后仅导入 CK、AMD、GUID 和公开设备配置），不用 Surge 时可忽略，不影响回环与 TestFlight 中转。

## 远程添加

- Loon 插件「TestFlight Relay（中转服务）」：**必需**。中转服务本身是 Loon 插件，拦截 `tf-relay.test` 并代理 TestFlight 账号/App 列表/兼容性判断；不装它脚本启动 TF 后没有账号数据。仓库：[Tempoit/tf-relay-loon](https://github.com/Tempoit/tf-relay-loon)，在 Loon 插件页通过链接添加 `https://cdn.jsdelivr.net/gh/Tempoit/tf-relay-loon@main/TestFlight-Relay.plugin` 并启用（原版为 Surge 模块，Loon 无法解析，不要装原版 .sgmodule）。注意 Loon 会缓存插件脚本，插件更新后若行为没变，删掉插件用同一链接重新添加。
- Loon 插件「远程回环」：在 Loon 插件页通过链接添加 `https://raw.githubusercontent.com/Tempoit/testflight-magic/main/loon/%E8%BF%9C%E7%A8%8B%E5%9B%9E%E7%8E%AF.lpx`，添加后把 PROXY 策略映射到 Tailscale 节点并重连 Loon。raw 超时时可用 jsDelivr 镜像：`https://cdn.jsdelivr.net/gh/Tempoit/testflight-magic@main/loon/%E8%BF%9C%E7%A8%8B%E5%9B%9E%E7%8E%AF.lpx`。
- Scripting 脚本：通过链接导入 `https://github.com/Tempoit/testflight-magic/releases/latest/download/TestFlight-RemoteLoopback.scripting`（Release 附件，含 `sap.wasm`；包内已移除指向上游的 `remoteResource`，不会被自动更新覆盖回原版）。
- Script Library 收录：本仓库为公开、非 fork 的单脚本仓库，根目录含 `script.json` 与 `index.tsx`，并通过 GitHub topic `scripting-script` 被 Scripting 的社区发现索引收录（第三方条目，`trust: unverified`）。索引按仓库源码安装时不含 53 MB 的 `assets/store-login/sap.wasm`；自 v1.0.1 起，首次使用商店登录时会自动从本仓库 Release 下载约 28 MB 的 `sap.wasm.gz`，校验、解压并缓存，登录界面会显示首次准备进度，之后可离线使用。Release 包仍自带完整 `sap.wasm`，无需首次下载。

> 配对迁移：本包脚本名为「TestFlight魔法攻击-远程回环版」，与原脚本隔离、不会覆盖原脚本，但也不会继承原脚本的配对记录。已有已配对的旧脚本时，请先在旧脚本里「导出配对内容」，再在新脚本「导入已有配对」选择导出的 plist（通常几百字节，上限 64 KiB）；若导入报文件大小异常，先确认该 plist 已从 iCloud 下载到本机（文件旁无下载图标）或移到「我的 iPhone」本地文件夹再选，也可以用输入框导入粘贴 plist 全文。导出文件含配对私钥，导入成功后删除导出文件，不要转发；确认新脚本能启动前不要删旧脚本。
>
> 全新安装且没有现成 pairing.plist 时，能否现场配对取决于当前 Scripting 版本是否允许发布 `_remotepairing-pairable-host._tcp` Bonjour 服务。若日志出现 `localDevVPN 未授权` 并报 `Invalid Bonjour publication or undeclared service type`，说明当前 Scripting 不允许该脚本发布配对服务，远程回环也补不上这一步（它只反射后续的 TCP pair-verify / RSD）；此时需要导入已有 RemotePairing plist（可由旧脚本、电脑或其他配对工具生成），或换用支持该服务类型的 Scripting 版本。

## 使用

1. 开启提供 `10.7.0.1` 反射的 VPN：本地回环或[远程回环](#远程回环无本地回环时的部署)均可。项目不自动切换、启动或停止 VPN。
2. 切换到「设备配对」，点「开始配对」，到系统设置的开发者配对页面选择 **TestFlight Relay** 并确认，然后返回。无需输入 PIN。
3. 输入中转服务 URL，点「启动 TestFlight」。首次使用会在线下载并校验开发者镜像，配对完成后若缺少启动服务，会在手机端向 Apple 请求个性化签名、上传挂载并刷新服务目录；无需先与 Mac 配对。已有启动服务时跳过初始化。这会终止已有 TestFlight 进程并带新参数启动。
4. 初始化时并行检测 `10.7.0.1` 的缓存配对端口与默认 `49152`（去重，3.5 秒总期限），之后可手动重新检测；不监听前后台切换。检测不创建临时监听、不发送协议数据、不消费一次性 RSD 端口。TCP 建立或收到拒绝连接响应时，回环通道显示“有响应”及正常小点；这仅表示地址有响应，不表示配对服务可用或认证通过。超时/不可达显示“未响应”；这项提示不阻挡启动，真实配对认证才决定是否继续。启动先尝试反射地址，再回退到通过当前配对 IRK 校验的 Bonjour 广播地址（最多 8 个有效数字地址）；握手和纯 TS 隧道始终使用同一个实际连通的 host。认证失败立即停止，不重置或覆盖身份。已有端口存储键不变，完成、超时和取消均清理连接；取消后的迟到结果不能继续启动。 边界及原生证据见回环入口验收（上游工作区文档，未随本仓库备份）。
5. 右上角外观菜单支持跟随系统、白天、夜间，选择保存到本机。跟随系统时不锁定原生页面外观，通过系统主题事件同步配色，返回前台时重新查询；主动切换时读取当前系统主题，仅实际配色不同时播放切换动画。界面采用「纸间」暖白 / 暖炭灰主题，主题与关闭入口位于细分隔工具栏；实体纸色卡片和圆角按钮用于操作区。
6. 中转服务需已就绪：先按「远程添加」装好 Loon 插件「TestFlight Relay（中转服务）」（[Tempoit/tf-relay-loon](https://github.com/Tempoit/tf-relay-loon)）并启用，`http://tf-relay.test` 由该插件拦截处理，不装插件则没有中转服务。

配对成功后发送本地通知，点击返回 Scripting；通知需要系统允许。已有有效记录时主按钮为「导出配对内容」，通过系统分享面板导出含私钥的 plist，结束后删除临时文件。重新配对需先删除本项目记录。

RSD 隧道为纯 TypeScript 实现（Scripting 已移除 `VPN.localDevVPN.openRSDTunnel` 与 `DeviceServices.openRSDSession/adopt`）：在 `createTcpListener` 给的 TCP 上依次做 TLS 1.2 PSK → CDTunnel → 用户态 IPv6/TCP → HTTP/2 + RemoteXPC 的 RSD 握手，服务连接走自写 plist 帧。模块、协议要点和日志含义见 [RSD隧道](RSD隧道.md)。

## 远程回环（无本地回环时的部署）

> 完整教程原文见 [docs/远程回环教程.md](docs/%E8%BF%9C%E7%A8%8B%E5%9B%9E%E7%8E%AF%E6%95%99%E7%A8%8B.md)（家里 OpenWrt 路由器版，含 SideStore/LiveContainer 续签设置）；本节是云服务器替代反射设备的部署要点。

背景：Loon 3.5.4 起移除了 IP Rewrite 本地反射，Scripting 也移除了 `VPN` 全局（`VPN.localDevVPN.openRSDTunnel`）与 `DeviceServices.openRSDSession/adopt`，原「本地回环 + 原生隧道」路径整体失效。本仓库版本已改为纯 TypeScript RSD 隧道（见上），回环则用远程反射替代：发往假电脑 `10.7.0.1` 的包经 Tailscale 送到一台常开设备，再 DNAT+SNAT 反射回手机。2026-12-21 已在真机全链路验证通过（配对验证 → TLS-PSK → CDTunnel → RSD 服务表 85 项 → TestFlight 启动成功，中转参数传入）。

拓扑：

```text
Scripting 脚本 ──10.7.0.1:高位端口──▶ Loon（规则走 Tailscale 节点）
   ▲                                        │ 子网路由 10.7.0.1/32 + 出口节点
   │ 入站透传 49152-65535                   ▼
手机 RSD 服务 ◀──DNAT/SNAT 反射── 常开设备（云服务器/路由器，Tailscale + nftables）
```

常开设备侧（以云服务器为例）：

- Tailscale 发布子网路由 `10.7.0.1/32` 并作为出口节点，在管理后台批准两者；开启 IPv4/IPv6 转发并持久化。
- nftables 反射规则（`<PHONE_TS_IP>` 为手机 Loon 的 tailnet IP，`<HOST_TS_IP>` 为本机 tailnet IP），做成 systemd oneshot 服务开机加载：

  ```nft
  table ip sidestore_ts {
      chain prerouting {
          type nat hook prerouting priority dstnat; policy accept;
          iifname "tailscale0" ip daddr 10.7.0.1 counter dnat to <PHONE_TS_IP>
      }
      chain postrouting {
          type nat hook postrouting priority srcnat; policy accept;
          oifname "tailscale0" ip saddr <PHONE_TS_IP> ip daddr <PHONE_TS_IP> counter snat to <HOST_TS_IP>
      }
  }
  ```

手机 Loon 侧：

- Tailscale 节点：允许入站连接开、TCP 透传端口 `49152-65535`、使用出口节点（选常开设备）、使用子网路由开。
- 插件要点：`include-tun = 10.7.0.1/32`、`ipv6-vif = off`、规则 `IP-CIDR,10.7.0.1/32,PROXY,no-resolve`（PROXY 映射到 Tailscale 节点）、`DOMAIN-SUFFIX,tailscale.com,DIRECT`。
- 配对端口与 `createTcpListener` 返回的一次性监听端口都是高位端口，落在透传范围内；隧道内服务端口在 IPv6 包内，不受透传范围影响。

使用注意：

- 需连 Wi-Fi（任意 Wi-Fi 即可，不要求与常开设备同网）；纯蜂窝下 SideStore 续签会被系统拦，本脚本也建议 Wi-Fi 环境运行。
- 脚本三处 `Script.requestAccess(["localDevVPN"])` 已改为非致命（未授权只记日志继续），这是远程回环能跑通的前提，不要改回抛错。
- 仓库与 Release 包的 `script.json` 均已移除指向上游原包的 `remoteResource`，不会被自动更新覆盖回原版。
- 仓库源码不含 `assets/store-login/sap.wasm`（53 MB），以免仓库与索引安装包过重；它是上游未修改资源。v1.0.1 起源码安装会在首次商店登录时从 Release 下载 `sap.wasm.gz` 并缓存，手动恢复方法与 SHA-256 见该目录下的说明文件。

排障：运行日志按层打点，卡在哪层看最后一行即可——配对验证不过查 Loon 插件策略与透传范围；`bad_record_mac` 查 TLS-PSK 的 pre_master_secret 是否为 RFC 4279 长度前缀格式（68 字节）；拿不到服务表查用户态 TCP 重传与分帧；常开设备侧可用 nft 计数器确认反射包是否到达（NAT 链只计每条连接首包，包数小属正常）。

## 配对隔离

- 首次使用可现场配对或手动导入 XML pairing.plist；两条路径均须真实 pair-verify 通过后才保存。不读取其他脚本的 Keychain，不内置凭据。
- 未配置时左侧「配对」、右侧「导入」。导入先选择「从文件导入」或「输入框导入」；取消任一准备步骤不改变配对状态、不清空详情、不发送通知，只有提交并通过格式校验后才进入设备验证。导入支持本项目导出的 UTF-8 平面 XML plist（上限 64 KiB），不支持 binary plist；失败不保存、不自动重试。
- 删除只移除本项目的 Keychain 记录与端口缓存，不撤销设备侧信任，不影响其他项目，也不会自动恢复旧记录。
- 新配对经独立 pair-verify 成功后才保存；取消或失败保留原记录。只有无码入口，无自动 PIN 降级。

## 结构

正式源码统一在`src/`，Scripting入口`index.tsx`和`intent.tsx`以及运行资源`assets/`保留脚本根目录。

- 根组件树（上游工作区文档，未随本仓库备份）：`AppRoot → WorkspaceBody → RelayPage / AccountsPage`，定位顶栏、Tab、蒙层和浮层。
- [RSD隧道](RSD隧道.md)：TLS-PSK / CDTunnel / 用户态 IPv6/TCP / RSD 与 plist 适配层的模块清单与协议要点。
- [项目结构](项目结构.md)：`src/app`、`src/pages`、通用组件、业务模型及底层协议的职责。
- iPhone/iPad布局分别在`src/pages/accounts/layouts`及`src/pages/relay/layouts`的同名文件中，按实时宽度760pt阈值分流；宽窄共用状态和业务视图。
- 页面内部直接按功能组织，例如`pages/accounts/AccountCard/`、`LoginForm/`和`pages/relay/RelayCard/`；`presentation/`、`selection/`及专用hook就近保存。
- 通用组件在`src/components`，接口、设计和可编译示例见组件目录（上游工作区文档，未随本仓库备份）。
- `src/accounts`负责账号模型、登录、HTTP与响应校验；`src/relay`是地址、任务和日志；`src/rsd`是配对、启动与底层协议。它们不依赖UI。
- `src/theme`是项目主题与外观偏好；`src/hooks`只保留通用UI调度、订阅和稳定回调；`src/shared`保存无UI状态源。

配对底层沿用上游已验证路线。本项目已在 iPhone 的现有配对记录上验证重复启动 TestFlight，以及导出确认取消和系统分享面板操作，用户已确认正式版正常。最近几轮未重新验证全新设备的首次无码配对，不能把原项目成功或模拟操作视为该流程已验收。

## 已确认的设计稿

2026-10-31 采用 03「纸间」，设计规范与原型在上游工作区，未随本仓库备份。卡片圆角 19pt、按钮圆角 13pt，导入按钮常驻浅底色；横向工作台独立布局。配对时保持同一运行详情实例，卡片高度与下方内容继承同一动画事务。

## 商店账号页（上游可选功能，依赖 Surge）

> 本节为上游原版功能说明：账号页与 Surge 模块配套（会话创建、永久存储、版本同步）。本仓库的远程回环部署使用 Loon，不依赖 Surge；不用 Surge 时整节可忽略，TestFlight 中转不受影响。

当前 TestFlight 版本经 RSD 只读查询后同步给 Surge，最低支持 4.4.1；版本与构建号使用独立永久存储。查询与接口选择职责、初始化回执及失败行为见[客户端协议](客户端协议.md)。

通过浮空导航（手机）或侧栏导航（iPad）进入「账号管理」。延续纸间艺术字 `Accounts.`、手机单列宽卡片与 iPad 自适应双列。整卡展开，文字不缩放；源卡片坐标从 `GeometryReader` 背景快照读取，关闭时重新取最新坐标，旋转 / 分屏后不飞回旧位置。

正式页面使用 Surge 永久存储的真实账号；HTTP 地址共用中转配置，安装模块且中转地址可达即可使用，不需要额外管理令牌。添加先填 Apple ID 和密码，需要时在同一卡片填六位新验证码；密码与验证码只在当前操作中发送给 Apple，不保存、不发给 Surge、不进入日志。成功必须由 Apple 返回用户名，再将 CK、AMD、GUID 交给 Surge 创建 TF 会话；新增后自动拉取完整 Apps，不伪造进度。刷新复用中转当前上下文，不重新密码登录。删除移除整个中转账号及其全部上下文与 App 列表，不注销 Apple 官方账号，也不影响原商店 App 后续覆盖存储的能力。内存模拟仍可通过 `accountClient` 显式注入用于测试。

GUID 与匹配 AMD 首次随机生成并成对保存，验证码续试沿用本次身份。密码与补码请求 429 均保留设备身份、原密码与已填验证码，等待用户再次提交，不换 GUID、不重新发码或自动重试。等待秒数显示在红色错误区域，按实际截止时间倒计时；按钮保持固定文案，补码到期后恢复可点。`[StoreLogin]` 日志包含时间、阶段、请求耗时、状态和响应判定，不包含账号、密码、验证码、Cookie、GUID、AMD、签名或 Apple 原文。

设计稿与 HTTP 契约在上游工作区，未随本仓库备份。

## 开发与回归（上游工作区流程）

> 本节为上游开发工作区的流程与规范；本仓库只备份脚本本体（`src/`、`assets/`、入口与根目录文档），不含桌面工作区的 CLI、npm 工程与测试目录，相关命令在本仓库内不可直接运行。

每次开发前先通过 CLI 的 `devices --json` 和指定设备的 `status --json` 读取当前绑定项目，核对设备、脚本名称及对应的本地目录，再开始编辑。项目改名、设备重连或切换开发项目后重新核对，不沿用历史路径，也不通过自动绑定其他项目来消除不一致。

在工作区根目录运行 `npm ci`、`npm test`、`npm run typecheck`。TypeScript 仅为桌面开发依赖，脚本不依赖 npm 运行时。详细覆盖与原生验证边界见上游工作区测试文档（未随本仓库备份）。

项目文档与说明性注释使用中文，API 名称、代码标识符和协议字段保留原名。

新增函数使用箭头函数；条件优先提前返回，避免嵌套 `if` / `try`。任务互斥、停止信号、待完成任务仍统一由 `useRelay` 管理。配对状态及卡片下方内容必须沿用同一动画事务；不要通过条件挂载重置双面板或运行详情。

目录按职责归档，不按每个小函数建文件。手机和 iPad 的页面组合独立维护，业务状态、卡片与动效继续复用；新增布局应进入对应布局文件，避免堆回总入口。判断大文件时优先看职责是否混杂，而不是压缩排版或按行数机械拆分。

涉及界面变化的状态切换，必须在安全的主线程入口用 `withAnimation` 包裹实际提交，让原生处理内容、布局及插入移除过渡。账号使用 `animateState` 统一事务；数字用 `numericText`，一般文案用 `opacity`，进出视图声明 `Transition`。不要只设置过渡却直接硬切状态，不要靠延时、逐帧 JS 更新或重建整个页面拼接动画。外部通知保留“退出回调 → 主线程”的安全路径，刷新状态只影响对应账号；完成数据和操作锁标记一起提交。

删除确认沿用账号卡片的同一张纸面与蒙层，由 `AccountDetailExpansion` 在局部维护详情 / 确认状态，使用 `accountCardAnimation` 和首次展开一致的弹簧事务改变目标尺寸。取消、关闭和点击蒙层均先返回原详情，保留其滚动内容实例；确认后等待删除结果，失败在确认卡片内提示。确认内容高度实测、中心跟随当前视口；内部容器必须明确跟随当前纸面尺寸，避免隐藏详情的固有高度把确认文字推到裁剪区外。不要再叠一层只淡入淡出的删除弹窗。

当前UI结构见根组件树（上游工作区文档，未随本仓库备份），历史状态隔离审查见上游工作区文档（未随本仓库备份）。

### /native 登录与扫描反馈

登录使用 Node 已验证的 `/auth/v1/native` 及配套 Mac16,12 协议配置，原生登录 UA 和 TF UA 各司其职；AMD/SAP 继续在 Scripting Web Worker 本地生成。商店地区由成功登录响应获取。首次读取显示不定进度纸面，后续扫描保留卡片；手机下拉与宽屏刷新共享扫描状态，忙碌反馈仅在叶组件更新。

### 手动重置

账号页右上角“⋯”菜单内的“重置登录”二次确认后，先请求当前中转的 `POST /api/v1/control/reset` 清空六个账号相关固定键，再清本脚本的登录 GUID/AMD 和旧重置标记。RSD 配对钥匙、中转地址、主题、配对端口全部保留；不关闭工作台、不停止 RSD。成功后原地清空账号模型并中止旧请求，迟到响应不能恢复旧账号。远端失败时保留本地；清理部分失败会报错并允许再次执行。登录或等待验证码期间不能同时重置。清理只覆盖本项目声明的键，不调用全 App 的 Keychain/Storage 清库。

### 手机独立开发者服务初始化

快捷指令由 `intent.tsx` 通过 `Script.run` 调用同一脚本的主入口，传入 `{ launchTestFlight: true }`。主入口只执行 `src/relay/launchIntent.ts`，不加载首页或启动页；VPN、后台保活和 RSD 操作留在主 App 环境。启动结束后等待通道清理并释放本次取得的保活请求，最后以 `Intent.text` 返回成功或具体失败原因。先在目标设备的主页面完成配对；快捷入口不会替用户重新配对。

`src/rsd/developerServices.ts` 区分配对信任与开发者镜像就绪。正式页面和快捷指令共用启动链，按实际 `com.apple.coredevice.appservice` 是否存在决定是否初始化，不把 85 当成固定成功门槛。失败保留配对记录；取消会关闭当前服务连接，后续启动重新检查实际目录。日志只包含阶段、公开镜像版本和服务数量，不记录 ECID、随机数、签名或配对密钥。

镜像改为在线下载，约 15 MiB，不再随脚本携带二进制。原生 URLSession 提供真实字节进度；缓存位于 App Group 的 `tf-relay/developer-image/<build>/`，长度和 SHA-384 校验通过后才原子发布。下载失败尝试同一固定版本的备用 HTTPS 地址，不放宽 TLS；中断不把 `.part` 当缓存。公共镜像可在配对前下载，设备签名必须在配对后生成，不持久化票据。

启动页使用纸面 Canvas 动画，只负责公共镜像缓存检查、真实下载进度与交接；有效缓存直接进入首页。签名／上传／挂载由配对和启动流程按实际 appservice 是否存在决定，已有服务跳过设备准备。下载／上传显示真实总字节进度，签名／挂载只显示阶段，不伪造百分比。失败可重试或返回配置，已保存的配对不因镜像失败被删除。业务宿主常驻，工作台关闭后结束脚本。

当前锁定已验证的 `27A5228h` 清单及公开仓库提交；在线下载不等于自动追随最新版本，也不保证所有系统版本兼容。升级必须同步清单的 board/chip 支持表、digest、尺寸和版本地址。Apple 签名仍需网络。独立手机协议证据见回环回归（上游工作区文档，未随本仓库备份），本次 UI 和在线下载的 Mac 原生证据见初始化验收（上游工作区文档，未随本仓库备份）。

### Cryptex 兼容路径

传统清单不支持的设备，在本机 iOS/iPadOS 27+ 且发布 cryptexd 服务时按需转入 Cryptex 签名与安装。原有传统设备不改变流程。两种资源独立缓存，共用完整性校验与原子下载；不自动删除配对或卸载旧镜像。分流条件、协议边界、缓存维护和实际验证范围见[开发者镜像兼容](开发者镜像兼容.md)。
