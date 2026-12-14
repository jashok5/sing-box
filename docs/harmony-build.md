# 独立构建 HarmonyOS arm64 动态库

在本仓库根目录执行 `make lib_harmony`（别名 `make lib_ohos`）。无需检出
ArkClash、singbox_harmony 或第三方 Go fork。需要官方 Go 启动程序、Python 3、
Git、patch 和 HarmonyOS native SDK；首次下载工具链与 Go 依赖需要联网。

```sh
make lib_harmony
# 自定义 SDK、输出路径
make lib_harmony OHOS_NATIVE_HOME=/path/to/native \
  HARMONY_OUTPUT=/path/to/output/libbox.so
```

默认 SDK 为 `/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native`，
也可设置 `DEVECO_SDK_HOME`。默认输出：

```text
build/harmony/arm64-v8a/libbox.so
build/harmony/arm64-v8a/libbox.h
```

## 工具链与构建过程

`scripts/build-harmony.sh` 固定官方 Go 1.27.5，可通过 `HARMONY_GO_VERSION`
覆盖，但升级后必须重新复查运行时补丁与 badlinkname 的兼容性。

1. 通过 `GOTOOLCHAIN=go1.27.5` 定位官方 GOROOT，复制到
   `build/harmony/toolchain/`，不修改系统 Go。
2. 应用仓库自带的 `scripts/harmony/patches/go-arm64.patch`，按 ArkClash 的
   方案把 linux/arm64 的 g 指针保存改为 C TLS + TLSDESC，修复 musl
   在 `DT_INIT_ARRAY` 不传 argc/argv 的初始化差异。补丁已适配 Go 1.27.5
   的 `runtime.libInit` 入口。保留辅助函数的 32 字节栈空间，避免覆盖
   Go 帧指针槽位。ARM64 仅需重新编译运行时源码，由 go build 自动完成。
3. `scripts/prepare-harmony.py` 将当前源码及 gVisor、sing-tun 复制到
   `build/harmony/source/` 和 `deps/`，在隔离 go.mod 中添加 replace。
4. 用 `GOOS=linux GOARCH=arm64 CGO_ENABLED=1`、鸿蒙 clang、
   `-buildmode=c-shared`、external linker 构建。该 ELF 面向鸿蒙 musl；
   不使用 `GOOS=android` 或不受官方 Go 支持的 `GOOS=openharmony`。
5. 限制导出 C ABI，设置 SONAME，检查 AArch64、TLS segment 与 TLSDESC，
   拒绝 `R_AARCH64_TLS_TPREL` initial-exec 重定位。

工具链缓存以 Go 版本与补丁内容校验。残留失败目录或补丁变化会明确报错，
需移走脚本指出的工具链目录后重建。缓存位于被 Git 忽略的 build 目录。
此运行时方案使用空环境向量，内核参数应通过 C ABI/JSON 传入；不要依赖
设备进程环境变量。当前仅提供 ARM64 真机构建。

## 运行控制与事件

控制接口直接调用同一进程中的 daemon/libbox，不启动 gRPC/HTTP 监听器：

| C ABI | 行为 |
| --- | --- |
| `SBReload(config)` | 先校验后重载；失败时尝试恢复旧配置，恢复模式和仍存在的节点选择。TUN inbound 变化会拒绝，要求重建系统 VPN |
| `SBSelectOutbound(group, outbound)` | 调用 daemon.SelectOutbound 切换 selector |
| `SBSetClashMode(mode)` | 验证可用模式后调用 daemon.SetClashMode |
| `SBURLTest(outbound)` | 调用 daemon.URLTest，异步调度节点/分组测速；结果通过 groups 事件和快照获取 |
| `SBResetNetwork()` | 独立重置网络连接 |
| `SBGetSnapshot()` | 返回 running、status、groups、clashMode、networkAvailable；status 包含累计流量、最近一秒流量、内存、goroutine 和连接数 |
| `SBSubscribe()` | 创建独立事件队列，返回非零 unsigned long long ID |
| `SBNextEvent(id, timeoutMs)` | 等待事件，超时范围 0..30000ms；必须在工作线程调用 |
| `SBUnsubscribe(id)` | 取消订阅，唤醒阻塞的事件接收 |

订阅后先读取 SBGetSnapshot 获取初始状态，再循环等待 SBNextEvent。
事件 JSON 为 `{"sequence":123,"type":"groups","data":{...}}`，
类型包含 status（每秒）、groups、clashMode、service、network、streamError、
selectionReset；超时返回 `{"type":"timeout",...}`。状态/分组/模式直接来自
daemon 的订阅流；节点测速以 groups 中的 urlTestTime/urlTestDelay 为准，
不能把 SBURLTest 的成功返回当作测速完成。

每个订阅最多缓存 64 条事件，满时丢弃最旧事件；sequence 为全局序号，
可能因丢弃或并发订阅初始位置出现缺口，客户端应重新读取快照恢复一致状态。
订阅跨 SBStop/SBStart 保留，由调用方在结束时取消。C++ 应使用工作线程接收，
再通过 N-API 线程安全机制通知 ArkTS，避免阻塞 UI。
所有返回 char* 仍由 SBFree 释放；ID 和 void 返回值不需要释放。

SBUpdateNetwork 支持 `iface=""`、`netID=0`、
`network={"type":"other","ssid":""}` 表示断网；此时 socket 绑定直接报错，
默认接口通知为 index=-1。恢复时传入有效物理接口和正数 netID，更新 Wi-Fi
状态并重置网络。接口存在性查询失败会返回错误。

## 鸿蒙 OpenTun 参数交接

HarmonyOS SDK 的 `@ohos.net.vpnExtension` 已提供
`VpnConnection.create(config: VpnConfig): Promise<number>`。
VpnConfig 支持 addresses、routes、dnsAddresses、mtu、isIPv4Accepted、
isIPv6Accepted、trustedApplications、blockedApplications；应用列表互斥，
API 23 起最多 256 个 bundle name。MTU 范围 576..1500，IPv6 还需满足其最小 MTU。
Android 包名不能直接当作鸿蒙 bundle name 使用。

库现已提供异步 OpenTun 请求/回填通道，SBStart 的预创建 fd 方式仍保留。
新增 C ABI：

| 函数 | 行为 |
| --- | --- |
| `SBStartAsync(config, workPath, iface, netID, network, subscription, timeoutMs)` | 复制字符串参数，调度 Go 启动任务，立即返回 `{ok:true,operationID}`。超时为 1000..120000ms |
| `SBCompleteTun(requestID, fd, tunName, errorMessage)` | 回填系统创建结果；成功时 errorMessage 为空，失败时传 fd=-1 和错误信息 |
| `SBCancelStart(operationID)` | 取消尚未完成的启动；完成后应使用 SBStop |
| `SBGetStartStatus(operationID)` | 查询最近一次启动的 starting/running/failed 结果，避免丢失完成事件；不是持续运行状态，持续状态用 SBGetSnapshot |
| `SBGetTunRequest(requestID)` | 获取仍待处理请求的参数，可在异步 create 前再次确认请求有效 |

推荐调用顺序：

1. 创建专用 `SBSubscribe()`，启动工作线程循环接收事件。
2. 完成 VPN 授权和 `protectProcessNet()`，调用 SBStartAsync。
3. 收到 `tunRequest`：data 内含 operationID、requestID 和 options。只处理
   当前操作；同一请求只允许创建一次系统 VPN。
4. 将 options 映射为 VpnConfig，在 ArkTS 异步调用 create。
5. 创建完成并核对实际 TUN 接口名后调用 SBCompleteTun。Go 从 OpenTun 返回并
   继续启动；最终收到 `startResult`，检查 ok。
6. 停止时先在工作线程调用 SBStop，随后由 ArkTS destroy 系统 VPN，再取消订阅。

options 中的地址/路由以 CIDR 字符串数组表示：inet4Address/inet6Address、
inet4RouteAddress/inet6RouteAddress、inet4RouteExcludeAddress/inet6RouteExcludeAddress、
inet4RouteRange/inet6RouteRange；另含 mtu、dnsMode、dnsAddresses、autoRoute、
strictRoute、trustedApplications、blockedApplications。地址需映射为 SDK
LinkAddress，路由需映射为 RouteInfo。autoRoute=true 时优先使用内核计算的
route range（已处理排除项），autoRoute=false 时根据显式路由和 DNS 接管需求
设置系统路由，不能把空路由数组直接当作全流量接管。应用字段必须是鸿蒙 bundle name。
strictRoute 没有完全等价的鸿蒙开关，客户端不能据此宣称系统级 Lockdown。

异步路径保留 auto_route 供内核计算路由，但系统配置仍由平台完成；两条路径
均强制 gVisor 并关闭 auto_redirect。HTTP proxy 参数暂不支持，会明确返回错误。
MTU 和应用列表的鸿蒙限制在发送请求前校验。

SBCompleteTun 不接管原 fd，而是在锁内执行 F_DUPFD_CLOEXEC；原 fd 始终由
VpnConnection 管理，Go 持有独立副本并在失败/停止时关闭。libbox 再复制工作 fd。
重复回填、过期回填不复制也不关闭调用方的 fd。若 create 在取消或超时后才完成，
调用方必须 destroy 自己创建的系统 VPN；若 startResult 失败，也需清理系统 VPN。
库无法代替 ArkTS 调用 destroy。取消订阅会取消该订阅尚未完成的启动。
SBStop 会先请求取消，再等待生命周期结束，应放到工作线程执行。

启动等待期间 lifecycle 锁被工作任务持有，回填/取消/请求查询/启动结果查询/
事件读取都不取得该锁，避免互相等待。其他同步控制函数仍应在工作线程调用。
总超时会中止 OpenTun 等待；内核后续初始化的中断时机取决于 daemon 返回，
因此不承诺 deadline 一到所有初始化代码立即停止。
当前完成的是独立动态库通道；调用方的 N-API/ArkTS 参数映射与真机 create/destroy
仍需按以上协议接入验证，本次未修改任何客户端项目。

## 构建 tags

默认严格使用：

```text
with_gvisor,with_quic,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_shadowsocksr
```

| Tag | 鸿蒙适配判断 |
| --- | --- |
| `with_gvisor` | 启用用户态 TUN 协议栈；需要下述 TUN fd 适配，推荐用于鸿蒙 VPN |
| `with_quic` | QUIC/HTTP3/相关代理的 Go 实现；UDP 出站同样需要绑定物理 NetConn |
| `with_utls` | Go TLS 指纹实现；没有额外鸿蒙原生库依赖 |
| `with_clash_api` | Go HTTP/WebSocket 管理接口；监听地址、认证由配置决定 |
| `badlinkname` | 启用运行时内部诊断，需要 `-checklinkname=0`；依赖 Go 内部布局，编译通过不等于所有诊断路径已真机验证 |
| `tfogo_checklinkname0` | 当前 tfo-go 主要用于启用 Windows 路径，在 linux/鸿蒙构建中基本无作用，可保留 |
| `with_shadowsocksr` | 本仓库的 Go SSR 实现；不需要额外鸿蒙原生库 |

`HARMONY_TAGS` 可以覆盖列表；`HARMONY_VERSION` 可覆盖默认
`git describe --tags --always` 内核版本。此构建没有为 WireGuard、Tailscale、
OpenVPN、OpenConnect 或 NaiveProxy 加入适配，额外启用需自行补齐和验证。

## 内核与平台适配

隔离副本中的补丁：

- libbox 使用平台提供的 TUN 名，绕过沙箱内失败的名称查询。
- gVisor 新增 `ForceNonSocket`，仅由 sing-tun 的 TUN endpoint 设置，绕过
  系统 VPN fd 不允许的 fstat/socket 元数据查询，普通 socket 检查保留。
- 停用 DefaultDialer 的额外 Linux 网络策略，由平台逐 socket 绑定物理 NetConn。

复制源码是为了把上述鸿蒙补丁限制在本次构建内，避免影响 Android、Apple、
桌面等目标；这是一种构建隔离选择，并非 Go 构建动态库的硬性要求。
本仓库源码直接在 `build/harmony/source/` 编译，不对 sing-box 自身做 replace。
该副本的 go.mod 只新增两个外部模块替换，版本仍取自根 go.mod：

| 外部模块 | 本地副本 | 修改 |
| --- | --- | --- |
| `github.com/sagernet/gvisor` | `build/harmony/deps/gvisor` | 新增并检查 `ForceNonSocket` |
| `github.com/sagernet/sing-tun` | `build/harmony/deps/sing-tun` | 创建 gVisor TUN endpoint 时设置 `ForceNonSocket` |

这样可以让依赖使用打过补丁的文件，同时不改全局 Go 模块缓存和根目录的
go.mod/go.sum。独立 go.mod 是根 go.mod 的构建副本，不是另建一套内核依赖版本。

`experimental/libbox/harmony/` 提供本仓库自己的精简 C ABI，借鉴
singbox_harmony（GPL-3.0-or-later）的平台实现，包含 libc `getifaddrs` 网卡枚举、
`OH_NetConn_BindSocket` 和默认接口通知。工具链补丁来源于 ArkClash（GPL-3.0）。
本仓库保存所需文件，构建时不读取这两个项目。

导出函数详见构建生成的 `libbox.h`：

- `SBVersion()`：版本字符串。
- `SBCheck(config)`：按当前内核能力校验原始 sing-box JSON。
- `SBStart(config, fd, workPath, iface, tunName, netID, network)`：启动服务。
  `network` 为 `{"type":"wifi|cellular|other","ssid":"..."}`；其中 type
  传入三种字符串之一。workPath 必须指向调用方已创建的私有可写目录。
- `SBUpdateNetwork(iface, netID, network)`：更新物理网络并重置内核网络连接。
- `SBStats()`：上下行累计字节的 JSON。
- `SBStop()`：关闭服务和 Go 持有的 TUN 副本。
- `SBFree(pointer)`：释放以上函数返回的字符串，每次返回值都由调用方释放。

这是独立接口，不包含原客户端的通用 SBControl、配置库、订阅转换、
WireGuard 诊断等应用功能；不保证可直接替换原客户端动态库。

模式读写与模式订阅会并发运行，本次同时修复了
`experimental/clashmode/manager.go` 的模式字段读写竞争。

调用方须先获得 VPN 权限、配置系统双栈 TUN 地址/路由/DNS，并完成
`protectProcessNet()`。SBStart 要求配置恰有一个 TUN inbound，运行时强制
`stack=gvisor`、`auto_route=false`、`auto_redirect=false`；TUN 地址、MTU
仍需与系统配置一致。SBCheck 校验原配置，SBStart 对上述平台约束归一化后启动。
应显式提供可用的 DNS 引导与所需证书设置，避免依赖沙箱内系统 DNS/证书发现。
ELF 校验和交叉编译不能代替真机 dlopen、C→Go→C 调用、VPN 转发与切网验证。
