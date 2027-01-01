# LemonVPN

基于共享 Rust 代理引擎、[doona](https://github.com/Zakkaus/doona) 界面与 Tauri 2 构建的跨平台代理应用，覆盖 Windows / macOS / Linux（x86_64 / aarch64）以及单容器 Docker 部署。

- **当前版本**：`v0.1.80`（2027-01-01）
- **多平台自动发布**：推送版本 tag 后自动构建并发布 Windows、macOS、Linux 各 x64 / ARM64 共六种未签名原生安装包，全部成功后公开 GitHub Release 并附带 SHA256 校验，详见 [Tag 自动发布](docs/tag-release.zh.md)。
- **局域网共享**：在「设置 → 通用 → 局域网共享」启用独立的 HTTP / SOCKS5 TCP 端口，可选监听网卡、用户名密码与复制连接地址；默认关闭、端口 `18081`，沿用当前规则与出站，保存后即时启停，管理 API 保持回环监听。详见 [局域网共享](docs/lan-sharing.zh.md)。
- **架构与文档**：[引擎架构](docs/engine-architecture.zh.md) · [开发方案](docs/desktop-development-plan.zh.md) · [平台集成](docs/posix-network-integration.zh.md) · [桌面平台补齐](docs/desktop-platform-completion.zh.md) · [Docker 版](docs/docker.zh.md)
- **许可**：GPL-3.0-only（上游 honk / doona 亦为 GPL-3.0-only）

## 版本更新记录（Tag）

以下按 Git tag 整理自 `v0.1.80` 至 `v0.1.32`。早期 `0.1.3`–`0.1.31` 桌面记录见下方折叠区。

### `v0.1.79` – `v0.1.80`（TUN 恢复与策略组筛选）

| 版本 | 日期 | 说明 |
|---|---|---|
| `v0.1.80` | 2027-01-01 | 修复 Windows、Linux 和 macOS 的 TUN 状态与恢复竞态。策略组支持在按地区和订阅筛选后排除指定节点或名称关键词。 |
| `v0.1.79` | 2026-12-28 | 支持修改系统代理端口和 MCP 服务端口。 |

### `v0.1.71` – `v0.1.78`（通信工作台、HTTPS 解密、内网直通与界面重构）

| 版本 | 日期 | 说明 |
|---|---|---|
| `v0.1.78` | 2026-12-27 | 美化「活动 → 概览」与「订阅 → 延迟」图表（`MarkerPlot`、毛玻璃提示框自动翻转、面积图/折线/环形图与胶囊进度条，万圣节主题图表卡片水印降噪）；将状态页等处残留的「流程记录」统一改为「通信记录」；新增并重构「按程序设置规则」对话框与本地进程选择 IPC。 |
| `v0.1.77` | 2026-12-24 | 修复 Windows TUN 下本机连接被误判为局域网导致无法参与 HTTPS MITM/HTTP 查看的问题；移除请求头与 URL 自动脱敏，按原始报文内容展示（保留截断上限）。 |
| `v0.1.76` | 2026-12-24 | 打通「通信」页快捷入口，携带流目标地址跳转至「DNS → 内网直通」草稿与「规则 → 追踪模拟」。 |
| `v0.1.75` | 2026-12-24 | 菜单「分流」重命名为「通信」；新增默认关闭的按域名 HTTPS/TLS MITM 解密（含本地 CA 管理与 `UDP:443` 自动回退）、被动 HTTP/1.x 明文采样、完整请求头及可拖拽调整的「响应 / 请求 / 并排」检视面板；修复 MITM 高 CPU 自旋问题。 |
| `v0.1.74` | 2026-12-24 | 将请求与响应工作台整合到「通信」模块，支持虚拟滚动表格、网卡信息缓存、明文 HTTP 与 DNS 应答详情查看。 |
| `v0.1.73` | 2026-12-19 | 修复 macOS Local Network Privacy（error 65）访问问题，并让内网直通流量绕过 Fake-IP。 |
| `v0.1.72` | 2026-12-18 | 为 TUN 连接与通信记录补充真实客户端应用名及局域网设备归属识别。 |
| `v0.1.71` | 2026-12-18 | 新增「活动 → 请求」工作台与智能内网直通（Split-DNS）。 |

### `v0.1.49` – `v0.1.69`（MCP、订阅工作台、节点导入、布局适配与链路稳定性）

| 版本 | 日期 | 说明 |
|---|---|---|
| `v0.1.69` | 2026-12-18 | 修复 `McpSettingsCard` 中 `Segmented` 组件入参类型并清理相关属性类型。 |
| `v0.1.68` | 2026-12-18 | 提升 MCP 设置前端补丁在干净 CI 检出环境下的健壮性。 |
| `v0.1.67` | 2026-12-18 | 全平台及 Docker 新增 MCP 服务端、`--mcp-stdio` 桥接与设置界面。 |
| `v0.1.66` | 2026-12-18 | 统一订阅工作台面板并移除右侧重复操作入口。 |
| `v0.1.65` | 2026-12-18 | 拉取与更新订阅时自动剥离自带规则，提取机场公告伪节点信息，并将订阅页升级为左右分栏布局。 |
| `v0.1.64` | 2026-12-18 | 修复 macOS 上 launchd 任务残留但缺少 plist 时无法重装 TUN 服务的问题。 |
| `v0.1.63` | 2026-12-16 | 优化规则调配中的批量重分配（海外直连预设及未配置远端 DNS 状态）。 |
| `v0.1.62` | 2026-12-15 | 支持粘贴/扫码识别二维码图片、Shadowrocket HTTP/HTTPS Base64 代理链接与 CSV 代理列表导入。 |
| `v0.1.61` | 2026-12-14 | CSS 媒体查询输出经典 `min-width` / `max-width` 语法，兼容旧版 WebView2 运行时。 |
| `v0.1.60` | 2026-12-14 | 在 1080p 及 DPI 缩放视口下将桌面侧栏布局阈值保持至 `768px`。 |
| `v0.1.59` | 2026-12-10 | 全面改进代理链故障转移、远端跳点 DNS、跨协议路由、UDP 稳定性与端到端探测。 |
| `v0.1.58` | 2026-12-10 | 所有模块启用流式宽屏视口布局，侧栏设置按钮右对齐。 |
| `v0.1.57` | 2026-12-10 | 重设计策略组编辑器、规则调配工作台、分流拓扑动画与主题原生 UI 基础组件。 |
| `v0.1.56` | 2026-12-09 | 修复 TUN 健康探测测试在 Windows Hyper-V 保留端口下的冲突。 |
| `v0.1.55` | 2026-12-09 | 保留回环与内网目标的显式 Dae 回退路由行为。 |
| `v0.1.54` | 2026-12-09 | 增强多 IP 端点 RTT 竞速、DoH 容错与误报 `dial_failed` 防护。 |
| `v0.1.53` | 2026-12-09 | 对齐 Unix / Windows 非阻塞 TCP 隧道轮询与 TUN 内核冻结恢复机制。 |
| `v0.1.52` | 2026-12-09 | 修复 Windows 上传流中途重置及私网 / DoH 路由问题。 |
| `v0.1.51` | 2026-12-09 | 新增路由交接、v2rayN Base64 订阅支持与网络抖动恢复能力。 |
| `v0.1.50` | 2026-12-04 | 修复 macOS、Linux、Docker TUN 与 Windows ARM64 CI 构建问题。 |
| `v0.1.49` | 2026-12-04 | 增强策略组、TUN 绕过、健康检查容错与节点筛选。 |

### `v0.1.32` – `v0.1.45`（多平台发布、Docker、规则/DNS 扩展与内核加固）

| 版本 | 日期 | 说明 |
|---|---|---|
| `v0.1.45` | 2026-11-16 | 运行时内核加固，收紧 DNS 与连接生命周期边界。详见 [内核运行时加固](docs/kernel-runtime-hardening.zh.md)。 |
| `v0.1.44` | 2026-11-15 | 改进代理中继取消机制与节点健康反馈，回收废弃连接。 |
| `v0.1.43` | 2026-11-15 | 保留多网卡环境下的 DNS 应答地址。 |
| `v0.1.42` | 2026-11-15 | 完善桌面端与 Docker 端 DNS 迁移管理（此前已引入 Docker 单容器代理/TUN 镜像与桌面/Docker 全面排查）。 |
| `v0.1.41` | 2026-11-10 | 解除订阅下载对 DNS 路由的循环依赖并支持恢复。详见 [说明](docs/provider-egress-recovery-0.1.41.zh.md)。 |
| `v0.1.40` | 2026-11-10 | 扩展规则与 DNS 管理能力（含索引修复）。详见 [说明](docs/rules-index-fix-0.1.40.zh.md)。 |
| `v0.1.34` | 2026-11-09 | 新增 Fake-IP DNS 设置，支持热更新与持久化（相关参考：[Geo 数据更新 0.1.38](docs/geodata-update-0.1.38.zh.md)、[规则/DNS/Fake-IP 管理](docs/rules-dns-fakeip.zh.md)）。 |
| `v0.1.33` | 2026-11-09 | 修复强国主题在桌面窗口边界下的显示问题。 |
| `v0.1.32` | 2026-11-09 | 首个未签名多平台桌面发布 tag；CI 预先缓存并校验 AppImage 运行时。 |

> 无对应 Git tag 的专项记录见：[Windows 0.1.35](docs/windows-0.1.35.zh.md)、[桌面与 Docker 排查 2026-11-12](docs/desktop-docker-audit-2026-11-12.zh.md)、[桌面平台补齐](docs/desktop-platform-completion.zh.md)。

<details>
<summary>早期桌面版本记录（0.1.3 – 0.1.31，点击展开）</summary>

- **0.1.31**：重新构建未签名 Windows x64 NSIS 安装包，包含 TUN 托盘入口、状态同步及桌面适配。产物与 SHA256 见 [Windows 0.1.31](docs/windows-0.1.31.zh.md)（另有 [macOS 0.1.31](docs/macos-0.1.31.zh.md)、[Linux 0.1.31](docs/linux-0.1.31.zh.md)）。
- **0.1.20**：按实际引擎能力提供 DNS 动作，移除不支持的 `asis` 选项并明确诊断；补齐拖放排序提交回调与保存后回读确认。详见 [说明](docs/windows-0.1.20.zh.md)。
- **0.1.19**：活动页“应用”紧邻模式选择，全局出站及其占位移到控件组后侧，保留三种模式的稳定布局。详见 [说明](docs/windows-0.1.19.zh.md)。
- **0.1.18**：左侧活动小工具仅全局模式显示全局出站，其他模式保留固定行高与宽度占位。详见 [说明](docs/windows-0.1.18.zh.md)。
- **0.1.17**：规则列表直接拖拽并自动保存；桌面模块显示实际资源并链接管理页；DNS 新增上游编辑；活动页模式和全局出站合并为一次应用。详见 [说明](docs/windows-0.1.17.zh.md)。
- **0.1.16**：“添加节点 / 订阅”自动识别粘贴链接；修复 DNS 规则新建，路由与 DNS 请求/响应列表新增默认规则预览、重置和拖拽排序。详见 [说明](docs/windows-0.1.16.zh.md)。
- **0.1.15**：多选节点批量管理所属组；合并“添加订阅”和“粘贴节点链接”为统一弹窗。详见 [说明](docs/windows-0.1.15.zh.md)。
- **0.1.14**：订阅节点菜单增加“管理所属组”，自动匹配成员支持单节点排除，保存前校验配置代次并支持失败回滚。详见 [说明](docs/windows-0.1.14.zh.md)。
- **0.1.13**：补入 GeoIP / GeoSite 匹配、Windows 进程条件和 DNS 响应规则；连接并入活动页标签，左侧“节点”改为“订阅”。详见 [说明](docs/windows-0.1.13.zh.md)。
- **0.1.12**：代理内核统一命名为 `lemonvpn-kernel`（Windows 保留 `.exe` 后缀），完成一轮前后端排查修复。详见 [说明](docs/windows-0.1.12.zh.md)。
- **0.1.11**：修复策略组解除固定后的 204 / 空 JSON 报错；连接新建规则增加端口、协议与组合依据。详见 [说明](docs/windows-0.1.11.zh.md)。
- **0.1.10**：TCP / UDP 分别展示健康状态并限定成员操作范围，支持再次点击固定节点恢复自动选择。详见 [说明](docs/windows-0.1.10.zh.md)。
- **0.1.9**：策略组支持中文名称，修复地区正则、订阅标签筛选及中文组名接口编码问题。详见 [说明](docs/windows-0.1.9.zh.md)。
- **0.1.8**：无系统标题栏，窗口按钮置于主题右侧；禁用页面右键与普通内容选中；补齐策略组选择方式及校验诊断。详见 [说明](docs/windows-0.1.8.zh.md)。
- **0.1.7**：活动小工具按内容收紧，三种模式共用常驻模式与出站行。详见 [说明](docs/windows-0.1.7.zh.md)。
- **0.1.6**：修复侧栏小工具文字裁切，改为选择模式后直接切换，“系统状态”简化为“状态”。详见 [说明](docs/windows-0.1.6.zh.md)。
- **0.1.5**：菜单改为两列，小工具停靠高度及模式切换位置保持稳定，图表提示移至侧栏外侧。详见 [说明](docs/windows-0.1.5.zh.md)。
- **0.1.4**：修复 TUN 服务管道通信，服务安装/修复归入 TUN 模式；紧凑侧栏与默认嵌入小工具布局。详见 [说明](docs/windows-0.1.4.zh.md)。
- **0.1.3**：接入固定版本 mihomo 提供协议兼容和 IPv4/IPv6 TCP/UDP 双栈 TUN，补入开机自启与按需 TUN 服务。详见 [说明](docs/windows-0.1.3.zh.md)。

</details>

## Docker

把同一套 Rust 引擎与 doona Web UI 打包成单容器镜像：浏览器打开管理界面，局域网设备通过 `18081` 的 HTTP / SOCKS5 代理使用当前规则与策略组，配置、订阅和内核数据落在 `/data`。默认 compose 为代理模式，另提供 host 网络与 sidecar 两种 TUN 部署。

```sh
cd docker
cp .env.example .env
docker compose up -d
```

端口、环境变量、TUN 权限、安全边界与故障排查见 [Docker 版](docs/docker.zh.md)，设计与取舍见 [Docker 版开发计划](docs/docker-plan.zh.md)。

## 仓库布局

本仓库承载桌面壳（Tauri 2）、引擎 sidecar 托管、打包与桌面 CI。上游代码不在本仓库跟踪：

| 路径 | 说明 |
|---|---|
| `docs/` | 开发文档与各版本记录 |
| `sidecar-stub/crates/engine-core/` | 共享引擎库：协议、规则、DNS、API、通用 smoltcp 协议栈与可停止的运行时 |
| `sidecar-stub/crates/engine-platform/` | 平台接口及 Windows Wintun、路由、socket 防回环实现 |
| `sidecar-stub/src/main.rs` | 桌面进程入口，保留原 sidecar 文件名兼容现有安装 |
| `app/` | Tauri 桌面壳、前端准备和按目标架构打包脚本 |
| `patches/` | 面向固定版本 `doona` 的增量补丁集合 |
| `pins.env` | 锁定 honk 修订与 doona 版本（沿用 honk `pins.env` 机制） |
| `doona/`、`honk/` | 本地上游工作副本（已被 `.gitignore` 排除）；桌面 CI 按 pins 获取固定前端源码和官方内核资源 |

本地开发需要上游副本时：

```sh
git clone https://github.com/daeuniverse/honk.git honk
git clone https://github.com/Zakkaus/doona.git doona
```

所用修订以 `pins.env` 为准。

桌面 UI 使用 `DOONA_DESKTOP_REVISION` 和合并补丁 `doona-lemonvpn-desktop.patch`，包含 Windows 路径、模块名、API、LemonVPN 品牌、固定本机引擎、TUN 设置及桌面状态页适配。后续界面定制由 `app/scripts/prepare.mjs` 依次幂等应用各专项准备脚本（品牌、响应式布局、规则/DNS、订阅分栏、MCP、通信工作台、内网直通、图表美化等）。

DNS 页面提供 Fake-IP 设置：切换 `fake-ip` / `redir-host`，配置 IPv4/IPv6 地址池、域名排除名单和映射持久化。设置保存在用户数据目录的 `dns-settings.json`；`GET/PUT /api/v1/dns/settings` 通过修订摘要防止并发覆盖，运行中的 TUN 内核确认热更新后才保存，失败时恢复运行配置。普通系统代理的 DNS 不受此设置影响。TUN 服务需更新到同一版本；内核工作目录保持稳定，正常退出时保存持久映射。Windows 的退出信号通过隐藏控制台与独立辅助进程发送，不改变宿主控制台。

品牌图标采用“石墨黑白折纸猫机 + 笔记本”，键盘/底座为黑色，折纸猫机为白色。透明主图保存在 `app/branding/logo.png`，已缩减留白以放大桌面图标，页面顶部与登录页也使用更大的展示尺寸。`app/branding/web/` 保存页面、favicon、PWA 与 Apple 图标，`app/src-tauri/icons/` 保存桌面窗口、托盘、Windows 程序/安装包及 macOS 图标。桌面开发和构建会自动运行 `prepare-branding.mjs`，在已有桌面适配上幂等应用 `doona-lemonvpn-branding.patch` 并同步资源；单独开发前端时先执行 `pnpm --dir app prepare:branding`。

## 本地运行骨架

本地运行由 `app/`（桌面壳）、`sidecar-stub/`（共享引擎的桌面宿主）与 `doona/`（界面，本地克隆）组成。`stub` 仅为保留的兼容名称。

前置：Node 24、pnpm 11（版本见前端 `packageManager`）和 Rust stable，`cargo` 需在 PATH 中。Windows 需要对应目标的 MSVC 工具链，ARM64 另需 LLVM/Clang；自动构建在 runner 内准备这些环境。

```powershell
# 1. doona 界面(终端 1)
git clone https://github.com/Zakkaus/doona.git doona
git -C doona checkout <pins.env 中的 DOONA_DESKTOP_REVISION>
git -C doona apply ..\patches\doona-lemonvpn-desktop.patch
pnpm --dir doona install
pnpm --dir doona dev          # http://localhost:5173

# 2. 共享引擎与桌面宿主
cargo build --manifest-path sidecar-stub/Cargo.toml

# 3. 桌面壳(终端 2,debug 构建会自动找到第 2 步的占位进程)
cd app
pnpm install
pnpm dev
```

`patches/doona-windows-case-collisions.patch` 修正 doona 中三对仅大小写不同的模块名（`shortcuts.ts`/`Shortcuts.tsx` 等）。Windows 与 macOS 的文件系统不区分大小写，不修则开发服务器把 `./Shortcuts` 解析到 `shortcuts.ts`，页面报 `does not provide an export named 'Shortcuts'`。

`patches/doona-dev-api-proxy.patch` 让 doona 的开发服务器把 `/api` 转发到引擎。doona 只有在页面同源上探测到 `api_major: 1` 才会把该地址当作后端，所以这一跳是必须的。

`pnpm dev` 会打开桌面窗口并加载 doona 开发服务器；若 doona 未启动，窗口显示 `app/dist` 的占位页。引擎状态通过 `engine_status` 命令返回，取值 `running` / `restarting` / `port_in_use` / `unhealthy` / `failed` / `missing` / `stopped`。`port_in_use` 表示端口被别的进程占着：壳只接受 `/health` 里与本次启动的子进程 pid 匹配的 `instance`，不会接管陌生的监听。

冒烟检查（启动 5 秒后自动退出）：

```powershell
$env:LEMONVPN_SMOKE='1'; cargo run --manifest-path app/src-tauri/Cargo.toml
```

Windows 发布包界面回归：先执行 `pnpm --dir app build`，再运行 `pnpm --dir app test:native-ui`。测试直接连接 release 程序的 WebView2，使用独立临时数据目录和随机回环端口，验证品牌、设置、真实内存数据，以及保留用户偏好的旧页面缓存升级；不修改当前应用的数据或系统代理。截图输出到 `app/src-tauri/target/ui-preview/native-*.png`。

本机稳定性回归：`cargo test --manifest-path app/src-tauri/Cargo.toml --locked` 覆盖实例锁、真实引擎崩溃重启、取消重启和端口归属；`pnpm --dir app test:native-ui` 还验证重复启动和强制结束测试宿主后的引擎回收。`pnpm --dir app test:local-workload` 使用本地回声服务进行 32 并发、288 次 HTTP/SOCKS5 回包、16 次上游拒绝后恢复的短时检查。

桌面端直接读取程序内嵌资源，不注册 PWA Service Worker。宿主在升级启动时移除原有 doona 页面缓存并保留 localStorage；入口 URL 带桌面版本，内嵌资源使用 `Cache-Control: no-store`，避免安装新程序后继续显示旧页面。

环境变量：

| 变量 | 作用 |
|---|---|
| `LEMONVPN_ENGINE` | 指定引擎二进制路径（优先于自动查找） |
| `LEMONVPN_ENGINE_PORT` | 引擎监听端口，默认 `18080` |
| `LEMONVPN_SMOKE` | 设为 `1` 时启动 5 秒后退出，用于冒烟检查 |
| `LEMONVPN_PROXY` | 设为 `on` / `off` 时启动后切换系统代理并立即退出，用于无界面验证 |
| `LEMONVPN_OPEN_LOGS` | 设为 `1` 时启动即打开引擎日志窗口，用于无界面验证日志页链路 |

## 代理入站（P1）

引擎在 `127.0.0.1` 上提供混合入站，按首字节分流 HTTP 和 SOCKS5。支持 HTTP `CONNECT`、绝对 URI 转发与 SOCKS5 无认证 `CONNECT`。规则可选择直连、阻断或节点出站；已有 SOCKS5、VLESS、VMess、Trojan、Shadowsocks 与 Hysteria2 实现，但不代表这些协议的所有扩展均受支持（如 REALITY、Vision、VMess WebSocket、Hysteria2 混淆尚未实现）。

```powershell
$env:LEMONVPN_ENGINE_PORT='18080'; cargo run --manifest-path sidecar-stub/Cargo.toml
# 另一个终端
curl.exe -x http://127.0.0.1:18080 https://example.com -I
curl.exe --socks5 127.0.0.1:18080 https://example.com -I
```

入站没有认证，因此只绑定回环地址——把 `BIND_ADDR` 改成可路由地址会让这台机器变成开放代理。

当前数据面不依赖 honk-core。共享引擎与平台层独立，Windows / macOS / Linux 分别提供 socket 出口保护；macOS / Linux 的双栈 TUN 由平台管理员服务桥接。内置 smoltcp 栈与兼容内核桥接的实现范围不同，详见 [架构说明](docs/engine-architecture.zh.md)。

## Native API（M1）

引擎实现了 doona 的 native API，并提供节点/订阅管理、配置写入与重载、规则、DNS、探测、连接关闭、运行设置等控制端点。以下为基础监控端点：

| 路径 | 内容 |
|---|---|
| `GET /api` | 发现文档，`api_major: 1`，回环免认证（`anonymous_loopback: true`） |
| `GET /api/v1/version` | API 标识与引擎版本 |
| `GET /api/v1/capabilities` | 声明实际提供的资源和宿主平台能力 |
| `GET /api/v1/runtime` | 生命周期、数据面、累计字节、活动连接、速率 |
| `GET /api/v1/runtime/traffic/history` | 每秒采样的流量环，窗口与点数上限均为 600 |
| `GET /api/v1/datapath` | userspace 数据面状态 |

未实现的接口返回契约里的 `404 resource_not_found`，`capabilities` 也不声明它们，因此 doona 对应卡片显示“此后端不提供”，而不是空白或报错。

计数来自引擎处理的隧道：上传为客户端→上游，下载为上游→客户端，持续传输时实时累加。`connections` 是活动隧道数，`bytes` 是进程启动以来累计值。API 仅绑定回环，保留 `anonymous_loopback`；当前包含写操作，本机进程可访问，WebView 跨域访问使用固定来源白名单。

引擎未启动时，doona 的发现探测失败，界面回落到内置 mock 后端。

## 系统代理开关（M1, Windows）

桌面壳把当前用户的 WinINet 代理指向引擎的混合入站，让遵守系统代理的程序（浏览器等）不必安装 TUN 就能走引擎。入口是托盘右键菜单「系统代理」；同一能力也通过 Tauri 命令 `proxy_status` / `proxy_set` 暴露。

- 写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`：`ProxyEnable=1`、`ProxyServer=127.0.0.1:<引擎端口>`、`ProxyOverride=<local>`，再调用 `InternetSetOptionW`（39 / 37）让运行中的程序立即重读。
- 首次启用前把原值备份到 `HKCU\Software\LemonVPN`（`SavedProxy*`）。关闭时只有当前 `ProxyServer` 仍是我们写入的值才还原——用户自己改过代理，就保留用户的选择。应用正常退出时自动关闭。
- 端口被占用时壳不会接管已有的监听，`engine_status` 为 `port_in_use`（见上）。

无界面验证（引擎启动、切换代理后立即退出；退出前恢复自检写入的代理）：

```powershell
$env:LEMONVPN_PROXY='on';  cargo run --manifest-path app/src-tauri/Cargo.toml
$env:LEMONVPN_PROXY='off'; cargo run --manifest-path app/src-tauri/Cargo.toml
```

macOS 系统代理基于 `networksetup`，Linux 支持 GSettings、KConfig 和其他桌面的会话代理。接管前保存原值，关闭时按归属恢复。适用范围见 [当前平台说明](docs/desktop-platform-completion.zh.md)。

## 引擎守护（M1）

壳每 2 秒检查一次引擎子进程。引擎意外退出时按 1 / 2 / 4 / 8 / 16 秒退避重启，最多 5 次；连续 5 次仍失败就停止重启，状态变为 `failed`，并关闭系统代理——避免系统代理一直指向一个没人监听的端口。引擎稳定运行超过 60 秒后重启预算清零，所以偶发崩溃不会累积到上限。主动退出（`shutdown`）会置停止标志，守护线程不会与退出流程抢进程。

重启复用同一个端口，所以系统代理不需要跟着改。日志窗口里能看到「引擎进程已退出」「第 N 次重启将在 X 秒后开始」这类记录。

## 托盘与引擎日志（M1, Windows）

壳常驻托盘：左键单击托盘图标显示主窗口，右键菜单为「显示窗口 / 系统代理 / TUN 模式 / 引擎日志 / 退出」。主窗口不再显示原生菜单栏，页面与标题栏直接衔接。

关闭主窗口隐藏到托盘；无可用托盘时保留窗口并最小化，引擎与系统代理继续工作。通过托盘「退出」或设置内「退出应用」结束，退出时会停止引擎并还原系统代理。

「引擎日志」打开独立窗口，显示引擎 stderr 与壳的托管记录（每行带相对启动时间，保留最近 500 行，每 0.5 秒刷新，可一键复制）。页面由壳通过自定义协议 `lemonvpn://localhost/logs` 提供，不依赖 doona 新增路由。日志页通过 `engine_logs` 命令取数，主窗口与日志页互不影响。

无界面验证日志页链路（不需要 doona 开发服务器）：

```powershell
$env:LEMONVPN_OPEN_LOGS='1'; $env:LEMONVPN_SMOKE='1'; cargo run --manifest-path app/src-tauri/Cargo.toml
```

页面加载并成功取到日志后会在 stderr 打印 `lemonvpn: 日志页已加载`。

## 规则、DNS 与 Fake-IP

规则集管理、地理分类、加密上游、解析池、DNS 缓存和追踪共用资源快照，支持保存后热更新。使用入口、迁移边界及管理 API 见 [管理说明](docs/rules-dns-fakeip.zh.md)。高级 Fake-IP 分类需要 TUN 服务 v2；现有配置不强制迁移。
