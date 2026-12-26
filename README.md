<p align="center">
  <img src="assets/logo.webp" alt="NetHub" width="320">
</p>

<h3 align="center">给指定网段装一条隐形代理</h3>

<p align="center">
  命中网段的 TCP 连接由内核层（WinDivert）接管，经你自己的 SOCKS5 / HTTP 等上游转发——替代 Proxifier + gost 脚本，应用零改动。
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg" alt="Platform: Windows 10/11 x64">
  <img src="https://img.shields.io/badge/stack-Go%20%7C%20Wails%20%7C%20WinDivert-00ADD8.svg" alt="Stack: Go, Wails, WinDivert">
  <a href="https://github.com/Lithivm/NetHub/releases/latest"><img src="https://img.shields.io/github/v/release/Lithivm/NetHub" alt="Latest release"></a>
</p>

<p align="center">
  <img src="docs/screenshot.png" alt="NetHub 界面" width="1100">
</p>

## 特性

- **应用零改动**：不改系统代理、不动路由表，浏览器、数据库客户端等按 hosts 解析的程序都不用单独配代理，与 Clash / v2rayN 共存。
- **规则对齐 Proxifier**：一条规则 = 名称 + 目标（IP / CIDR / 区间 / 通配 / 域名与通配域名）+ 可选端口 + 动作（链 / 直连 / 阻断）；自上而下匹配、命中即止，页面「模拟」可批量验证。
- **一条链多个上游**：故障转移 / 轮询 / 随机 / 粘性（同一客户端固定走一条），自带健康探测，坏了自动切换。
- **低延迟**：预热连接池（提前完成 TCP + TLS + 握手）、TLS 会话复用；首条上游超过 150ms 未连上即并发尝试其余上游。
- **全链路可见**：侧栏实时流量图（60 秒滚动、上下行曲线）、连接页（同目标同进程并行连接合并为 `×N`，可展开看本地端口 / 命中规则 / 错误全文）、统计卡（按目标与应用排名，可复制 / 清零）、诊断页接管状态仪表盘、按需抓包导出 pcap。
- **内置代理客户端**：`socks5` / `socks4(a)` / `http(s)` / `ss`（AEAD 与 2022）/ `trojan` / `vless` / `vmess`，可叠加 `+tls` / `+ws` / `+wss`；支持导入 gost `.bat` 与粘贴 xray 分享链接；不支持的写法保存时即报错，不会静默降级。
- **运维友好**：配置自动备份（留 3 份）可回滚、配置体检、规则重叠检查、一键导出 / 导入（可抹掉口令）、规则与上游改动即时生效（不断已有连接）、QUIC（UDP 443）拦下并记日志让应用回落 TCP。
- **两种形态**：GUI（Wails + WebView2，托盘常驻、跟随系统深浅主题、可选托盘实时流量图、系统通知）与无界面 Windows 服务（无人值守，崩溃自动恢复）。

> **口令明文存放**：`config.yaml` 里的上游账号口令不加密（与 gost 脚本一致）。分享请用「导出配置（无凭据）」，不要将 `config.yaml` 提交进 git 或发到群里。

## 安装

到 [Releases](https://github.com/Lithivm/NetHub/releases) 下载 `NetHub.zip`，解压到任意目录：

1. **先让安全软件放行驱动**。火绒 / 360 / 腾讯管家默认会拦截 `WinDivert64.sys`：
   - `nethub.exe` 加入杀软**信任区**；
   - `WinDivert64.sys` 加入驱动白名单（火绒 6.0：系统防护 → 漏洞驱动拦截 → 例外驱动；360 / 腾讯管家：驱动（内核）防护白名单）；
   - **只加信任区不够**；放行后**重启安全软件**才会生效。

   漏了这步的典型表现：报 **1450「系统资源不足，无法完成请求的服务」**（字面像内存不足，其实是驱动被拒载），或日志反复出现 `WinDivert 打开失败(第 N/6 次)`。
2. 双击 `nethub.exe`（会请求管理员权限）。
3. 在界面「隧道链路」页填写上游地址 → 「路由规则」页添加规则（并给本机网段加一条「直连」规则，页面有「填本机网段」按钮）→ 顶部点「启动服务」。也可直接编辑程序目录下的 `config.yaml`（模板见 `config.yaml.example`），两者等价。

系统要求：Windows 10 / 11 x64，管理员权限。

## 命令行 / 无界面

同一个 `nethub.exe` 可脱离界面使用（脚本、自动化、远程运维）：

```bash
nethub.exe -check                # 只校验配置并逐条列出错误（不启动、不改动、无需管理员）
nethub.exe -status               # 输出 JSON 现状：版本/服务状态/链路/规则/开关/运行实例与配置是否一致
nethub.exe -apply <新配置.yaml>   # 校验 → 落盘 → 通知运行实例热生效（返回 0=已生效，3=未应用）
nethub.exe -headless             # 无界面只跑引擎
nethub.exe -service-install      # 注册 Windows 服务（仅安装，不启动、不随开机）
nethub.exe -service-autostart on # 启用服务形态自启（随开机，同时移除计划任务自启）
nethub.exe -service-autostart off# 停用服务自启（注册保留）
nethub.exe -service-uninstall    # 卸载服务
nethub.exe -service-state        # 查看服务状态（含是否开机自启）
nethub.exe -quit                 # 让运行中的实例优雅退出
nethub.exe -autostart            # 注册计划任务自启（GUI 形态，登录后延迟启动）
nethub.exe -clash-check          # 检测系统代理是否会把内网流量送进代理
nethub.exe -test-upstream        # 直接实测上游链路
nethub.exe -import-bats <目录>    # 从 gost .bat 目录导入链路配置
nethub.exe -rollback             # 回滚到上一版本
nethub.exe -version              # 打印版本号
```

**两种形态各选一种自启**：

- **有人值守的桌面机 → GUI 形态**：双击 `nethub.exe` + `-autostart`（计划任务，登录后延迟启动，延迟可在设置里改 `autostart_delay`）；勾选「静默启动（以托盘形态）」可只留托盘不弹主窗口（计划任务追加 `-hidden`，不写入配置）。有托盘、有系统通知。
- **服务器 / 无人登录 → 服务形态**：`-service-install` 后拨开「开机自启用服务形态」（或 `-service-autostart on`）。**安装 ≠ 启用**，只装不启用时开机不会运行。服务形态无托盘与系统通知；进程异常退出时 SCM 会在 5 秒、30 秒各拉起一次，一天内最多两次，之后停在停止状态等人工处理（`-quit` / 界面停止不算失败）。GUI / 计划任务形态不具备此恢复能力。

两条自启同时开启时，服务会在开机时先取得引擎，登录后启动的 GUI 只能以只读失败方运行并刷权限错误；界面开关与命令行都会互斥地关闭另一条自启。切换顺序始终是「先设目标、再清对方」，目标步骤失败即停止。

**配置改动流程**（人、脚本、agent 相同）：

```
改 config.yaml（或界面保存）→ nethub.exe -check → nethub.exe -status 确认生效
```

规则、链路、上游与拨号参数即时生效（界面保存立即生效，外部改文件 ≤2 秒热重载，不断已有连接）；只有三项需重启：本机中转端口、DNS 接管（假 IP）、system hosts 条目——`-status` 的 `runtime.restartNeeded` 会指出是哪一项。

`-status` / `-check` 输出为 UTF-8。PowerShell 读取前需声明编码：

```powershell
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$st = (nethub.exe -status | ConvertFrom-Json)
$st.runtime            # pid / running / configMatchesFile / restartNeeded
$st.tuning.quicBlock   # QUIC 阻断是否开启
```

## 上游协议

上游地址配置在 `chains[].forward`（界面「链路」页的上游框），一行一个，可填多个做故障转移。

| 协议 | 写法 | 说明 |
| --- | --- | --- |
| SOCKS5 | `socks5://user:pass@host:1080` · `socks5+tls://…` | 也支持 `?auth=<base64(user:pass)>` |
| SOCKS4 | `socks4://user@host:1080` · `socks4a://…` | 4a 交由上游解析域名，4 在本机解析 |
| HTTP 代理 | `http://user:pass@host:8080` · `https://…` | 走 CONNECT，可代理任意 TCP |
| shadowsocks | `ss://aes-256-gcm:口令@host:8388` | 传统 `aes-128/192/256-gcm`、`chacha20-ietf-poly1305`；2022 系列 `2022-blake3-aes-128/256-gcm`、`2022-blake3-chacha20-poly1305`（口令位置填 base64 PSK）；也支持 `ss://base64(方式:口令@…)` |
| trojan | `trojan://口令@host:443` | 原生 TLS；服务端认证失败不回话 |
| VLESS | `vless://uuid@host:443?security=tls&sni=…` | 或 `?type=ws&path=/ws` |
| VMess | `vmess://<base64(json)>` | 分享链接，或 `vmess://uuid@host:443?security=tls` |
| 传输后缀 | `+tls` `+ws` `+wss` | 只接受两段：`socks5+wss` 正确，`socks5+ws+tls` 报错 |
| 公共参数 | `?path=` `?host=` `?sni=` `?secure=true` `?cert=` `?key=` | `cert` / `key` 为客户端证书；兼容 xray 链接中的 `type=` / `security=` / `sni=` / `allowInsecure=` |

URL 未编码的凭据（含 `+` `/` `=` `?` `#` 或中文口令）会自动补编码；PSK 长度不合法、把口令当 PSK 等情况在保存配置时即报错并提示写法。

**明确不支持**（保存时直接报错，不会静默降级）：VLESS 的 flow / Vision（`xtls-rprx-vision`，上游账号需去掉 flow）、REALITY / XTLS、grpc / kcp / quic / h2 传输、VMess alterId ≠ 0、shadowsocks 老式流密码与 `none` / `dummy` 加密、shadowsocks 2022 多用户（EIH）与 UDP。

> **关于「连接成功」**：shadowsocks / trojan / VLESS / VMess 没有认证成功应答，凭据错误时服务端通常直接断开，因此日志里的「已连上」不代表凭据正确；请以诊断页「链路自检」的实际目标往返为准。

## 日志

- 位置：`nethub.exe` 同目录 `logs/nethub.log`（8 MB 轮转，保留 5 份），界面「运行日志」页实时查看。
- 一条连接两行（open / close），名字能解析就带上：
  ```
  open : chrome.exe (8804) → main.example.com(192.0.2.217):80 via site-a
  close: chrome.exe (8804) → main.example.com(192.0.2.217):80 via site-a ↑76 B ↓279 B 884ms/997ms
  ```
- 三档：`normal`（连接 open/close、直连/阻断、启停、配置热生效、上游可用性翻转、错误）、`verbose`（增加 `route.match`、DNS 查询/应答与接管、名字学习、周期统计，以及上游选择 / 分段耗时 / 直连收尾等排查字段）、`debug`（引擎内部状态与装配，切换时立即转储一份当前状态）。档位会持久化到 `ui.log_level` / `ui.log_level_file`，导入或回滚配置不会覆盖。
- 屏幕档与文件档分开控制（界面滑块管显示，设置 › 文件与日志管文件，默认跟随）；推荐现场组合：屏幕 `normal` + 文件 `verbose`。
- 重复日志不会静默丢弃，会补 `suppressed: key=… count=37 window=1m`；排查时发送最新的 `nethub.log` 即可。

## 备份与迁移

「设置 → 配置：导出与导入」提供：

- **导出配置（含凭据）**：完整 `config.yaml`，复制到新机器导入即可使用（内含明文口令，请私发）。
- **导出配置（无凭据）**：剔除上游口令，适合分享或入库，导入后补填口令即可。
- **从地址导入**：填写 http(s) 地址拉取配置，便于团队统一下发。

导入流程一律为「校验 → 自动备份 → 生效」，校验失败不做任何修改；回滚即导入 `backups/` 中的旧文件。

## 已知边界

- **UDP 不中继，只拦下**：本该走链的 UDP（主要是 QUIC / UDP 443）会被阻断并记 `quic.block`，应用回落 TCP 后仍走代理；单条规则可勾「不拦 QUIC」放行。纯 UDP 业务无法代理——上游 SOCKS5 `UDP ASSOCIATE` 虽应答成功，但实测 4/4 收不到回包（结构性不可达），WFP 对 UDP 同样只支持忽略/丢弃而不转发；诊断页「UDP（QUIC）能力探测」可复验。
- **仅 IPv4**：DNS 层将 AAAA 应答为空，避免应用走 IPv6 绕过接管。
- **加密 DNS 不可见**：DoH / ECH 下拿不到明文域名，通配域名规则对其无效；具体域名的规则仍生效。
- **统计不落盘**：连接页统计仅在内存中（自本次启动起累计，可清零），按应用 / 目标各保留最近活跃的 512 项；长期流量看日志里每 5 分钟的流量概览。
- **直连流量默认不统计**：需在连接页打开「也统计直连流量」（默认零开销，直连包不进内核过滤器）。

## 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| 报错 1450 或驱动装不上 | 安全软件拦截 `WinDivert64.sys`；按「安装」第 1 条放行驱动并重启安全软件 |
| 某个内网地址连不上 | 「检查重叠」确认未被前面规则抢占；诊断页「链路自检」确认链路是否通畅 |
| 内网域名打不开 / 一直转圈 | 域名必须写入「设置 → 系统 hosts 接管」为 `<内网IP> 域名`；仅配置域名规则不够，因为本机和上游都无法解析内网域名 |
| 内网很慢、日志里同一目标反复重连 | 查看「与 Clash 共存」卡的环路检测，通常是被其他代理绕回 |
| 某程序流量不走代理（常见于纯 UDP 程序） | 仅中继 TCP，UDP 只拦不转，见「已知边界」 |
| 想确认某个 IP 走哪条链 | 在规则页「模拟」框批量粘贴 URL / 域名 / IP，一次查看命中结果 |
| 与 Clash 共存 | 在 Clash「绕过地址」中排除内网网段（诊断页会给出建议内容），否则内网流量会被 Clash 抢走 |
| 关窗口后程序仍在运行 | 关闭按钮是收进托盘；要退出请托盘右键退出或执行 `nethub.exe -quit` |
| 托盘图标变成小曲线 | 设置 › 外观 › 「托盘图标显示实时流量」（默认关）；空载时只显示底线，可配置内容为总量 / 上行 / 下行 |

## 文档与许可

- 界面设计规范：[`DESIGN.md`](DESIGN.md)
- 架构与开发注意事项：[`AGENTS.md`](AGENTS.md)
- 细分说明：[`docs/logging.md`](docs/logging.md)、[`docs/upstream.md`](docs/upstream.md)、[`docs/process-model.md`](docs/process-model.md)、[`docs/stats.md`](docs/stats.md)
- 配置模板：[`config.yaml.example`](config.yaml.example)

MIT 许可，第三方组件（WinDivert 等）见 [`LICENSE`](LICENSE)。
