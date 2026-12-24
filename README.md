<p align="center"><img src="docs/hero.png" alt="OneForLink" width="100%"></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg"></a>
  <img alt="Platform: Windows" src="https://img.shields.io/badge/platform-Windows%20x64-0078d6.svg">
  <img alt="Go" src="https://img.shields.io/badge/Go-%3E%3D%201.25-00add8.svg">
  <img alt="Protocols" src="https://img.shields.io/badge/protocols-aTrust%20%7C%20UniVPN%20%7C%20EasyConnect-34d399.svg">
</p>

<p align="center"><b>简体中文</b> · <a href="README.en.md">English</a></p>

# OneForLink

OneForLink 是一个 Windows 校园网 / 单位内网 VPN 客户端，把三条协议通道装进一个入口：

- **深信服 aTrust**（SDP 零信任）：网页统一身份认证（CAS/SSO）登录、免登录票据恢复、断线自动重连；
- **联软 UniVPN**：原生 L2TPv2 + PPP（CHAP-MD5）实现，不启动官方客户端；
- **深信服 EasyConnect**（SSL VPN）：账号密码登录（可选 TOTP / 短信验证码），TCP 隧道 + 实验性 TUN。

三条隧道可以**同时连接**，按目标地址自动分流（UniVPN 网段 → UniVPN，EasyConnect 网段/服务端资源 → EasyConnect，其余 → aTrust）。本机只保留一个入口：全局 TUN 虚拟网卡、SOCKS5/HTTP 代理、端口转发与 SSH 集成共用同一套分流逻辑。

> 本项目不预置任何学校、网关或账号。首次运行时按界面提示填写你所在学校/单位的服务器与**你本人被授权使用的账号**。

## ✨ Highlights / 亮点

> **一个程序，三条隧道，一个入口。** 不用在三个官方客户端之间来回切换、反复断开重连——aTrust、UniVPN、EasyConnect 可以同时在线，流量按目标地址自动分流；本机只保留 TUN 网卡、本地代理和端口转发这一套入口。

| 亮点 | 说明 |
|---|---|
| 🔀 **多合一三隧道 · 同时连接 · 按目标分流** | 深信服 **aTrust**（SDP 零信任）、联软 **UniVPN**（原生 L2TPv2 + PPP，不启动官方客户端）、深信服 **EasyConnect**（SSL VPN）装进同一个客户端，三条隧道**独立连接、独立状态、可以同时在线**。分流按目标走：UniVPN 网段 → UniVPN，EasyConnect 网段 / 服务端下发资源 → EasyConnect，其余 → aTrust。比如教务系统走 aTrust、实验室网段走 UniVPN、另一套内网系统走 EasyConnect，几个页面同时打开，互不打架。 |
| 🔌 **长效端口转发：服务器里的服务，映射到本地直接用** | 转发规则**配置一次、保存后常驻监听**，不用每次手动敲 `ssh -L`、也不用开着一个终端窗口维持转发。两种模式：**普通 TCP 转发**把 `127.0.0.1:本地端口` 送到内网目标；**SSH 模式**是 `ssh -L` 语义，先经 SSH 跳板机再转发到服务器侧的 `localhost:端口`，连**只监听服务器环回地址、从未对外开放**的服务也能映射出来。典型场景：Linux 服务器上的 Jupyter / TensorBoard / 内部 Web 服务 / 数据库管理页，在本地浏览器打开 `localhost` 就能看、能调试；经跳板机访问更深一层的内网机器；本地 IDE 和调试工具直连服务器上的服务。转发与代理、TUN 共用同一套分流逻辑，自动选对隧道；SSH 连接会复用，失效时自动重建；程序收进托盘后转发继续工作。 |
| 🌐 **TUN 模式** | 创建 WinTun 虚拟网卡并安装分流路由，浏览器和任意程序直接访问内网，不必逐个给软件配代理（需管理员权限，启动时请求 UAC）。关闭 TUN 后退化为本机代理 + 端口转发。EasyConnect 的 TUN 为实验性。 |
| 🧦 **SOCKS5 / HTTP 本地代理** | 不想全局接管流量时，给浏览器、Git、pip 等按需走内网；SSH 集成还会把内网主机写入 `~/.ssh/config` 管理块（可撤销），`ssh 别名` 自动经本机代理转发。 |
| 🔐 **SSO / CAS 登录 + SIDTicket 静默恢复** | aTrust 走网页统一身份认证（CAS/SSO）登录，自动填写只在受信任的 SSO 域名上运行。登录成功后保存 **SIDTicket 长期票据**：重启程序、会话掉线后静默换回新会话，**不反复弹 SSO 页面**；票据真正失效时才回到登录页。保存的密码用 Windows DPAPI（当前用户）加密，加密失败时拒绝保存，绝不明文落盘。 |
| ♻️ **托盘常驻 · 开机自启 · 断线重连** | 关闭窗口收进托盘、开机自启、启动后自动连接、连接状态通知；aTrust / UniVPN 有网络变化监听、会话保活和退避自动重连，换网、睡眠唤醒后尽量自己恢复，不用守着重连。 |

**适用场景**

- **校园网 / 单位内网多系统并行**：不同系统分别挂在 aTrust、UniVPN、EasyConnect 后面，需要同时在线、来回切换的；
- **服务器服务本地调试与展示**：把实验室 / 机房 Linux 服务器上的 Web 服务、Notebook、训练看板等映射到本地 `localhost` 打开、调试或演示，服务本身可以只监听环回地址；
- **只想让部分软件走内网**：用 SOCKS5 / HTTP 代理或端口转发按需接入，其余流量保持直连。

> ⚠️ EasyConnect 为新接入通道，**尚未经过足够多真实网关的验证**：当前支持账号密码登录（可选 TOTP / 短信验证码），TUN 为实验性；CAS/OAuth 外部登录、客户端证书、图形/点选验证码暂未接入，代理模式只转发 TCP。aTrust 与 UniVPN 为已可用的主力通道。详见下方「协议支持现状与路线图」。

<p align="center"><img src="docs/screenshots/dashboard.png" alt="OneForLink 主控台" width="92%"></p>
<p align="center"><sub>真实 Web 界面截图（未连接状态，地址均为 example 文档示例）。</sub></p>

| aTrust | EasyConnect | 通用设置 |
| --- | --- | --- |
| ![aTrust](docs/screenshots/atrust.png) | ![EasyConnect](docs/screenshots/easyconnect.png) | ![通用设置](docs/screenshots/settings.png) |

## 功能

- **双/三隧道并行**：aTrust、UniVPN、EasyConnect 独立连接、独立状态，按目标自动分流；
- **全局 TUN 模式**：创建 WinTun 虚拟网卡并安装分流路由，浏览器和任意程序直接访问内网（需管理员权限）；关闭后退化为本机代理 + 端口转发；
- **免登录恢复**（aTrust）：保存免登录票据，重启/掉线后静默恢复会话，不反复弹 SSO 页面；
- **断线自愈**：网络变化监听、会话保活、退避自动重连（aTrust / UniVPN）；
- **SOCKS5 / HTTP 代理**：给浏览器、Git、pip 等按需走内网的场景使用；
- **端口转发**：普通 TCP 转发与 SSH 模式（`ssh -L` 语义，可访问只监听服务器环回地址的服务）；
- **SSH 集成**：一键把内网 SSH 主机接到本机代理（写入 `~/.ssh/config` 管理块，可撤销），含 ProxyCommand 模式；
- **密码安全**：保存的密码用 Windows DPAPI（当前用户）加密；加密失败时拒绝保存，绝不明文落盘；
- **托盘常驻**：关闭到托盘、开机自启、连接状态通知、深色/浅色主题。

## 快速开始

### 使用发布版（推荐）

从 Releases 下载 `OneForLink.exe`，放到任意目录直接运行（便携模式，配置 `config.json` 与数据保存在 exe 同目录）。需要系统已安装 Microsoft Edge WebView2 Runtime（Windows 11 / 新版 Windows 10 一般自带）。

首次运行会提示尚未配置服务器：到 **aTrust / UniVPN / EasyConnect** 页面填写网关地址与账号，保存后点「连接」。

### 从源码构建

要求：Windows x64、Go ≥ 1.25.6（见 `go.mod`）。

```bat
git clone https://github.com/mavisoh/oneforlink.git
cd oneforlink
build.bat
```

或在 Git Bash / Linux 下交叉编译：

```sh
./build/build.sh
```

产物为 `dist/OneForLink.exe`。`dist/` 不进仓库，请勿把本地构建的 exe 连同你的 `config.json` 一起分发。

## 配置说明

图形界面填写即可；也可以直接编辑 exe 同目录的 `config.json`（完整示例见 [`config.example.json`](config.example.json)，其中地址均为文档示例网段）。要点：

| 配置 | 说明 |
|---|---|
| `server.address` / `server.port` | aTrust 门户地址，如 `vpn.example.edu.cn` / `443` |
| `auth.casLoginUrl` | 统一身份认证登录页，如 `https://sso.example.edu.cn/login`；留空时由门户域名推导（第一段换成 `sso`） |
| `auth.ssoHosts` | 允许自动填写登录表单的域名；留空只信任上面的认证地址 |
| `univpn.server` / `univpn.subnets` | UniVPN 网关与分流网段，如 `gateway.example.edu.cn` / `["192.0.2.0/24"]` |
| `easyconnect.server` / `easyconnect.subnets` | EasyConnect 网关与分流网段；网段留空时按服务端下发的 IP 资源匹配 |
| `forwards[]` | 端口转发规则；`mode: "ssh"` 时填 `sshAddr` / `sshUser` / `sshKey`（私钥留空自动尝试 `~/.ssh/id_ed25519` 等通用密钥名） |
| `tun.enabled` | 全局 TUN 模式（需管理员权限，启动时会请求 UAC） |
| `proxy.socks` / `proxy.http` | 本机代理监听地址，留空关闭 |

命令行（调试用）：`OneForLink.exe --cli` 无界面模式；`--auth-info` 查询 aTrust 认证方式；`--ssh-fix` / `--ssh-remove` 管理 SSH 配置块；`--config-dir <dir>` 指定配置目录。

## 协议支持现状与路线图

| 协议 | 状态 | 说明 |
|---|---|---|
| 深信服 aTrust | ✅ 可用 | SSO/CAS 网页登录、票据恢复、TUN、保活与自愈 |
| 联软 UniVPN | ✅ 可用 | 原生 L2TP/PPP、TUN、自动重连 |
| 深信服 EasyConnect | 🟡 可用（新接入，待更多网关实测） | 账号密码登录、TOTP 密钥、短信验证码弹窗、资源列表分流、TCP 隧道拨号；TUN 为实验性。CAS/OAuth 外部登录、客户端证书、图形/点选验证码暂未接入；代理模式只转发 TCP |
| 华为 USG / AnyOffice | ⚪ 评估中 | 许多部署同时提供标准 IPsec/L2TP，可优先走系统原生拨号或标准协议栈；纯 SSL VPN 私有协议无成熟开源实现，需抓包逆向 |
| 天融信 SSL VPN | ⚪ 评估中 | 私有协议，无成熟开源实现；接入需要协议逆向与多版本网关实测，工作量大 |
| 奇安信 SSL VPN | ⚪ 评估中 | 私有协议为主；部分部署提供标准 IPsec/L2TP，可按标准协议评估 |
| 锐捷 / 启明星辰等 | ⚪ 评估中 | 同上：先确认部署是否提供标准协议（IPsec/L2TP/OpenVPN），私有协议不硬编 |

新协议通过 `internal/protocol.Channel` 接口接入（连接/断开/目标归属/拨号/状态快照），与现有分流、代理、UI 共用一套逻辑。欢迎带真实网关环境（脱敏后）提 Issue/PR。

## 免责声明

- 本项目仅供学习与个人使用，**只能使用你本人被授权的账号**，并遵守你所在学校/单位的网络使用规定；
- 使用本项目造成的账号风险、网络问题或其它后果由使用者自行承担；
- 本项目与深信服、联软及其它厂商无关，相关商标归其权利人所有；
- 请勿把包含个人配置的 `config.json`、会话文件或本地构建产物公开分发。

## 致谢与第三方来源

- [zju-connect](https://github.com/mythologyli/zju-connect)（AGPL-3.0）：aTrust / EasyConnect 协议实现来源，本仓库以 vendored 形式放在 `third_party/zju-connect/`，保留其原始 LICENSE；
- [EasierConnect](https://github.com/lyc8503/EasierConnect)（已归档）：EasyConnect 开源实现的先行者，zju-connect 的 EC 部分源于它；
- `internal/webui/`：基于 [webview](https://github.com/webview/webview) 的 Windows WebView2 绑定，MIT 许可（见 `internal/webui/LICENSE`），含 Microsoft WebView2Loader 运行时；
- WinTun：WireGuard 的 Windows TUN 驱动，许可见 `internal/assets/wintun/LICENSE-wintun.txt`。

## 许可证

本项目以 **GNU AGPL-3.0** 发布，见 [LICENSE](LICENSE)。vendored 的 zju-connect 同为 AGPL-3.0；`internal/webui/` 为 MIT。分发修改版（包括以网络服务形式提供）时请遵守 AGPL-3.0 的源码提供义务。
