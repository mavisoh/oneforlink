<p align="center"><img src="docs/hero.svg" alt="OneForLink" width="100%"></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg"></a>
  <img alt="Platform: Windows" src="https://img.shields.io/badge/platform-Windows%20x64-0078d6.svg">
  <img alt="Go" src="https://img.shields.io/badge/Go-%3E%3D%201.25-00add8.svg">
  <img alt="Protocols" src="https://img.shields.io/badge/protocols-aTrust%20%7C%20UniVPN%20%7C%20EasyConnect-34d399.svg">
</p>

<p align="center"><a href="README.md">简体中文</a> · <b>English</b></p>

# OneForLink

OneForLink is a Windows client for campus / enterprise intranet VPNs that puts three protocol channels behind one entry point:

- **Sangfor aTrust** (SDP zero trust): web SSO (CAS) login, ticket-based session restore, automatic reconnect;
- **Leagsoft UniVPN**: native L2TPv2 + PPP (CHAP-MD5) implementation — the vendor client is never started;
- **Sangfor EasyConnect** (SSL VPN): username/password login (optional TOTP / SMS code), TCP tunnel plus experimental TUN.

All three tunnels can be **connected at the same time** and traffic is routed per destination (UniVPN subnets → UniVPN, EasyConnect subnets/server resources → EasyConnect, everything else → aTrust). Locally there is a single entry point: a global TUN adapter, SOCKS5/HTTP proxies, port forwards and SSH integration all share the same routing logic.

> No school, gateway or account is preset. On first run, fill in your own institution's server and **an account you are personally authorized to use**.

<p align="center"><img src="docs/screenshots/dashboard.png" alt="OneForLink dashboard" width="92%"></p>
<p align="center"><sub>Real web UI screenshot (disconnected state; all addresses are documentation examples).</sub></p>

| aTrust | EasyConnect | Settings |
| --- | --- | --- |
| ![aTrust](docs/screenshots/atrust.png) | ![EasyConnect](docs/screenshots/easyconnect.png) | ![Settings](docs/screenshots/settings.png) |

## Features

- **Parallel tunnels**: aTrust, UniVPN and EasyConnect connect independently with per-destination routing;
- **Global TUN mode**: WinTun adapter with split routes so any program can reach the intranet (admin rights required); falls back to local proxy + forwards when off;
- **Ticket restore** (aTrust): saved login ticket silently restores the session after restart/drop;
- **Self-healing**: network-change watching, session keepalive, backoff reconnect (aTrust / UniVPN);
- **SOCKS5 / HTTP proxy** for browsers, Git, pip, etc.;
- **Port forwards**: plain TCP and SSH mode (`ssh -L` semantics, reaches loopback-only services);
- **SSH integration**: one-click `~/.ssh/config` managed block routing intranet hosts via the local proxy (removable), plus ProxyCommand mode;
- **Password safety**: saved passwords are DPAPI-encrypted for the current Windows user; if encryption fails, saving is refused — never plaintext on disk;
- **Tray resident**: close-to-tray, start with Windows, status notifications, light/dark theme.

## Quick start

### Release build (recommended)

Download `OneForLink.exe` from Releases and run it anywhere (portable mode; `config.json` and data live next to the exe). Requires the Microsoft Edge WebView2 Runtime (bundled with Windows 11 / recent Windows 10).

On first run you will be told no server is configured yet: open the **aTrust / UniVPN / EasyConnect** page, fill in the gateway and account, save, then connect.

### Build from source

Requires Windows x64 and Go ≥ 1.25.6 (see `go.mod`).

```bat
git clone https://github.com/oneforlink/oneforlink.git
cd oneforlink
build.bat
```

Or cross-compile from Git Bash / Linux:

```sh
./build/build.sh
```

Output: `dist/OneForLink.exe`. `dist/` is not committed; do not redistribute a locally built exe together with your `config.json`.

## Configuration

Use the GUI, or edit `config.json` next to the exe (see [`config.example.json`](config.example.json); all addresses there are documentation ranges). Key fields:

| Field | Meaning |
|---|---|
| `server.address` / `server.port` | aTrust portal, e.g. `vpn.example.edu.cn` / `443` |
| `auth.casLoginUrl` | CAS/SSO login page, e.g. `https://sso.example.edu.cn/login`; empty = derive from the portal host (first label → `sso`) |
| `auth.ssoHosts` | Hosts allowed for login-form autofill; empty = only the CAS URL host |
| `univpn.server` / `univpn.subnets` | UniVPN gateway and split subnets |
| `easyconnect.server` / `easyconnect.subnets` | EasyConnect gateway and split subnets; empty subnets = match server-pushed IP resources |
| `forwards[]` | Port forwards; `mode: "ssh"` uses `sshAddr` / `sshUser` / `sshKey` (empty key = try `~/.ssh/id_ed25519` etc.) |
| `tun.enabled` | Global TUN mode (admin rights, UAC prompt on start) |
| `proxy.socks` / `proxy.http` | Local proxy listen addresses; empty disables |

CLI (debugging): `OneForLink.exe --cli` headless mode; `--auth-info` lists aTrust auth methods; `--ssh-fix` / `--ssh-remove` manage the SSH config block; `--config-dir <dir>` overrides the config directory.

## Protocol status & roadmap

| Protocol | Status | Notes |
|---|---|---|
| Sangfor aTrust | ✅ Working | SSO/CAS web login, ticket restore, TUN, keepalive/self-healing |
| Leagsoft UniVPN | ✅ Working | Native L2TP/PPP, TUN, auto-reconnect |
| Sangfor EasyConnect | 🟡 Working (new, needs more gateway testing) | Password login, TOTP secret, SMS code prompt, resource-based routing, TCP-tunnel dialing; TUN is experimental. CAS/OAuth external login, client certificates and graphical captchas not wired up yet; proxy mode is TCP-only |
| Huawei USG / AnyOffice | ⚪ Evaluating | Many deployments also offer standard IPsec/L2TP — prefer OS-native/standard stacks; the proprietary SSL VPN has no mature open-source implementation |
| Topsec SSL VPN | ⚪ Evaluating | Proprietary protocol, no mature open-source implementation; needs reverse engineering and multi-version gateway testing |
| Qianxin SSL VPN | ⚪ Evaluating | Mostly proprietary; some deployments offer standard IPsec/L2TP |
| Ruijie / Venustech etc. | ⚪ Evaluating | Same approach: check for standard protocols first; no fake implementations of proprietary ones |

New protocols plug in via the `internal/protocol.Channel` interface (connect/disconnect/target ownership/dial/status), sharing routing, proxy and UI plumbing. Issues/PRs with real (sanitized) gateway environments are welcome.

## Disclaimer

- For learning and personal use only. **Use only accounts you are personally authorized to use**, and follow your institution's network rules;
- You bear all consequences of using this software (account risk, network issues, etc.);
- Not affiliated with Sangfor, Leagsoft or any other vendor; trademarks belong to their owners;
- Never publish a `config.json`, session file or local build that contains personal configuration.

## Acknowledgements & third-party code

- [zju-connect](https://github.com/mythologyli/zju-connect) (AGPL-3.0): source of the aTrust / EasyConnect protocol implementation, vendored under `third_party/zju-connect/` with its original LICENSE;
- [EasierConnect](https://github.com/lyc8503/EasierConnect) (archived): the original open-source EasyConnect implementation that zju-connect's EC part derives from;
- `internal/webui/`: Windows WebView2 bindings based on [webview](https://github.com/webview/webview), MIT licensed (see `internal/webui/LICENSE`), including the Microsoft WebView2Loader runtime;
- WinTun: WireGuard's Windows TUN driver, see `internal/assets/wintun/LICENSE-wintun.txt`.

## License

**GNU AGPL-3.0**, see [LICENSE](LICENSE). The vendored zju-connect is also AGPL-3.0; `internal/webui/` is MIT. If you distribute a modified version (including as a network service), comply with AGPL-3.0 source-availability obligations.
