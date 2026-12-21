# Caddy `forwardproxy` — NaïveProxy + UoT (`naive-uot`)

基于上游 [`klzgrad/forwardproxy@naive`](https://github.com/klzgrad/forwardproxy/tree/naive) 维护的自建增强分支，在完整保留最新 NaïveProxy Padding 协议、`sing-quic` BBRv1 拥塞控制与认证隧道 24 小时空闲保活补丁的基础上，原生集成 **SagerNet UDP-over-TCP (UoT v1 / v2)** 转发、UDP ACL / SSRF 防护、每周自动追新编译与带实时状态仪表盘的 VPS 一键管理脚本。

## 核心特性

| 模块 | 说明 |
| :--- | :--- |
| **NaïveProxy 伪装与防探测** | 同步上游 `klzgrad/forwardproxy@naive`，支持 HTTP/2 与 HTTP/3 CONNECT 隧道、首 8 帧长度填充（Padding）与 `probe_resistance` 反主动探测 |
| **伪装反代防刷流量保护** | 集成 `caddy-ratelimit` 与原生 Caddy 防护规则（置于 `route` 中 `forward_proxy` 之后，仅针对未认证普通访问、零影响代理隧道）：拦截非法 Host、非 `GET/HEAD` 方法、大文件/常见漏洞扫描路径、主流 AI/SEO 爬虫 UA、`/robots.txt` 禁爬，并开启单 IP（含 IPv6 `/64` 聚合）+ 全局滑动窗口限速与上游超时控制 |
| **UoT v2 + v1 双版本兼容** | 同时识别 `sp.v2.udp-over-tcp.arpa`（UoT v2，适配配套 OpenWrt [`openwrt-naive-uot`](https://github.com/PixelCatICU/openwrt-naive-uot)、全平台客户端 [`naive-uot-client`](https://github.com/PixelCatICU/naive-uot-client) / ImmortalWrt `sing-box` / Shadowrocket / Mihomo / NekoBox / Exclave）与 `sp.udp-over-tcp.arpa`（UoT v1 兜底），并在双栈套接字下自动还原原生 4 字节 IPv4 回包源地址 |
| **UDP IP ACL / 防 SSRF 联动** | 复用 `forward_proxy` 原生 IP/CIDR `acl` 与 `ports` 规则逐包校验 UoT 目标，默认静默丢弃打向 `127.0.0.0/8`、RFC1918、`169.254.0.0/16`（云元数据）、`100.64.0.0/10`、`fc00::/7`、组播及受限广播的探测包，既防 SSRF 又不断开多路复用隧道（注：域名级 `acl` 仅作用于 TCP，UDP 请使用 IP/CIDR 规则） |
| **句柄零泄漏与干净日志** | 为 UoT `PacketConn` 维护 2 分钟空闲超时刷新、实现 `CloseWrite()` 并将关闭管道信号映射为 `io.EOF`，连接结束时立即释放底层 UDP 套接字且不污染 `error.log` |
| **上游双补丁开箱即用** | 构建流程自动为指定 `CADDY_VERSION` 打入 `caddy-sing-quic-bbrv1.patch`（QUIC BBRv1）与 `caddy-read-idle-timeout.patch`（长连接读空闲覆盖） |
| **滚动 `latest` + 递增归档双轨发版** | GitHub Actions 串行构建并成对上传双架构二进制与 `.sha256`，每次代码更新或每周上游追新时自动递增留存 `v0.<minor>.<patch>-uot.<N>` 历史归档版本供一键回退 |

## VPS 一键部署与管理面板

适用系统：Debian 12+ / Ubuntu 22.04+ / RHEL 9+ / Fedora（`systemd`）与 Alpine Linux（`OpenRC`）（`amd64` / `arm64`，需 `root` 权限，域名需直接解析至 VPS IP 并关闭 Cloudflare 小黄云代理）。

### 1. 交互式状态仪表盘与菜单（推荐）
在终端直接运行会自动进入实时状态仪表盘（显示系统、BBR、Caddy 运行状态、HTTP/3 端口模式与 TLS 证书剩余天数），支持安装、预检回滚升级、配置与终端二维码导出、BBR 优化及 IP/流媒体/回程诊断：

```bash
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash
```

### 2. 非交互式极速安装
默认从本仓库 [Releases (`latest`)](https://github.com/PixelCatICU/forwardproxy/releases/tag/latest) 拉取预编译二进制并校验 SHA256（若 Release 获取失败则在隔离临时目录编译，不修改宿主机 `/usr/local/go`）：

```bash
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- \
  --domain proxy.example.com \
  --email admin@example.com \
  --mask https://fedoraproject.org
```

常用参数：
- `--user <username>` / `--pass <password>`：自定义认证凭据（自动完成 Caddyfile、URL 百分号编码与 JSON 安全转义；省略则随机生成并保存至 `/etc/caddy/naive-credentials.txt`）
- `--port <port>`：自定义 HTTPS 监听端口（默认 `443`，非 `443` 时不会占用 `443`）
- `--no-h3`：禁用 HTTP/3（仅启用 `h1 h2`），释放 UDP `443` 供同机 Hysteria2 / TUIC 共存
- `--version <tag>`：指定安装的 Release 版本标签（默认 `latest`，例如 `--version v0.11.7-uot.3`）
- `--build`：强制在隔离临时目录拉取 Go、Caddy 补丁与本分支通过 `xcaddy` 本地编译
- `--export-config`：导出客户端 `naive+https://` 链接、`sing-box` JSON 与可选终端二维码（安装 `qrencode` 后自动渲染）
- `--update`：预检现有 `Caddyfile` 并升级/回退 `/usr/local/bin/caddy`，重启失败自动回滚旧二进制
- `--regen-config`：基于已保存配置重新生成 `/etc/caddy/Caddyfile`（一键启用最新伪装反代防刷规则并热重载，校验失败自动回滚）
- `--no-decoy-guard`：关闭伪装反代防刷规则，仅保留基础 `reverse_proxy`（默认开启防刷保护）
- `--bbr` / `--logs` / `--uninstall`：开启 BBR 与 UDP 缓冲区优化、查看状态与错误日志、卸载服务

### 3. 日常升级与版本回退

```bash
# 升级到最新滚动构建的 Caddy Naive-UoT 二进制（带配置预检与失败自动回滚）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update

# 为已部署节点一键刷新 /etc/caddy/Caddyfile 以启用伪装反代防刷保护（带校验与失败回滚）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --regen-config

# 回退或固定到指定的历史归档版本（例如 v0.11.7-uot.2）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update --version v0.11.7-uot.2
```

## 客户端接入配置

### 1. OpenWrt / ImmortalWrt 配套纯 Rust LuCI 插件（[`PixelCatICU/openwrt-naive-uot`](https://github.com/PixelCatICU/openwrt-naive-uot)，推荐）
**零 `sing-box` 依赖**：直接调用官方 `klzgrad/naiveproxy` + 自研纯 Rust 轻量路由核心（~900 KB），原生支持本分支 UoT v2/v1、整体总开关、TUN/TProxy 双模式、大陆 IP 内核级线速绕过、6 大分流模式（绕过大陆 / 全局上网 / 仅代理外网 / 仅绕过大陆 IP / 自定义 / 仅本地代理）、黑白名单自动更新与 `naive` 内核自动追新：

1. 前往 [`PixelCatICU/openwrt-naive-uot/releases`](https://github.com/PixelCatICU/openwrt-naive-uot/releases) 下载对应架构的 `naive-router_*.ipk` 与 `luci-app-naive-uot_*_all.ipk` 安装；
2. 打开 LuCI → **服务 → NaiveProxy UoT** → **自动更新** 一键安装 `naive` 内核与黑白名单；
3. 在 **节点管理** 页点击 **一键导入**，直接粘贴本脚本 `--export-config` 导出的 `naive+https://...` 链接或 JSON 即可启用。

### 2. Android / macOS / Windows / Linux 全平台客户端（[`PixelCatICU/naive-uot-client`](https://github.com/PixelCatICU/naive-uot-client)，推荐）
**零 `sing-box`、零 WebView、极致省内存**：采用全 4 端统一的 **Slint 原生 UI + 共享纯 Rust 核心**（桌面端托盘常驻仅 ~8–15 MB 内存），内嵌官方全平台 `klzgrad/naiveproxy` 二进制并每周自动追新，原生支持 UoT v2/v1、系统代理与可选 TUN 双模式、Android 免 Root `VpnService` + 快捷磁贴 + 分应用代理、6 大分流模式、8 套黑白名单热更新、二维码扫码导入与跨端 JSON 备份迁移：

1. 前往 [`PixelCatICU/naive-uot-client/releases`](https://github.com/PixelCatICU/naive-uot-client/releases) 下载对应平台安装包（macOS `.dmg` / Windows `.zip` / Linux `.tar.gz` / Android `.apk`）；
2. 在 **节点管理** 页粘贴本脚本导出的 `naive+https://...` 链接（Android 可直接扫描终端二维码）即可一键开启。

### 3. ImmortalWrt / `sing-box` (1.12+，推荐 UoT v2)
需使用带 `with_naive_outbound` 构建标签的 `sing-box` 核心。跨境晚高峰若运营商对 UDP 443 限速或丢包，建议保持 `"quic": false` 走 TCP HTTP/2 承载 UoT：

```json
{
  "type": "naive",
  "tag": "naive-uot-out",
  "server": "proxy.example.com",
  "server_port": 443,
  "username": "YOUR_USER",
  "password": "YOUR_PASSWORD",
  "quic": false,
  "tls": {
    "enabled": true,
    "server_name": "proxy.example.com"
  },
  "udp_over_tcp": {
    "enabled": true,
    "version": 2
  }
}
```

### 4. iOS Shadowrocket（推荐 UoT v2，兼容 v1）
导入脚本导出的 `naive+https://` 链接或扫描终端二维码：

```text
naive+https://YOUR_USER:YOUR_PASSWORD@proxy.example.com:443?padding=1#Naive-UoT
```

进入节点编辑页 -> **UDP Over TCP**，选择 **`2`（`sp.v2.udp-over-tcp.arpa`）** 即可（选 `1` `sp.udp-over-tcp.arpa` 亦完全兼容）。

### 5. NekoBox / Exclave
直接导入上述 `naive+https://...?padding=1` 链接即可使用。

## 手动从源码编译

由于上游 `naive` 分支依赖针对指定 `CADDY_VERSION` 的两个 Caddy 核心补丁（`sing-quic` BBRv1 与 `IdleTimeoutsFromContext`），手动使用 `xcaddy` 编译时需先为 Caddy 源码打补丁并通过 `--replace` 指向本地补丁目录：

```bash
git clone -b naive-uot https://github.com/PixelCatICU/forwardproxy.git
cd forwardproxy

CADDY_VER="$(tr -d '[:space:]' < CADDY_VERSION)"
git clone --depth 1 -b "$CADDY_VER" https://github.com/caddyserver/caddy.git .caddy-bbr
git -C .caddy-bbr apply "$PWD/caddy-sing-quic-bbrv1.patch" "$PWD/caddy-read-idle-timeout.patch"

go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
CGO_ENABLED=0 xcaddy build "$CADDY_VER" \
  --output ./caddy \
  --replace "github.com/caddyserver/caddy/v2=$PWD/.caddy-bbr" \
  --with "github.com/caddyserver/forwardproxy=$PWD" \
  --with "github.com/mholt/caddy-ratelimit"
```

运行 UoT v1/v2、4-in-6 地址还原与 SSRF ACL 单元测试：

```bash
WORK_DIR="$(mktemp -d)"
(cd "$WORK_DIR" && go work init "$PWD" "$PWD/.caddy-bbr")
GOWORK="$WORK_DIR/go.work" go test -v -run TestUoT .
rm -rf "$WORK_DIR"
```

## 服务端 `Caddyfile` 参考示例

```caddyfile
{
	order forward_proxy before reverse_proxy
	servers {
		timeouts {
			read_body_idle 24h
		}
	}
	log {
		output file /var/log/caddy/error.log {
			roll_size 10MiB
			roll_keep 3
		}
		level ERROR
	}
}

:443, proxy.example.com {
	tls "admin@example.com"
	route {
		forward_proxy {
			basic_auth "YOUR_USER" "YOUR_PASSWORD"
			hide_ip
			hide_via
			probe_resistance
			# 可选：自定义 IP/CIDR ACL 与允许端口（对 TCP 与 UoT UDP 同时生效）
			# ports 53 80 443
		}

		# 伪装反代防刷流量保护（位于 forward_proxy 之后，仅作用于未认证普通访问，不影响 NaiveProxy 隧道）
		@decoy_wrong_host not host proxy.example.com
		respond @decoy_wrong_host 404

		@decoy_bad_method not method GET HEAD
		respond @decoy_bad_method 405

		@decoy_blocked_paths {
			path_regexp (?i)(\.(iso|img|zip|rar|7z|tar|gz|tgz|bz2|xz|zst|rpm|deb|exe|msi|dmg|pkg|apk|bin|mp4|mkv|webm|avi|mov|m4v|flv|mp3|flac|wav|ogg|pdf|doc|docx|xls|xlsx|ppt|pptx|php|asp|aspx|jsp|cgi|sql|bak|swp|old)$|^/(\.env|\.git|\.svn|\.hg|wp-admin|wp-login|wp-content|wp-includes|xmlrpc\.php|phpmyadmin|pma|adminer|cgi-bin|actuator|solr|vendor/phpunit)(/|$))
		}
		respond @decoy_blocked_paths 404

		@decoy_bad_bots {
			header_regexp User-Agent (?i)(Bytespider|GPTBot|ClaudeBot|CCBot|AhrefsBot|SemrushBot|MJ12bot|DotBot|DataForSeoBot|PetalBot|BLEXBot|Amazonbot|meta-externalagent|GoogleOther|Baiduspider|Sogou|YandexBot|Scrapy)
		}
		respond @decoy_bad_bots 403

		@decoy_robots path /robots.txt
		header @decoy_robots Content-Type "text/plain; charset=utf-8"
		respond @decoy_robots 200 {
			body <<TXT
				User-agent: *
				Disallow: /
				TXT
		}

		rate_limit {
			zone decoy_ip_min {
				key {remote_host}
				ipv6_prefix 64
				events 120
				window 1m
			}
			zone decoy_ip_hour {
				key {remote_host}
				ipv6_prefix 64
				events 600
				window 1h
			}
			zone decoy_global_min {
				key static
				events 600
				window 1m
			}
		}

		reverse_proxy "https://fedoraproject.org" {
			header_up Host {http.reverse_proxy.upstream.host}
			transport http {
				dial_timeout 10s
				response_header_timeout 15s
			}
		}
	}
}
```

## 目录与改动说明

- `uot.go`：UoT v1/v2 魔法域名分流、`guardedPacketConn`（4-in-6 地址还原、扩展 SSRF 网段丢包拦截 + 2 分钟读空闲超时）、`CloseWrite()` 与 `io.ErrClosedPipe -> io.EOF` 封装
- `uot_test.go`：UoT 域名识别、v1/v2（连接模式与复用模式）UDP 收发、原生 4 字节 IPv4 源地址断言、扩展 SSRF 拦截且复用流不断连、`io.EOF` 映射单元测试
- `forwardproxy.go`：仅在 `ServeHTTP` 的 `CONNECT` 分支接入 6 行 `isUoTHost` 判断，最大限度降低与上游 `klzgrad/forwardproxy@naive` 的合并冲突
- `scripts/install-naive-uot.sh`：带状态仪表盘与交互菜单的一键部署、隔离源码编译兜底、最小权限 `systemd` / `OpenRC`（Alpine）双 init 支持、预检自动回滚升级（`--update`）与诊断脚本
- `.github/workflows/release-uot.yml`：带 `concurrency` 锁的每周上游追新构建，发布滚动 `latest` 与自动递增的 `v0.x.y-uot.N` 历史归档双架构二进制

## Upstream & Related

- 配套 OpenWrt 纯 Rust LuCI 客户端：[`PixelCatICU/openwrt-naive-uot`](https://github.com/PixelCatICU/openwrt-naive-uot)
- 配套 Android / macOS / Windows / Linux 全平台客户端：[`PixelCatICU/naive-uot-client`](https://github.com/PixelCatICU/naive-uot-client)
- Upstream NaïveProxy fork: [`klzgrad/forwardproxy@naive`](https://github.com/klzgrad/forwardproxy/tree/naive) & [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy)
- Upstream Caddy plugin: [`caddyserver/forwardproxy`](https://github.com/caddyserver/forwardproxy)
- UoT wire protocol package: [`sagernet/sing/common/uot`](https://github.com/SagerNet/sing/tree/main/common/uot)
- Licensed under the [Apache License 2.0](LICENSE).
