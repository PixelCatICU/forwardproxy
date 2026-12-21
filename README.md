# Caddy `forwardproxy` — NaïveProxy + UoT (`naive-uot`)

基于上游 [`klzgrad/forwardproxy@naive`](https://github.com/klzgrad/forwardproxy/tree/naive) 维护的自建增强分支，在完整保留最新 NaïveProxy Padding 协议、`sing-quic` BBRv1 拥塞控制与认证隧道 24 小时空闲保活补丁的基础上，原生集成 **SagerNet UDP-over-TCP (UoT v1 / v2)** 转发、**伪装反代防刷流量保护（`caddy-ratelimit`）**、统一 TCP/HTTP/UDP SSRF 防护、PR 审阅式每周上游追新编译与带实时状态仪表盘的 VPS 一键管理脚本。

## 核心特性

| 模块 | 说明 |
| :--- | :--- |
| **NaïveProxy 伪装与防探测** | 同步上游 `klzgrad/forwardproxy@naive`，支持 HTTP/2 与 HTTP/3 CONNECT 隧道、首 8 帧长度填充（Padding）与 `probe_resistance` 反主动探测 |
| **伪装反代防刷流量保护** | 集成 `caddy-ratelimit` 与原生 Caddy 防护规则（置于 `route` 中 `forward_proxy` 之后，仅针对未认证普通访问、零影响代理隧道）：拦截非法 Host、非 `GET/HEAD` 方法、大文件/常见漏洞扫描路径、主流 AI/SEO 爬虫 UA、`/robots.txt` 禁爬，并开启单 IP（含 IPv6 `/64` 聚合）+ 全局滑动窗口限速与上游超时控制 |
| **UoT v2 + v1 双版本兼容** | 同时识别 `sp.v2.udp-over-tcp.arpa`（UoT v2，适配配套 OpenWrt [`openwrt-naive-uot`](https://github.com/PixelCatICU/openwrt-naive-uot)、全平台客户端 [`naive-uot-client`](https://github.com/PixelCatICU/naive-uot-client) / ImmortalWrt `sing-box` / Shadowrocket / Mihomo / NekoBox / Exclave）与 `sp.udp-over-tcp.arpa`（UoT v1 兜底），支持完整 UDP 载荷（最高 65507 B）并在双栈套接字下自动还原原生 4 字节 IPv4 回包源地址 |
| **统一 TCP/HTTP/UDP SSRF 防护** | 复用 `forward_proxy` 原生 `acl` 与 `ports` 规则统一防护 TCP CONNECT、HTTP 转发与 UoT UDP，默认拦截 `0.0.0.0/8`、`::/128`、`127.0.0.0/8`、RFC1918、`169.254.0.0/16`（云元数据）、`100.64.0.0/10`、`198.18.0.0/15`、`fc00::/7`、`fe80::/10`、`64:ff9b::/96`、组播及受限广播；一键脚本默认配置 `admin off` 彻底关闭本地 Caddy Admin API 暴露面 |
| **句柄零泄漏与干净日志** | 自研无锁竞争 UoT v1/v2 转发循环，支持 2 分钟空闲超时刷新、非法包头立即释放及单包错误容错（复用流不断连），连接结束时立即关闭底层 UDP 套接字 |
| **上游双补丁开箱即用** | 构建流程自动为指定 `CADDY_VERSION` 打入 `caddy-sing-quic-bbrv1.patch`（QUIC BBRv1）与 `caddy-read-idle-timeout.patch`（仅为已认证 CONNECT 隧道放宽 24h 读空闲，保留未认证请求 1m 防 Slowloris 默认值） |
| **PR 审阅追新 + 双轨归档发版** | 每周定时检查 `klzgrad/forwardproxy@naive` 更新并自动创建审阅 PR（不自动强推）；合入 `naive-uot` 后经全量 `go vet` / `-race` 单测与编译产物冒烟校验，发布滚动 `latest` 与递增归档 `v0.<minor>.<patch>-uot.<N>` 双架构二进制 |

## VPS 一键部署与管理面板

适用系统：Debian 12+ / Ubuntu 22.04+ / RHEL 9+ / Fedora（`systemd`）与 Alpine Linux（`OpenRC`）（`amd64` / `arm64`，需 `root` 权限，域名需直接解析至 VPS IP 并关闭 Cloudflare 小黄云代理）。脚本会自动检测并放行 `firewalld` / `ufw` 的 IPv4 & IPv6 端口（`80/tcp`、`${PORT}/tcp`，启用 HTTP/3 时同时放行 `${PORT}/udp`）。

### 1. 交互式状态仪表盘与菜单（推荐）
在终端直接运行会自动进入实时状态仪表盘（显示系统、BBR、Caddy 运行状态、HTTP/3 端口模式与 TLS 证书剩余天数），支持安装、预检回滚升级、配置与终端二维码导出、BBR 优化及安全的手动诊断命令指引：

```bash
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash
```

### 2. 非交互式极速安装
默认从本仓库 [Releases (`latest`)](https://github.com/PixelCatICU/forwardproxy/releases/tag/latest) 拉取预编译静态二进制并校验 SHA256（若 Release 获取失败则自动回退到隔离源码编译；glibc 环境在隔离临时目录下载并校验官方 Go 压缩包 SHA256，不修改宿主机 `/usr/local/go`；Alpine musl 源码回退使用 `apk` Go 并开启 `GOTOOLCHAIN=auto`）：

```bash
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- \
  --domain proxy.example.com \
  --email admin@example.com \
  --mask https://fedoraproject.org
```

完整参数说明：
- `--menu` / `--install`：打开交互式管理面板 / 执行安装或重装
- `--domain <domain>` / `--email <email>`：绑定域名（自动小写规范化）与 ACME 邮箱（默认 `admin@<domain>`）
- `--port <port>`：自定义 HTTPS 监听端口（默认 `443`，非 `443` 时不会占用 `443`，ACME HTTP-01 仍需 `80/tcp`）
- `--mask <url>`：伪装反向代理目标（默认 `https://fedoraproject.org`，仅支持 `scheme://host[:port]`，不含路径）
- `--user <username>` / `--pass <password>`：自定义认证凭据（用户名不可含 `:`；自动完成 Caddyfile、8-bit UTF-8 URL 百分号编码与 JSON 安全转义；省略则随机生成并以 `0600` 权限保存至 `/etc/caddy/naive-credentials.txt`）
- `--no-h3` / `--enable-h3`：禁用或启用 HTTP/3（`--no-h3` 仅启用 `h1 h2`，释放 UDP 端口供同机 Hysteria2 / TUIC 共存；默认启用）
- `--http-redirect` / `--no-http-redirect`：是否额外添加全接口 `:80` -> HTTPS 308 跳转（默认关闭，避免裸 IP 访问 `:80` 暴露域名）
- `--decoy-guard` / `--no-decoy-guard`：启用或关闭伪装反代防刷流量保护（Host/方法/大文件与扫描路径/爬虫/`caddy-ratelimit` 限速，默认开启）
- `--regen-config`：基于已保存配置重新生成 `/etc/caddy/Caddyfile`（以非特权 `caddy` 用户校验并重启生效，失败自动回滚）
- `--no-firewall`：跳过自动配置 `firewalld` / `ufw` 放行规则
- `--ssh-keepalive`：可选启用 `/etc/ssh/sshd_config.d/99-naive-keepalive.conf`（默认关闭，卸载时自动清理）
- `--version <tag>`：指定安装的 Release 版本标签（默认 `latest`，例如 `--version v0.11.7-uot.8`）
- `--build`：强制在隔离临时目录拉取并校验 Go、Caddy 补丁与本分支通过固定版本 `xcaddy` 本地编译
- `--export-config`：导出客户端 `naive+https://` 链接、`sing-box` JSON 与可选终端二维码（安装 `qrencode` 后自动渲染）
- `--update`：以非特权 `caddy` 用户预检现有 `Caddyfile` 并升级/回退 `/usr/local/bin/caddy`，重启失败自动回滚旧二进制
- `--bbr` / `--logs` / `--uninstall [--purge]`：加载并持久化 `tcp_bbr` 与 UDP 缓冲区优化、查看状态与错误日志、卸载服务（`--purge` 同步清理配置/证书/日志及 `caddy` 用户）

### 3. 日常升级、刷新防刷配置与版本回退

```bash
# 升级到最新滚动构建的 Caddy Naive-UoT 二进制（以 caddy 用户预检配置 + 失败自动回滚）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update

# 为已部署节点一键刷新 /etc/caddy/Caddyfile 以启用伪装反代防刷保护（带校验与失败回滚）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --regen-config

# 回退或固定到指定的历史归档版本（例如 v0.11.7-uot.8）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update --version v0.11.7-uot.8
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

## Docker 构建与运行

仓库内置多阶段 Caddy v2（含双补丁 + UoT v1/v2 + `caddy-ratelimit` + 非 root `caddy` 运行）容器构建，请在**仓库根目录**执行：

```bash
docker build -f docker-build/Dockerfile -t caddy-naive-uot .
./docker-build/run.sh -d --name caddy-naive-uot --restart unless-stopped \
  -e SITE_ADDRESS=proxy.example.com \
  -e TLS_EMAIL=admin@example.com \
  -e PROXY_USERNAME=YOUR_USER \
  -e PROXY_PASSWORD=YOUR_PASSWORD \
  -e MASK_SITE=https://fedoraproject.org \
  -v caddy_data:/data -v caddy_config:/config
```

更多参数参见 [`docker-build/README.md`](docker-build/README.md)。

## 手动从源码编译

环境要求：**Go 1.26+**（与 `CADDY_VERSION` 对应 Caddy 源码 `go.mod` 版本保持一致）。由于上游 `naive` 分支依赖针对指定 `CADDY_VERSION` 的两个 Caddy 核心补丁（`sing-quic` BBRv1 与 `IdleTimeoutsFromContext`），手动使用 `xcaddy` 编译时需先为 Caddy 源码打补丁并通过 `--replace` 指向本地补丁目录：

```bash
git clone -b naive-uot https://github.com/PixelCatICU/forwardproxy.git
cd forwardproxy

CADDY_VER="$(tr -d '[:space:]' < CADDY_VERSION)"
git clone --depth 1 -b "$CADDY_VER" https://github.com/caddyserver/caddy.git .caddy-bbr
git -C .caddy-bbr apply "$PWD/caddy-sing-quic-bbrv1.patch" "$PWD/caddy-read-idle-timeout.patch"

go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7
CGO_ENABLED=0 "$(go env GOPATH)/bin/xcaddy" build "$CADDY_VER" \
  --output ./caddy \
  --replace "github.com/caddyserver/caddy/v2=$PWD/.caddy-bbr" \
  --with "github.com/caddyserver/forwardproxy=$PWD" \
  --with "github.com/mholt/caddy-ratelimit"
```

运行全量 `go vet` 与带 `-race` 的单元测试：

```bash
REPO_DIR="$PWD"
WORK_DIR="$(mktemp -d)"
(cd "$WORK_DIR" && go work init "$REPO_DIR" "$REPO_DIR/.caddy-bbr")
GOWORK="$WORK_DIR/go.work" go vet ./...
GOWORK="$WORK_DIR/go.work" go test -v -race ./...
rm -rf "$WORK_DIR"
```

## 服务端 `Caddyfile` 参考示例

> 注意：无需在全局 `servers { timeouts { ... } }` 中拉长 `read_body_idle`。保留 Caddy v2.11 默认的 `1m` 空闲超时可防御针对伪装站的 Slowloris 攻击；已认证的 HTTP/2 与 HTTP/3 CONNECT 隧道会由 `caddy-read-idle-timeout.patch` 自动提升至 `24h`。

```caddyfile
{
	admin off
	order forward_proxy before reverse_proxy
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

- `uot.go`：UoT v1/v2 魔法域名分流、自研无竞态 65507 B 池化 UDP 转发循环（4-in-6 地址还原、连接模式源地址校验、统一 SSRF/ACL 校验与 2 分钟空闲超时）
- `uot_test.go`：UoT v1/v2 协议、大载荷、4-in-6 地址还原、FQDN/NXDOMAIN 与 SSRF ACL 单元测试
- `forwardproxy.go`：CONNECT 分支 `isUoTHost` 接入、统一 TCP/HTTP/UDP 默认 SSRF 拦截、认证与填充加固
- `scripts/install-naive-uot.sh`：带状态仪表盘与交互菜单的一键部署、伪装反代防刷保护（`--regen-config` / `--decoy-guard`）、SHA256 校验隔离源码编译兜底、最小权限 `systemd` / `OpenRC`（Alpine）双 init、`admin off`、防火墙放行与非特权 `caddy` 预检回滚升级（`--update`）
- `docker-build/`：多阶段 Caddy v2 + 双补丁 + UoT + `caddy-ratelimit` 非 root 容器镜像与启动脚本
- `.github/workflows/`：`tests.yml`（全量 `go vet` / `-race` + 脚本/YAML 校验）、`lint.yml`（`.golangci.yml` v2 + shell 校验）、`release-uot.yml`（PR 审阅式每周上游追新 + 冒烟测试 + 含 `caddy-ratelimit` 双架构归档与滚动 `latest` 发版）

## Upstream & Related

- 配套 OpenWrt 纯 Rust LuCI 客户端：[`PixelCatICU/openwrt-naive-uot`](https://github.com/PixelCatICU/openwrt-naive-uot)
- 配套 Android / macOS / Windows / Linux 全平台客户端：[`PixelCatICU/naive-uot-client`](https://github.com/PixelCatICU/naive-uot-client)
- Upstream NaïveProxy fork: [`klzgrad/forwardproxy@naive`](https://github.com/klzgrad/forwardproxy/tree/naive) & [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy)
- Upstream Caddy plugin: [`caddyserver/forwardproxy`](https://github.com/caddyserver/forwardproxy)
- UoT wire protocol package: [`sagernet/sing/common/uot`](https://github.com/SagerNet/sing/tree/main/common/uot)
- Licensed under the [Apache License 2.0](LICENSE).
