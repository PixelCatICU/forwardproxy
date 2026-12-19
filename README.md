# Caddy `forwardproxy` — NaïveProxy + UoT (`naive-uot`)

基于上游 [`klzgrad/forwardproxy@naive`](https://github.com/klzgrad/forwardproxy/tree/naive) 维护的自建增强分支，在完整保留最新 NaïveProxy Padding 协议、`sing-quic` BBRv1 拥塞控制与认证隧道 24 小时空闲保活补丁的基础上，原生集成 **SagerNet UDP-over-TCP (UoT v1 / v2)** 转发、UDP ACL 防护、每周自动追新编译与 VPS 一键部署脚本。

## 核心特性

| 模块 | 说明 |
| :--- | :--- |
| **NaïveProxy 伪装与防探测** | 同步上游 `klzgrad/forwardproxy@naive`，支持 HTTP/2 与 HTTP/3 CONNECT 隧道、首 8 帧长度填充（Padding）与 `probe_resistance` 反主动探测 |
| **UoT v2 + v1 双版本兼容** | 同时识别 `sp.v2.udp-over-tcp.arpa`（UoT v2，适配 ImmortalWrt `sing-box` / Mihomo / NekoBox / Exclave）与 `sp.udp-over-tcp.arpa`（UoT v1，适配 iOS Shadowrocket UDP 转发） |
| **UDP ACL / 防 SSRF 联动** | 复用 `forward_proxy` 原生 `acl` 与 `ports` 规则校验每一个 UoT UDP 目标地址，默认拦截打向 `127.0.0.0/8`、RFC1918 私网、链路本地与组播地址的探测包 |
| **句柄零泄漏回收** | 为 UoT `PacketConn` 维护 2 分钟空闲超时刷新并实现 `CloseWrite()`，HTTP CONNECT 流关闭时立即释放底层 UDP 套接字与读写协程 |
| **上游双补丁开箱即用** | 构建流程自动为指定 `CADDY_VERSION` 打入 `caddy-sing-quic-bbrv1.patch`（QUIC BBRv1）与 `caddy-read-idle-timeout.patch`（长连接读空闲覆盖） |
| **滚动 `latest` + 版本归档双轨发版** | GitHub Actions 每周一自动同步上游并更新 `latest` 预编译包，同时在每次 `CADDY_VERSION` 升级时自动留存 `v0.<minor>.<patch>-uot.1` 历史归档版本供一键回退 |

## VPS 一键部署与维护

适用系统：Debian 12+ / Ubuntu 22.04+（`amd64` / `arm64`，需 `root` 权限，域名需直接解析至 VPS IP 并关闭 Cloudflare 小黄云代理）。

### 1. 交互式极速安装（推荐）
默认从本仓库 [Releases (`latest`)](https://github.com/PixelCatICU/forwardproxy/releases/tag/latest) 拉取预编译二进制并校验 SHA256（若 Release 尚未生成则自动回退至本机源码编译）：

```bash
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash
```

### 2. 非交互式参数安装

```bash
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- \
  --domain proxy.example.com \
  --email admin@example.com \
  --mask https://www.lovense.com
```

可选参数：
- `--user <username>` / `--pass <password>`：自定义认证凭据（省略则自动生成高强度随机凭据并保存至 `/etc/caddy/naive-credentials.txt`）
- `--version <tag>`：指定安装的 Release 版本标签（默认 `latest`，例如 `--version v0.11.7-uot.1`）
- `--build`：跳过预编译二进制，强制在 VPS 本机拉取 Go、Caddy 源码补丁与本分支通过 `xcaddy` 编译安装
- `--update`：仅升级或回退 `/usr/local/bin/caddy` 二进制并平滑重启服务，**保留**现有 `/etc/caddy/Caddyfile` 与账号密码
- `--uninstall`：停止并卸载 `caddy.service` 与二进制（保留 `/etc/caddy` 配置目录防误删）

### 3. 日常升级与版本回退

```bash
# 升级到最新滚动构建的 Caddy Naive-UoT 二进制
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update

# 回退到指定的历史稳定归档版本（例如 v0.11.7-uot.1）
curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update --version v0.11.7-uot.1

# 查看运行状态与保存的客户端接入配置
systemctl status caddy
cat /etc/caddy/naive-credentials.txt
```

## 客户端接入配置

### 1. ImmortalWrt / `sing-box` (1.12+，推荐 UoT v2)
需使用带 `with_naive_outbound` 构建标签的 `sing-box` 核心。跨境晚高峰若运营商对 UDP 443 限速或丢包，建议保持 `"quic": false` 走 TCP HTTP/2 承载 UoT（也可将服务器 UDP 443 留给同域名的 Hysteria2 / TUIC 共存）：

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

### 2. iOS Shadowrocket（UoT v1）
导入脚本输出的 `naive+https://` 链接，或手动新建 `HTTP2` 类型节点：

```text
naive+https://YOUR_USER:YOUR_PASSWORD@proxy.example.com:443?padding=1#Naive-UoT
```

导入后进入节点编辑页，开启 **「UDP 转发 (UDP Relay)」**（Shadowrocket 会通过 `sp.udp-over-tcp.arpa` 发起 UoT v1 隧道，服务端自动识别接管）。

### 3. NekoBox / Exclave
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
  --with "github.com/caddyserver/forwardproxy=$PWD"
```

运行 UoT v1/v2 与 ACL 单元测试：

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
	log {
		output file /var/log/caddy/error.log
		level ERROR
	}
}

:443, proxy.example.com {
	tls admin@example.com
	forward_proxy {
		basic_auth YOUR_USER YOUR_PASSWORD
		hide_ip
		hide_via
		probe_resistance
		# 可选：自定义 ACL 与允许端口（对 TCP 与 UoT UDP 同时生效）
		# ports 53 80 443
	}
	reverse_proxy https://www.lovense.com {
		header_up Host {upstream_hostport}
	}
}
```

## 目录与改动说明

- `uot.go`：UoT v1/v2 魔法域名分流、`guardedPacketConn`（ACL/端口检查 + 2 分钟读空闲超时）与 `CloseWrite()` 回收封装
- `uot_test.go`：UoT 域名识别、v1/v2 UDP 回环收发、默认 ACL 阻断本机回环 SSRF、客户端断流防泄漏单元测试
- `forwardproxy.go`：仅在 `ServeHTTP` 的 `CONNECT` 分支接入 6 行 `isUoTHost` 判断，最大限度降低与上游 `klzgrad/forwardproxy@naive` 的合并冲突
- `scripts/install-naive-uot.sh`：VPS 一键部署、源码编译兜底、无损升级/回退（`--version`）与卸载脚本
- `.github/workflows/release-uot.yml`：每周自动同步上游并发布滚动 `latest` 与 `v0.x.y-uot.1` 历史归档双架构二进制

## Upstream & License

- Upstream NaïveProxy fork: [`klzgrad/forwardproxy@naive`](https://github.com/klzgrad/forwardproxy/tree/naive) & [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy)
- Upstream Caddy plugin: [`caddyserver/forwardproxy`](https://github.com/caddyserver/forwardproxy)
- UoT wire protocol package: [`sagernet/sing/common/uot`](https://github.com/SagerNet/sing/tree/main/common/uot)
- Licensed under the [Apache License 2.0](LICENSE).
