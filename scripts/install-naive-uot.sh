#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Caddy + forwardproxy (NaiveProxy + sing-quic BBRv1 + UoT v1/v2) 一键部署脚本
# 仓库: https://github.com/PixelCatICU/forwardproxy (分支: naive-uot)
#
# 用法:
#   1. 交互式极速安装 (默认拉取 GitHub Releases latest 预编译二进制并校验 SHA256):
#      curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash
#
#   2. 强制在本机拉取源码 + Caddy 补丁通过 xcaddy 编译安装:
#      curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --build
#
#   3. 非交互式安装:
#      sudo bash install-naive-uot.sh --domain proxy.example.com --email admin@example.com --mask https://www.lovense.com
#
#   4. 仅升级或回退 Caddy 二进制 (保留现有 Caddyfile 与账号密码):
#      curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update
#      curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash -s -- --update --version v0.11.7-uot.1
# ==============================================================================

GH_REPO="${GH_REPO:-PixelCatICU/forwardproxy}"
GH_BRANCH="${GH_BRANCH:-naive-uot}"
RELEASE_TAG="${RELEASE_TAG:-latest}"

MODE="binary"
ACTION="install"
INTERACTIVE=1
DOMAIN=""
EMAIL=""
MASK_SITE=""
NAIVE_USER=""
NAIVE_PASS=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build)
      MODE="source"
      shift
      ;;
    --update)
      ACTION="update"
      shift
      ;;
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --version)
      RELEASE_TAG="${2:-latest}"
      shift 2
      ;;
    --domain)
      DOMAIN="${2:-}"
      INTERACTIVE=0
      shift 2
      ;;
    --email)
      EMAIL="${2:-}"
      shift 2
      ;;
    --mask)
      MASK_SITE="${2:-}"
      shift 2
      ;;
    --user)
      NAIVE_USER="${2:-}"
      shift 2
      ;;
    --pass)
      NAIVE_PASS="${2:-}"
      shift 2
      ;;
    *)
      echo "未知参数: $1"
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "错误: 请使用 root 权限运行此脚本 (sudo bash ...)"
  exit 1
fi

if [[ "$ACTION" == "uninstall" ]]; then
  systemctl disable --now caddy 2>/dev/null || true
  rm -f /etc/systemd/system/caddy.service /usr/local/bin/caddy /etc/sysctl.d/99-naive-uot.conf
  systemctl daemon-reload
  echo "已卸载 Caddy Naive-UoT 服务 (保留 /etc/caddy 配置目录，如需彻底清理请手动 rm -rf /etc/caddy /var/lib/caddy)。"
  exit 0
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "不支持的 CPU 架构: $ARCH_RAW (仅支持 amd64 / arm64)"
    exit 1
    ;;
esac

has_controlling_tty() {
  ( : </dev/tty ) 2>/dev/null
}

install_base_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y curl wget git ca-certificates tar xz-utils libcap2-bin
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl wget git ca-certificates tar xz libcap
  fi
}

install_from_source() {
  local src_ref="$GH_BRANCH"
  if [[ "$RELEASE_TAG" != "latest" ]]; then
    src_ref="$RELEASE_TAG"
  fi
  echo ">>> 正在从源码 (${GH_REPO}@${src_ref}) 应用 Caddy BBRv1/IdleTimeout 补丁并编译..."
  GO_VER="$(curl -fsSL https://go.dev/VERSION?m=text | head -n1)"
  rm -rf /usr/local/go
  curl -fsSL "https://go.dev/dl/${GO_VER}.linux-${ARCH}.tar.gz" | tar -C /usr/local -xz
  export PATH="/usr/local/go/bin:/root/go/bin:$PATH"

  BUILD_ROOT="/var/tmp/naive-uot-build"
  rm -rf "$BUILD_ROOT"
  mkdir -p "$BUILD_ROOT/tmp"
  export TMPDIR="$BUILD_ROOT/tmp"

  git clone --depth 1 -b "$src_ref" "https://github.com/${GH_REPO}.git" "$BUILD_ROOT/forwardproxy"
  CADDY_VER="$(tr -d '[:space:]' < "$BUILD_ROOT/forwardproxy/CADDY_VERSION")"
  git clone --depth 1 -b "$CADDY_VER" https://github.com/caddyserver/caddy.git "$BUILD_ROOT/.caddy-bbr"
  git -C "$BUILD_ROOT/.caddy-bbr" apply \
    "$BUILD_ROOT/forwardproxy/caddy-sing-quic-bbrv1.patch" \
    "$BUILD_ROOT/forwardproxy/caddy-read-idle-timeout.patch"

  go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
  CGO_ENABLED=0 xcaddy build "$CADDY_VER" \
    --output /usr/local/bin/caddy \
    --replace "github.com/caddyserver/caddy/v2=${BUILD_ROOT}/.caddy-bbr" \
    --with "github.com/caddyserver/forwardproxy=${BUILD_ROOT}/forwardproxy"

  chmod 0755 /usr/local/bin/caddy
  rm -rf "$BUILD_ROOT"
}

install_binary_or_fallback() {
  if [[ "$MODE" == "binary" ]]; then
    echo ">>> 正在从 ${GH_REPO} Releases (${RELEASE_TAG}) 下载预编译 Caddy (${ARCH})..."
    TMP_DIR="$(mktemp -d)"
    BASE_URL="https://github.com/${GH_REPO}/releases/download/${RELEASE_TAG}"
    if curl -fsSL "${BASE_URL}/caddy-linux-${ARCH}" -o "${TMP_DIR}/caddy-linux-${ARCH}" && \
       curl -fsSL "${BASE_URL}/caddy-linux-${ARCH}.sha256" -o "${TMP_DIR}/caddy-linux-${ARCH}.sha256"; then
      (cd "$TMP_DIR" && sha256sum -c "caddy-linux-${ARCH}.sha256")
      install -m 0755 "${TMP_DIR}/caddy-linux-${ARCH}" /usr/local/bin/caddy
      rm -rf "$TMP_DIR"
    else
      echo ">>> 未获取到预编译 Release (${RELEASE_TAG}) 二进制，自动回退至本机源码编译..."
      rm -rf "$TMP_DIR"
      install_from_source
    fi
  else
    install_from_source
  fi
  setcap cap_net_bind_service=+ep /usr/local/bin/caddy
}

if [[ "$ACTION" == "update" ]]; then
  install_base_deps
  install_binary_or_fallback
  systemctl restart caddy
  echo ">>> Caddy Naive-UoT 二进制 (${RELEASE_TAG}) 已更新并重启完成！当前版本:"
  /usr/local/bin/caddy version
  exit 0
fi

# 交互式读取参数 (仅在未传入 --domain 且真实存在控制终端 /dev/tty 时提示)
if [[ -z "$DOMAIN" ]]; then
  if has_controlling_tty; then
    read -rp "请输入已解析到本机的域名 (务必关闭 Cloudflare 小黄云): " DOMAIN </dev/tty
  fi
  if [[ -z "$DOMAIN" ]]; then
    echo "错误: 域名不能为空 (非交互环境请通过 --domain 传入)"
    exit 1
  fi
fi

if [[ -z "$EMAIL" ]]; then
  if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
    read -rp "请输入 ACME 证书通知邮箱 [默认: admin@${DOMAIN}]: " EMAIL </dev/tty
  fi
  EMAIL="${EMAIL:-admin@${DOMAIN}}"
fi

if [[ -z "$MASK_SITE" ]]; then
  if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
    read -rp "请输入反代伪装目标站点 [默认: https://www.lovense.com]: " MASK_SITE </dev/tty
  fi
  MASK_SITE="${MASK_SITE:-https://www.lovense.com}"
fi

NAIVE_USER="${NAIVE_USER:-u_$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 8 || true)}"
NAIVE_PASS="${NAIVE_PASS:-$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 || true)}"

echo "[1/5] 安装基础依赖并开启 TCP BBR + QUIC/UoT 缓冲区优化..."
install_base_deps

cat >/etc/sysctl.d/99-naive-uot.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2621440
net.core.wmem_default = 2621440
EOF
sysctl --system >/dev/null 2>&1 || true

echo "[2/5] 安装 Caddy (NaiveProxy + UoT v1/v2 + sing-quic BBRv1)..."
install_binary_or_fallback

echo "[3/5] 初始化用户目录与 /etc/caddy/Caddyfile..."
id -u caddy &>/dev/null || useradd --system --home /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy
mkdir -p /etc/caddy /var/log/caddy /var/lib/caddy
chown -R caddy:caddy /var/lib/caddy /var/log/caddy

cat >/etc/caddy/Caddyfile <<EOF
{
	order forward_proxy before reverse_proxy
	log {
		output file /var/log/caddy/error.log
		level ERROR
	}
}

:443, ${DOMAIN} {
	tls ${EMAIL}
	forward_proxy {
		basic_auth ${NAIVE_USER} ${NAIVE_PASS}
		hide_ip
		hide_via
		probe_resistance
	}
	reverse_proxy ${MASK_SITE} {
		header_up Host {http.reverse_proxy.upstream.host}
	}
}
EOF
chmod 0600 /etc/caddy/Caddyfile
chown caddy:caddy /etc/caddy/Caddyfile

echo "[4/5] 注册并启动 systemd 服务..."
cat >/etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy with NaiveProxy + SagerNet UoT (v1/v2)
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
Environment=HOME=/var/lib/caddy
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now caddy
systemctl restart caddy

echo "[5/5] 生成客户端接入凭证 (/etc/caddy/naive-credentials.txt)..."
cat >/etc/caddy/naive-credentials.txt <<EOF
================================================================================
 NaiveProxy + UoT (v1/v2) 部署完成
================================================================================
域名 (Domain)  : ${DOMAIN}
端口 (Port)    : 443
用户名 (User)  : ${NAIVE_USER}
密码 (Password): ${NAIVE_PASS}
伪装站 (Mask)  : ${MASK_SITE}

1. Shadowrocket / NekoBox / Exclave 节点链接:
   naive+https://${NAIVE_USER}:${NAIVE_PASS}@${DOMAIN}:443?padding=1#Naive-UoT
   * iOS Shadowrocket 请在节点编辑页打开「UDP 转发」(自动走 UoT v1)

2. ImmortalWrt / sing-box (1.12+) 原生 Outbound 配置 (走 UoT v2):
{
  "type": "naive",
  "tag": "naive-uot-out",
  "server": "${DOMAIN}",
  "server_port": 443,
  "username": "${NAIVE_USER}",
  "password": "${NAIVE_PASS}",
  "quic": false,
  "tls": {
    "enabled": true,
    "server_name": "${DOMAIN}"
  },
  "udp_over_tcp": {
    "enabled": true,
    "version": 2
  }
}
================================================================================
EOF
chmod 0600 /etc/caddy/naive-credentials.txt
cat /etc/caddy/naive-credentials.txt
