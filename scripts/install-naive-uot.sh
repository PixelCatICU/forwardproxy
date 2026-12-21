#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Caddy + forwardproxy (NaiveProxy + sing-quic BBRv1 + UoT v1/v2) 一键管理脚本
# 仓库: https://github.com/PixelCatICU/forwardproxy (分支: naive-uot)
#
# 用法:
#   1. 交互式菜单 (推荐):
#      curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | sudo bash
#
#   2. 非交互式极速安装 (拉取 GitHub Releases latest 并校验 SHA256):
#      curl -fsSL https://raw.githubusercontent.com/PixelCatICU/forwardproxy/naive-uot/scripts/install-naive-uot.sh | \
#        sudo bash -s -- --domain proxy.example.com --mask https://fedoraproject.org
#
#   3. 强制源码编译 / 指定版本更新或回退 / 导出配置:
#      sudo bash install-naive-uot.sh --build --domain proxy.example.com
#      sudo bash install-naive-uot.sh --update --version v0.11.7-uot.3
#      sudo bash install-naive-uot.sh --export-config
# ==============================================================================

GH_REPO="${GH_REPO:-PixelCatICU/forwardproxy}"
GH_BRANCH="${GH_BRANCH:-naive-uot}"
RELEASE_TAG="${RELEASE_TAG:-latest}"
ENV_FILE="/etc/caddy/naive-uot.env"
CADDYFILE="/etc/caddy/Caddyfile"
CRED_FILE="/etc/caddy/naive-credentials.txt"
CERT_BASE="/var/lib/caddy/.local/share/caddy/certificates"

MODE="binary"
ACTION="auto"
INTERACTIVE=1
DOMAIN=""
EMAIL=""
PORT="443"
MASK_SITE=""
NAIVE_USER=""
NAIVE_PASS=""
NO_H3=0
HTTP_REDIRECT=0
DECOY_GUARD=1
DECOY_GUARD_SET=0

# ------------------------------------------------------------------------------
# 颜色与输出辅助
# ------------------------------------------------------------------------------
if [[ -z "${NO_COLOR:-}" ]] && [[ -t 1 || -t 2 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_CYAN=""
fi

info()    { printf '%b%s%b\n' "$C_BLUE" "$*" "$C_RESET"; }
success() { printf '%b%s%b\n' "$C_GREEN" "$*" "$C_RESET"; }
warn()    { printf '%b%s%b\n' "$C_YELLOW" "$*" "$C_RESET" >&2; }
error()   { printf '%b%s%b\n' "$C_RED" "$*" "$C_RESET" >&2; }

has_controlling_tty() {
  ( : </dev/tty ) 2>/dev/null
}

read_tty() {
  local prompt="$1"
  local default_val="${2:-}"
  local out=""
  if has_controlling_tty; then
    read -rp "$prompt" out </dev/tty || true
  fi
  if [[ -z "$out" ]]; then
    out="$default_val"
  fi
  printf '%s' "$out"
}

pause_tty() {
  if has_controlling_tty; then
    read -rp "按回车键返回菜单..." _ </dev/tty || true
  fi
}

# ------------------------------------------------------------------------------
# 安全转义与校验辅助 (防止配置注入、source 执行及特殊字符链接损坏)
# ------------------------------------------------------------------------------
reject_control_chars() {
  local label="$1" val="$2"
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* || "$val" == *$'\t'* ]]; then
    error "错误: ${label} 不能包含换行或制表符等控制字符"
    return 1
  fi
}

validate_port() {
  local p="$1"
  if [[ ! "$p" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
    error "错误: 无效端口号 '${p}' (需为 1-65535)"
    return 1
  fi
}

validate_domain() {
  local d="$1"
  if [[ ! "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || [[ "$d" != *.* ]]; then
    error "错误: 无效域名 '${d}'"
    return 1
  fi
}

caddy_quote() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '"%s"' "$s"
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

urlencode() {
  local LC_ALL=C
  local s="$1" i c
  for (( i = 0; i < ${#s}; i++ )); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9.~_-]) printf '%s' "$c" ;;
      *) printf '%%%02X' "'$c" ;;
    esac
  done
}

show_help() {
  cat <<EOF
用法: sudo bash install-naive-uot.sh [选项]

操作模式:
  --menu                打开交互式状态仪表盘与管理菜单 (无参数且有终端时默认进入)
  --install             安装或重装 NaiveProxy + UoT
  --update              仅升级或回退 Caddy 二进制 (校验配置并在失败时自动回滚)
  --regen-config        基于已保存配置重新生成 /etc/caddy/Caddyfile (含伪装反代防刷规则) 并热重载
  --export-config       导出客户端配置 (naive+https:// 链接、sing-box UoT v2 JSON、可选二维码)
  --bbr                 开启 BBR 与 UDP/QUIC 缓冲区优化
  --logs                查看 Caddy 服务状态与最近日志
  --uninstall           卸载 Caddy Naive-UoT 服务
  -h, --help            显示此帮助信息

安装选项:
  --build               强制在隔离临时目录下载 Go + Caddy 补丁本地编译 (不覆盖宿主机 Go)
  --version <tag>       指定 GitHub Release 版本或分支 (默认: latest)
  --domain <domain>     绑定域名 (传入后自动进入非交互安装)
  --email <email>       ACME 证书通知邮箱 (默认: admin@<domain>)
  --port <port>         HTTPS 监听端口 (默认: 443)
  --mask <url>          伪装反向代理目标 (默认: https://www.lovense.com)
  --user <username>     指定认证用户名 (默认随机生成)
  --pass <password>     指定认证密码 (默认随机生成)
  --no-h3               禁用 HTTP/3 (仅 h1 h2)，释放 UDP 端口供 Hysteria2 等共存
  --http-redirect       额外添加全接口 :80 -> HTTPS 308 跳转 (注意: 裸 IP 访问 :80 会暴露域名，默认关闭)
  --no-http-redirect    关闭全接口 :80 跳转，仅使用 Caddy 原生域名级 HTTPS 自动跳转 (默认)
  --decoy-guard         启用伪装反代防刷流量保护 (Host/方法/大文件与扫描路径/爬虫/限速，默认开启)
  --no-decoy-guard      关闭伪装反代防刷保护，仅保留基础 reverse_proxy
EOF
}

# ------------------------------------------------------------------------------
# 参数解析
# ------------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --menu)
      ACTION="menu"
      shift
      ;;
    --install)
      ACTION="install"
      shift
      ;;
    --build)
      MODE="source"
      if [[ "$ACTION" == "auto" ]]; then ACTION="install"; fi
      shift
      ;;
    --update)
      ACTION="update"
      shift
      ;;
    --regen-config)
      ACTION="regen"
      shift
      ;;
    --export-config)
      ACTION="export"
      shift
      ;;
    --bbr)
      ACTION="bbr"
      shift
      ;;
    --logs)
      ACTION="logs"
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
      if [[ "$ACTION" == "auto" ]]; then ACTION="install"; fi
      shift 2
      ;;
    --email)
      EMAIL="${2:-}"
      shift 2
      ;;
    --port)
      PORT="${2:-443}"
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
    --no-h3)
      NO_H3=1
      shift
      ;;
    --enable-h3)
      NO_H3=0
      shift
      ;;
    --http-redirect)
      HTTP_REDIRECT=1
      shift
      ;;
    --no-http-redirect)
      HTTP_REDIRECT=0
      shift
      ;;
    --decoy-guard)
      DECOY_GUARD=1
      DECOY_GUARD_SET=1
      shift
      ;;
    --no-decoy-guard)
      DECOY_GUARD=0
      DECOY_GUARD_SET=1
      shift
      ;;
    -h|--help)
      show_help
      exit 0
      ;;
    *)
      error "未知参数: $1"
      show_help
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  error "错误: 请使用 root 权限运行此脚本 (sudo bash ...)"
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    error "不支持的 CPU 架构: $ARCH_RAW (仅支持 amd64 / arm64)"
    exit 1
    ;;
esac

detect_init_system() {
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    printf 'systemd'
  elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
    printf 'openrc'
  else
    printf 'unknown'
  fi
}

INIT_SYS="$(detect_init_system)"
if [[ "$INIT_SYS" == "unknown" ]]; then
  error "错误: 未检测到支持的 init 系统 (仅支持 systemd 与 OpenRC)"
  exit 1
fi

ensure_caddy_user() {
  if id -u caddy &>/dev/null; then
    return 0
  fi
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --home /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy
  elif command -v adduser >/dev/null 2>&1; then
    getent group caddy >/dev/null 2>&1 || addgroup -S caddy
    adduser -S -D -H -h /var/lib/caddy -s /sbin/nologin -G caddy caddy
    install -d -o caddy -g caddy -m 0700 /var/lib/caddy
  else
    error "错误: 无法创建 caddy 系统用户 (缺少 useradd / adduser)"
    return 1
  fi
}

grant_bind_cap() {
  local bin="${1:-/usr/local/bin/caddy}"
  if [[ "$INIT_SYS" == "openrc" ]]; then
    if ! command -v setcap >/dev/null 2>&1; then
      error "错误: OpenRC 环境需要 setcap 为 caddy 授予 CAP_NET_BIND_SERVICE (请安装 libcap-setcap / libcap)"
      return 1
    fi
    setcap cap_net_bind_service=+ep "$bin"
  fi
}

svc_is_active() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl is-active --quiet caddy 2>/dev/null
  else
    rc-service caddy status >/dev/null 2>&1
  fi
}

svc_is_installed() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    [[ -f /etc/systemd/system/caddy.service ]]
  else
    [[ -f /etc/init.d/caddy ]]
  fi
}

svc_restart() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl restart caddy
  else
    rc-service caddy restart
  fi
}

svc_reload() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl reload caddy 2>/dev/null || systemctl restart caddy
  else
    rc-service caddy reload 2>/dev/null || rc-service caddy restart
  fi
}

caddy_has_ratelimit() {
  local bin="${1:-/usr/local/bin/caddy}"
  [[ -x "$bin" ]] && "$bin" list-modules 2>/dev/null | grep -qx 'http.handlers.rate_limit'
}

reload_sshd() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  else
    rc-service sshd reload 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------------------
# 状态读取与配置持久化 (零 eval/source 纯键值解析)
# ------------------------------------------------------------------------------
unquote_env_val() {
  local v="$1"
  if [[ "$v" =~ ^\"(.*)\"$ ]]; then
    v="${BASH_REMATCH[1]}"
    v="${v//\\\"/\"}"
    v="${v//\\\\/\\}"
  elif [[ "$v" =~ ^\'(.*)\'$ ]]; then
    v="${BASH_REMATCH[1]}"
  fi
  printf '%s' "$v"
}

load_saved_config() {
  if [[ -f "$ENV_FILE" ]]; then
    local line key raw_val
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
      if [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
        key="${BASH_REMATCH[1]}"
        raw_val="$(unquote_env_val "${BASH_REMATCH[2]}")"
        case "$key" in
          DOMAIN)        DOMAIN="$raw_val" ;;
          EMAIL)         EMAIL="$raw_val" ;;
          PORT)          PORT="$raw_val" ;;
          MASK_SITE)     MASK_SITE="$raw_val" ;;
          NAIVE_USER)    NAIVE_USER="$raw_val" ;;
          NAIVE_PASS)    NAIVE_PASS="$raw_val" ;;
          NO_H3)         NO_H3="$raw_val" ;;
          HTTP_REDIRECT) HTTP_REDIRECT="$raw_val" ;;
          DECOY_GUARD)   DECOY_GUARD="$raw_val" ;;
        esac
      fi
    done <"$ENV_FILE"
    return 0
  fi

  # 兼容旧版未生成 naive-uot.env 的情况，从 Caddyfile 解析
  if [[ -f "$CADDYFILE" ]]; then
    local site_line auth_line mask_line
    site_line="$(grep -E '^(:[0-9]+|[A-Za-z0-9.-]+(:[0-9]+)?),' "$CADDYFILE" | head -n1 || true)"
    if [[ -n "$site_line" ]]; then
      if [[ "$site_line" =~ :([0-9]+) ]]; then
        PORT="${BASH_REMATCH[1]}"
      fi
      DOMAIN="$(printf '%s' "$site_line" | tr ',' '\n' | sed -E 's/^[[:space:]]+//; s/[[:space:]]*\{.*$//; s/:[0-9]+$//' | grep -E '[A-Za-z]' | head -n1 || true)"
    fi
    auth_line="$(grep -E '^[[:space:]]*basic_auth[[:space:]]+' "$CADDYFILE" | head -n1 || true)"
    if [[ -n "$auth_line" ]]; then
      local u_raw p_raw
      read -r _ u_raw p_raw <<<"$auth_line"
      NAIVE_USER="$(unquote_env_val "$u_raw")"
      NAIVE_PASS="$(unquote_env_val "$p_raw")"
    fi
    mask_line="$(grep -E '^[[:space:]]*reverse_proxy[[:space:]]+' "$CADDYFILE" | head -n1 || true)"
    if [[ -n "$mask_line" ]]; then
      local m_raw
      m_raw="$(printf '%s' "$mask_line" | awk '{print $2}')"
      MASK_SITE="$(unquote_env_val "$m_raw")"
    fi
    if grep -qE 'protocols[[:space:]]+h1[[:space:]]+h2([[:space:]]|$)' "$CADDYFILE" 2>/dev/null; then
      NO_H3=1
    fi
    return 0
  fi
  return 1
}

save_config() {
  mkdir -p /etc/caddy
  {
    printf 'DOMAIN=%s\n' "$(caddy_quote "$DOMAIN")"
    printf 'EMAIL=%s\n' "$(caddy_quote "$EMAIL")"
    printf 'PORT=%s\n' "$(caddy_quote "$PORT")"
    printf 'MASK_SITE=%s\n' "$(caddy_quote "$MASK_SITE")"
    printf 'NAIVE_USER=%s\n' "$(caddy_quote "$NAIVE_USER")"
    printf 'NAIVE_PASS=%s\n' "$(caddy_quote "$NAIVE_PASS")"
    printf 'NO_H3=%s\n' "$(caddy_quote "$NO_H3")"
    printf 'HTTP_REDIRECT=%s\n' "$(caddy_quote "$HTTP_REDIRECT")"
    printf 'DECOY_GUARD=%s\n' "$(caddy_quote "$DECOY_GUARD")"
  } >"$ENV_FILE"
  chown root:root "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
}

get_os_pretty() {
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    printf '%s' "${PRETTY_NAME:-Linux}"
  else
    uname -sr
  fi
}

get_cert_days_left() {
  local dom="$1"
  [[ -z "$dom" ]] && { printf 'N/A'; return; }
  local cert=""
  if [[ -d "$CERT_BASE" ]]; then
    cert="$(find "$CERT_BASE" -type f -name "${dom}.crt" 2>/dev/null | head -n1 || true)"
  fi
  if [[ -z "$cert" ]] || [[ ! -f "$cert" ]] || ! command -v openssl >/dev/null 2>&1; then
    printf '未找到/待签发'
    return
  fi
  local enddate iso_date end_ts now_ts days
  enddate="$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | sed 's/^notAfter=//' || true)"
  if [[ -z "$enddate" ]]; then
    printf '解析失败'
    return
  fi
  end_ts="$(date -d "$enddate" +%s 2>/dev/null || echo 0)"
  if [[ "$end_ts" -le 0 ]]; then
    # BusyBox/Alpine date 兼容: 将 "Mar  2 15:45:56 2027 GMT" 转为 "2027-03-02 15:45:56"
    iso_date="$(awk -v s="$enddate" 'BEGIN {
      m["Jan"]="01"; m["Feb"]="02"; m["Mar"]="03"; m["Apr"]="04";
      m["May"]="05"; m["Jun"]="06"; m["Jul"]="07"; m["Aug"]="08";
      m["Sep"]="09"; m["Oct"]="10"; m["Nov"]="11"; m["Dec"]="12";
      n = split(s, a, /[[:space:]]+/);
      if (n >= 4 && (a[1] in m)) printf "%04d-%s-%02d %s", a[4], m[a[1]], a[2], a[3];
    }')"
    if [[ -n "$iso_date" ]]; then
      end_ts="$(date -u -d "$iso_date" +%s 2>/dev/null || echo 0)"
    fi
  fi
  now_ts="$(date +%s)"
  if [[ "$end_ts" -le 0 ]]; then
    printf '%s' "$enddate"
    return
  fi
  days=$(( (end_ts - now_ts) / 86400 ))
  if [[ "$days" -lt 0 ]]; then
    printf '%b已过期 (%d 天)%b' "$C_RED" "$days" "$C_RESET"
  elif [[ "$days" -lt 15 ]]; then
    printf '%b剩余 %d 天%b' "$C_YELLOW" "$days" "$C_RESET"
  else
    printf '%b剩余 %d 天%b' "$C_GREEN" "$days" "$C_RESET"
  fi
}

print_dashboard() {
  local bbr svc_status caddy_ver
  local d_domain="" d_port="443" d_no_h3="0"
  if [[ -f "$ENV_FILE" ]] || [[ -f "$CADDYFILE" ]]; then
    local DOMAIN="" EMAIL="" PORT="443" MASK_SITE="" NAIVE_USER="" NAIVE_PASS="" NO_H3=0 HTTP_REDIRECT=0
    load_saved_config || true
    d_domain="$DOMAIN"
    d_port="$PORT"
    d_no_h3="$NO_H3"
  fi

  bbr="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")"
  if [[ "$bbr" == "bbr" ]]; then
    bbr="${C_GREEN}bbr (已开启)${C_RESET}"
  else
    bbr="${C_YELLOW}${bbr} (未开启)${C_RESET}"
  fi

  if [[ -x /usr/local/bin/caddy ]]; then
    caddy_ver="$(/usr/local/bin/caddy version 2>/dev/null | awk '{print $1}' || echo "已安装")"
  else
    caddy_ver="未安装"
  fi

  if svc_is_active; then
    svc_status="${C_GREEN}运行中${C_RESET}"
  elif svc_is_installed; then
    svc_status="${C_YELLOW}已停止${C_RESET}"
  else
    svc_status="${C_DIM}未安装${C_RESET}"
  fi

  printf '\n%b============================================================%b\n' "$C_CYAN" "$C_RESET"
  printf '%b  Caddy NaiveProxy + SagerNet UoT (v1/v2) 管理面板%b\n' "$C_BOLD" "$C_RESET"
  printf '%b============================================================%b\n' "$C_CYAN" "$C_RESET"
  printf '  系统环境 : %s (%s / %s)\n' "$(get_os_pretty)" "$ARCH" "$INIT_SYS"
  printf '  内核拥塞 : %b\n' "$bbr"
  printf '  服务状态 : %b  |  Caddy: %s\n' "$svc_status" "$caddy_ver"
  if [[ -n "$d_domain" ]]; then
    local proto_label="H1/H2/H3 (TCP+UDP ${d_port})"
    [[ "$d_no_h3" == "1" ]] && proto_label="H1/H2 (仅 TCP ${d_port}, 已释放 UDP)"
    printf '  当前域名 : %s  |  %s\n' "$d_domain" "$proto_label"
    printf '  TLS 证书 : %b\n' "$(get_cert_days_left "$d_domain")"
  else
    printf '  当前域名 : %b未配置%b\n' "$C_DIM" "$C_RESET"
  fi
  printf '%b------------------------------------------------------------%b\n' "$C_CYAN" "$C_RESET"
}

# ------------------------------------------------------------------------------
# 系统依赖、BBR 与隔离式二进制安装
# ------------------------------------------------------------------------------
install_base_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y curl wget git ca-certificates tar xz-utils openssl
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl wget git ca-certificates tar xz openssl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y curl wget git ca-certificates tar xz openssl
  elif command -v apk >/dev/null 2>&1; then
    apk update
    apk add --no-cache curl wget git ca-certificates tar xz openssl libcap-setcap 2>/dev/null \
      || apk add --no-cache curl wget git ca-certificates tar xz openssl libcap
  fi
}

enable_bbr() {
  info ">>> 开启 TCP BBR 与 QUIC/UoT UDP 缓冲区优化..."
  mkdir -p /etc/sysctl.d
  cat >/etc/sysctl.d/99-naive-uot.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2621440
net.core.wmem_default = 2621440
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 15
net.ipv4.tcp_keepalive_probes = 5
EOF
  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-naive-uot.conf >/dev/null 2>&1 || true
  local cc qd
  cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")"
  qd="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "unknown")"
  success "当前拥塞控制: ${cc} | 队列算法: ${qd}"
}

build_from_source_to() {
  local out_bin="$1"
  local src_ref="$GH_BRANCH"
  if [[ "$RELEASE_TAG" != "latest" ]]; then
    src_ref="$RELEASE_TAG"
  fi
  info ">>> 正在隔离构建目录从源码 (${GH_REPO}@${src_ref}) 编译 (不修改宿主机 Go 环境)..."
  local build_root go_ver caddy_ver use_sys_go=0
  build_root="$(mktemp -d /var/tmp/naive-uot-build.XXXXXX)"
  mkdir -p "$build_root/tmp" "$build_root/go" "$build_root/gopath" "$build_root/gocache"

  if command -v apk >/dev/null 2>&1; then
    # Alpine (musl) 不直接兼容官方 glibc Go tarball，使用原生 apk go 工具链
    command -v go >/dev/null 2>&1 || apk add --no-cache go
    use_sys_go=1
  else
    go_ver="$(curl -fsSL https://go.dev/VERSION?m=text | head -n1)"
    curl -fsSL "https://go.dev/dl/${go_ver}.linux-${ARCH}.tar.gz" | tar -C "$build_root" -xz
  fi

  git clone --depth 1 -b "$src_ref" "https://github.com/${GH_REPO}.git" "$build_root/forwardproxy"
  caddy_ver="$(tr -d '[:space:]' < "$build_root/forwardproxy/CADDY_VERSION")"
  git clone --depth 1 -b "$caddy_ver" https://github.com/caddyserver/caddy.git "$build_root/.caddy-bbr"
  git -C "$build_root/.caddy-bbr" apply \
    "$build_root/forwardproxy/caddy-sing-quic-bbrv1.patch" \
    "$build_root/forwardproxy/caddy-read-idle-timeout.patch"

  (
    export GOPATH="$build_root/gopath"
    export GOMODCACHE="$build_root/gopath/pkg/mod"
    export GOCACHE="$build_root/gocache"
    export TMPDIR="$build_root/tmp"
    if [[ "$use_sys_go" -eq 1 ]]; then
      export PATH="$GOPATH/bin:$PATH"
    else
      export GOROOT="$build_root/go"
      export PATH="$GOROOT/bin:$GOPATH/bin:$PATH"
    fi

    go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
    CGO_ENABLED=0 "$GOPATH/bin/xcaddy" build "$caddy_ver" \
      --output "$out_bin" \
      --replace "github.com/caddyserver/caddy/v2=${build_root}/.caddy-bbr" \
      --with "github.com/caddyserver/forwardproxy=${build_root}/forwardproxy" \
      --with "github.com/mholt/caddy-ratelimit"
  )
  chmod 0755 "$out_bin"
  rm -rf "$build_root"
}

fetch_or_build_caddy() {
  local dest_bin="$1"
  if [[ "$MODE" == "binary" ]]; then
    info ">>> 正在从 ${GH_REPO} Releases (${RELEASE_TAG}) 下载预编译 Caddy (${ARCH})..."
    local tmp_dir base_url ok=0 attempt
    tmp_dir="$(mktemp -d)"
    base_url="https://github.com/${GH_REPO}/releases/download/${RELEASE_TAG}"
    for attempt in 1 2; do
      if curl -fsSL "${base_url}/caddy-linux-${ARCH}" -o "${tmp_dir}/caddy-linux-${ARCH}" && \
         curl -fsSL "${base_url}/caddy-linux-${ARCH}.sha256" -o "${tmp_dir}/caddy-linux-${ARCH}.sha256" && \
         (cd "$tmp_dir" && sha256sum -c "caddy-linux-${ARCH}.sha256"); then
        ok=1
        break
      fi
      [[ "$attempt" -eq 1 ]] && sleep 3
    done
    if [[ "$ok" -eq 1 ]]; then
      install -m 0755 "${tmp_dir}/caddy-linux-${ARCH}" "$dest_bin"
      rm -rf "$tmp_dir"
      return 0
    fi
    warn ">>> 未获取到通过校验的预编译 Release (${RELEASE_TAG}) 二进制，自动回退至隔离源码编译..."
    rm -rf "$tmp_dir"
  fi
  build_from_source_to "$dest_bin"
}

install_caddy_binary() {
  local staged_bin
  staged_bin="$(mktemp /var/tmp/caddy-staged.XXXXXX)"
  fetch_or_build_caddy "$staged_bin"
  ensure_caddy_user
  install -o root -g caddy -m 0750 "$staged_bin" /usr/local/bin/caddy
  rm -f "$staged_bin"
  grant_bind_cap /usr/local/bin/caddy
}

# ------------------------------------------------------------------------------
# 客户端配置导出 (URL 百分号编码 + JSON 转义 + 可选二维码)
# ------------------------------------------------------------------------------
export_client_config() {
  if [[ -z "$DOMAIN" ]] || [[ -z "$NAIVE_USER" ]] || [[ -z "$NAIVE_PASS" ]]; then
    if ! load_saved_config || [[ -z "$DOMAIN" ]] || [[ -z "$NAIVE_USER" ]]; then
      error "未找到已部署的配置 (${ENV_FILE} / ${CADDYFILE})，请先执行安装。"
      return 1
    fi
  fi

  local enc_user enc_pass j_dom j_user j_pass uri
  enc_user="$(urlencode "$NAIVE_USER")"
  enc_pass="$(urlencode "$NAIVE_PASS")"
  j_dom="$(json_escape "$DOMAIN")"
  j_user="$(json_escape "$NAIVE_USER")"
  j_pass="$(json_escape "$NAIVE_PASS")"
  uri="naive+https://${enc_user}:${enc_pass}@${DOMAIN}:${PORT}?padding=1#Naive-UoT"

  cat >"$CRED_FILE" <<EOF
================================================================================
 NaiveProxy + UoT (v1/v2) 接入信息
================================================================================
域名 (Domain)  : ${DOMAIN}
端口 (Port)    : ${PORT}
用户名 (User)  : ${NAIVE_USER}
密码 (Password): ${NAIVE_PASS}
伪装站 (Mask)  : ${MASK_SITE}
HTTP/3         : $([[ "$NO_H3" == "1" ]] && echo "已禁用 (释放 UDP ${PORT})" || echo "已开启")

0. 配套官方客户端 (零 sing-box，纯 Rust 核心，原生 UoT v2/v1):
   - OpenWrt / ImmortalWrt 路由器插件 (现代 LuCI 界面、总开关、TUN/TProxy、6 大分流、黑白名单/内核自动追新):
     https://github.com/PixelCatICU/openwrt-naive-uot
   - Android / macOS / Windows / Linux 全平台客户端 (Slint 原生零 WebView、极致省内存、系统托盘/TUN、扫码与分应用):
     https://github.com/PixelCatICU/naive-uot-client
   * 以上客户端均支持直接粘贴下方 naive+https:// 链接或 JSON；Android 端可直接扫描下方终端二维码导入。

1. 全平台客户端 / OpenWrt / Shadowrocket / NekoBox / Exclave 节点链接:
   ${uri}
   * Shadowrocket 节点编辑页 -> UDP Over TCP 推荐选 2 (sp.v2.udp-over-tcp.arpa)

2. ImmortalWrt / sing-box (1.12+) 原生 Outbound 配置 (走 UoT v2):
{
  "type": "naive",
  "tag": "naive-uot-out",
  "server": "${j_dom}",
  "server_port": ${PORT},
  "username": "${j_user}",
  "password": "${j_pass}",
  "quic": false,
  "tls": {
    "enabled": true,
    "server_name": "${j_dom}"
  },
  "udp_over_tcp": {
    "enabled": true,
    "version": 2
  }
}
================================================================================
EOF
  chown root:root "$CRED_FILE"
  chmod 0600 "$CRED_FILE"
  cat "$CRED_FILE"

  if command -v qrencode >/dev/null 2>&1; then
    printf '\n%b节点二维码 (Shadowrocket 等客户端可扫码导入):%b\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 -m 2 "$uri"
  else
    printf '\n%b提示: 安装 qrencode 后可在终端直接显示二维码 (apt/dnf install qrencode 或 apk add libqrencode-tools)。%b\n' "$C_DIM" "$C_RESET"
  fi
}

write_caddyfile() {
  local target_file="$1"
  local caddy_bin="${2:-/usr/local/bin/caddy}"
  local proto_line="" redirect_block="" redirect_target="https://${DOMAIN}"
  local site_addrs q_email q_user q_pass q_mask
  local decoy_block="" ratelimit_block=""

  if [[ "$NO_H3" -eq 1 ]]; then
    proto_line=$'\t\tprotocols h1 h2\n'
  fi
  if [[ "$PORT" == "443" ]]; then
    site_addrs=":443, ${DOMAIN}"
  else
    site_addrs=":${PORT}, ${DOMAIN}:${PORT}"
    redirect_target="https://${DOMAIN}:${PORT}"
  fi
  if [[ "$HTTP_REDIRECT" -eq 1 ]]; then
    redirect_block=$(cat <<EOF

:80 {
	redir ${redirect_target}{uri} permanent
}
EOF
)
  fi

  q_email="$(caddy_quote "$EMAIL")"
  q_user="$(caddy_quote "$NAIVE_USER")"
  q_pass="$(caddy_quote "$NAIVE_PASS")"
  q_mask="$(caddy_quote "$MASK_SITE")"

  if [[ "$DECOY_GUARD" -eq 1 ]]; then
    if caddy_has_ratelimit "$caddy_bin"; then
      ratelimit_block=$(cat <<'RLEOF'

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
RLEOF
)
    else
      warn "提示: 当前 Caddy 二进制未包含 caddy-ratelimit 模块，将启用基础伪装防刷规则并跳过 rate_limit (升级至最新 Release 后执行 --regen-config 即可开启限速)。"
    fi

    decoy_block=$(cat <<EOF

		# 伪装反代防刷流量保护 (位于 forward_proxy 之后，仅作用于未认证普通访问，不影响 NaiveProxy 隧道)
		@decoy_wrong_host not host ${DOMAIN}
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
		}${ratelimit_block}
EOF
)
  fi

  cat >"$target_file" <<EOF
{
	order forward_proxy before reverse_proxy
	servers {
${proto_line}		timeouts {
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

${site_addrs} {
	tls ${q_email}
	route {
		forward_proxy {
			basic_auth ${q_user} ${q_pass}
			hide_ip
			hide_via
			probe_resistance
		}${decoy_block}

		reverse_proxy ${q_mask} {
			header_up Host {http.reverse_proxy.upstream.host}
			transport http {
				dial_timeout 10s
				response_header_timeout 15s
			}
		}
	}
}${redirect_block}
EOF
}

# ------------------------------------------------------------------------------
# 核心动作实现
# ------------------------------------------------------------------------------
do_install() {
  if [[ -z "$DOMAIN" ]]; then
    if has_controlling_tty; then
      DOMAIN="$(read_tty "请输入已解析到本机的域名 (务必关闭 Cloudflare 小黄云): ")"
    fi
    if [[ -z "$DOMAIN" ]]; then
      error "错误: 域名不能为空 (非交互环境请通过 --domain 传入)"
      return 1
    fi
  fi
  validate_domain "$DOMAIN"
  validate_port "$PORT"

  if [[ -z "$EMAIL" ]]; then
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      EMAIL="$(read_tty "请输入 ACME 证书通知邮箱 [默认: admin@${DOMAIN}]: " "admin@${DOMAIN}")"
    else
      EMAIL="admin@${DOMAIN}"
    fi
  fi

  if [[ -z "$MASK_SITE" ]]; then
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      MASK_SITE="$(read_tty "请输入反代伪装目标站点 [默认: https://www.lovense.com]: " "https://www.lovense.com")"
    else
      MASK_SITE="https://www.lovense.com"
    fi
  fi
  if [[ ! "$MASK_SITE" =~ ^https?:// ]]; then
    MASK_SITE="https://${MASK_SITE}"
  fi

  if [[ -z "$NAIVE_USER" ]]; then
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      local gen_user
      gen_user="u_$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 8 || true)"
      NAIVE_USER="$(read_tty "请输入认证用户名 [默认随机: ${gen_user}]: " "$gen_user")"
    else
      NAIVE_USER="u_$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 8 || true)"
    fi
  fi

  if [[ -z "$NAIVE_PASS" ]]; then
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      local gen_pass
      gen_pass="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 || true)"
      NAIVE_PASS="$(read_tty "请输入认证密码 [默认随机生成]: " "$gen_pass")"
    else
      NAIVE_PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 || true)"
    fi
  fi

  reject_control_chars "邮箱" "$EMAIL"
  reject_control_chars "伪装站点" "$MASK_SITE"
  reject_control_chars "用户名" "$NAIVE_USER"
  reject_control_chars "密码" "$NAIVE_PASS"

  info "[1/5] 安装基础依赖并开启 TCP BBR + QUIC/UoT 缓冲区优化..."
  install_base_deps
  enable_bbr

  info "[2/5] 安装 Caddy (NaiveProxy + UoT v1/v2 + sing-quic BBRv1)..."
  install_caddy_binary

  info "[3/5] 初始化最小权限目录与 /etc/caddy/Caddyfile..."
  install -d -o root -g caddy -m 0750 /etc/caddy
  install -d -o caddy -g caddy -m 0700 /var/lib/caddy
  install -d -o caddy -g caddy -m 0750 /var/log/caddy
  chown -R caddy:caddy /var/lib/caddy /var/log/caddy

  write_caddyfile "$CADDYFILE" /usr/local/bin/caddy
  chown root:caddy "$CADDYFILE"
  chmod 0640 "$CADDYFILE"
  /usr/local/bin/caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null
  # validate 以 root 运行时可能会按配置创建 error.log，需修正属主避免 caddy 用户无权写入
  chown -R caddy:caddy /var/lib/caddy /var/log/caddy
  save_config

  if [[ -d /etc/ssh/sshd_config.d ]] && [[ ! -f /etc/ssh/sshd_config.d/99-naive-keepalive.conf ]]; then
    cat >/etc/ssh/sshd_config.d/99-naive-keepalive.conf <<'SSHEOF'
ClientAliveInterval 20
ClientAliveCountMax 6
TCPKeepAlive yes
SSHEOF
    if sshd -t 2>/dev/null; then
      reload_sshd
    else
      rm -f /etc/ssh/sshd_config.d/99-naive-keepalive.conf
    fi
  fi

  info "[4/5] 注册并启动加固版 ${INIT_SYS} 服务..."
  if [[ "$INIT_SYS" == "systemd" ]]; then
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
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/caddy /var/log/caddy
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now caddy
    systemctl restart caddy
  else
    cat >/etc/init.d/caddy <<'EOF'
#!/sbin/openrc-run
description="Caddy with NaiveProxy + SagerNet UoT (v1/v2)"

supervisor="supervise-daemon"
command="/usr/local/bin/caddy"
command_args="run --environ --config /etc/caddy/Caddyfile"
command_user="caddy:caddy"
supervise_daemon_args="-e HOME=/var/lib/caddy"
directory="/var/lib/caddy"
pidfile="/run/caddy.pid"
output_log="/var/log/caddy/service.log"
error_log="/var/log/caddy/service.log"
respawn_delay=5
respawn_max=0
extra_started_commands="reload"

export HOME="/var/lib/caddy"

depend() {
  need net
  after firewall
}

start_pre() {
  checkpath --directory --owner "caddy:caddy" --mode 0700 "/var/lib/caddy"
  checkpath --directory --owner "caddy:caddy" --mode 0750 "/var/log/caddy"
  checkpath --file --owner "caddy:caddy" --mode 0640 "$output_log"
  checkpath --file --owner "caddy:caddy" --mode 0640 "/var/log/caddy/error.log"
  ulimit -n 1048576 2>/dev/null || true
}

reload() {
  ebegin "Reloading Caddy"
  /usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
  eend $?
}
EOF
    chmod 0755 /etc/init.d/caddy
    rc-update add caddy default
    rc-service caddy restart
  fi

  info "[5/5] 生成客户端接入凭证 (${CRED_FILE})..."
  export_client_config
}

do_update() {
  local tag="$RELEASE_TAG"
  if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty && [[ "$ACTION" == "menu_update" ]]; then
    tag="$(read_tty "请输入目标 Release tag (留空更新到 latest，如 v0.11.7-uot.3): " "latest")"
  fi
  RELEASE_TAG="$tag"
  install_base_deps

  local staged_bin backup_bin="/usr/local/bin/caddy.bak"
  staged_bin="$(mktemp /var/tmp/caddy-staged.XXXXXX)"
  fetch_or_build_caddy "$staged_bin"

  if [[ -f "$CADDYFILE" ]]; then
    if ! "$staged_bin" validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1; then
      rm -f "$staged_bin"
      error "新二进制未通过现有 ${CADDYFILE} 配置校验，已中止替换以保护线上服务！"
      return 1
    fi
  fi

  if [[ -f /usr/local/bin/caddy ]]; then
    cp -af /usr/local/bin/caddy "$backup_bin"
  fi
  ensure_caddy_user
  install -o root -g caddy -m 0750 "$staged_bin" /usr/local/bin/caddy
  rm -f "$staged_bin"
  grant_bind_cap /usr/local/bin/caddy
  [[ -d /var/log/caddy ]] && chown -R caddy:caddy /var/log/caddy

  if ! svc_restart; then
    warn "重启失败，正在自动回滚旧版 Caddy 二进制..."
    if [[ -f "$backup_bin" ]]; then
      mv -f "$backup_bin" /usr/local/bin/caddy
      grant_bind_cap /usr/local/bin/caddy || true
      svc_restart || true
    fi
    error "升级失败并已回滚。"
    return 1
  fi
  rm -f "$backup_bin"
  success ">>> Caddy Naive-UoT 二进制 (${RELEASE_TAG}) 已更新并重启完成！当前版本:"
  /usr/local/bin/caddy version
  if [[ -f "$CADDYFILE" ]] && ! grep -q 'decoy_ip_min' "$CADDYFILE" 2>/dev/null; then
    warn "提示: 检测到现有 ${CADDYFILE} 尚未启用伪装反代防刷保护，如需一键开启请运行 --regen-config。"
  fi
}

do_regen_config() {
  if [[ ! -x /usr/local/bin/caddy ]]; then
    error "未找到 /usr/local/bin/caddy，请先执行安装。"
    return 1
  fi
  local cli_decoy_guard="$DECOY_GUARD"
  local cli_decoy_guard_set="$DECOY_GUARD_SET"
  local cli_mask="$MASK_SITE"
  if ! load_saved_config || [[ -z "$DOMAIN" ]] || [[ -z "$NAIVE_USER" ]] || [[ -z "$NAIVE_PASS" ]]; then
    error "未能读取已保存配置 (${ENV_FILE} / ${CADDYFILE})，请先完成安装或重新安装。"
    return 1
  fi
  [[ -z "$EMAIL" ]] && EMAIL="admin@${DOMAIN}"
  [[ -n "$cli_mask" ]] && MASK_SITE="$cli_mask"
  [[ -z "$MASK_SITE" ]] && MASK_SITE="https://www.lovense.com"
  if [[ ! "$MASK_SITE" =~ ^https?:// ]]; then
    MASK_SITE="https://${MASK_SITE}"
  fi
  if [[ "$cli_decoy_guard_set" -eq 1 ]]; then
    DECOY_GUARD="$cli_decoy_guard"
  fi

  validate_domain "$DOMAIN"
  validate_port "$PORT"
  reject_control_chars "邮箱" "$EMAIL"
  reject_control_chars "伪装站点" "$MASK_SITE"
  reject_control_chars "用户名" "$NAIVE_USER"
  reject_control_chars "密码" "$NAIVE_PASS"

  local staged_cfg backup_cfg="${CADDYFILE}.bak"
  staged_cfg="$(mktemp /var/tmp/Caddyfile.staged.XXXXXX)"
  write_caddyfile "$staged_cfg" /usr/local/bin/caddy
  if ! /usr/local/bin/caddy validate --config "$staged_cfg" --adapter caddyfile >/dev/null; then
    rm -f "$staged_cfg"
    error "新生成的 Caddyfile 未通过校验，已中止替换以保护线上服务！"
    return 1
  fi

  [[ -f "$CADDYFILE" ]] && cp -af "$CADDYFILE" "$backup_cfg"
  install -o root -g caddy -m 0640 "$staged_cfg" "$CADDYFILE"
  rm -f "$staged_cfg"
  chown -R caddy:caddy /var/lib/caddy /var/log/caddy
  save_config

  if ! svc_reload; then
    warn "Caddy 重载失败，正在自动回滚旧版 ${CADDYFILE}..."
    if [[ -f "$backup_cfg" ]]; then
      mv -f "$backup_cfg" "$CADDYFILE"
      chown root:caddy "$CADDYFILE"
      chmod 0640 "$CADDYFILE"
      svc_reload || true
    fi
    error "配置重载失败并已回滚。"
    return 1
  fi
  rm -f "$backup_cfg"
  success ">>> 已重新生成 ${CADDYFILE} (伪装防刷保护: $([[ "$DECOY_GUARD" -eq 1 ]] && echo "开启" || echo "关闭")) 并完成热重载！"
}

do_logs() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl status caddy --no-pager -l || true
  else
    rc-service caddy status || true
    if [[ -f /var/log/caddy/service.log ]]; then
      printf '\n%b--- 最近 /var/log/caddy/service.log ---%b\n' "$C_CYAN" "$C_RESET"
      tail -n 15 /var/log/caddy/service.log 2>/dev/null || true
    fi
  fi
  printf '\n%b--- 最近 /var/log/caddy/error.log ---%b\n' "$C_CYAN" "$C_RESET"
  tail -n 30 /var/log/caddy/error.log 2>/dev/null || echo "暂无错误日志"
}

run_diag_script() {
  local title="$1" url="$2"
  warn "即将以 root 权限下载并执行第三方在线检测脚本 (未固定哈希): ${title}"
  warn "来源: ${url}"
  if has_controlling_tty; then
    local ans
    ans="$(read_tty "确认继续执行? [y/N]: " "n")"
    if [[ ! "$ans" =~ ^[Yy]$ ]]; then
      info "已取消。"
      return 0
    fi
  fi
  bash <(curl -fsSL "$url")
}

do_uninstall() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl disable --now caddy 2>/dev/null || true
    rm -f /etc/systemd/system/caddy.service
    systemctl daemon-reload
  else
    rc-service caddy stop 2>/dev/null || true
    rc-update del caddy default 2>/dev/null || true
    rm -f /etc/init.d/caddy
  fi
  rm -f /usr/local/bin/caddy /usr/local/bin/caddy.bak /etc/sysctl.d/99-naive-uot.conf
  if has_controlling_tty && [[ "$INTERACTIVE" -eq 1 ]]; then
    local ans
    ans="$(read_tty "是否同时删除配置与证书目录 (/etc/caddy 与 /var/lib/caddy)? [y/N]: " "n")"
    if [[ "$ans" =~ ^[Yy]$ ]]; then
      rm -rf /etc/caddy /var/lib/caddy /var/log/caddy
      success "已彻底卸载并清理所有配置与证书。"
      return 0
    fi
  fi
  success "已卸载 Caddy Naive-UoT 服务 (保留 /etc/caddy 与 /var/lib/caddy，如需彻底清理请手动删除)。"
}

# ------------------------------------------------------------------------------
# 交互式菜单
# ------------------------------------------------------------------------------
run_menu() {
  while true; do
    print_dashboard
    printf '  %b1)%b 安装 / 重装 NaiveProxy + UoT (预编译 Release)\n' "$C_BLUE" "$C_RESET"
    printf '  %b2)%b 升级 / 回退 Caddy 二进制 (预检配置 + 失败自动回滚)\n' "$C_BLUE" "$C_RESET"
    printf '  %b3)%b 导出客户端配置 (链接 / sing-box JSON / 二维码)\n' "$C_BLUE" "$C_RESET"
    printf '  %b4)%b 开启 / 刷新 BBR 与 UDP 缓冲区优化\n' "$C_BLUE" "$C_RESET"
    printf '  %b5)%b IP 质量检测 %b(IP.Check.Place)%b\n' "$C_BLUE" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %b6)%b 流媒体解锁检测 %b(RegionRestrictionCheck)%b\n' "$C_BLUE" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %b7)%b 网络质量 / 回程检测 %b(Net.Check.Place)%b\n' "$C_BLUE" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %b8)%b 查看服务状态与最近日志\n' "$C_BLUE" "$C_RESET"
    printf '  %b9)%b 卸载 NaiveProxy + UoT\n' "$C_RED" "$C_RESET"
    printf '  %b0)%b 退出\n' "$C_DIM" "$C_RESET"
    printf '%b------------------------------------------------------------%b\n' "$C_CYAN" "$C_RESET"

    local choice
    choice="$(read_tty "请选择操作 [0-9]: " "0")"
    case "$choice" in
      1)
        DOMAIN="" EMAIL="" MASK_SITE="" NAIVE_USER="" NAIVE_PASS=""
        INTERACTIVE=1
        do_install || true
        pause_tty
        ;;
      2)
        INTERACTIVE=1
        ACTION="menu_update"
        do_update || true
        pause_tty
        ;;
      3)
        DOMAIN="" NAIVE_USER="" NAIVE_PASS=""
        export_client_config || true
        pause_tty
        ;;
      4)
        enable_bbr || true
        pause_tty
        ;;
      5)
        run_diag_script "IP 质量检测" "https://IP.Check.Place" || true
        pause_tty
        ;;
      6)
        run_diag_script "流媒体解锁检测" "https://raw.githubusercontent.com/lmc999/RegionRestrictionCheck/main/check.sh" || true
        pause_tty
        ;;
      7)
        run_diag_script "网络质量 / 回程检测" "https://Net.Check.Place" || true
        pause_tty
        ;;
      8)
        do_logs || true
        pause_tty
        ;;
      9)
        INTERACTIVE=1
        do_uninstall || true
        pause_tty
        ;;
      0)
        exit 0
        ;;
      *)
        warn "无效选项: ${choice}"
        sleep 1
        ;;
    esac
  done
}

# ------------------------------------------------------------------------------
# 入口调度
# ------------------------------------------------------------------------------
case "$ACTION" in
  auto)
    if has_controlling_tty; then
      run_menu
    else
      error "错误: 非交互环境下请指定操作参数 (如 --domain <域名>、--update 或 --help)"
      exit 1
    fi
    ;;
  menu)
    run_menu
    ;;
  install)
    do_install
    ;;
  update)
    do_update
    ;;
  regen)
    do_regen_config
    ;;
  export)
    export_client_config
    ;;
  bbr)
    enable_bbr
    ;;
  logs)
    do_logs
    ;;
  uninstall)
    do_uninstall
    ;;
esac
