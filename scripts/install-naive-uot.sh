#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Caddy + forwardproxy (NaiveProxy + sing-quic BBRv1 + UoT v1/v2 + caddy-ratelimit) 一键管理脚本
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
#   3. 强制源码编译 / 指定版本更新或回退 / 刷新配置 / 导出配置:
#      sudo bash install-naive-uot.sh --build --domain proxy.example.com
#      sudo bash install-naive-uot.sh --update --version v0.11.7-uot.8
#      sudo bash install-naive-uot.sh --regen-config
#      sudo bash install-naive-uot.sh --export-config
# ==============================================================================

GH_REPO="${GH_REPO:-PixelCatICU/forwardproxy}"
GH_BRANCH="${GH_BRANCH:-naive-uot}"
RELEASE_TAG="${RELEASE_TAG:-latest}"
XCADDY_VERSION="${XCADDY_VERSION:-v0.4.7}"
ENV_FILE="/etc/caddy/naive-uot.env"
CADDYFILE="/etc/caddy/Caddyfile"
CRED_FILE="/etc/caddy/naive-credentials.txt"
CERT_BASE="/var/lib/caddy/.local/share/caddy/certificates"
BBR_SYSCTL_FILE="/etc/sysctl.d/99-naive-uot.conf"
BBR_MODULES_FILE="/etc/modules-load.d/99-naive-uot-bbr.conf"
SSH_KEEPALIVE_FILE="/etc/ssh/sshd_config.d/99-naive-keepalive.conf"
OPENRC_LOGROTATE_FILE="/etc/logrotate.d/caddy-naive-uot"
DEFAULT_MASK_SITE="https://fedoraproject.org"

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
NO_FIREWALL=0
ENABLE_SSH_KEEPALIVE=0
PURGE=0
INIT_SYS=""
ARCH=""

declare -a _CLEANUP_PATHS=()

cleanup_tmp() {
  local p
  for p in "${_CLEANUP_PATHS[@]+"${_CLEANUP_PATHS[@]}"}"; do
    [[ -n "$p" ]] && rm -rf "$p" 2>/dev/null || true
  done
}

register_cleanup() {
  _CLEANUP_PATHS+=("$1")
}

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

sh_quote() {
  printf "'%s'" "${1//\'/\'\\\'\'}"
}

curl_https() {
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 "$@"
}

# ------------------------------------------------------------------------------
# 安全转义与校验辅助 (防止配置注入、八进制绕过、UTF-8 编码损坏与占位符替换)
# ------------------------------------------------------------------------------
reject_control_chars() {
  local LC_ALL=C
  local label="$1" val="$2"
  if [[ "$val" =~ [[:cntrl:]] ]]; then
    error "错误: ${label} 不能包含换行、制表符或其他控制字符"
    return 1
  fi
}

reject_caddy_placeholder() {
  local label="$1" val="$2"
  if [[ "$val" == *'{$'* ]]; then
    error "错误: ${label} 不能包含 Caddy 环境变量占位符 '{\$'"
    return 1
  fi
}

normalize_port() {
  local raw="$1"
  if [[ ! "$raw" =~ ^[0-9]+$ ]]; then
    error "错误: 无效端口号 '${raw}' (需为 1-65535 的十进制整数)"
    return 1
  fi
  # 剥离所有前导零，彻底避免 Bash 八进制求值与 JSON 非法前导零数字
  local stripped="${raw#"${raw%%[!0]*}"}"
  if [[ -z "$stripped" || ${#stripped} -gt 5 ]]; then
    error "错误: 无效端口号 '${raw}' (需为 1-65535)"
    return 1
  fi
  local p_dec=$(( 10#$stripped ))
  if (( p_dec < 1 || p_dec > 65535 )); then
    error "错误: 无效端口号 '${raw}' (需为 1-65535)"
    return 1
  fi
  printf '%s' "$p_dec"
}

validate_port() {
  local norm
  norm="$(normalize_port "$1")" || return 1
  PORT="$norm"
}

normalize_domain() {
  local raw="$1"
  local d
  d="$(printf '%s' "$raw" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  if [[ ${#d} -gt 253 ]] || [[ ! "$d" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59}[a-z0-9])$ ]]; then
    error "错误: 无效域名 '${raw}' (需为合法 FQDN 域名，不能为裸 IP 或含连续点)"
    return 1
  fi
  printf '%s' "$d"
}

validate_domain() {
  local norm
  norm="$(normalize_domain "$1")" || return 1
  DOMAIN="$norm"
}

normalize_mask_site() {
  local raw="$1"
  reject_control_chars "伪装站点" "$raw" || return 1
  reject_caddy_placeholder "伪装站点" "$raw" || return 1
  local site="$raw"
  if [[ ! "$site" =~ ^https?:// ]]; then
    site="https://${site}"
  fi
  # 去除单个末尾斜杠，便于用户传入 https://example.com/
  site="${site%/}"
  # Caddy reverse_proxy 上游地址不允许携带路径或空白字符
  if [[ ! "$site" =~ ^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$ ]]; then
    error "错误: 无效伪装站点 '${raw}' (仅支持 scheme://host[:port]，不能包含路径或空白字符)"
    return 1
  fi
  if [[ "$site" =~ :([0-9]{1,5})$ ]]; then
    normalize_port "${BASH_REMATCH[1]}" >/dev/null || return 1
  fi
  printf '%s' "$site"
}

validate_username() {
  local u="$1"
  if [[ -z "$u" ]]; then
    error "错误: 用户名不能为空"
    return 1
  fi
  reject_control_chars "用户名" "$u" || return 1
  reject_caddy_placeholder "用户名" "$u" || return 1
  if [[ "$u" == *:* ]]; then
    error "错误: 用户名不能包含冒号 ':' (caddyfile.go 禁止在 basic_auth 用户名中使用 ':')"
    return 1
  fi
}

validate_password() {
  local p="$1"
  if [[ -z "$p" ]]; then
    error "错误: 密码不能为空"
    return 1
  fi
  reject_control_chars "密码" "$p" || return 1
  reject_caddy_placeholder "密码" "$p" || return 1
}

validate_email() {
  local e="$1"
  if [[ -z "$e" ]]; then
    error "错误: 邮箱不能为空"
    return 1
  fi
  reject_control_chars "邮箱" "$e" || return 1
  reject_caddy_placeholder "邮箱" "$e" || return 1
  if [[ "$e" =~ [[:space:]] ]] || [[ "$e" != *@*.* ]]; then
    error "错误: 无效邮箱地址 '${e}'"
    return 1
  fi
}

validate_release_tag() {
  local tag="$1"
  if [[ "$tag" == "latest" ]]; then
    return 0
  fi
  if [[ ! "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || [[ "$tag" == *..* ]]; then
    error "错误: 无效 Release 标签 '${tag}'"
    return 1
  fi
}

validate_gh_repo() {
  local repo="$1"
  if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || [[ "$repo" == *..* ]]; then
    error "错误: 无效 GitHub 仓库 '${repo}'"
    return 1
  fi
}

validate_gh_branch() {
  local br="$1"
  if [[ ! "$br" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$ ]] || [[ "$br" == *..* ]]; then
    error "错误: 无效 Git 分支 '${br}'"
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
  local s="$1" i c hex
  for (( i = 0; i < ${#s}; i++ )); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9.~_-]) printf '%s' "$c" ;;
      *)
        printf -v hex '%x' "'$c"
        printf '%%%02X' $(( 0x${hex} & 0xFF ))
        ;;
    esac
  done
}

rand_str() {
  local charset="$1" len="$2"
  local out="" chunk="" attempts=0
  while (( ${#out} < len && attempts < 16 )); do
    chunk="$( { dd if=/dev/urandom bs=128 count=1 2>/dev/null | LC_ALL=C tr -dc "$charset" || true; } )"
    out+="$chunk"
    attempts=$((attempts + 1))
  done
  out="${out:0:len}"
  if [[ ${#out} -ne "$len" ]]; then
    error "错误: 无法从 /dev/urandom 生成足够长度的随机凭据"
    return 1
  fi
  printf '%s' "$out"
}

# ------------------------------------------------------------------------------
# 配置渲染辅助 (含伪装反代防刷规则与可选 caddy-ratelimit，便于单元测试与原子写入)
# ------------------------------------------------------------------------------
render_caddyfile() {
  local domain="$1" email="$2" port="$3" mask_site="$4" user="$5" pass="$6" no_h3="$7" http_redirect="$8"
  local decoy_guard="${9:-1}" enable_ratelimit="${10:-0}"
  local servers_block="" redirect_block="" redirect_target="https://${domain}"
  local site_addrs q_email q_user q_pass q_mask
  local decoy_block="" ratelimit_block=""

  if [[ "$no_h3" == "1" ]]; then
    servers_block=$'\tservers {\n\t\tprotocols h1 h2\n\t}\n'
  fi
  if [[ "$port" == "443" ]]; then
    site_addrs=":443, ${domain}"
  else
    site_addrs=":${port}, ${domain}:${port}"
    redirect_target="https://${domain}:${port}"
  fi
  if [[ "$http_redirect" == "1" ]]; then
    redirect_block=$(cat <<EOF

:80 {
	redir ${redirect_target}{uri} permanent
}
EOF
)
  fi

  q_email="$(caddy_quote "$email")"
  q_user="$(caddy_quote "$user")"
  q_pass="$(caddy_quote "$pass")"
  q_mask="$(caddy_quote "$mask_site")"

  if [[ "$decoy_guard" == "1" ]]; then
    if [[ "$enable_ratelimit" == "1" ]]; then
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
    fi

    local decoy_static
    decoy_static=$(cat <<'DECOY_EOF'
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
DECOY_EOF
)

    decoy_block=$(cat <<EOF

		# 伪装反代防刷流量保护 (位于 forward_proxy 之后，仅作用于未认证普通访问，不影响 NaiveProxy 隧道)
		@decoy_wrong_host not host ${domain}
		respond @decoy_wrong_host 404

${decoy_static}${ratelimit_block}
EOF
)
  fi

  cat <<EOF
{
	admin off
	order forward_proxy before reverse_proxy
${servers_block}	log {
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

build_client_uri() {
  local domain="$1" port="$2" user="$3" pass="$4"
  local enc_user enc_pass
  enc_user="$(urlencode "$user")"
  enc_pass="$(urlencode "$pass")"
  printf 'naive+https://%s:%s@%s:%s?padding=1#Naive-UoT' "$enc_user" "$enc_pass" "$domain" "$port"
}

render_client_json() {
  local domain="$1" port="$2" user="$3" pass="$4"
  local j_dom j_user j_pass
  j_dom="$(json_escape "$domain")"
  j_user="$(json_escape "$user")"
  j_pass="$(json_escape "$pass")"
  cat <<EOF
{
  "type": "naive",
  "tag": "naive-uot-out",
  "server": "${j_dom}",
  "server_port": ${port},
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
EOF
}

show_help() {
  cat <<EOF
用法: sudo bash install-naive-uot.sh [选项]

操作模式:
  --menu                打开交互式状态仪表盘与管理菜单 (无参数且有终端时默认进入)
  --install             安装或重装 NaiveProxy + UoT
  --update              仅升级或回退 Caddy 二进制 (以 caddy 用户校验配置并在失败时自动回滚)
  --regen-config        基于已保存配置重新生成 /etc/caddy/Caddyfile (含伪装反代防刷规则，校验并重启，失败自动回滚)
  --export-config       导出客户端配置 (naive+https:// 链接、sing-box UoT v2 JSON、可选二维码)
  --bbr                 开启 BBR 与 UDP/QUIC 缓冲区优化
  --logs                查看 Caddy 服务状态与最近日志
  --uninstall           卸载 Caddy Naive-UoT 服务 (可配合 --purge 彻底清理配置与证书)
  -h, --help            显示此帮助信息

安装与高级选项:
  --build               强制在隔离临时目录下载并校验 Go + Caddy 补丁本地编译 (glibc 环境不修改宿主机 Go)
  --version <tag>       指定 GitHub Release 版本或标签 (默认: latest)
  --domain <domain>     绑定域名 (传入后自动进入非交互安装)
  --email <email>       ACME 证书通知邮箱 (默认: admin@<domain>)
  --port <port>         HTTPS 监听端口 (默认: 443)
  --mask <url>          伪装反向代理目标 (默认: ${DEFAULT_MASK_SITE})
  --user <username>     指定认证用户名 (默认随机生成；不能含 ':')
  --pass <password>     指定认证密码 (默认随机生成)
  --no-h3               禁用 HTTP/3 (仅 h1 h2)，释放 UDP 端口供 Hysteria2 等共存
  --enable-h3           启用 HTTP/3 (h1 h2 h3，默认)
  --http-redirect       额外添加全接口 :80 -> HTTPS 308 跳转 (注意: 裸 IP 访问 :80 会暴露域名，默认关闭)
  --no-http-redirect    关闭全接口 :80 跳转，仅使用 Caddy 原生域名级 HTTPS 自动跳转 (默认)
  --decoy-guard         启用伪装反代防刷流量保护 (Host/方法/大文件与扫描路径/爬虫/限速，默认开启)
  --no-decoy-guard      关闭伪装反代防刷保护，仅保留基础 reverse_proxy
  --no-firewall         跳过自动放行 firewalld / ufw 端口规则
  --ssh-keepalive       可选：写入 /etc/ssh/sshd_config.d/99-naive-keepalive.conf 防止 SSH 空闲断开 (默认关闭)
  --purge               配合 --uninstall 在非交互模式下同步删除 /etc/caddy、/var/lib/caddy、/var/log/caddy 与 caddy 用户
EOF
}

require_opt_arg() {
  local opt="$1" argc="$2"
  if (( argc < 2 )); then
    error "错误: 选项 ${opt} 缺少参数值"
    show_help >&2
    exit 1
  fi
}

parse_args() {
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
      --purge)
        PURGE=1
        shift
        ;;
      --version)
        require_opt_arg "$1" "$#"
        RELEASE_TAG="$2"
        shift 2
        ;;
      --domain)
        require_opt_arg "$1" "$#"
        DOMAIN="$2"
        INTERACTIVE=0
        if [[ "$ACTION" == "auto" ]]; then ACTION="install"; fi
        shift 2
        ;;
      --email)
        require_opt_arg "$1" "$#"
        EMAIL="$2"
        shift 2
        ;;
      --port)
        require_opt_arg "$1" "$#"
        PORT="$2"
        shift 2
        ;;
      --mask)
        require_opt_arg "$1" "$#"
        MASK_SITE="$2"
        shift 2
        ;;
      --user)
        require_opt_arg "$1" "$#"
        NAIVE_USER="$2"
        shift 2
        ;;
      --pass)
        require_opt_arg "$1" "$#"
        NAIVE_PASS="$2"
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
      --no-firewall)
        NO_FIREWALL=1
        shift
        ;;
      --ssh-keepalive)
        ENABLE_SSH_KEEPALIVE=1
        shift
        ;;
      -h|--help)
        show_help
        exit 0
        ;;
      *)
        error "未知参数: $1"
        show_help >&2
        exit 1
        ;;
    esac
  done
}

# ------------------------------------------------------------------------------
# 系统环境、用户、权限与服务管理
# ------------------------------------------------------------------------------
detect_init_system() {
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    printf 'systemd'
  elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
    printf 'openrc'
  else
    printf 'unknown'
  fi
}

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

caddy_has_ratelimit() {
  local bin="${1:-/usr/local/bin/caddy}"
  [[ -x "$bin" ]] && "$bin" list-modules 2>/dev/null | grep -Eq '^[[:space:]]*http\.handlers\.rate_limit([[:space:]]|$)'
}

validate_caddyfile_as_caddy() {
  local bin="$1" cfg="$2"
  ensure_caddy_user
  if command -v runuser >/dev/null 2>&1; then
    runuser -u caddy -- env HOME=/var/lib/caddy "$bin" validate --config "$cfg" --adapter caddyfile
  else
    local q_bin q_cfg
    q_bin="$(sh_quote "$bin")"
    q_cfg="$(sh_quote "$cfg")"
    su -s /bin/sh caddy -c "HOME=/var/lib/caddy exec ${q_bin} validate --config ${q_cfg} --adapter caddyfile"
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

reload_sshd() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  else
    rc-service sshd reload 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------------------
# 状态读取与配置持久化 (零 eval/source 纯键值解析 + umask 077 原子写入)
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

# 解析 Caddyfile 单行词元 (支持双引号及转义空格)，用于旧版无 .env 回退
parse_caddyfile_tokens() {
  local line="$1"
  local i=0 len=${#line} ch tok="" in_q=0 esc=0
  PARSED_TOKENS=()
  while (( i < len )); do
    ch="${line:i:1}"
    if (( esc )); then
      tok+="$ch"
      esc=0
    elif (( in_q )); then
      if [[ "$ch" == '\' ]]; then
        esc=1
      elif [[ "$ch" == '"' ]]; then
        in_q=0
      else
        tok+="$ch"
      fi
    else
      if [[ "$ch" == '"' ]]; then
        in_q=1
      elif [[ "$ch" == '#' ]] && [[ -z "$tok" ]]; then
        break
      elif [[ "$ch" =~ [[:space:]] ]]; then
        if [[ -n "$tok" ]]; then
          PARSED_TOKENS+=("$tok")
          tok=""
        fi
      else
        tok+="$ch"
      fi
    fi
    i=$((i + 1))
  done
  if [[ -n "$tok" ]]; then
    PARSED_TOKENS+=("$tok")
  fi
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
      local -a PARSED_TOKENS=()
      parse_caddyfile_tokens "$auth_line"
      if (( ${#PARSED_TOKENS[@]} >= 3 )); then
        NAIVE_USER="${PARSED_TOKENS[1]}"
        NAIVE_PASS="${PARSED_TOKENS[2]}"
      fi
    fi
    mask_line="$(grep -E '^[[:space:]]*reverse_proxy[[:space:]]+' "$CADDYFILE" | head -n1 || true)"
    if [[ -n "$mask_line" ]]; then
      local -a PARSED_TOKENS=()
      parse_caddyfile_tokens "$mask_line"
      if (( ${#PARSED_TOKENS[@]} >= 2 )); then
        MASK_SITE="${PARSED_TOKENS[1]}"
      fi
    fi
    if grep -qE 'protocols[[:space:]]+h1[[:space:]]+h2([[:space:]]|$)' "$CADDYFILE" 2>/dev/null; then
      NO_H3=1
    fi
    return 0
  fi
  return 1
}

save_config() {
  ensure_caddy_user
  install -d -o root -g caddy -m 0750 /etc/caddy
  local tmp_env
  tmp_env="$(umask 077 && mktemp /etc/caddy/.naive-uot.env.XXXXXX)"
  register_cleanup "$tmp_env"
  (
    umask 077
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
    } >"$tmp_env"
  )
  chown root:root "$tmp_env"
  chmod 0600 "$tmp_env"
  mv -f "$tmp_env" "$ENV_FILE"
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
    cert="$(find "$CERT_BASE" -type f -iname "${dom}.crt" 2>/dev/null | head -n1 || true)"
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
    local DOMAIN="" EMAIL="" PORT="443" MASK_SITE="" NAIVE_USER="" NAIVE_PASS="" NO_H3=0 HTTP_REDIRECT=0 DECOY_GUARD=1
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
# 系统依赖、防火墙、BBR 与隔离式二进制安装
# ------------------------------------------------------------------------------
install_base_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y curl git ca-certificates tar xz-utils openssl
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl git ca-certificates tar xz openssl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y curl git ca-certificates tar xz openssl
  elif command -v apk >/dev/null 2>&1; then
    apk update
    apk add --no-cache curl git ca-certificates tar xz openssl libcap-setcap 2>/dev/null \
      || apk add --no-cache curl git ca-certificates tar xz openssl libcap
  fi
}

check_port_conflicts() {
  if ! command -v ss >/dev/null 2>&1; then
    return 0
  fi
  local p proto line
  for proto in tcp udp; do
    if [[ "$proto" == "udp" && "$NO_H3" -eq 1 ]]; then
      continue
    fi
    local -a ports=("$PORT")
    if [[ "$proto" == "tcp" && "$PORT" != "80" ]]; then
      ports+=(80)
    fi
    for p in "${ports[@]}"; do
      if [[ "$proto" == "tcp" ]]; then
        line="$(ss -H -tlnp "sport = :${p}" 2>/dev/null | grep -v '"caddy"' || true)"
      else
        line="$(ss -H -ulnp "sport = :${p}" 2>/dev/null | grep -v '"caddy"' || true)"
      fi
      if [[ -n "$line" ]]; then
        warn "警告: 端口 ${p}/${proto} 当前已被其他进程占用 (可能影响 ACME 签发或 Caddy 启动):"
        printf '  %s\n' "$line" >&2
      fi
    done
  done
}

configure_firewall() {
  if [[ "$NO_FIREWALL" -eq 1 ]]; then
    info ">>> 已指定 --no-firewall，跳过防火墙规则配置。"
    return 0
  fi
  local ports_desc="80/tcp, ${PORT}/tcp"
  [[ "$NO_H3" -eq 0 ]] && ports_desc="${ports_desc}, ${PORT}/udp"

  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    info ">>> 检测到 firewalld，正在放行 IPv4/IPv6 端口 (${ports_desc})..."
    firewall-cmd --permanent --add-port=80/tcp >/dev/null
    firewall-cmd --permanent --add-port="${PORT}/tcp" >/dev/null
    if [[ "$NO_H3" -eq 0 ]]; then
      firewall-cmd --permanent --add-port="${PORT}/udp" >/dev/null
    fi
    firewall-cmd --reload >/dev/null
    success "firewalld 端口放行完成。"
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status:[[:space:]]*active'; then
    info ">>> 检测到 ufw 已启用，正在放行 IPv4/IPv6 端口 (${ports_desc})..."
    ufw allow 80/tcp >/dev/null
    ufw allow "${PORT}/tcp" >/dev/null
    if [[ "$NO_H3" -eq 0 ]]; then
      ufw allow "${PORT}/udp" >/dev/null
    fi
    success "ufw 端口放行完成。"
  else
    info ">>> 未检测到活跃的 firewalld/ufw；若宿主机或云安全组启用了 nftables/iptables，请确保放行 IPv4 & IPv6: ${ports_desc}。"
  fi
}

enable_bbr() {
  info ">>> 开启 TCP BBR 与 QUIC/UoT UDP 缓冲区优化..."
  if command -v modprobe >/dev/null 2>&1; then
    modprobe tcp_bbr 2>/dev/null || true
  fi
  if [[ -d /etc/modules-load.d ]] || [[ "$INIT_SYS" == "systemd" ]]; then
    mkdir -p /etc/modules-load.d
    printf 'tcp_bbr\n' >"$BBR_MODULES_FILE"
  elif [[ -f /etc/modules ]] && ! grep -qx 'tcp_bbr' /etc/modules 2>/dev/null; then
    printf 'tcp_bbr\n' >>/etc/modules
  fi

  mkdir -p /etc/sysctl.d
  cat >"$BBR_SYSCTL_FILE" <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 15
net.ipv4.tcp_keepalive_probes = 5
EOF
  sysctl --system >/dev/null 2>&1 || sysctl -p "$BBR_SYSCTL_FILE" >/dev/null 2>&1 || true
  local cc qd
  cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")"
  qd="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "unknown")"
  if [[ "$cc" == "bbr" ]]; then
    success "当前拥塞控制: ${cc} | 队列算法: ${qd}"
  else
    warn "警告: 当前拥塞控制仍为 '${cc}' (队列算法: ${qd})，当前内核可能未编译 tcp_bbr 模块或处于受限容器环境中。"
  fi
}

extract_go_release_info() {
  local go_json="$1" arch="$2"
  awk -v RS='}' -v arch="$arch" '
    /"filename"[[:space:]]*:[[:space:]]*"go[0-9]+\.[0-9]+(\.[0-9]+)?\.linux-/ {
      if (index($0, ".linux-" arch ".tar.gz\"") && match($0, /"filename"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
        fn = substr($0, RSTART, RLENGTH)
        sub(/^"filename"[[:space:]]*:[[:space:]]*"/, "", fn)
        sub(/"$/, "", fn)
        if (match($0, /"sha256"[[:space:]]*:[[:space:]]*"[0-9a-fA-F]+"/)) {
          sh = substr($0, RSTART, RLENGTH)
          sub(/^"sha256"[[:space:]]*:[[:space:]]*"/, "", sh)
          sub(/"$/, "", sh)
          print fn " " tolower(sh)
          exit
        }
      }
    }
  ' "$go_json"
}

build_from_source_to() {
  local out_bin="$1"
  local src_ref="$GH_BRANCH"
  if [[ "$RELEASE_TAG" != "latest" ]]; then
    src_ref="$RELEASE_TAG"
  fi
  validate_gh_repo "$GH_REPO"
  validate_gh_branch "$GH_BRANCH"
  validate_release_tag "$RELEASE_TAG"

  info ">>> 正在隔离构建目录从源码 (${GH_REPO}@${src_ref}) 编译..."
  local build_root caddy_ver use_sys_go=0
  build_root="$(mktemp -d /var/tmp/naive-uot-build.XXXXXX)"
  register_cleanup "$build_root"
  mkdir -p "$build_root/tmp" "$build_root/go" "$build_root/gopath" "$build_root/gocache"

  # 先克隆源码仓库，若 tag/分支不存在则立即快速失败
  git clone --depth 1 -b "$src_ref" "https://github.com/${GH_REPO}.git" "$build_root/forwardproxy"
  caddy_ver="$(tr -d '[:space:]' < "$build_root/forwardproxy/CADDY_VERSION")"
  if [[ ! "$caddy_ver" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$ ]]; then
    error "错误: 非法 CADDY_VERSION '${caddy_ver}'"
    return 1
  fi

  if command -v apk >/dev/null 2>&1; then
    # Alpine (musl) 不直接兼容官方 glibc Go tarball；优先推荐使用预编译静态二进制，源码构建回退使用系统 go
    warn "提示: Alpine 源码编译将通过 apk 安装 go 并启用 GOTOOLCHAIN=auto (若需零宿主变动请使用预编译 Release)。"
    command -v go >/dev/null 2>&1 || apk add --no-cache go
    use_sys_go=1
  else
    local go_json="${build_root}/go-dl.json" go_info="" go_tarball="" go_sha256=""
    curl_https "https://go.dev/dl/?mode=json" -o "$go_json"
    go_info="$(extract_go_release_info "$go_json" "$ARCH" || true)"
    read -r go_tarball go_sha256 <<<"$go_info" || true
    if [[ ! "$go_tarball" =~ ^go[0-9]+\.[0-9]+(\.[0-9]+)?\.linux-${ARCH}\.tar\.gz$ ]] || [[ ! "$go_sha256" =~ ^[0-9a-f]{64}$ ]]; then
      error "错误: 无法从 go.dev/dl/?mode=json 解析有效的 Go 安装包与 SHA256"
      return 1
    fi
    info ">>> 正在下载并校验官方 Go 工具链 (${go_tarball})..."
    curl_https "https://go.dev/dl/${go_tarball}" -o "${build_root}/${go_tarball}"
    printf '%s  %s\n' "$go_sha256" "$go_tarball" | (cd "$build_root" && sha256sum -c -)
    tar -C "$build_root" -xzf "${build_root}/${go_tarball}"
    rm -f "${build_root}/${go_tarball}" "$go_json"
  fi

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
      export GOTOOLCHAIN="auto"
      export PATH="$GOPATH/bin:$PATH"
    else
      export GOROOT="$build_root/go"
      export PATH="$GOROOT/bin:$GOPATH/bin:$PATH"
    fi

    go install "github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}"
    CGO_ENABLED=0 "$GOPATH/bin/xcaddy" build "$caddy_ver" \
      --output "$out_bin" \
      --replace "github.com/caddyserver/caddy/v2=${build_root}/.caddy-bbr" \
      --with "github.com/caddyserver/forwardproxy=${build_root}/forwardproxy" \
      --with "github.com/mholt/caddy-ratelimit"
  )
  chmod 0750 "$out_bin"
  rm -rf "$build_root"
}

fetch_or_build_caddy() {
  local dest_bin="$1"
  validate_gh_repo "$GH_REPO"
  validate_release_tag "$RELEASE_TAG"

  if [[ "$MODE" == "binary" ]]; then
    info ">>> 正在从 ${GH_REPO} Releases (${RELEASE_TAG}) 下载预编译 Caddy (${ARCH})..."
    local tmp_dir base_url ok=0 attempt
    tmp_dir="$(mktemp -d /var/tmp/naive-uot-dl.XXXXXX)"
    register_cleanup "$tmp_dir"
    base_url="https://github.com/${GH_REPO}/releases/download/${RELEASE_TAG}"
    for attempt in 1 2; do
      if curl_https "${base_url}/caddy-linux-${ARCH}" -o "${tmp_dir}/caddy-linux-${ARCH}" && \
         curl_https "${base_url}/caddy-linux-${ARCH}.sha256" -o "${tmp_dir}/caddy-linux-${ARCH}.sha256" && \
         (cd "$tmp_dir" && sha256sum -c "caddy-linux-${ARCH}.sha256"); then
        ok=1
        break
      fi
      [[ "$attempt" -eq 1 ]] && sleep 3
    done
    if [[ "$ok" -eq 1 ]]; then
      install -m 0750 "${tmp_dir}/caddy-linux-${ARCH}" "$dest_bin"
      rm -rf "$tmp_dir"
      return 0
    fi
    warn ">>> 未获取到通过校验的预编译 Release (${RELEASE_TAG}) 二进制，自动回退至隔离源码编译..."
    rm -rf "$tmp_dir"
    if ! command -v git >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
      install_base_deps
    fi
  fi
  build_from_source_to "$dest_bin"
}

install_caddy_binary() {
  local stage_dir staged_bin
  stage_dir="$(mktemp -d /var/tmp/caddy-staged.XXXXXX)"
  register_cleanup "$stage_dir"
  staged_bin="${stage_dir}/caddy"
  fetch_or_build_caddy "$staged_bin"
  ensure_caddy_user
  install -o root -g caddy -m 0750 "$staged_bin" /usr/local/bin/caddy
  rm -rf "$stage_dir"
  grant_bind_cap /usr/local/bin/caddy
}

# ------------------------------------------------------------------------------
# 客户端配置导出 (UTF-8 8-bit 百分号编码 + JSON 转义 + umask 077 + 可选二维码)
# ------------------------------------------------------------------------------
export_client_config() {
  if [[ -z "$DOMAIN" ]] || [[ -z "$NAIVE_USER" ]] || [[ -z "$NAIVE_PASS" ]]; then
    if ! load_saved_config || [[ -z "$DOMAIN" ]] || [[ -z "$NAIVE_USER" ]]; then
      error "未找到已部署的配置 (${ENV_FILE} / ${CADDYFILE})，请先执行安装。"
      return 1
    fi
  fi
  PORT="$(normalize_port "$PORT")"

  local uri client_json tmp_cred
  uri="$(build_client_uri "$DOMAIN" "$PORT" "$NAIVE_USER" "$NAIVE_PASS")"
  client_json="$(render_client_json "$DOMAIN" "$PORT" "$NAIVE_USER" "$NAIVE_PASS")"

  ensure_caddy_user
  install -d -o root -g caddy -m 0750 /etc/caddy
  tmp_cred="$(umask 077 && mktemp /etc/caddy/.naive-credentials.XXXXXX)"
  register_cleanup "$tmp_cred"
  (
    umask 077
    cat >"$tmp_cred" <<EOF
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
${client_json}
================================================================================
EOF
  )
  chown root:root "$tmp_cred"
  chmod 0600 "$tmp_cred"
  mv -f "$tmp_cred" "$CRED_FILE"
  cat "$CRED_FILE"

  if command -v qrencode >/dev/null 2>&1; then
    printf '\n%b节点二维码 (Shadowrocket 等客户端可扫码导入):%b\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 -m 2 -- "$uri"
  else
    printf '\n%b提示: 安装 qrencode 后可在终端直接显示二维码 (apt/dnf install qrencode 或 apk add libqrencode-tools)。%b\n' "$C_DIM" "$C_RESET"
  fi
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

  if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
    PORT="$(read_tty "请输入 HTTPS 监听端口 [默认: ${PORT}]: " "$PORT")"
  fi
  validate_port "$PORT"

  if [[ -z "$EMAIL" ]]; then
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      EMAIL="$(read_tty "请输入 ACME 证书通知邮箱 [默认: admin@${DOMAIN}]: " "admin@${DOMAIN}")"
    else
      EMAIL="admin@${DOMAIN}"
    fi
  fi
  validate_email "$EMAIL"

  if [[ -z "$MASK_SITE" ]]; then
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      MASK_SITE="$(read_tty "请输入反代伪装目标站点 [默认: ${DEFAULT_MASK_SITE}]: " "$DEFAULT_MASK_SITE")"
    else
      MASK_SITE="$DEFAULT_MASK_SITE"
    fi
  fi
  MASK_SITE="$(normalize_mask_site "$MASK_SITE")"

  if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
    local h3_ans
    h3_ans="$(read_tty "是否启用 HTTP/3 (QUIC, 占用 UDP ${PORT})? [Y/n]: " "y")"
    if [[ "$h3_ans" =~ ^[Nn]$ ]]; then
      NO_H3=1
    else
      NO_H3=0
    fi
  fi

  if [[ -z "$NAIVE_USER" ]]; then
    local gen_user
    gen_user="u_$(rand_str 'a-z0-9' 8)"
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      NAIVE_USER="$(read_tty "请输入认证用户名 [默认随机: ${gen_user}]: " "$gen_user")"
    else
      NAIVE_USER="$gen_user"
    fi
  fi
  validate_username "$NAIVE_USER"

  if [[ -z "$NAIVE_PASS" ]]; then
    local gen_pass
    gen_pass="$(rand_str 'A-Za-z0-9' 24)"
    if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty; then
      NAIVE_PASS="$(read_tty "请输入认证密码 [默认随机生成]: " "$gen_pass")"
    else
      NAIVE_PASS="$gen_pass"
    fi
  fi
  validate_password "$NAIVE_PASS"

  info "[1/5] 安装基础依赖、检查端口与开启 BBR + UDP 缓冲区优化..."
  install_base_deps
  check_port_conflicts
  configure_firewall
  enable_bbr

  info "[2/5] 安装 Caddy (NaiveProxy + UoT v1/v2 + sing-quic BBRv1 + caddy-ratelimit)..."
  install_caddy_binary

  info "[3/5] 初始化最小权限目录并原子生成 /etc/caddy/Caddyfile..."
  ensure_caddy_user
  install -d -o root -g caddy -m 0750 /etc/caddy
  install -d -o caddy -g caddy -m 0700 /var/lib/caddy
  install -d -o caddy -g caddy -m 0750 /var/log/caddy

  local has_rl=0
  if [[ "$DECOY_GUARD" -eq 1 ]]; then
    if caddy_has_ratelimit /usr/local/bin/caddy; then
      has_rl=1
    else
      warn "提示: 当前 Caddy 二进制未包含 caddy-ratelimit 模块，将启用基础伪装防刷规则并跳过 rate_limit (升级至最新 Release 后执行 --regen-config 即可开启限速)。"
    fi
  fi

  local tmp_cfg
  tmp_cfg="$(umask 077 && mktemp /etc/caddy/.Caddyfile.XXXXXX)"
  register_cleanup "$tmp_cfg"
  (
    umask 077
    render_caddyfile "$DOMAIN" "$EMAIL" "$PORT" "$MASK_SITE" "$NAIVE_USER" "$NAIVE_PASS" "$NO_H3" "$HTTP_REDIRECT" "$DECOY_GUARD" "$has_rl" >"$tmp_cfg"
  )
  chown root:caddy "$tmp_cfg"
  chmod 0640 "$tmp_cfg"

  # 以非特权 caddy 用户校验配置，避免 root 写入日志目录带来符号链接风险与属主错乱
  validate_caddyfile_as_caddy /usr/local/bin/caddy "$tmp_cfg" >/dev/null
  mv -f "$tmp_cfg" "$CADDYFILE"
  save_config

  if [[ "$ENABLE_SSH_KEEPALIVE" -eq 1 ]] && [[ -d /etc/ssh/sshd_config.d ]] && [[ ! -f "$SSH_KEEPALIVE_FILE" ]]; then
    cat >"$SSH_KEEPALIVE_FILE" <<'SSHEOF'
ClientAliveInterval 20
ClientAliveCountMax 6
TCPKeepAlive yes
SSHEOF
    if sshd -t 2>/dev/null; then
      reload_sshd
    else
      rm -f "$SSH_KEEPALIVE_FILE"
    fi
  fi

  info "[4/5] 注册并启动加固版 ${INIT_SYS} 服务..."
  if [[ "$INIT_SYS" == "systemd" ]]; then
    cat >/etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy with NaiveProxy + SagerNet UoT (v1/v2)
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
Environment=HOME=/var/lib/caddy
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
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
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable caddy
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
EOF
    chmod 0755 /etc/init.d/caddy
    if [[ -d /etc/logrotate.d ]] || command -v logrotate >/dev/null 2>&1; then
      mkdir -p /etc/logrotate.d
      cat >"$OPENRC_LOGROTATE_FILE" <<'LREOF'
/var/log/caddy/service.log {
    size 10M
    rotate 3
    compress
    missingok
    notifempty
    copytruncate
}
LREOF
    fi
    rc-update add caddy default
    rc-service caddy restart
  fi

  info "[5/5] 生成客户端接入凭证 (${CRED_FILE})..."
  export_client_config
}

do_update() {
  if ! svc_is_installed; then
    error "未检测到已安装的 Caddy 服务，请先执行 --install 完成初始化部署。"
    return 1
  fi

  local tag="$RELEASE_TAG"
  if [[ "$INTERACTIVE" -eq 1 ]] && has_controlling_tty && [[ "$ACTION" == "menu_update" ]]; then
    tag="$(read_tty "请输入目标 Release tag (留空更新到 latest，如 v0.11.7-uot.8): " "latest")"
  fi
  validate_release_tag "$tag"

  if [[ "$MODE" == "source" ]] || ! command -v curl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
    install_base_deps
  fi

  local prev_tag="$RELEASE_TAG"
  RELEASE_TAG="$tag"

  local stage_dir staged_bin backup_bin="/usr/local/bin/caddy.bak"
  ensure_caddy_user
  stage_dir="$(mktemp -d /var/tmp/caddy-staged.XXXXXX)"
  register_cleanup "$stage_dir"
  chown root:caddy "$stage_dir"
  chmod 0750 "$stage_dir"
  staged_bin="${stage_dir}/caddy"

  if ! fetch_or_build_caddy "$staged_bin"; then
    RELEASE_TAG="$prev_tag"
    rm -rf "$stage_dir"
    return 1
  fi
  chown root:caddy "$staged_bin"
  chmod 0750 "$staged_bin"

  if [[ -f "$CADDYFILE" ]]; then
    if ! validate_caddyfile_as_caddy "$staged_bin" "$CADDYFILE" >/dev/null 2>&1; then
      RELEASE_TAG="$prev_tag"
      rm -rf "$stage_dir"
      error "新二进制未通过现有 ${CADDYFILE} 配置校验，已中止替换以保护线上服务！"
      return 1
    fi
  fi

  if [[ -f /usr/local/bin/caddy ]]; then
    cp -af /usr/local/bin/caddy "$backup_bin"
  fi
  install -o root -g caddy -m 0750 "$staged_bin" /usr/local/bin/caddy
  rm -rf "$stage_dir"
  grant_bind_cap /usr/local/bin/caddy

  if ! svc_restart; then
    warn "重启失败，正在自动回滚旧版 Caddy 二进制..."
    if [[ -f "$backup_bin" ]]; then
      mv -f "$backup_bin" /usr/local/bin/caddy
      grant_bind_cap /usr/local/bin/caddy || true
      svc_restart || true
    fi
    RELEASE_TAG="$prev_tag"
    error "升级失败并已回滚。"
    return 1
  fi
  rm -f "$backup_bin"
  RELEASE_TAG="$prev_tag"
  success ">>> Caddy Naive-UoT 二进制 (${tag}) 已更新并重启完成！当前版本:"
  /usr/local/bin/caddy version
  if [[ -f "$CADDYFILE" ]] && ! grep -q 'decoy_ip_min' "$CADDYFILE" 2>/dev/null; then
    warn "提示: 检测到现有 ${CADDYFILE} 尚未启用伪装反代防刷保护，如需一键开启请运行 --regen-config。"
  fi
}

do_regen_config() {
  if [[ ! -x /usr/local/bin/caddy ]] || ! svc_is_installed; then
    error "未找到已安装的 Caddy 服务或 /usr/local/bin/caddy，请先执行 --install。"
    return 1
  fi

  local cli_decoy_guard="$DECOY_GUARD"
  local cli_decoy_guard_set="$DECOY_GUARD_SET"
  local cli_mask="$MASK_SITE"
  if ! load_saved_config || [[ -z "$DOMAIN" ]] || [[ -z "$NAIVE_USER" ]] || [[ -z "$NAIVE_PASS" ]]; then
    error "未能读取已保存配置 (${ENV_FILE} / ${CADDYFILE})，请先完成安装或重新安装。"
    return 1
  fi

  validate_domain "$DOMAIN"
  validate_port "$PORT"
  [[ -z "$EMAIL" ]] && EMAIL="admin@${DOMAIN}"
  validate_email "$EMAIL"
  [[ -n "$cli_mask" ]] && MASK_SITE="$cli_mask"
  [[ -z "$MASK_SITE" ]] && MASK_SITE="$DEFAULT_MASK_SITE"
  MASK_SITE="$(normalize_mask_site "$MASK_SITE")"
  validate_username "$NAIVE_USER"
  validate_password "$NAIVE_PASS"
  if [[ "$cli_decoy_guard_set" -eq 1 ]]; then
    DECOY_GUARD="$cli_decoy_guard"
  fi

  local has_rl=0
  if [[ "$DECOY_GUARD" -eq 1 ]]; then
    if caddy_has_ratelimit /usr/local/bin/caddy; then
      has_rl=1
    else
      warn "提示: 当前 Caddy 二进制未包含 caddy-ratelimit 模块，将启用基础伪装防刷规则并跳过 rate_limit (升级至最新 Release 后执行 --regen-config 即可开启限速)。"
    fi
  fi

  ensure_caddy_user
  install -d -o root -g caddy -m 0750 /etc/caddy

  local staged_cfg backup_cfg="${CADDYFILE}.bak"
  staged_cfg="$(umask 077 && mktemp /etc/caddy/.Caddyfile.staged.XXXXXX)"
  register_cleanup "$staged_cfg"
  (
    umask 077
    render_caddyfile "$DOMAIN" "$EMAIL" "$PORT" "$MASK_SITE" "$NAIVE_USER" "$NAIVE_PASS" "$NO_H3" "$HTTP_REDIRECT" "$DECOY_GUARD" "$has_rl" >"$staged_cfg"
  )
  chown root:caddy "$staged_cfg"
  chmod 0640 "$staged_cfg"

  if ! validate_caddyfile_as_caddy /usr/local/bin/caddy "$staged_cfg" >/dev/null; then
    rm -f "$staged_cfg"
    error "新生成的 Caddyfile 未通过校验，已中止替换以保护线上服务！"
    return 1
  fi

  [[ -f "$CADDYFILE" ]] && cp -af "$CADDYFILE" "$backup_cfg"
  mv -f "$staged_cfg" "$CADDYFILE"
  save_config

  # 因启用了 admin off，统一通过 svc_restart 应用新配置并在失败时自动回滚
  if ! svc_restart; then
    warn "Caddy 重启失败，正在自动回滚旧版 ${CADDYFILE}..."
    if [[ -f "$backup_cfg" ]]; then
      mv -f "$backup_cfg" "$CADDYFILE"
      chown root:caddy "$CADDYFILE"
      chmod 0640 "$CADDYFILE"
      svc_restart || true
    fi
    error "配置应用失败并已回滚。"
    return 1
  fi
  rm -f "$backup_cfg"
  success ">>> 已重新生成 ${CADDYFILE} (伪装防刷保护: $([[ "$DECOY_GUARD" -eq 1 ]] && echo "开启" || echo "关闭")) 并完成重启生效！"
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

show_diag_hint() {
  local title="$1" url="$2"
  if ! has_controlling_tty; then
    error "错误: 诊断指引仅允许在交互终端查看。"
    return 1
  fi
  warn "安全提示: 本脚本禁止以 root 权限自动 curl | bash 执行未固定哈希的第三方脚本。"
  info ">>> ${title} 手动安全执行步骤 (建议先审阅内容，并以非 root 用户运行):"
  printf '  curl -fsSL --proto '\''=https'\'' --tlsv1.2 %s -o /tmp/naive-diag.sh\n' "$(sh_quote "$url")"
  printf '  less /tmp/naive-diag.sh\n'
  printf '  bash /tmp/naive-diag.sh && rm -f /tmp/naive-diag.sh\n'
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

  rm -f /usr/local/bin/caddy /usr/local/bin/caddy.bak \
        "$BBR_SYSCTL_FILE" "$BBR_MODULES_FILE" "$OPENRC_LOGROTATE_FILE"

  if [[ -f "$SSH_KEEPALIVE_FILE" ]]; then
    rm -f "$SSH_KEEPALIVE_FILE"
    if sshd -t 2>/dev/null; then
      reload_sshd
    fi
  fi

  local do_purge="$PURGE"
  if [[ "$do_purge" -ne 1 ]] && has_controlling_tty && [[ "$INTERACTIVE" -eq 1 ]]; then
    local ans
    ans="$(read_tty "是否同时删除配置、证书、日志目录 (/etc/caddy、/var/lib/caddy、/var/log/caddy) 及 caddy 系统用户? [y/N]: " "n")"
    if [[ "$ans" =~ ^[Yy]$ ]]; then
      do_purge=1
    fi
  fi

  if [[ "$do_purge" -eq 1 ]]; then
    rm -rf /etc/caddy /var/lib/caddy /var/log/caddy
    if id -u caddy &>/dev/null; then
      if command -v userdel >/dev/null 2>&1; then
        userdel caddy 2>/dev/null || true
      elif command -v deluser >/dev/null 2>&1; then
        deluser caddy 2>/dev/null || true
      fi
    fi
    if getent group caddy >/dev/null 2>&1; then
      if command -v groupdel >/dev/null 2>&1; then
        groupdel caddy 2>/dev/null || true
      elif command -v delgroup >/dev/null 2>&1; then
        delgroup caddy 2>/dev/null || true
      fi
    fi
    success "已彻底卸载并清理所有配置、证书、日志与 caddy 用户。"
    return 0
  fi

  success "已卸载 Caddy Naive-UoT 服务 (保留 /etc/caddy、/var/lib/caddy 与 /var/log/caddy；使用 --uninstall --purge 可彻底清理)。"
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
    printf '  %b5)%b IP 质量检测命令指引 %b(IP.Check.Place)%b\n' "$C_BLUE" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %b6)%b 流媒体解锁检测命令指引 %b(RegionRestrictionCheck)%b\n' "$C_BLUE" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %b7)%b 网络质量 / 回程检测命令指引 %b(Net.Check.Place)%b\n' "$C_BLUE" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %b8)%b 查看服务状态与最近日志\n' "$C_BLUE" "$C_RESET"
    printf '  %b9)%b 卸载 NaiveProxy + UoT\n' "$C_RED" "$C_RESET"
    printf '  %b0)%b 退出\n' "$C_DIM" "$C_RESET"
    printf '%b------------------------------------------------------------%b\n' "$C_CYAN" "$C_RESET"

    local choice
    choice="$(read_tty "请选择操作 [0-9]: " "0")"
    case "$choice" in
      1)
        DOMAIN="" EMAIL="" PORT="443" MASK_SITE="" NAIVE_USER="" NAIVE_PASS=""
        NO_H3=0 HTTP_REDIRECT=0 DECOY_GUARD=1 DECOY_GUARD_SET=0
        NO_FIREWALL=0 ENABLE_SSH_KEEPALIVE=0
        MODE="binary" RELEASE_TAG="latest" INTERACTIVE=1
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
        DOMAIN="" PORT="443" MASK_SITE="" NAIVE_USER="" NAIVE_PASS="" NO_H3=0
        export_client_config || true
        pause_tty
        ;;
      4)
        enable_bbr || true
        pause_tty
        ;;
      5)
        show_diag_hint "IP 质量检测" "https://IP.Check.Place" || true
        pause_tty
        ;;
      6)
        show_diag_hint "流媒体解锁检测" "https://raw.githubusercontent.com/lmc999/RegionRestrictionCheck/main/check.sh" || true
        pause_tty
        ;;
      7)
        show_diag_hint "网络质量 / 回程检测" "https://Net.Check.Place" || true
        pause_tty
        ;;
      8)
        do_logs || true
        pause_tty
        ;;
      9)
        INTERACTIVE=1 PURGE=0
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
main() {
  trap cleanup_tmp EXIT
  parse_args "$@"

  if [[ $EUID -ne 0 ]]; then
    error "错误: 请使用 root 权限运行此脚本 (sudo bash ...)"
    exit 1
  fi

  local arch_raw
  arch_raw="$(uname -m)"
  case "$arch_raw" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      error "不支持的 CPU 架构: $arch_raw (仅支持 amd64 / arm64)"
      exit 1
      ;;
  esac

  INIT_SYS="$(detect_init_system)"
  if [[ "$INIT_SYS" == "unknown" ]]; then
    error "错误: 未检测到支持的 init 系统 (仅支持 systemd 与 OpenRC)"
    exit 1
  fi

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
}

if [[ "${NAIVE_UOT_LIB_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
