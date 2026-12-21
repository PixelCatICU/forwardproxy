#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="${IMAGE_NAME:-caddy-naive-uot}"

print_help() {
  cat <<'EOF'
All arguments to this script are passed directly to `docker run`.
Configure the Caddy v2 + NaiveProxy + UoT container with env vars or volumes:

  Domain & TLS:
    -e SITE_ADDRESS=proxy.example.com
    -e TLS_EMAIL=admin@example.com
    -e PORT=443

  Proxy authentication (required for probe_resistance):
    -e PROXY_USERNAME=<user> -e PROXY_PASSWORD=<pass>

  Masquerade reverse proxy target (default: https://fedoraproject.org):
    -e MASK_SITE=https://fedoraproject.org

  Probe resistance (enabled by default when PROXY_USERNAME is set):
    -e PROBE_RESISTANT=true [-e SECRET_LINK=secret.example.com]

  Disable HTTP/3 QUIC (release UDP 443):
    -e NO_H3=true

  Provide a custom Caddyfile (overrides env-based generation):
    -v /path/to/Caddyfile:/etc/caddy/Caddyfile:ro

  Persist ACME certificates and Caddy config across restarts:
    -v /path/to/caddy-data:/data -v /path/to/caddy-config:/config

  Additional Docker options (e.g. restart policy, detached mode):
    -d --restart unless-stopped
EOF
}

case "${1:-}" in
  help|--help|-h)
    print_help
    exit 0
    ;;
esac

exec docker run \
  -p 80:80/tcp \
  -p 443:443/tcp \
  -p 443:443/udp \
  "$@" \
  "${IMAGE_NAME}"
