#!/bin/sh
set -eu

CADDYFILE="${CADDYFILE:-/etc/caddy/Caddyfile}"
SITE_ADDRESS="${SITE_ADDRESS:-localhost}"
PORT="${PORT:-443}"
TLS_EMAIL="${TLS_EMAIL:-}"
MASK_SITE="${MASK_SITE:-https://fedoraproject.org}"
PROXY_USERNAME="${PROXY_USERNAME:-}"
PROXY_PASSWORD="${PROXY_PASSWORD:-}"
PROBE_RESISTANT="${PROBE_RESISTANT:-true}"
SECRET_LINK="${SECRET_LINK:-}"
NO_H3="${NO_H3:-false}"

err() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

reject_unsafe() {
    label="$1"
    val="$2"
    nl="$(printf '\n_')"
    nl="${nl%_}"
    # Reject newlines (grep scans line-by-line and strips '\n') and Caddy {$ENV} placeholders
    case "$val" in
        *"$nl"*) err "${label} must not contain newline characters" ;;
        *'{$'*)  err "${label} must not contain Caddy placeholder '{\$'" ;;
    esac
    # Reject remaining ASCII control characters (CR, tab, 0x01-0x1f, 0x7f)
    if printf '%s' "$val" | LC_ALL=C grep -q '[[:cntrl:]]'; then
        err "${label} must not contain control characters"
    fi
}

caddy_quote() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/"/' -e 's/$/"/'
}

normalize_port() {
    raw="$1"
    case "$raw" in
        ''|*[!0-9]*) err "invalid PORT '${raw}'" ;;
    esac
    stripped="$(printf '%s' "$raw" | sed 's/^0*//')"
    if [ -z "$stripped" ] || [ "${#stripped}" -gt 5 ]; then
        err "invalid PORT '${raw}'"
    fi
    if [ "$stripped" -lt 1 ] || [ "$stripped" -gt 65535 ]; then
        err "invalid PORT '${raw}'"
    fi
    printf '%s' "$stripped"
}

validate_inputs() {
    PORT="$(normalize_port "$PORT")"

    reject_unsafe "SITE_ADDRESS" "$SITE_ADDRESS"
    if ! printf '%s' "$SITE_ADDRESS" | LC_ALL=C grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)$'; then
        err "invalid SITE_ADDRESS '${SITE_ADDRESS}'"
    fi

    if [ -n "$TLS_EMAIL" ]; then
        reject_unsafe "TLS_EMAIL" "$TLS_EMAIL"
        case "$TLS_EMAIL" in
            *[[:space:]]*) err "invalid TLS_EMAIL '${TLS_EMAIL}'" ;;
        esac
    fi

    reject_unsafe "MASK_SITE" "$MASK_SITE"
    case "$MASK_SITE" in
        http://*|https://*) ;;
        *) MASK_SITE="https://${MASK_SITE}" ;;
    esac
    MASK_SITE="${MASK_SITE%/}"
    if ! printf '%s' "$MASK_SITE" | LC_ALL=C grep -Eq '^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$'; then
        err "invalid MASK_SITE '${MASK_SITE}' (must be scheme://host[:port] with no path)"
    fi
    mask_authority="${MASK_SITE#*://}"
    case "$mask_authority" in
        \[*\]:*)
            normalize_port "${mask_authority##*:}" >/dev/null
            ;;
        \[*\])
            ;;
        *:*)
            normalize_port "${mask_authority##*:}" >/dev/null
            ;;
    esac

    if [ -n "$PROXY_USERNAME" ]; then
        reject_unsafe "PROXY_USERNAME" "$PROXY_USERNAME"
        case "$PROXY_USERNAME" in
            *:*) err "PROXY_USERNAME must not contain ':'" ;;
        esac
        if [ -z "$PROXY_PASSWORD" ]; then
            err "PROXY_PASSWORD must be set when PROXY_USERNAME is provided"
        fi
        reject_unsafe "PROXY_PASSWORD" "$PROXY_PASSWORD"
    fi

    if [ -n "$SECRET_LINK" ]; then
        reject_unsafe "SECRET_LINK" "$SECRET_LINK"
        case "$SECRET_LINK" in
            *[[:space:]]*) err "SECRET_LINK must not contain whitespace" ;;
        esac
    fi
}

generate_caddyfile() {
    validate_inputs

    cfg_dir="$(dirname "${CADDYFILE}")"
    mkdir -p "${cfg_dir}"

    if [ "$PORT" = "443" ]; then
        site_addrs=":443, ${SITE_ADDRESS}"
    else
        site_addrs=":${PORT}, ${SITE_ADDRESS}:${PORT}"
    fi

    q_mask="$(caddy_quote "$MASK_SITE")"
    tmp_cfg="${CADDYFILE}.tmp.$$"

    (
        umask 077
        {
            printf '{\n'
            printf '\tadmin off\n'
            printf '\torder forward_proxy before reverse_proxy\n'
            if [ "$NO_H3" = "true" ] || [ "$NO_H3" = "1" ]; then
                printf '\tservers {\n\t\tprotocols h1 h2\n\t}\n'
            fi
            printf '}\n\n'

            printf '%s {\n' "$site_addrs"
            if [ -n "$TLS_EMAIL" ]; then
                printf '\ttls %s\n' "$(caddy_quote "$TLS_EMAIL")"
            fi
            printf '\tforward_proxy {\n'
            if [ -n "$PROXY_USERNAME" ]; then
                printf '\t\tbasic_auth %s %s\n' "$(caddy_quote "$PROXY_USERNAME")" "$(caddy_quote "$PROXY_PASSWORD")"
            fi
            printf '\t\thide_ip\n'
            printf '\t\thide_via\n'
            if [ "$PROBE_RESISTANT" = "true" ] || [ "$PROBE_RESISTANT" = "1" ]; then
                if [ -n "$PROXY_USERNAME" ]; then
                    if [ -n "$SECRET_LINK" ]; then
                        printf '\t\tprobe_resistance %s\n' "$(caddy_quote "$SECRET_LINK")"
                    else
                        printf '\t\tprobe_resistance\n'
                    fi
                fi
            fi
            printf '\t}\n'
            printf '\treverse_proxy %s {\n' "$q_mask"
            printf '\t\theader_up Host {http.reverse_proxy.upstream.host}\n'
            printf '\t}\n'
            printf '}\n'
        } >"${tmp_cfg}"
    )

    chmod 0600 "${tmp_cfg}"
    mv -f "${tmp_cfg}" "${CADDYFILE}"
}

if [ "${DOCKER_GEN_DRY_RUN:-0}" = "1" ]; then
    generate_caddyfile
    exit 0
fi

if [ -f "${CADDYFILE}" ]; then
    echo "Using provided Caddyfile: ${CADDYFILE}"
else
    echo "Caddyfile not provided; generating Caddy v2 NaiveProxy + UoT config at ${CADDYFILE}"
    generate_caddyfile
fi

/usr/local/bin/caddy validate --config "${CADDYFILE}" --adapter caddyfile >/dev/null
exec /usr/local/bin/caddy run --config "${CADDYFILE}" --adapter caddyfile "$@"
