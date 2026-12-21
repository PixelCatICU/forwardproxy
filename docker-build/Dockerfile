# Build from the repository root:
#   docker build -f docker-build/Dockerfile -t caddy-naive-uot .

FROM golang:1.26-alpine AS builder

ARG XCADDY_VERSION=v0.4.7

RUN apk add --no-cache git ca-certificates

WORKDIR /src
COPY . /src/forwardproxy

RUN set -eux; \
    CADDY_VER="$(tr -d '[:space:]' < /src/forwardproxy/CADDY_VERSION)"; \
    git clone --depth 1 -b "${CADDY_VER}" https://github.com/caddyserver/caddy.git /src/.caddy-bbr; \
    git -C /src/.caddy-bbr apply \
      /src/forwardproxy/caddy-sing-quic-bbrv1.patch \
      /src/forwardproxy/caddy-read-idle-timeout.patch; \
    go install "github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}"; \
    mkdir -p /out; \
    CGO_ENABLED=0 "$(go env GOPATH)/bin/xcaddy" build "${CADDY_VER}" \
      --output /out/caddy \
      --replace "github.com/caddyserver/caddy/v2=/src/.caddy-bbr" \
      --with "github.com/caddyserver/forwardproxy=/src/forwardproxy" \
      --with "github.com/mholt/caddy-ratelimit"

FROM alpine:3.21

LABEL description="Caddy v2 + NaiveProxy (sing-quic BBRv1) + SagerNet UoT (v1/v2)"

RUN set -eux; \
    apk add --no-cache ca-certificates libcap tzdata; \
    addgroup -S caddy; \
    adduser -S -D -H -h /data -s /sbin/nologin -G caddy caddy; \
    mkdir -p /etc/caddy /data /config /var/log/caddy; \
    chown -R caddy:caddy /etc/caddy /data /config /var/log/caddy; \
    chmod 0750 /etc/caddy /var/log/caddy; \
    chmod 0700 /data /config

COPY --from=builder /out/caddy /usr/local/bin/caddy
COPY --chmod=0755 docker-build/gen_caddyfile_and_start.sh /usr/local/bin/gen_caddyfile_and_start.sh

RUN chown root:caddy /usr/local/bin/caddy && \
    chmod 0750 /usr/local/bin/caddy && \
    setcap cap_net_bind_service=+ep /usr/local/bin/caddy

ENV XDG_DATA_HOME=/data \
    XDG_CONFIG_HOME=/config \
    HOME=/data

VOLUME ["/data", "/config"]

EXPOSE 80/tcp 443/tcp 443/udp

USER caddy

ENTRYPOINT ["/usr/local/bin/gen_caddyfile_and_start.sh"]
