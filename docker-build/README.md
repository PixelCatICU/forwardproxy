# caddy-naive-uot Docker Build

Multi-stage Docker image building Caddy v2 (`CADDY_VERSION`) with `caddy-sing-quic-bbrv1.patch`, `caddy-read-idle-timeout.patch`, and the local `forwardproxy` (`naive-uot`) plugin supporting NaiveProxy padding and SagerNet UoT v1/v2.

## Build

Run from the **repository root** (required so the Docker build context includes `CADDY_VERSION`, the `caddy-*.patch` files, and the Go plugin source):

```bash
docker build -f docker-build/Dockerfile -t caddy-naive-uot .
```

## Run

Publish TCP `80`, TCP `443`, and UDP `443` (for HTTP/3 QUIC), and persist `/data` for ACME certificates:

```bash
./docker-build/run.sh -d --name caddy-naive-uot --restart unless-stopped \
  -e SITE_ADDRESS=proxy.example.com \
  -e TLS_EMAIL=admin@example.com \
  -e PROXY_USERNAME=myuser \
  -e PROXY_PASSWORD=mypassword \
  -e MASK_SITE=https://fedoraproject.org \
  -v caddy_data:/data \
  -v caddy_config:/config
```

See `./docker-build/run.sh --help` for all supported environment variables and custom `Caddyfile` mounting.
