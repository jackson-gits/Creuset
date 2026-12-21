FROM nginx:1.31-alpine

LABEL org.opencontainers.image.title="creuset-edge-proxy" \
      org.opencontainers.image.description="Optional TLS and rate-limiting edge reverse proxy for Creuset router" \
      org.opencontainers.image.source="https://github.com/jackson-gits/Creuset" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY default.conf.template /etc/nginx/templates/default.conf.template
COPY --chmod=0755 05-edge-validate.envsh /docker-entrypoint.d/05-edge-validate.envsh
