ARG NODE_IMAGE=node:26-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f
ARG NGINX_IMAGE=nginx:1.30.9-alpine3.24-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
FROM ${NODE_IMAGE} AS runtime-node
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY src/ src/
RUN npm run build && npm prune --omit=dev --ignore-scripts --no-audit --no-fund

FROM ${NGINX_IMAGE}
LABEL org.opencontainers.image.title="nginx-auto-ssl" \
      org.opencontainers.image.description="NGINX with automatic ACME HTTP-01 renewal and external certificate management" \
      org.opencontainers.image.source="https://github.com/r-sharin/nginx-letsencrypt-auto-renew"
ENV NJS_VERSION=1.0.2 NJS_RELEASE=1
RUN apk add --no-cache libstdc++ libgcc libatomic openssl ca-certificates
RUN mkdir -p /opt/nginx-auto-ssl && cp /etc/nginx/nginx.conf /opt/nginx-auto-ssl/original.conf
COPY --from=runtime-node /usr/local/bin/node /usr/local/bin/node
COPY --from=build /app/node_modules/ /opt/nginx-auto-ssl/node_modules/
COPY --from=build /app/dist/ /opt/nginx-auto-ssl/dist/
COPY package.json docker/nginx.conf /opt/nginx-auto-ssl/
COPY --chmod=755 docker/nginx-auto-ssl /usr/local/bin/nginx-auto-ssl
RUN node --version && nginx-auto-ssl version
EXPOSE 80 443
STOPSIGNAL SIGQUIT
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["nginx-auto-ssl", "health"]
ENTRYPOINT ["nginx-auto-ssl"]
CMD ["start"]
