ARG PREVIOUS_IMAGE=ghcr.io/r-sharin/nginx-auto-ssl:0.4.0@sha256:7cc25e4942bd4283dfe78f0f41bd6079d83d53cb28ca96b9e1a5214903eee1e5
ARG TEST_IMAGE=nginx-auto-ssl:dev
FROM ${PREVIOUS_IMAGE} AS previous
FROM ${TEST_IMAGE}
COPY --from=previous /opt/nginx-auto-ssl/ /opt/previous/
