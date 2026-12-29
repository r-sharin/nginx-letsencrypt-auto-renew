ARG PREVIOUS_IMAGE=ghcr.io/r-sharin/nginx-auto-ssl:0.3.3@sha256:362160104cc7206070ffd1e64abac4854628892b5a53ef8933cb05aff85f4a1d
ARG TEST_IMAGE=nginx-auto-ssl:dev
FROM ${PREVIOUS_IMAGE} AS previous
FROM ${TEST_IMAGE}
COPY --from=previous /opt/nginx-auto-ssl/ /opt/previous/
