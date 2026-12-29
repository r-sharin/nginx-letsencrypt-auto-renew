ARG PREVIOUS_IMAGE=ghcr.io/r-sharin/nginx-auto-ssl:0.3.2@sha256:6406a443cdd5abea2a0bd5cccc89e01a1ab5496dc3b36a5c268b6abea286bb8d
ARG TEST_IMAGE=nginx-auto-ssl:dev
FROM ${PREVIOUS_IMAGE} AS previous
FROM ${TEST_IMAGE}
COPY --from=previous /opt/nginx-auto-ssl/ /opt/previous/
