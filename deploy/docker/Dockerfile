# syntax=docker/dockerfile:1
#
# Multi-stage build of the Hufu headless server and client CLI.
#
# The context is the repository root, so every COPY below selects only source
# owned by this repository. The final image is distroless: there is no shell,
# package manager, or interpreter to misuse, and the process runs as an
# unprivileged user. The health probe is a compiled Go program, so the runtime
# image needs no shell to run it.
#
# Build:   docker build -f deploy/docker/Dockerfile -t hufu:local .
# Run:     see deploy/docker/compose.yaml and deploy/README.md

ARG GO_VERSION=1.27

FROM golang:${GO_VERSION}-bookworm AS builder
WORKDIR /src
ENV CGO_ENABLED=0
# Dependency layers resolve before the application source so edits rebuild fast.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
COPY migrations ./migrations
RUN mkdir -p /out/data \
 && go build -buildvcs=false -tags nogui -trimpath -ldflags '-s -w' -o /out/hufud ./cmd/hufud \
 && go build -buildvcs=false -trimpath -ldflags '-s -w' -o /out/hufu ./cmd/hufu

# The liveness probe is its own module so the server module keeps its dependency
# graph unchanged; it is still built from this repository.
COPY deploy/docker/healthcheck /src/deploy/docker/healthcheck
RUN cd /src/deploy/docker/healthcheck \
 && go build -trimpath -ldflags '-s -w' -o /out/hufu-healthcheck .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/hufud /usr/local/bin/hufud
COPY --from=builder /out/hufu /usr/local/bin/hufu
COPY --from=builder /out/hufu-healthcheck /usr/local/bin/hufu-healthcheck
# The data directory is created during the build so the unprivileged user can
# write to it on a fresh named volume without an init container or shell step.
COPY --from=builder --chown=nonroot:nonroot /out/data /data

# The listeners are bound inside the container only; publish the ports at run
# time. Both defaults are unprivileged so no capability is required.
ENV HUFU_DATA_DIR=/data \
    HUFU_ADMIN_ADDR=0.0.0.0:8443 \
    HUFU_TUNNEL_ADDR=0.0.0.0:9443

VOLUME /data
EXPOSE 8443 9443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/hufud"]
CMD ["serve", "--web"]
# The probe pins the Admin TLS identity the server persisted, then requires the
# documented anonymous CSRF bootstrap to answer. No shell is involved.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/hufu-healthcheck"]
