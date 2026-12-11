FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /rootfs/usr/local/bin/t3-mesh-hub ./cmd/t3-mesh-hub \
    && mkdir -p /rootfs/run/t3-mesh

# The hub listens on 8443 (agents, enrollment), 8080 (viewers) and 9090 (ops:
# status, alerts, probes and the internal /metrics endpoint). /run/t3-mesh holds the admin socket used by `t3-mesh-hub
# enroll-token`; in Kubernetes mount an emptyDir there (with fsGroup 65532 so the
# nonroot user can write to it). The root filesystem can stay read-only.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build --chown=65532:65532 /rootfs/ /
USER 65532:65532
EXPOSE 8443 8080 9090
ENTRYPOINT ["/usr/local/bin/t3-mesh-hub"]
LABEL org.opencontainers.image.source="https://github.com/zekihan/t3-mesh" \
      org.opencontainers.image.title="t3-mesh hub" \
      org.opencontainers.image.description="Hub of the t3-mesh private mesh between T3 machines"
