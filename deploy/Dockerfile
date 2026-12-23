# syntax=docker/dockerfile:1

FROM golang:1.27 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o /out/foundry-proxy ./cmd/foundry-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/foundry-proxy /usr/local/bin/foundry-proxy

EXPOSE 8443
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/foundry-proxy", "healthcheck", "--url", "https://127.0.0.1:8443/readyz"]
ENTRYPOINT ["/usr/local/bin/foundry-proxy"]
CMD ["serve", "--config", "/etc/foundry-proxy/config.json"]
