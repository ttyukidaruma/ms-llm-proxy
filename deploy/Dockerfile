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
# Healthcheck settings can be customized at runtime via environment variables
# (distroless has no shell):
#   FOUNDRY_PROXY_HEALTHCHECK_URL         (default: https://127.0.0.1:8443/readyz)
#   FOUNDRY_PROXY_HEALTHCHECK_CA_FILE     (optional custom Root CA PEM)
#   FOUNDRY_PROXY_HEALTHCHECK_SERVER_NAME (optional TLS ServerName for cert verification)
#   FOUNDRY_PROXY_HEALTHCHECK_CLIENT_CERT (optional mTLS client cert PEM)
#   FOUNDRY_PROXY_HEALTHCHECK_CLIENT_KEY  (optional mTLS client key PEM)
#   FOUNDRY_PROXY_HEALTHCHECK_TIMEOUT     (default: 5s; if raised above 5s, also override
#                                          Docker's HEALTHCHECK --timeout / compose healthcheck.timeout)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/foundry-proxy", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/foundry-proxy"]
CMD ["serve", "--config", "/etc/foundry-proxy/config.json"]
