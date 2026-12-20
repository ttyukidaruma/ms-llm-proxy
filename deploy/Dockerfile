# syntax=docker/dockerfile:1

FROM golang:1.27 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/foundry-proxy ./cmd/foundry-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/foundry-proxy /usr/local/bin/foundry-proxy

EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/foundry-proxy"]
CMD ["serve", "--config", "/etc/foundry-proxy/config.json"]
