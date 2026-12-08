FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download || true

COPY . .
RUN go mod tidy

# Build Master binary for container architecture
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/waffer-master ./cmd/master

# Cross-compile lightweight Agent binaries for Linux & Windows
RUN mkdir -p /out/downloads && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /out/downloads/waffer-agent-linux-amd64 ./cmd/agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o /out/downloads/waffer-agent-linux-arm64 ./cmd/agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o /out/downloads/waffer-agent-windows-amd64.exe ./cmd/agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o /out/downloads/waffer-agent-windows-arm64.exe ./cmd/agent

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app

COPY --from=builder /out/waffer-master /app/waffer-master
COPY --from=builder /out/downloads /app/downloads

RUN mkdir -p /app/data

ENV WAFFER_LISTEN=:9090 \
    WAFFER_DATA_DIR=/app/data \
    WAFFER_DOWNLOADS_DIR=/app/downloads

EXPOSE 9090
VOLUME ["/app/data"]

ENTRYPOINT ["/app/waffer-master"]
