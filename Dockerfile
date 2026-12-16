# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/free-tunnel-controller ./cmd/free-tunnel-controller \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/free-tunnel-server ./cmd/free-tunnel-server

# =============================================================================
# Controller image (Control Plane: bbolt, GitHub auth, RBAC, CNAME, gRPC server)
# =============================================================================
FROM alpine:3.21 AS controller

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 freetunnel \
    && mkdir -p /data \
    && chown -R freetunnel:freetunnel /data

COPY --from=builder /out/free-tunnel-controller /usr/local/bin/free-tunnel-controller

USER freetunnel
WORKDIR /data

VOLUME ["/data"]

EXPOSE 4040 50051

ENTRYPOINT ["/usr/local/bin/free-tunnel-controller"]
CMD ["--db=/data/free-tunnel.db", "--http-addr=:4040", "--grpc-addr=:50051"]

# =============================================================================
# Tunnel Server image (Data Plane: gRPC client, yamux terminator, HTTP/HTTPS proxy)
# =============================================================================
FROM alpine:3.21 AS tunnel-server

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 freetunnel \
    && mkdir -p /data/certs \
    && chown -R freetunnel:freetunnel /data

COPY --from=builder /out/free-tunnel-server /usr/local/bin/free-tunnel-server

USER freetunnel
WORKDIR /data

VOLUME ["/data/certs"]

EXPOSE 4041 8080 8443

ENTRYPOINT ["/usr/local/bin/free-tunnel-server"]
CMD ["--controller-grpc=controller:50051", "--tunnel-addr=:4041", "--http-addr=:8080", "--https-addr=:8443", "--self-signed"]
