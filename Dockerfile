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
# Controller image (Control Plane VM)
# Ports: full/admin HTTP :8000, internal gRPC :50051, and public general-user HTTP :80 / HTTPS :443
# =============================================================================
FROM alpine:3.21 AS controller

RUN apk add --no-cache ca-certificates tzdata libcap \
    && adduser -D -H -u 10001 freetunnel \
    && mkdir -p /data/certs \
    && chown -R freetunnel:freetunnel /data

COPY --from=builder /out/free-tunnel-controller /usr/local/bin/free-tunnel-controller
RUN setcap cap_net_bind_service=+ep /usr/local/bin/free-tunnel-controller

USER freetunnel
WORKDIR /data

VOLUME ["/data"]

EXPOSE 8000 50051 80 443

ENTRYPOINT ["/usr/local/bin/free-tunnel-controller"]
CMD ["--db=/data/free-tunnel.db", "--http-addr=:8000", "--grpc-addr=:50051", "--public-http-addr=:80", "--public-https-addr=:443", "--autocert-dir=/data/certs", "--self-signed"]

# =============================================================================
# Tunnel Server image (Data Plane Edge VM)
# Ports: HTTP :8000, internal EdgeService gRPC :50051, and public HTTP :80 / HTTPS :443
# =============================================================================
FROM alpine:3.21 AS tunnel-server

RUN apk add --no-cache ca-certificates tzdata libcap \
    && adduser -D -H -u 10001 freetunnel \
    && mkdir -p /data/certs \
    && chown -R freetunnel:freetunnel /data

COPY --from=builder /out/free-tunnel-server /usr/local/bin/free-tunnel-server
RUN setcap cap_net_bind_service=+ep /usr/local/bin/free-tunnel-server

USER freetunnel
WORKDIR /data

VOLUME ["/data/certs"]

EXPOSE 8000 50051 80 443

ENTRYPOINT ["/usr/local/bin/free-tunnel-server"]
CMD ["--controller-grpc=controller:50051", "--http-addr=:8000", "--grpc-addr=:50051", "--public-http-addr=:80", "--public-https-addr=:443", "--self-signed"]
