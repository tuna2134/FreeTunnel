# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/free-tunnel-admin ./cmd/free-tunnel-admin

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 freetunnel \
    && mkdir -p /data/certs \
    && chown -R freetunnel:freetunnel /data

COPY --from=builder /out/free-tunnel-admin /usr/local/bin/free-tunnel-admin

USER freetunnel
WORKDIR /data

VOLUME ["/data"]

EXPOSE 4040 8080 8443

ENTRYPOINT ["/usr/local/bin/free-tunnel-admin"]
CMD ["server", "--db", "/data/free-tunnel.db", "--control-addr", ":4040", "--http-addr", ":8080", "--https-addr", ":8443", "--self-signed"]
