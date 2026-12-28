# ZDS Core server image.
#
# Builds as a static, CGO-free binary with zero external private module requirements.
#
#   docker build --build-arg VERSION=v1.0.1 -t zds-core .
#   docker run -d -p 127.0.0.1:8443:8443 -v zds-data:/data --name zds zds-core
#   docker exec zds zds-core apikey show     # dashboard/API login key
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" -o /out/zds-core .

FROM alpine:3.24.4
RUN apk add --no-cache nmap ca-certificates && mkdir -p /data && chmod 700 /data
COPY --from=builder /out/zds-core /usr/local/bin/zds-core

# All state under the volume. A container must listen on all interfaces to be
# reachable, so the bind is explicit, and TLS is on (the pin is printed at
# start and stays stable across restarts because the identity is stored in
# /data/tls).
ENV ZDS_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8443

ENTRYPOINT ["zds-core"]
CMD ["serve", "--bind", "0.0.0.0", "--port", "8443", "--tls"]
