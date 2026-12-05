# syntax=docker/dockerfile:1

# ---- frontend ----
FROM node:26-alpine AS web
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- backend ----
FROM golang:1.27-alpine AS api
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
COPY --from=web /app/dist/ ./internal/webui/dist/
ARG VERSION=1.0.0
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/certgiver ./cmd/certgiver

# ---- runtime ----
FROM alpine:3.24
ARG VERSION=1.0.0
LABEL org.opencontainers.image.title="CertGiver" \
      org.opencontainers.image.description="Self-hosted private certificate authority with web UI" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/missingtools-dev/certgiver" \
      org.opencontainers.image.url="https://hub.docker.com/r/missingtools/certgiver" \
      org.opencontainers.image.documentation="https://github.com/missingtools-dev/certgiver#readme"
RUN apk add --no-cache openssl ca-certificates tzdata \
 && addgroup -S -g 10001 certgiver && adduser -S -D -H -u 10001 -G certgiver certgiver \
 && mkdir -p /data && chown certgiver:certgiver /data && chmod 700 /data
COPY --from=api /out/certgiver /usr/local/bin/certgiver
USER certgiver
ENV DATA_DIR=/data LISTEN_PORT=8443
VOLUME ["/data"]
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1:${LISTEN_PORT}/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/certgiver"]
