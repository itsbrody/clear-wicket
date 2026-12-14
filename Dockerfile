# SPDX-License-Identifier: Apache-2.0
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /clear-wicket ./cmd/clear-wicket
RUN mkdir /data && chown 65534:65534 /data

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/itsbrody/clear-wicket"
LABEL org.opencontainers.image.description="TOTP forward-auth for Traefik"
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /clear-wicket /clear-wicket
COPY --from=builder --chown=65534:65534 /data /data
USER 65534:65534
EXPOSE 4181
# HEALTHCHECK --interval=5m --timeout=3s CMD ["/clear-wicket", "healthcheck"]
ENTRYPOINT ["/clear-wicket"]
