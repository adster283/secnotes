# Stage 1: Build static Hugo site (Debian slim for official glibc hugo_extended binary)
FROM debian:bookworm-slim AS hugo-builder
ARG HUGO_VERSION=0.147.9
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="${TARGETARCH:-amd64}" \
    && curl -fsSL "https://github.com/gohugoio/hugo/releases/download/v${HUGO_VERSION}/hugo_extended_${HUGO_VERSION}_linux-${ARCH}.tar.gz" \
       | tar -xz -C /usr/local/bin hugo \
    && hugo version

WORKDIR /src
COPY hugo.yaml ./
COPY archetypes ./archetypes
COPY assets ./assets
COPY content ./content
COPY layouts ./layouts
COPY static ./static
RUN hugo --gc --minify --cleanDestinationDir

# Stage 2: Build pure-stdlib static Go binary with embedded public/
FROM golang:1.25-alpine AS go-builder
WORKDIR /src
COPY go.mod embed.go ./
COPY cmd ./cmd
COPY internal ./internal
COPY --from=hugo-builder /src/public ./public
RUN mkdir -p /data/vaults \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/secnotes ./cmd/secnotes

# Stage 3: Minimal distroless runtime (CA certs, non-root UID 65532, zero shell, zero package manager)
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go-builder --chown=65532:65532 /data /data
COPY --from=go-builder /out/secnotes /secnotes

USER 65532:65532
ENV HOST=0.0.0.0 \
    PORT=8080 \
    DATA_DIR=/data

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/secnotes", "-healthcheck"]
ENTRYPOINT ["/secnotes"]
