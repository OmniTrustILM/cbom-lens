FROM alpine:3.25 AS openssl-builder

RUN apk add --no-cache build-base ca-certificates curl linux-headers perl py3-coverage python3
WORKDIR /src
COPY .coveragerc ./
COPY scripts/build-bundled-openssl.py scripts/build-bundled-openssl.py
COPY scripts/licenses/musl.txt scripts/licenses/musl.txt
RUN python3 -m coverage run scripts/build-bundled-openssl.py \
    && python3 -m coverage xml -o coverage.python.xml

FROM scratch AS bundled-openssl
COPY --from=openssl-builder /src/internal/bundledopenssl/payload/ /

FROM scratch AS openssl-coverage
COPY --from=openssl-builder /src/coverage.python.xml /

########################
# Build Stage
########################
FROM golang:1.27.5-alpine3.25 AS builder

ARG VERSION=dev
ENV CGO_ENABLED=0 \
    GOFLAGS="-trimpath" \
    LDFLAGS="-s -w -X main.version=${VERSION}"

WORKDIR /src

# Better layer caching for deps
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

# Copy the rest and build
COPY . .
COPY --from=bundled-openssl / internal/bundledopenssl/payload/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -tags bundledopenssl -ldflags "${LDFLAGS}" -o /out/cbom-lens ./cmd/cbom-lens

########################
# Run Stage
########################
FROM alpine:3.25

LABEL org.opencontainers.image.authors="OmniTrust <ilm@omnitrust.com>"

# add non root user ilm
RUN apk upgrade --no-cache \
    && addgroup --system --gid 10001 ilm \
    && adduser --system --home /opt/ilm --uid 10001 --ingroup ilm ilm

COPY --from=builder /out/cbom-lens /usr/local/bin/cbom-lens

ENV LOG_LEVEL=INFO

USER 10001

ENTRYPOINT ["/usr/local/bin/cbom-lens"]
