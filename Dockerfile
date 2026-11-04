# syntax=docker/dockerfile:1.7
#
# sangsec runtime image
# ======================
#
# Multi-stage musl/Alpine. sangsec is a library crate plus a feature-
# gated `talon` MILTER binary; the default Dockerfile builds the lib
# + skeleton bin (no milter) so the image can run on hardened
# systems where tokio's full feature set (used by indymilter) isn't
# needed.
#
# Build:
#   docker build -t sangsec:latest --build-arg BINARY=talon \
#       --build-arg FEATURES=milter .
#   docker build -t sangsec-lib:latest --build-arg BINARY=sangsec .
#
# Cross-compile: TARGET=x86_64-unknown-linux-musl

ARG RUST_BUILDER_IMAGE=rust:1.88-alpine
ARG RUNTIME_IMAGE=alpine:3.20
ARG BINARY=sangsec
ARG FEATURES=""
ARG TARGET=x86_64-unknown-linux-musl

# ----------------------------------------------------------------------------
# Stage 1: builder
# ----------------------------------------------------------------------------
FROM ${RUST_BUILDER_IMAGE} AS builder

# ARGs declared before the first FROM are only visible to FROM. Redeclare
# the ones this stage uses, or they expand to empty strings below.
ARG BINARY
ARG FEATURES
ARG TARGET

# sangsec's heavy native chain is hashtrinity + modelfold + verdict
# (each vendored pure-Rust, but they pull in rand/rayon/etc. that
# emit code under `cfg` flags we don't want to chase on Alpine).
# Static openssl is for the `ring` musl build path even though
# sangsec itself doesn't depend on ring — downstream consumers do.
# Alpine package versions are left floating so the builder picks up security
# fixes between rust:*-alpine releases; pinning them would break on each one.
# hadolint ignore=DL3018
RUN apk add --no-cache \
        build-base \
        pkgconfig \
        openssl-dev \
        openssl-libs-static \
        git \
        ca-certificates \
    && update-ca-certificates

WORKDIR /build

ENV CARGO_TARGET_DIR=/build/target
ENV CC_x86_64_unknown_linux_musl=musl-gcc
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc

# Pre-cache deps.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin && echo 'fn main(){}' > src/lib.rs && \
    echo 'fn main(){}' > src/bin/talon.rs && \
    cargo build --release --target "${TARGET}" --locked && \
    rm -rf src "target/${TARGET}/release/deps/sangsec"*

# Real source.
COPY . .

# Build the lib always. The default bin comes from `cargo build` if
# the package has a default bin; sangsec is lib-only, so we always
# invoke the optional talon bin with the milter feature when
# BINARY=talon, otherwise skip the bin step.
RUN if [ "${BINARY}" = "talon" ]; then \
        cargo build --release --target "${TARGET}" --locked \
            --features "${FEATURES:-milter}" --bin talon && \
        cp "target/${TARGET}/release/talon" /usr/local/bin/talon && \
        strip /usr/local/bin/talon; \
    fi

# SBOM (always emitted for the lib so the image has an attestation
# regardless of which bin is built).
RUN cargo install --locked cargo-cyclonedx --no-default-features || true
# The share dir must exist even when the SBOM step is skipped, so the runtime
# COPY below always has a source.
RUN mkdir -p /usr/local/share && \
    if command -v cargo-cyclonedx >/dev/null; then \
        cargo cyclonedx --format json \
            --target "${TARGET}" \
            --override-filename "/usr/local/share/${BINARY}.cdx.json" || true; \
    fi

# ----------------------------------------------------------------------------
# Stage 2: runtime
# ----------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime

ARG BINARY

# hadolint ignore=DL3018
RUN apk add --no-cache \
        ca-certificates \
        tzdata \
        libgcc \
    && update-ca-certificates

COPY --from=builder /usr/local/bin/${BINARY} /usr/local/bin/
COPY --from=builder /usr/local/share/ /usr/local/share/

RUN addgroup -g 65532 sangsec 2>/dev/null || true; \
    adduser -u 65532 -G sangsec -s /sbin/nologin -D sangsec 2>/dev/null || true
USER 65532:65532

# Default to running the lib path; a consumer who wants the bin
# overrides CMD. The talon bin is RFC-6376 / RFC-5965 (Sendmail
# MILTER) — won't fit in `cmd --help`.
ENTRYPOINT ["/usr/local/bin/sangsec"]
CMD ["--help"]

# ----------------------------------------------------------------------------
# OCI labels
# ----------------------------------------------------------------------------
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown
ARG IMAGE_VERSION=dev

LABEL org.opencontainers.image.title="${BINARY}" \
      org.opencontainers.image.description="sangsec — SecRule library + talon MILTER adapter" \
      org.opencontainers.image.source="https://github.com/Ptyktos/sangsec" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.vendor="Ptyktos" \
      org.opencontainers.image.base.image="alpine:3.20"
