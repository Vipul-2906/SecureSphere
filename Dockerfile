# --------------------------------------------------
# Stage 1: Download and verify static security tools
# --------------------------------------------------
FROM python:3.12-slim-trixie AS tools

ARG GITLEAKS_VERSION=8.30.1
ARG OSV_SCANNER_VERSION=2.7.1
ARG SYFT_VERSION=1.57.1
ARG COSIGN_VERSION=3.1.6
ARG TRIVY_VERSION=0.77.0
ARG OPA_VERSION=1.23.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) gitleaks_arch="x64" ;; \
      arm64) gitleaks_arch="arm64" ;; \
      *) echo "Unsupported architecture: $arch"; exit 1 ;; \
    esac; \
    archive="gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz"; \
    base_url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"; \
    curl --fail --silent --show-error --location \
      "${base_url}/${archive}" -o "/tmp/${archive}"; \
    curl --fail --silent --show-error --location \
      "${base_url}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
      -o /tmp/gitleaks_checksums.txt; \
    grep -E "^[0-9a-f]{64}[[:space:]]+${archive}$" \
      /tmp/gitleaks_checksums.txt > /tmp/gitleaks-checksum.txt; \
    test "$(wc -l < /tmp/gitleaks-checksum.txt)" -eq 1; \
    (cd /tmp && sha256sum --check /tmp/gitleaks-checksum.txt); \
    tar -xzf "/tmp/${archive}" -C /tmp gitleaks; \
    install -m 0755 /tmp/gitleaks /usr/local/bin/gitleaks; \
    gitleaks version; \
    rm -f /tmp/gitleaks "/tmp/${archive}" \
      /tmp/gitleaks_checksums.txt /tmp/gitleaks-checksum.txt

RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) osv_arch="linux_amd64" ;; \
      arm64) osv_arch="linux_arm64" ;; \
      *) echo "Unsupported architecture: $arch"; exit 1 ;; \
    esac; \
    asset="osv-scanner_${osv_arch}"; \
    base_url="https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}"; \
    curl --fail --silent --show-error --location \
      "${base_url}/${asset}" -o "/tmp/${asset}"; \
    curl --fail --silent --show-error --location \
      "${base_url}/osv-scanner_SHA256SUMS" \
      -o /tmp/osv-scanner_SHA256SUMS; \
    grep -E "^[0-9a-f]{64}[[:space:]]+${asset}$" \
      /tmp/osv-scanner_SHA256SUMS > /tmp/osv-scanner-checksum.txt; \
    test "$(wc -l < /tmp/osv-scanner-checksum.txt)" -eq 1; \
    (cd /tmp && sha256sum --check /tmp/osv-scanner-checksum.txt); \
    install -m 0755 "/tmp/${asset}" /usr/local/bin/osv-scanner; \
    osv-scanner --version; \
    rm -f "/tmp/${asset}" /tmp/osv-scanner_SHA256SUMS \
      /tmp/osv-scanner-checksum.txt

# Download and verify Syft.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) syft_arch="amd64" ;; \
      arm64) syft_arch="arm64" ;; \
      *) echo "Unsupported architecture: $arch"; exit 1 ;; \
    esac; \
    archive="syft_${SYFT_VERSION}_linux_${syft_arch}.tar.gz"; \
    base_url="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}"; \
    curl --fail --silent --show-error --location \
      "${base_url}/${archive}" -o "/tmp/${archive}"; \
    curl --fail --silent --show-error --location \
      "${base_url}/syft_${SYFT_VERSION}_checksums.txt" \
      -o /tmp/syft_checksums.txt; \
    grep -E "^[0-9a-f]{64}[[:space:]]+${archive}$" \
      /tmp/syft_checksums.txt > /tmp/syft-checksum.txt; \
    test "$(wc -l < /tmp/syft-checksum.txt)" -eq 1; \
    (cd /tmp && sha256sum --check /tmp/syft-checksum.txt); \
    tar -xzf "/tmp/${archive}" -C /tmp syft; \
    install -m 0755 /tmp/syft /usr/local/bin/syft; \
    syft version; \
    rm -f /tmp/syft "/tmp/${archive}" \
      /tmp/syft_checksums.txt /tmp/syft-checksum.txt


# Cosign is pinned to independently recorded release-asset SHA-256 digests.
RUN set -eux; \
    test "$COSIGN_VERSION" = "3.1.6"; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) checksum="318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6" ;; \
      arm64) checksum="bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334" ;; \
      *) echo "Unsupported architecture: $arch"; exit 1 ;; \
    esac; \
    curl --fail --silent --show-error --location \
      "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${arch}" \
      -o /tmp/cosign; \
    printf '%s  /tmp/cosign\n' "$checksum" | sha256sum --check; \
    install -m 0755 /tmp/cosign /usr/local/bin/cosign; \
    cosign version --json; \
    rm -f /tmp/cosign

RUN set -eux; \
    test "$TRIVY_VERSION" = "0.77.0"; test "$OPA_VERSION" = "1.23.0"; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) trivy_arch="64bit"; trivy_sha="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"; opa_sha="5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a" ;; \
      arm64) trivy_arch="ARM64"; trivy_sha="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"; opa_sha="488a597d39a09eb2909663f75d6ab918bcf38cd31a67c4475eb73313938fbd6b" ;; \
      *) exit 1 ;; \
    esac; \
    curl --fail --silent --show-error --location "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz" -o /tmp/trivy.tar.gz; \
    printf '%s  /tmp/trivy.tar.gz\n' "$trivy_sha" | sha256sum --check; \
    tar -xzf /tmp/trivy.tar.gz -C /tmp trivy; install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    curl --fail --silent --show-error --location "https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_${arch}_static" -o /tmp/opa; \
    printf '%s  /tmp/opa\n' "$opa_sha" | sha256sum --check; \
    install -m 0755 /tmp/opa /usr/local/bin/opa; \
    trivy --version; opa version; rm -f /tmp/trivy.tar.gz /tmp/trivy /tmp/opa

# --------------------------------------------------
# Stage 2: Application runtime
# --------------------------------------------------
FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates git gnupg openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY --from=tools /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=tools /usr/local/bin/osv-scanner /usr/local/bin/osv-scanner
COPY --from=tools /usr/local/bin/syft /usr/local/bin/syft
COPY --from=tools /usr/local/bin/cosign /usr/local/bin/cosign
COPY --from=tools /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=tools /usr/local/bin/opa /usr/local/bin/opa

RUN git config --system --add safe.directory /source

WORKDIR /app

COPY backend/requirements.txt /app/requirements.txt

RUN python -m pip install --no-cache-dir --timeout 120 --retries 10 --upgrade pip==26.3 \
    && python -m pip install --no-cache-dir --timeout 120 --retries 10 -r /app/requirements.txt \
    && rm -f /usr/local/lib/python3.12/ensurepip/_bundled/pip-*.whl

COPY backend/app /app/app
COPY backend/migrations /app/backend/migrations
COPY alembic.ini /app/alembic.ini

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /tmp/securesphere \
    && chown -R appuser:appuser /app /tmp/securesphere

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
