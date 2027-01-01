# Deployable reference image for the AuthGate Freedom Verifier HTTP API.
# Put TLS / mTLS / WAF / rate-limits at the ingress in front of this.
#
# D-21: the image ships the compiled Rust kernel (authgate_kernel) and never selects
# the Python reference backend. Without the kernel, `import authgate.kernel` fails and
# authgate-server refuses to start (no silent fallback to the Python reference).

# ── Stage 1: build the Rust kernel wheel (PyO3, maturin) ──────────────────────
FROM python:3.12-slim AS kernel-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
       | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH="/root/.cargo/bin:${PATH}"

RUN pip install --no-cache-dir "maturin>=1.5,<2.0"

WORKDIR /build
COPY authgate-kernel/ authgate-kernel/
RUN maturin build --release --locked -m authgate-kernel/Cargo.toml -o /wheels

# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PORT=8000 \
    AUTHGATE_AUDIT_PATH=/data/audit.jsonl

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
COPY --from=kernel-build /wheels/ /wheels/

RUN pip install --no-cache-dir /wheels/*.whl . \
    && rm -rf /wheels \
    && python -c "import authgate_kernel; from authgate.kernel import _BACKEND; assert _BACKEND == 'rust', _BACKEND" \
    && mkdir -p /data \
    && useradd --create-home --uid 10001 appuser \
    && chown -R appuser /data /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import os,urllib.request,sys; p=os.environ.get('PORT','8000'); sys.exit(0 if urllib.request.urlopen(f'http://127.0.0.1:{p}/readyz').status==200 else 1)"

# Require AUTHGATE_ADMIN_TOKEN at runtime (readyz fails closed without it).
CMD ["authgate-server"]
