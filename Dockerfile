# Reproducible environment. The default build needs no native compilation
# (pyca/cryptography ships wheels with ML-KEM/ML-DSA). The optional liboqs stage
# (ML-KEM-512, SLH-DSA) is enabled with: docker build --build-arg WITH_OQS=1 .
FROM python:3.12-slim AS base

ARG WITH_OQS=0
ARG LIBOQS_VERSION=0.16.0

RUN if [ "$WITH_OQS" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build git libssl-dev ca-certificates \
      && git clone --depth 1 --branch ${LIBOQS_VERSION} https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
      && cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
      && cmake --build /tmp/liboqs/build && cmake --install /tmp/liboqs/build \
      && ldconfig && rm -rf /tmp/liboqs /var/lib/apt/lists/*; \
    fi

COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN if [ "$WITH_OQS" = "1" ]; then uv sync --frozen --extra oqs; else uv sync --frozen; fi
COPY . .
# --no-sync: the environment is already built above; do not re-resolve/sync at run time.
CMD ["uv", "run", "--no-sync", "pytest"]
