# One shared image for the API and the UI (S6-01, issue #56).
# compose.yaml starts it twice with a different command:
#   api: uvicorn api.main:app        (port 8000)
#   ui:  streamlit run src/ui/app.py (port 8501)
# No secret is copied or baked in: configuration comes from the environment at run time.

# Exact patch version + Debian name, pinned by the multi-arch index digest
# (verified on Docker Hub, 2026-11-01: docker buildx imagetools inspect
# python:3.12.16-slim-trixie). The tag is kept for readability; the digest is
# what actually fixes the image. Re-resolve it with the same command when
# bumping the patch version, then regenerate constraints.txt (infra/README.md).
FROM python:3.12.16-slim-trixie@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07

# No .pyc files in the image, and logs are printed at once (no buffering).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# 1. Pinned dependencies first, so this layer is reused when only the code changes.
#    constraints.txt locks every transitive dependency too (regenerate it with
#    infra/README.md whenever requirements.txt or the base image digest changes).
#    Note: requirements.txt also contains pytest (follow-up in infra/README.md), and
#    chromadb/onnxruntime/tokenizers (~+324 MB) that the API does not use yet (S3-08).
COPY requirements.txt constraints.txt ./
RUN pip install -r requirements.txt -c constraints.txt

# 2. Project files needed at run time (see .dockerignore for what is left out).
COPY pyproject.toml README.md ./
COPY .streamlit ./.streamlit
COPY src ./src
COPY scripts/real_prepare.py scripts/real_api_entrypoint.py scripts/real_ingress.py ./scripts/
COPY data/samples ./data/samples

# 3. Editable install, exactly like on a developer PC: the code stays in /app/src,
#    so the UI still finds src/ui/i18n/*.json and data/samples (follow-up in infra/README.md).
RUN pip install --no-deps -e .

# 4. Everything above was installed as root; the services run as a normal user.
RUN useradd -m --uid 10001 app
USER app

# Inside a container the servers must listen on all interfaces;
# compose.yaml publishes the ports on 127.0.0.1 of the host only.
ENV STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_HEADLESS=true

EXPOSE 8000 8501

# Default command: the API. The UI service overrides it in compose.yaml.
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
