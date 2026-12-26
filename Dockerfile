# Local, synthetic-data-only SOC demo. Use a current Docker Engine (28+).
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TDE_ENABLE_LOCAL_IMPORTS=0 \
    TDE_ENABLE_LOCAL_STATUS_EDITS=0 \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false

WORKDIR /app

# Explicit file and directory list; never copy the full working tree.
COPY pyproject.toml README.md ./
COPY threat_detection_engine/ ./threat_detection_engine/
RUN python -m pip install --no-cache-dir ".[dashboard]"

COPY dashboard.py dashboard_evaluation.py dashboard_reporting.py dashboard_evaluation_reporting.py ./
COPY dashboard_assets/ ./dashboard_assets/
COPY .streamlit/config.toml ./.streamlit/config.toml
COPY data/samples/authentication.csv data/samples/password_spraying.csv ./data/samples/
COPY data/evaluation/events.csv data/evaluation/scenarios.csv ./data/evaluation/

# Only the dedicated data directory and the user's home are writable.
RUN groupadd --gid 10001 tde \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin tde \
    && mkdir -p /app/data/local \
    && chown 10001:10001 /app/data/local

USER 10001:10001
ENV HOME=/home/tde

# Generate the sample-only SQLite database inside the image. An empty Docker
# named volume is populated from it on first use; no host DB is copied.
RUN python -m threat_detection_engine.demo

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3).close()"]

# Confirm the sample-only data before serving, then exec Streamlit so signals
# reach the server. Explicitly disable the two local-only features.
CMD ["sh", "-c", "export TDE_ENABLE_LOCAL_IMPORTS=0 TDE_ENABLE_LOCAL_STATUS_EDITS=0; python -m threat_detection_engine.demo && exec python -m streamlit run dashboard.py --server.address=0.0.0.0 --server.port=8501 --server.headless=true"]
