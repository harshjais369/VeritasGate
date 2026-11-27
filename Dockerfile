# Multi-stage lightweight Python runtime for VeritasGate
FROM python:3.12-slim

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# Install curl for container health check
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies first for optimal Docker layer caching
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -U pip setuptools wheel \
    && pip install --no-cache-dir -r requirements.txt

# Copy source code and dashboard
COPY gateway/ /app/gateway/
COPY policy_engine/ /app/policy_engine/
COPY telemetry/ /app/telemetry/
COPY llm_explainer/ /app/llm_explainer/
COPY storage/ /app/storage/
COPY simulator/ /app/simulator/
COPY upstream/ /app/upstream/
COPY dashboard/ /app/dashboard/
COPY run.py /app/run.py
COPY .env.example /app/.env.example

# Create dedicated directory for SQLite WAL persistence
RUN mkdir -p /app/db

# Expose Gateway (8000) and Mock Upstream (9000)
EXPOSE 8000 9000

# Health check against Gateway overview API
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/api/admin/overview || exit 1

# Launch both Mock Upstream (:9000) and VeritasGate PEP/PDP (:8000)
CMD ["python", "run.py"]
