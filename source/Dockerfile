# Purpose: Container image for the SemiSecure platform.
#
# The CPU lock targets CPython 3.12 on x86_64 Linux.
# Keep the EDA versions fixed for comparable RTL analysis.

FROM python:3.12-slim-trixie

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        yosys verilator build-essential curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN yosys -V && verilator --version \
    && yosys -V | grep -q "Yosys 0.52" \
    && verilator --version | grep -q "Verilator 5.032"

WORKDIR /app

COPY requirements.lock ./
RUN mkdir /tmp/torch-wheel \
    && grep '^torch==' requirements.lock > /tmp/torch.txt \
    && python -m pip download --no-deps --require-hashes --only-binary=:all: --index-url https://download.pytorch.org/whl/cpu -r /tmp/torch.txt -d /tmp/torch-wheel \
    && python -m pip install --no-compile --require-hashes --only-binary=:all: --find-links=/tmp/torch-wheel -r requirements.lock \
    && python -m pip check \
    && rm -rf /tmp/torch-wheel /tmp/torch.txt

COPY app ./app
COPY terminal ./terminal
COPY scripts ./scripts
COPY configs ./configs
COPY models ./models
COPY data/chips ./data/chips
COPY data/compliance ./data/compliance
COPY hardware_lab ./hardware_lab
COPY blockchain ./blockchain
COPY manage.py wsgi.py run.py gunicorn.conf.py VERSION ./

RUN mkdir -p data runtime evidence backups

# Runs unprivileged: the OS account is the trust anchor in the threat model, so
# the container must not add root where the host does not have it.
RUN useradd --create-home --uid 10001 semisecure \
    && chown -R semisecure:semisecure /app
USER semisecure

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5000/health/ready || exit 1

# One worker: the rate limiter keeps its counters in process memory, so a second
# worker would silently multiply the effective limit. See RISK-06.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", \
     "--worker-class", "geventwebsocket.gunicorn.workers.GeventWebSocketWorker", \
     "--timeout", "120", "--graceful-timeout", "30", "--keep-alive", "5", \
     "--access-logfile", "-", "--error-logfile", "-", "--capture-output", \
     "wsgi:app"]
