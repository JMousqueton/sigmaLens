# syntax=docker/dockerfile:1
# Python 3.14 matches the interpreter the test suite runs on. Pin by digest in your registry build.
FROM python:3.14-slim-bookworm AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# Pick up the Debian security fixes published since the base image was built (trivy gates CI on fixable HIGH/CRITICAL).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 sigmalens && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sigmalens
WORKDIR /app
COPY requirements.txt .
RUN pip install --upgrade "setuptools>=78.1.1" && pip install -r requirements.txt
RUN find / -xdev \( -iname "*setuptools*" -o -iname "pkg_resources*" \) -not -path "/proc/*" 2>/dev/null | grep -v "/setuptools/" | head -30 # TEMP DIAG
COPY sigmalens ./sigmalens
RUN mkdir -p /data/sessions /data/reports && chown -R 10001:10001 /data
USER 10001:10001
ENV SL_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"]
# Same image, two roles. Default is the web service; the worker overrides the command.
CMD ["python", "-m", "uvicorn", "--factory", "sigmalens.api:create_app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
