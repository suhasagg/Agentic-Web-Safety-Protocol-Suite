FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt requirements-postgres.txt ./
RUN python -m pip wheel --no-cache-dir --wheel-dir=/wheels -r requirements-postgres.txt

FROM python:3.12-slim
WORKDIR /srv
COPY --from=builder /wheels /wheels
COPY requirements.txt requirements-postgres.txt ./
RUN python -m pip install --no-index --find-links=/wheels -r requirements-postgres.txt \
    && python -m pip check && rm -rf /wheels \
    && mkdir -m 0700 /state && chown 10001:10001 /state
COPY awsp/ ./awsp/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz',timeout=3).read()"]
CMD ["python","-m","uvicorn","awsp.server:factory","--factory","--host","0.0.0.0","--port","8080","--no-proxy-headers","--no-access-log","--limit-concurrency","64","--timeout-keep-alive","5"]
