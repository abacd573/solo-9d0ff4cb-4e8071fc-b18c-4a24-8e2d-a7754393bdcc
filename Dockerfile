FROM python:3.12-slim

# The service is pure standard-library Python; nothing to pip install.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app
COPY app/ /app/app/
COPY sim/ /app/sim/
COPY config/ /app/config/

RUN useradd --system --uid 10001 --no-create-home discovery \
    && chown -R discovery:discovery /app
USER discovery

EXPOSE 8678/tcp 15353/udp 15354/udp

HEALTHCHECK --interval=5s --timeout=2s --start-period=3s --retries=5 \
    CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8678/healthz', timeout=2).status == 200 else 1)"]

ENTRYPOINT ["python3", "-m", "app"]
