FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 REPLEX_DATA=/data
RUN apt-get update && apt-get install -y --no-install-recommends qpdf ghostscript ffmpeg sqlite3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY replex ./replex
RUN mkdir -p /data /work && useradd -m replex && chown -R replex /data /work
USER replex
WORKDIR /work
ENV PYTHONPATH=/app
EXPOSE 8080
# default: web GUI. Mode CLI: docker compose run --rm replex-cli
CMD ["gunicorn", "-b", "0.0.0.0:8080", "-w", "2", "--timeout", "900", "replex.web:app"]
