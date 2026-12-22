FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home plataforma \
    && install -d -o plataforma -m 700 /datos

WORKDIR /plataforma
COPY backend/requirements.lock.txt backend/
RUN pip install --no-cache-dir -r backend/requirements.lock.txt

COPY backend backend
COPY frontend frontend
COPY reconocimiento reconocimiento
COPY gotham_integration gotham_integration
COPY Datasets_IoT/extractor_v4 Datasets_IoT/extractor_v4
COPY Datasets_IoT/output_v4 Datasets_IoT/output_v4

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 IOT_DATOS=/datos LOG_FILE_ENABLED=false
USER plataforma
WORKDIR /plataforma/backend
VOLUME /datos
EXPOSE 8000 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/ready', timeout=4)"]
CMD ["python", "run_server.py", "--casa", "--host", "0.0.0.0"]
