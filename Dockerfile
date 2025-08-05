FROM python:3.12-slim

LABEL maintainer="tccki"
LABEL version="1.0"
LABEL description="Prometheus exporter for Quic session metrics from api.quic.nz."
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /usr/src/app

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 64073

ENV PYTHONUNBUFFERED=1

CMD [ "python", "./exporter.py" ]
