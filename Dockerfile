FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY pyproject.toml requirements.txt requirements-mqtt.txt ./
COPY src ./src

# Core runtime requires only Python 3.11 stdlib.
# Uncomment the line below to enable live MQTT broker publishing inside the container:
# RUN pip install --no-cache-dir -r requirements-mqtt.txt

VOLUME ["/data"]

ENTRYPOINT ["python", "-m", "iiot_monitor.cli"]
CMD ["--help"]
