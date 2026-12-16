FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py forward_alert.py ./
RUN useradd --system --uid 10002 --create-home splunklight \
 && mkdir -p /app/data \
 && chown -R splunklight:splunklight /app
USER splunklight

EXPOSE 8089
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8089", "--workers", "1"]
