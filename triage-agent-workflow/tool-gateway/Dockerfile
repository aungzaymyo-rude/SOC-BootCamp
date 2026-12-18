FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py cmd_analyzer.py digital_twin.py ./

RUN useradd --system --uid 10004 --create-home gateway \
 && mkdir -p /app/data \
 && chown -R gateway:gateway /app
USER gateway

EXPOSE 8020

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8020"]
