FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    dnsutils \
    libmagic1 \
    whois \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY client ./client
COPY sample_test.eml .

RUN useradd --system --uid 10001 --create-home gateway \
 && chown -R gateway:gateway /app
USER gateway

EXPOSE 8000 8010 8089 18000 18089

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8010"]
