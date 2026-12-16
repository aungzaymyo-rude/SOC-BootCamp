FROM python:3.12-slim

RUN pip3 install --no-cache-dir sigma-cli pySigma-backend-splunk

WORKDIR /lab
COPY generate_siem_logs.py /lab/generate_siem_logs.py

CMD ["sh", "-c", "python3 /lab/generate_siem_logs.py && tail -f /dev/null"]
