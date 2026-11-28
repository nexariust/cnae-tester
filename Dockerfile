FROM python:3.12-alpine

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TESTER_SERVER_URL="" \
    TESTER_TOKEN_FILE=/data/.tester-token

COPY requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY evaluator.py ./evaluator.py
COPY tester_eval.py ./tester_eval.py
COPY tester_client.py ./tester_client.py

RUN addgroup -S -g 10001 tester && \
    adduser -S -D -H -u 10001 -G tester tester && \
    mkdir -p /data && \
    chown tester:tester /data
VOLUME ["/data"]

USER tester:tester

CMD ["python", "tester_client.py"]
