FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/taskbound
COPY requirements.lock ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && mkdir -p /vault/issuer /vault/resource /vault/operator /data \
    && chown -R 10001:10001 /vault /data && chmod 0700 /vault/* /data
COPY app/ app/
COPY agent/ agent/
COPY engine/ engine/
COPY scripts/ scripts/
COPY NOTICE.md LICENSE ./
USER 10001:10001
CMD ["python", "-m", "scripts.ctl", "--help"]
