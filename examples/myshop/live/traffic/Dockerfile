# Reuse the pinned MyShop dependency layer without rebuilding or retagging the shop.
FROM python:3.12-slim@sha256:2f17fc044b579bab302c2e8054d3a686e2cb9a83de48e70534b94cd8ebbe06a9
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /shop
COPY examples/myshop/live/requirements.txt .
RUN python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --require-hashes -r requirements.txt
WORKDIR /app
RUN mkdir -p /state /run/panicless && chown 10001:101 /state /run/panicless \
 && chmod 700 /state && chmod 750 /run/panicless
# Only these modules are used. The offline release parser and shop are not started.
COPY panicless/inputs.py panicless/models.py panicless/page.py ./panicless/
COPY panicless/stream/ ./panicless/stream/
COPY examples/myshop/live/traffic/service.py ./service.py
RUN chmod -R a+rX /app
USER 10001:101
CMD ["python", "-B", "service.py"]
