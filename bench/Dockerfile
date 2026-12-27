FROM python:3.12-slim@sha256:2f17fc044b579bab302c2e8054d3a686e2cb9a83de48e70534b94cd8ebbe06a9
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY bench/requirements.txt ./
RUN python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --require-hashes \
    -r requirements.txt
COPY panicless/*.py panicless/
COPY panicless/stream/*.py panicless/stream/
COPY panicless/stack/*.py panicless/stack/
COPY packages/shop-safety/package.json packages/shop-safety/
COPY packages/export-access/package.json packages/export-access/
COPY examples/myshop/project.json examples/myshop/
COPY examples/myshop/A/release.json examples/myshop/A/checks.jsonl examples/myshop/A/
COPY bench/*.py bench/
RUN chmod -R a+rX /app
USER 10001:10001
CMD ["python", "bench/reports.py"]
