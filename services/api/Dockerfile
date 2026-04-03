# Build
FROM python:3.13-slim-trixie AS builder
WORKDIR /build

RUN apt-get update && apt-get install -y gcc build-essential pkg-config libtss2-dev libtss2-sys1
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/build/deps -r requirements.txt

# Runtime
FROM gcr.io/distroless/python3-debian13
WORKDIR /app

COPY --from=builder /build/deps /app/deps
COPY ./app /app/app
COPY ./alembic /app/alembic
COPY ./alembic.ini /app/alembic.ini
COPY --from=builder /usr/lib/x86_64-linux-gnu/libtss2-* /usr/lib/x86_64-linux-gnu/
COPY --from=builder /usr/lib/x86_64-linux-gnu/libjson-* /usr/lib/x86_64-linux-gnu/

ENV PYTHONPATH=/app/deps:/app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

USER 65532:65532

ENTRYPOINT ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]