FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY database.py server.py index.html ./
COPY models/ ./models/

CMD ["python", "server.py"]
