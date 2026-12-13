FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml wsgi.py ./
COPY src ./src

ENV PII_VAULT_DIR=/tmp/pii_vault_data
ENV PII_VAULT_SEED_DEMO=1
ENV PORT=5000

EXPOSE 5000

CMD ["sh", "-c", "gunicorn wsgi:app --bind 0.0.0.0:${PORT} --workers 1 --threads 4"]
