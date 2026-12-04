FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv/project
RUN addgroup --system app && adduser --system --ingroup app app \
    && mkdir -p /srv/data && chown app:app /srv/data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt 'gunicorn>=23,<25'
COPY app ./app
COPY database ./database
ENV ACTIVE_SERVICE=notifications DATABASE_PATH=/srv/data/security.db
USER app
EXPOSE 8003
HEALTHCHECK --interval=3s --timeout=2s --retries=5 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8003/readyz', timeout=1).close()"]
CMD ["gunicorn", "--bind", "0.0.0.0:8003", "--workers", "1", "--threads", "4", "--access-logfile", "-", "app:create_app()"]
