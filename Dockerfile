FROM python:3.12-slim
WORKDIR /app
RUN groupadd --gid 10001 trustai && useradd --uid 10001 --gid 10001 --no-create-home trustai && mkdir /app/data && chown trustai:trustai /app/data
COPY *.py /app/
COPY static /app/static
USER trustai
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TRUSTAI_DB=/app/data/trustai.sqlite3
EXPOSE 8000
CMD ["python","app.py","--container"]
