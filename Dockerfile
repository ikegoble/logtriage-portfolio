FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY sql ./sql
COPY sample_logs ./sample_logs

RUN useradd --uid 1000 --user-group --no-create-home logtriage
USER logtriage

ENTRYPOINT ["python", "-m", "src.main"]
CMD ["--help"]
