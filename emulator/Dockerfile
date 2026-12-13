FROM python:3.14.11-alpine3.25@sha256:11d827e8c7879fd45bf262d5f8d1e75b7952ab44f3f8a773425be8ebed725ea9

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# openssl создаёт ключи и запросы на сертификат: в самом Python этого нет.
RUN apk add --no-cache openssl
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY *.py ./

USER 1000:1000
ENTRYPOINT ["python"]
CMD ["device.py"]
