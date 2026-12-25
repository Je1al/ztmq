# Debian, а не Alpine: только здесь есть провайдер tpm2-openssl, через который OpenSSL и Python
# работают с ключом, который не покидает TPM (решение 089).
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# openssl создаёт ключи и запросы на сертификат: в самом Python этого нет.
# swtpm - TPM устройства, программный; tpm2-tools управляют им, tpm2-openssl отдаёт его ключи OpenSSL.
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      openssl swtpm swtpm-tools tpm2-tools tpm2-openssl libtss2-tcti-swtpm0 > /dev/null \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY *.py entrypoint.sh openssl-tpm.cnf ./

USER 1000:1000
# Обёртка запускает TPM устройства, если задан TPM_STATE, и передаёт всё остальное python.
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["device.py"]
