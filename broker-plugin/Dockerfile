# Брокер Mosquitto с плагином авторизации. Плагин собирается в том же Alpine,
# что и официальный образ брокера, и с заголовками той же версии Mosquitto.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS build

RUN apk add --no-cache gcc musl-dev cjson-dev curl-dev openssl-dev

# Сумма совпадает с DOWNLOAD_SHA256, указанной в официальном образе 2.1.4.
ADD --checksum=sha256:ca30b26ccd3041c0e11fc407fe4f2e62bc445e8d8dea94a083cc60c09bd5ea30 \
    https://mosquitto.org/files/source/mosquitto-2.1.4.tar.gz /tmp/mosquitto.tar.gz
RUN tar -xzf /tmp/mosquitto.tar.gz -C /tmp

WORKDIR /src
COPY *.c *.h ./
# Любое предупреждение компилятора останавливает сборку.
RUN gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Werror \
    -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC -shared \
    -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
    -isystem /tmp/mosquitto-2.1.4/include \
    ztmq_authz.c events.c limits.c -o ztmq_authz.so \
    -lcurl -lcjson -lcrypto

FROM eclipse-mosquitto:2.1.4-alpine@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4
# cJSON и OpenSSL в образе брокера уже есть.
RUN apk add --no-cache libcurl
COPY --from=build /src/ztmq_authz.so /usr/lib/ztmq_authz.so
