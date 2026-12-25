# Брокер Mosquitto с плагином авторизации. Плагин собирается в том же Alpine,
# что и официальный образ брокера, и с заголовками той же версии Mosquitto.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build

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
# Плагин должен быть собран с теми же библиотеками, с которыми работает: версия Alpine одна.
RUN --mount=type=bind,from=build,source=/etc/alpine-release,target=/tmp/built-on \
    built=$(cut -d. -f1,2 /tmp/built-on); runs=$(cut -d. -f1,2 /etc/alpine-release); \
    [ "$built" = "$runs" ] || { echo "Плагин собран на Alpine $built, а брокер на $runs" >&2; exit 1; }
# cJSON и OpenSSL в образе брокера уже есть.
RUN apk add --no-cache libcurl
COPY --from=build /src/ztmq_authz.so /usr/lib/ztmq_authz.so
