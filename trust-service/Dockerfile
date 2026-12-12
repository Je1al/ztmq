FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /trust-service . && mkdir /state

# В образе только сама программа: ни оболочки, ни библиотек.
FROM scratch
COPY --from=build /trust-service /trust-service
# Папка для состояния. Новый том получает её права, а пользователь у контейнера бывает разный.
COPY --from=build --chmod=1777 /state /var/lib/trust
USER 1000:1000
ENTRYPOINT ["/trust-service"]
