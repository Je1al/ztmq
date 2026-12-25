# Компилятор работает на процессоре сборщика, а программу собирает для нужного: эмуляция не нужна.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/identity-service .
# Папка для реестра. Новый том получает её права, а пользователь у контейнера бывает разный.
RUN mkdir -p /out/var/lib/identity && chmod 1777 /out/var/lib/identity

# В образе только сама программа: ни оболочки, ни библиотек.
FROM scratch
COPY --from=build /out/ /
USER 1000:1000
ENTRYPOINT ["/identity-service"]
