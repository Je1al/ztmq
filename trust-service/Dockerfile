FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /trust-service .

# В образе только сама программа: ни оболочки, ни библиотек.
FROM scratch
COPY --from=build /trust-service /trust-service
USER 1000:1000
ENTRYPOINT ["/trust-service"]
