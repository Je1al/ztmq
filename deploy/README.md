# Развёртывание

Docker Compose для разработки. В нём PKI на step-ca, брокер Mosquitto с плагином авторизации,
OPA, trust-сервис и identity-сервис. Кластер Kubernetes описан отдельно: [k8s/](k8s/README.md).

## Команды

Запускаются из корня репозитория, нужен работающий Docker.

| Команда | Что делает |
|---|---|
| `make up` | Создаёт CA (при первом запуске), выпускает недостающие сертификаты, запускает систему |
| `make up LAN=1` | То же, но брокер и identity-сервис видны в локальной сети, для плат ESP32 |
| `make certs` | Выпускает то, чего нет или что прожило две трети срока |
| `make certs DEVICES="device-001 sensor-7"` | То же для своего списка устройств |
| `make test` | Проверяет политику, запускает всё и проверяет PKI, брокер и доступ устройств, около 12 минут |
| `make test-policy` | Проверяет только политику OPA |
| `make test-images` | Проверяет, что версия каждого образа во всех файлах одна |
| `make test-limits` | Проверяет, что права и память контейнеров ограничены |
| `make experiment` | Эксперимент с атаками, около 20 минут |
| `make bench` | Измеряет цену проверки доступа, около 12 минут |
| `make bench-flood` | Измеряет, как флуд одних устройств мешает другим, около 4 минут |
| `make bench-tpm` | Измеряет, сколько стоит ключ в TPM, около полутора минут |
| `make bench-esp32 BOARDS="esp32-001=/dev/cu..."` | Замеряет платы ESP32, около 4,5 минуты |
| `make bench-k8s` | Сравнивает скорость в Docker Compose и Kubernetes, около 18 минут |
| `make resilience` | Собирает из журналов CI, как кластер переживает аварии |
| `make test-trust` | Проверяет trust-сервис и модель доверия |
| `make test-identity` | Проверяет identity-сервис |
| `make test-rotation DURATION=300` | Проверяет ротацию на сжатых сутках |
| `make test-outages OUTAGES=300` | Во время обновлений убивает сервисы и отключает устройства |
| `make experiment-rotation` | Эксперимент со сбоями и кражей ключа, около 15 минут |
| `make trust-false-positives` | Измеряет ложные срабатывания модели доверия и сравнивает её пределы, чуть больше минуты |
| `make test-simulation` | Сверяет правила симуляции с trust-сервисом и политикой |
| `make test-faults` | Проверяет сбои OPA и trust-сервиса |
| `make registry` | Показывает реестр сертификатов и отзывы |
| `make revoke ID=device-001 REASON="..."` | Немедленно отзывает клиента |
| `make reissue ID=device-001` | Возвращает отозванного клиента с новым ключом |
| `make trust` | Показывает доверие ко всем устройствам |
| `make trust-reset ID=device-001` | Забывает устройство, оно начинает как новое |
| `make test-restarts` | Убивает и перезапускает все части, карантин и отзыв должны устоять |
| `make emulator ID=device-002` | Запускает эмулятор устройства |
| `make tpm-device ID=device-tpm` | Делает устройству TPM, проверяет аттестацию и выпускает сертификат на ключ из TPM |
| `make esp32 ID=esp32-001 PORT=/dev/cu...` | Настраивает плату ESP32: ключ создаёт плата, CA выдаёт сертификат по её запросу |
| `make test-esp32` | Проверяет настройку ESP32 на подставной плате, без железа |
| `make watch` | Показывает телеметрию всех устройств от имени оператора |
| `make command ID=device-002 CMD='{"led": "on"}'` | Отправляет команду устройству |
| `make demo` | Записывает сцены демонстрации в терминале, подробнее в [demo/](demo/README.md) |
| `make simulation-video` | Записывает [симуляцию](../docs/simulation/README.md) в GIF и видео |
| `make down` | Останавливает контейнеры, CA сохраняется |

Сертификаты живут 24 часа. Пока система работает, устройства, брокер и identity-сервис
обновляют их сами примерно через 16 часов. Операторам новые выдаёт `make certs`.

Если система или устройство были выключены дольше суток, `make up` выпустит новые
сертификаты вместо истёкших.

## Брокер

Доступен на `localhost:8883`, только с этого компьютера. Настройки:
[broker/mosquitto.conf](broker/mosquitto.conf). Подключиться вручную:

```bash
docker compose -f deploy/compose.yaml run --rm mqtt-client \
  mosquitto_pub -h mosquitto -p 8883 --cafile /certs/ca/root_ca.crt \
  --cert /certs/devices/device-001/tls.crt --key /certs/devices/device-001/tls.key \
  -t devices/device-001/telemetry -m '{"temp": 21.5}'
```

Имя пользователя и client ID берутся из сертификата. Кого подключить и что ему можно, решает OPA,
её спрашивает [плагин](../broker-plugin/README.md). Лог подключений:

```bash
docker compose -f deploy/compose.yaml logs -f mosquitto
```

## Цепочка доверия

```mermaid
flowchart TD
    R[Корневой CA<br/>ключ отделён от step-ca] --> I[Промежуточный CA<br/>ключ у step-ca]
    I -->|провижинер services<br/>через rotator| B[Брокер и identity-сервис<br/>только serverAuth, 24 ч]
    I -->|провижинер devices| D[Устройства<br/>OU=device, clientAuth, 24 ч]
    I -->|провижинер operators| O[Операторы<br/>OU=operator, clientAuth, 24 ч]
    I -->|провижинер renewals<br/>через identity-сервис| D
```

## Где что лежит

| Место | Содержимое | Секретно |
|---|---|---|
| Том `ca-data` | Промежуточный ключ, его пароль, база step-ca | да |
| Том `ca-root-offline` | Корневой ключ и его пароль | да |
| Том `trust-state` | Доверие и нормы устройств | нет, но изменение снимет карантин |
| Том `identity-state` | Реестр сертификатов и отзывы | нет, но изменение отменит отзыв |
| Том `pki-issuer` | Пароли провижинеров, корневой сертификат | да |
| `deploy/certs/ca/root_ca.crt` | Корневой сертификат | нет |
| Том `server-issuer` | Пароль только для сертификатов серверов | да |
| Том `renewal-key` | Ключ, которым identity-сервис просит CA обновить сертификат | да |
| `deploy/certs/broker/`, `deploy/certs/identity/`, `deploy/certs/devices/<id>/`, `deploy/certs/operators/<имя>/` | `tls.crt` и закрытый ключ `tls.key` | ключ: да |
| `deploy/certs/devices/<id>/tpm/` | Состояние TPM устройства. В `tls.key` рядом не ключ, а его копия, которую читает только этот TPM | да: это сам чип |
| `deploy/secrets/tpm-vendor/` | CA «производителя» TPM: им подписаны сертификаты EK | да |
| `deploy/certs/tpm-vendor/vendor.pem` | Открытые сертификаты «производителя» для identity-сервиса | нет |

Папки `deploy/certs/` и `deploy/secrets/` в Git не попадают.

## Права контейнеров

Каждый контейнер запускается без лишних прав: файлы образа только для чтения, прав суперпользователя нет, получить
их нельзя. У постоянных сервисов ограничены память и число процессов (решение 110). Если новому контейнеру чего-то
не задать, упадёт `make test-limits`. Когда ему правда нужно ещё одно право, добавьте его в `cap_add` с причиной и в
список [check-limits.sh](check-limits.sh).

Если сервис сам перезапускается, проверьте, не упирается ли он в предел памяти. Команда ждёт и печатает имя
контейнера каждый раз, когда ему не хватило памяти. В `docker inspect` после перезапуска этого уже не видно.

```bash
docker events --filter event=oom --format '{{.Actor.Attributes.name}}'
```

## Изменение шаблонов сертификатов

Шаблоны из [pki/templates/](pki/templates/) попадают в CA при его запуске. После правки
нужен `make up`: он заметит изменения и перезапустит CA.

## Обновления

Раз в месяц Dependabot открывает запросы на слияние с новыми версиями образов, действий GitHub и библиотек
Python: [.github/dependabot.yml](../.github/dependabot.yml). CI проверяет запрос так же, как любой другой, из него
ничего не публикуется. Сливает человек.

Если в запросе не прошла `make test-images`, она пишет, какой файл отстал. Чаще всего это список разрешённых
образов без подписи (OPA и SPIRE), [signed-images.yaml](k8s/signed/policy/signed-images.yaml): Dependabot его не
меняет. Заберите ветку запроса (`gh pr checkout <номер>`), впишите туда новую версию и контрольную сумму из
соседнего файла, закоммитьте и отправьте: проверки пройдут заново.

После слияния новой OPA, step-ca, SPIRE или spiffe-helper обновите и работающий кластер:
`make k8s-up IMAGES=signed`.

Чего Dependabot не видит, то проверяйте сами:

| Что | Где записано |
|---|---|
| Исходники Mosquitto и Alpine для сборки плагина | [broker-plugin/Dockerfile](../broker-plugin/Dockerfile). Alpine той же версии, что в образе Mosquitto, иначе образ не соберётся |
| Calico, Kyverno, Flux | [Makefile](../Makefile) |
| Описания объектов SPIFFE, той же версии, что controller-manager | [Makefile](../Makefile), [install.sh](k8s/spire/install.sh) |
| k3d, flux, cosign, buildkit, PlatformIO | [ci.yml](../.github/workflows/ci.yml) |
| ESP-IDF и библиотеки прошивки | [platformio.ini](../firmware/platformio.ini), [idf_component.yml](../firmware/src/idf_component.yml) |
| Новый выпуск Kubernetes (1.35 → 1.36) | [cluster.yaml](k8s/cluster.yaml), исправления к 1.35 Dependabot предложит |

Версия k3s меняется только у нового кластера: `make k8s-delete` (удалит и его данные), потом `make k8s-up`.

## Сброс PKI

**Необратимо:** удаляет CA со всеми ключами, все выпущенные сертификаты перестанут
подходить к новому CA.

    docker compose -f deploy/compose.yaml --profile tools down --volumes
