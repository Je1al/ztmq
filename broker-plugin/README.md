# Плагин авторизации (PEP)

Плагин Mosquitto на C. На каждую операцию он спрашивает у OPA, можно ли её выполнить,
и исполняет ответ.

```mermaid
sequenceDiagram
    participant D as Устройство
    participant M as Mosquitto
    participant P as Плагин
    participant O as OPA
    D->>M: операция с топиком
    M->>P: кто, что, куда
    P->>O: JSON через Unix-сокет
    O-->>P: allow и reason
    P-->>M: разрешить или отказать
    M-->>D: результат
```

## Какие операции проверяются

| Операция | Когда брокер вызывает плагин |
|---|---|
| `publish` | клиент публикует сообщение, в том числе последнюю волю (will) |
| `subscribe` | клиент подписывается |
| `unsubscribe` | клиент отписывается |
| `receive` | брокер собирается доставить сообщение подписчику |

`receive` проверяется для каждого получателя и каждого сообщения. Поэтому права можно отобрать
и у клиента, который уже подписан.

О клиенте плагин передаёт три значения, все из проверенного сертификата: имя (CN), роль (OU)
и конец срока.

## Правило отказа

Доступ есть только при ответе `"allow": true`. Всё остальное отказ, причина видна в логе:

| `reason` | Что случилось |
|---|---|
| `topic_not_permitted`, `certificate_expired`, `invalid_client_id` | Отказала политика |
| `opa_unavailable` | OPA не ответила вовремя или ответила ошибкой |
| `opa_paused` | Недавно был таймаут, OPA временно не спрашиваем |
| `bad_opa_answer` | Ответ OPA не удалось разобрать |
| `no_certificate` | Сертификат недоступен, например получатель сейчас не в сети |
| `incomplete_request`, `out_of_memory` | Не удалось составить запрос |

## Настройки

Задаются в [mosquitto.conf](../deploy/broker/mosquitto.conf). При ошибке в них брокер
не запускается.

| Параметр | Значение |
|---|---|
| `plugin_opt_opa_socket` | Путь к Unix-сокету OPA, обязателен |
| `plugin_opt_timeout_ms` | Сколько ждать ответа, 1–5000 мс, по умолчанию 200 |
| `plugin_opt_retry_ms` | Сколько не обращаться к OPA после таймаута, 1–60000 мс, по умолчанию 1000 |

## Если OPA зависла

Брокер работает в одном потоке: пока плагин ждёт, остальные клиенты стоят. Поэтому после
первого таймаута плагин `retry_ms` отказывает сразу, а потом пробует снова:

```mermaid
stateDiagram-v2
    state "Спрашиваем OPA" as ask
    state "Отказываем сразу" as pause
    [*] --> ask
    ask --> pause: таймаут
    pause --> ask: прошло retry_ms
```

## Лог

```bash
docker compose -f deploy/compose.yaml logs mosquitto | grep ztmq-authz
```

Отказы видны всегда. Чтобы видеть и разрешённые операции, добавьте в `mosquitto.conf`
строку `log_type debug`.

## Проверка

Код лежит в [ztmq_authz.c](ztmq_authz.c), тесты в
[../emulator/test_topics.py](../emulator/test_topics.py) и
[../emulator/test_faults.py](../emulator/test_faults.py). Всё вместе запускает `make test`,
только сбои OPA проверяет `make test-faults`.
