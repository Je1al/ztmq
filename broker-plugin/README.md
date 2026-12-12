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

Для `unsubscribe` и `receive` в политике пока нет правил, поэтому они запрещены.

## Правило отказа

Доступ есть только при ответе `"allow": true`. Всё остальное отказ, причина видна в логе:

| `reason` | Что случилось |
|---|---|
| `topic_not_permitted`, `certificate_expired`, `invalid_device_id` | Отказала политика |
| `opa_unavailable` | OPA не ответила вовремя или ответила ошибкой |
| `bad_opa_answer` | Ответ OPA не удалось разобрать |
| `no_certificate` | У соединения нет сертификата |
| `incomplete_request`, `out_of_memory` | Не удалось составить запрос |

## Настройки

Задаются в [mosquitto.conf](../deploy/broker/mosquitto.conf). При ошибке в них брокер
не запускается.

| Параметр | Значение |
|---|---|
| `plugin_opt_opa_socket` | Путь к Unix-сокету OPA, обязателен |
| `plugin_opt_timeout_ms` | Сколько ждать ответа, 1–5000 мс, по умолчанию 200 |

## Лог

```bash
docker compose -f deploy/compose.yaml logs mosquitto | grep ztmq-authz
```

Отказы видны всегда. Чтобы видеть и разрешённые операции, добавьте в `mosquitto.conf`
строку `log_type debug`.

## Проверка

Код лежит в [ztmq_authz.c](ztmq_authz.c), тесты в
[../emulator/test_topics.py](../emulator/test_topics.py), запуск: `make test`.
