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

О клиенте плагин передаёт четыре значения, все из проверенного сертификата: имя (CN),
роль (OU), номер и конец срока.

## Правило отказа

Доступ есть только при ответе `"allow": true`. Всё остальное отказ, причина видна в логе:

| `reason` | Что случилось |
|---|---|
| `topic_not_permitted`, `certificate_expired`, `invalid_client_id`, `low_trust`, `trust_unknown` | Отказала политика |
| `certificate_revoked`, `certificate_not_registered`, `registry_unknown` | Отказала политика: сертификат отозван, его нет в [реестре](../identity-service/README.md) или реестр ещё не загружен |
| `opa_unavailable` | OPA не ответила вовремя или ответила ошибкой |
| `opa_paused` | Недавно был таймаут, OPA временно не спрашиваем |
| `bad_opa_answer` | Ответ OPA не удалось разобрать |
| `no_certificate` | Сертификат недоступен, например получатель сейчас не в сети |
| `incomplete_request`, `out_of_memory` | Не удалось составить запрос |

### Доставка, которую OPA не проверила

Отказ в доставке (`receive`) Mosquitto исполняет молча: получателя пропускает, а отправителю
всё равно подтверждает публикацию, и тот забывает сообщение. Если причина отказа в том, что
OPA не ответила (таймаут, обрыв соединения, `opa_paused`), сообщение пропало бы из-за сбоя,
а не по правилам. Поэтому тогда плагин возвращает брокеру ошибку: Mosquitto не отправляет
отправителю PUBACK и закрывает его соединение, а клиент переподключается и отправляет
сообщение снова. Получатель без явного разрешения его по-прежнему не получит. Подробнее
в [решении 083](../docs/decisions.md).

В логе это четыре строки подряд. Последнюю пишет сам Mosquitto, и «out of memory» в ней
неточно:

```
ztmq-authz: no decision from OPA: Timeout was reached
ztmq-authz: deny client=operator-1 action=receive topic=devices/device-001/telemetry reason=opa_unavailable
ztmq-authz: delivery to operator-1 not checked, publication left unconfirmed
Client device-001 [::1:37617] disconnected: out of memory.
```

## Настройки

Задаются в [mosquitto.conf](../deploy/broker/mosquitto.conf). При ошибке в них брокер
не запускается.

| Параметр | Значение |
|---|---|
| `plugin_opt_opa_socket` | Путь к Unix-сокету OPA, обязателен |
| `plugin_opt_trust_socket` | Путь к сокету событий trust-сервиса, обязателен |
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

## События для trust-сервиса

После каждой операции и каждого подключения плагин отправляет датаграмму в Unix-сокет:

```json
{"seq": 17, "time_ms": 1797050000123, "client": "device-001", "role": "device",
 "action": "publish", "allowed": true, "reason": "allowed", "size": 58}
```

Ещё одно событие, `"action": "takeover"`, означает, что второе подключение с тем же ключом
вытеснило первое. Mosquitto сообщает об этом причиной отключения `MOSQ_ERR_SESSION_TAKEN_OVER`.
Плагин ничего не решает, он только передаёт факт, а сколько таких случаев подозрительно, решает
trust-сервис (решение 098).

Плагин не ждёт ни ответа, ни места в очереди. Если сервис остановлен или завис, событие
теряется, а брокер работает дальше. О потерях плагин пишет в лог не чаще раза в 10 секунд,
а сервис видит их по пропускам в `seq`. Доставка сообщений клиенту (`receive`) событием
не считается: это действие не самого клиента.

## Лог

```bash
docker compose -f deploy/compose.yaml logs mosquitto | grep ztmq-authz
```

Отказы видны всегда. Чтобы видеть и разрешённые операции, добавьте в `mosquitto.conf`
строку `log_type debug`.

## Проверка

Решения принимает [ztmq_authz.c](ztmq_authz.c), события отправляет [events.c](events.c), тесты в
[../emulator/test_topics.py](../emulator/test_topics.py) и
[../emulator/test_faults.py](../emulator/test_faults.py). Всё вместе запускает `make test`,
только сбои OPA и trust-сервиса проверяет `make test-faults`.
