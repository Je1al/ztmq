# Политики (PDP)

Правила доступа на Rego для Open Policy Agent. Запрещено всё, что не разрешено явно.

Политику применяет [плагин брокера](../broker-plugin/README.md): он спрашивает OPA о каждой
операции. OPA читает правила при запуске. После их изменения нужен `make up`: он заметит
новую версию и перезапустит OPA.

## Что разрешено

Клиенту с правильным именем и действующим сертификатом из
[реестра](../identity-service/README.md), в зависимости от роли:

| Роль | Действие | Топик |
|---|---|---|
| `device` | `publish` | `devices/<своё имя>/telemetry` |
| `device` | `subscribe`, `unsubscribe`, `receive` | `devices/<своё имя>/commands` |
| `operator` | `publish` | `devices/<любое устройство>/commands` |
| `operator` | `subscribe`, `unsubscribe` | `devices/<устройство или +>/telemetry` |
| `operator` | `receive` | `devices/<любое устройство>/telemetry` |

Всё остальное запрещено. `receive` значит, что брокер собирается доставить сообщение клиенту.

Ещё два действия не связаны с топиками, и топика в запросе нет:

- `connect`, подключение к брокеру. Разрешено обеим ролям при любом доверии, если сертификат
  действует и есть в реестре. Прав само подключение не даёт (решение 099).
- `renew`, обновление сертификата. Разрешено только роли `device`, спрашивает
  [identity-сервис](../identity-service/README.md).

Права устройства зависят ещё и от доверия, которое записывает
[trust-сервис](../trust-service/README.md):

| Доверие | Что остаётся из таблицы выше |
|---|---|
| 80–100 | Всё |
| 50–79, неизвестно или запись старше 5 секунд | Всё, кроме `receive`: команды не доставляются |
| 0–49 | Ничего, только подключиться |
| OPA только что запустилась, данных ещё нет | Ничего, только подключиться |

## Запрос и ответ

```json
{
  "action": "publish",
  "topic": "devices/device-001/telemetry",
  "client": {"id": "device-001", "role": "device", "cert_serial": "a257fe...", "cert_not_after": 1797119000}
}
```

Все данные о клиенте взяты из проверенного сертификата: `id` это CN, `role` это OU,
`cert_serial` номер, `cert_not_after` конец срока (Unix-время, секунды). Ответ, правило `ztmq.authz.decision`:

```json
{"allow": true, "reason": "allowed"}
```

Причины отказа: `invalid_client_id`, `certificate_expired`, `registry_unknown`,
`certificate_revoked`, `certificate_not_registered`, `connection_not_permitted`,
`topic_not_permitted`, `tpm_attestation_required`, `renewal_not_permitted`, `trust_unknown`,
`low_trust`.

## Файлы

| Файл | Назначение |
|---|---|
| [authz.rego](authz.rego) | Доступ клиентов к топикам |
| [system_authz.rego](system_authz.rego) | Кто что может делать с самой OPA |

## Проверка

```bash
make test-policy
```

Команда проверяет код в строгом режиме, формат, тесты и покрытие 100%.
