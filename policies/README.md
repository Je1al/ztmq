# Политики (PDP)

Правила доступа на Rego для Open Policy Agent. Запрещено всё, что не разрешено явно.

Политику применяет [плагин брокера](../broker-plugin/README.md): он спрашивает OPA о каждой
операции. После изменения правил перезапустите OPA:

```bash
docker compose -f deploy/compose.yaml restart opa
```

## Что разрешено

Клиенту с правильным именем и действующим сертификатом, в зависимости от роли:

| Роль | Действие | Топик |
|---|---|---|
| `device` | `publish` | `devices/<своё имя>/telemetry` |
| `device` | `subscribe`, `unsubscribe`, `receive` | `devices/<своё имя>/commands` |
| `operator` | `publish` | `devices/<любое устройство>/commands` |
| `operator` | `subscribe`, `unsubscribe` | `devices/<устройство или +>/telemetry` |
| `operator` | `receive` | `devices/<любое устройство>/telemetry` |

Всё остальное запрещено. `receive` значит, что брокер собирается доставить сообщение клиенту.

## Запрос и ответ

```json
{
  "action": "publish",
  "topic": "devices/device-001/telemetry",
  "client": {"id": "device-001", "role": "device", "cert_not_after": 1797119000}
}
```

Все данные о клиенте взяты из проверенного сертификата: `id` это CN, `role` это OU,
`cert_not_after` конец срока (Unix-время, секунды). Ответ, правило `ztmq.authz.decision`:

```json
{"allow": true, "reason": "allowed"}
```

Причины отказа: `invalid_client_id`, `certificate_expired`, `topic_not_permitted`.

Trust score в запрос добавим вместе с trust-сервисом.

## Проверка

```bash
make test-policy
```

Команда проверяет код в строгом режиме, формат, тесты и покрытие 100%.
