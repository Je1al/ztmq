# Политики (PDP)

Правила доступа на Rego для Open Policy Agent. Запрещено всё, что не разрешено явно.

Политику применяет [плагин брокера](../broker-plugin/README.md): он спрашивает OPA о каждой
операции. После изменения правил перезапустите OPA:

```bash
docker compose -f deploy/compose.yaml restart opa
```

## Что разрешено

Устройству с правильным именем и действующим сертификатом:

| Действие | Топик |
|---|---|
| `publish` | `devices/<своё имя>/telemetry` |
| `subscribe` | `devices/<своё имя>/commands` |

Всё остальное запрещено, в том числе подписки с `+` и `#`.

## Запрос и ответ

```json
{
  "action": "publish",
  "topic": "devices/device-001/telemetry",
  "device": {"id": "device-001", "cert_not_after": 1797119000}
}
```

`id` это CN проверенного сертификата, `cert_not_after` конец его срока (Unix-время, секунды).
Ответ, правило `ztmq.authz.decision`:

```json
{"allow": true, "reason": "allowed"}
```

Причины отказа: `invalid_device_id`, `certificate_expired`, `topic_not_permitted`.

Trust score в запрос добавим вместе с trust-сервисом.

## Проверка

```bash
make test-policy
```

Команда проверяет код в строгом режиме, формат, тесты и покрытие 100%.
