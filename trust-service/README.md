# Trust-сервис (PIP)

Считает доверие к устройству по его поведению. Политика OPA будет урезать права,
когда доверие падает.

**Статус: готова модель расчёта.** К брокеру и OPA она ещё не подключена.

Как устроена модель и почему: [docs/trust-model.md](../docs/trust-model.md).

| Файл | Назначение |
|---|---|
| [config.go](internal/trust/config.go) | Настройки: штрафы, пределы, длина окна |
| [baseline.go](internal/trust/baseline.go) | Обычное поведение устройства |
| [engine.go](internal/trust/engine.go) | Расчёт доверия по событиям |
| [engine_test.go](internal/trust/engine_test.go) | Обычная работа, атаки, восстановление |

Go на компьютере не нужен, всё запускается в контейнере:

```bash
make test-trust
```

Ложные срабатывания на исправных устройствах, около минуты:

```bash
make trust-false-positives
```
