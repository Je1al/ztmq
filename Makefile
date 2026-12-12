# Основные команды проекта. Список: make help
COMPOSE := docker compose -f deploy/compose.yaml
COMPOSE_BENCH := $(COMPOSE) -f deploy/bench/compose.yaml
# Устройства, для которых выпускаем сертификаты: make certs DEVICES="device-001 sensor-7"
DEVICES ?= device-001 device-002
# Два оператора: по одному сертификату возможно только одно соединение, и make command
# отключал бы make watch.
OPERATORS := operator-1 operator-2
# Устройство для make emulator и make command
ID ?= device-001
CMD ?= {"led": "on"}

# Выпущенные файлы должны принадлежать тебе, а не root из контейнера.
export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)
# Окно наблюдения trust-сервиса. Для показа удобно короткое: make up TRUST_WINDOW=1s
export TRUST_WINDOW ?= 10s

.DEFAULT_GOAL := help
.PHONY: help up down certs test test-policy test-trust test-faults test-restarts trust-false-positives bench experiment ca emulator watch command trust trust-reset

help: ## Показать список команд
	@awk -F ':.*## ' '/^[a-z-]+:.*## /{printf "  make %-21s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

up: certs ## Выпустить свежие сертификаты, запустить CA, брокер, OPA и trust-сервис
	$(COMPOSE) up -d --wait --build mosquitto trust

down: ## Остановить всё, CA и сертификаты сохраняются
	$(COMPOSE) --profile tools --profile faults down --remove-orphans

ca: # Только CA, при первом запуске он создаётся
	$(COMPOSE) up -d --wait step-ca

# Работающий брокер перечитывает свой сертификат по сигналу HUP, без перезапуска.
certs: ca ## Выпустить сертификаты брокера, устройств и оператора на 24 часа
	@mkdir -p deploy/certs
	$(COMPOSE) run --rm issuer broker
	@set -e; for id in $(DEVICES); do $(COMPOSE) run --rm issuer device "$$id"; done
	@set -e; for name in $(OPERATORS); do $(COMPOSE) run --rm issuer operator "$$name"; done
	@if [ -n "$$($(COMPOSE) ps -q --status running mosquitto)" ]; then $(COMPOSE) kill -s HUP mosquitto; fi

emulator: ## Запустить эмулятор: make emulator ID=device-002, остановка Ctrl+C
	$(COMPOSE) run --rm --build emulator device.py --host mosquitto --certs /certs --id $(ID)

watch: ## Показывать телеметрию всех устройств от имени оператора
	$(COMPOSE) run --rm --build emulator console.py --host mosquitto --certs /certs --id operator-1 watch

command: ## Отправить команду: make command ID=device-001 CMD='{"led": "on"}'
	$(COMPOSE) run --rm --build emulator console.py --host mosquitto --certs /certs --id operator-2 send $(ID) '$(CMD)'

trust: ## Показать доверие ко всем устройствам
	@$(COMPOSE) exec trust /trust-service status

trust-reset: ## Забыть устройство, оно начнёт как новое: make trust-reset ID=device-001
	@$(COMPOSE) exec trust /trust-service reset $(ID)

# Строгая проверка, единый формат, тесты и 100% покрытие. Docker нужен, брокер и CA нет.
test-policy: ## Проверить политику OPA
	$(COMPOSE) run --rm policy-test check --strict /policies
	$(COMPOSE) run --rm policy-test fmt --diff --fail /policies
	$(COMPOSE) run --rm policy-test test /policies
	$(COMPOSE) run --rm policy-test test --coverage --threshold 100 --format json /policies > /dev/null

test-trust: ## Проверить модель доверия
	@$(COMPOSE) run --rm trust-test sh -c 'test -z "$$(gofmt -l .)" || { echo "нужен gofmt:"; gofmt -l .; exit 1; }'
	$(COMPOSE) run --rm trust-test go vet ./...
	$(COMPOSE) run --rm trust-test go test -cover ./...

# Около минуты. Число устройств можно изменить: make trust-false-positives TRUST_DEVICES=500
trust-false-positives: export TRUST_DEVICES ?= 3000
trust-false-positives: ## Измерить ложные срабатывания модели доверия
	$(COMPOSE) run --rm trust-test go test -v -run TestFalsePositiveRate ./internal/trust

# Брокер для этих тестов отдельный. При ошибке он остаётся, чтобы посмотреть лог.
test-faults: certs ## Проверить сбои OPA и trust-сервиса
	$(COMPOSE) up -d --wait --build mosquitto-faults
	$(COMPOSE) run --rm --build fault-test
	$(COMPOSE) rm -sf mosquitto-faults

# Нужны сертификаты из make test: сначала хотя бы раз запусти его.
test-restarts: ## Проверить перезапуски и аварии всех частей
	@bash deploy/test-restarts.sh

test: test-policy test-trust up test-faults ## Запустить всё и проверить: политика, доверие, сбои, PKI, доступ
	@# Доверие хранится между запусками, а прошлые прогоны не должны влиять на результат.
	$(COMPOSE) exec -T trust /trust-service reset $(DEVICES)
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/test-pki.sh $(firstword $(DEVICES))
	@$(COMPOSE) exec -T step-ca test ! -e /home/step/secrets/root_ca_key \
	  && echo "  ok    корневой ключ недоступен работающему CA"
	@bash deploy/broker/test-broker.sh $(firstword $(DEVICES))
	$(COMPOSE) build emulator
	@# Права проверяем с заданным доверием, поэтому сам сервис на это время остановлен.
	$(COMPOSE) stop trust
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-test-certs.sh $(firstword $(DEVICES))
	$(COMPOSE) run --rm -e DEVICE_ID=$(firstword $(DEVICES)) access-check
	$(COMPOSE) up -d --wait trust
	$(COMPOSE) run --rm trust-check
	@bash deploy/test-restarts.sh

# Занимает около 12 минут. Закрой тяжёлые программы и подключи зарядку.
bench: up ## Измерить цену проверки доступа, результат в docs/measurements/
	$(COMPOSE) build emulator
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $$(printf 'bench-%03d ' $$(seq 1 50))
	$(COMPOSE_BENCH) up -d --wait bench-mtls bench-acl
	@mkdir -p docs/measurements
	$(COMPOSE_BENCH) up -d --wait trust
	@# Настоящий trust-сервис возвращаем в любом случае, даже если замер сорвался.
	$(COMPOSE_BENCH) run --rm -T access-check bench.py > docs/measurements/authz-raw.json; code=$$?; \
	  $(COMPOSE) exec -T trust /trust-service status | tail -1; \
	  $(COMPOSE) up -d --wait trust; exit $$code
	$(COMPOSE_BENCH) rm -sf bench-mtls bench-acl
	$(COMPOSE) run --rm -T emulator bench_report.py < docs/measurements/authz-raw.json > docs/measurements/authz.md

# Около 20 минут: 13 на нашу систему (из них 11 устройства зарабатывают доверие) и по 2 на
# брокеры для сравнения. Доверие остальных устройств не меняется.
EXPERIMENT := docs/experiments
experiment: up ## Провести эксперимент с атаками, результат в docs/experiments/
	$(COMPOSE) build emulator
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $$(docker run --rm ztmq-emulator experiment.py ids)
	@mkdir -p $(EXPERIMENT)
	$(COMPOSE) run --rm -T trust-check experiment.py run --broker ztmq --warmup 660 > $(EXPERIMENT)/ztmq.json
	$(COMPOSE_BENCH) up -d --wait bench-mtls bench-acl
	$(COMPOSE_BENCH) run --rm -T emulator experiment.py run --broker mtls --warmup 5 > $(EXPERIMENT)/mtls.json
	$(COMPOSE_BENCH) run --rm -T emulator experiment.py run --broker acl --warmup 5 > $(EXPERIMENT)/acl.json
	$(COMPOSE_BENCH) rm -sf bench-mtls bench-acl
	docker run --rm -v "$(CURDIR)/$(EXPERIMENT):/data:ro" ztmq-emulator experiment_report.py /data/mtls.json /data/acl.json /data/ztmq.json > $(EXPERIMENT)/tables.md
