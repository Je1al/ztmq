# Основные команды проекта. Список: make help
COMPOSE := docker compose -f deploy/compose.yaml
# Устройства, для которых выпускаем сертификаты: make certs DEVICES="device-001 sensor-7"
DEVICES ?= device-001 device-002
# Устройство для make emulator
ID ?= device-001

# Выпущенные файлы должны принадлежать тебе, а не root из контейнера.
export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)

.DEFAULT_GOAL := help
.PHONY: help up down certs test test-policy test-plugin ca emulator

help: ## Показать список команд
	@awk -F ':.*## ' '/^[a-z-]+:.*## /{printf "  make %-11s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

up: certs ## Выпустить свежие сертификаты, запустить CA и брокер
	$(COMPOSE) up -d --wait mosquitto

down: ## Остановить всё, CA и сертификаты сохраняются
	$(COMPOSE) --profile tools --profile plugin down

ca: # Только CA, при первом запуске он создаётся
	$(COMPOSE) up -d --wait step-ca

# Работающий брокер перечитывает свой сертификат по сигналу HUP, без перезапуска.
certs: ca ## Выпустить сертификаты брокера и устройств на 24 часа
	@mkdir -p deploy/certs
	$(COMPOSE) run --rm issuer broker
	@set -e; for id in $(DEVICES); do $(COMPOSE) run --rm issuer device "$$id"; done
	@if [ -n "$$($(COMPOSE) ps -q --status running mosquitto)" ]; then $(COMPOSE) kill -s HUP mosquitto; fi

emulator: ## Запустить эмулятор: make emulator ID=device-002, остановка Ctrl+C
	$(COMPOSE) run --rm --build emulator device.py --host mosquitto --certs /certs --id $(ID)

# Строгая проверка, единый формат, тесты и 100% покрытие. Docker нужен, брокер и CA нет.
test-policy: ## Проверить политику OPA
	$(COMPOSE) run --rm opa check --strict /policies
	$(COMPOSE) run --rm opa fmt --diff --fail /policies
	$(COMPOSE) run --rm opa test /policies
	$(COMPOSE) run --rm opa test --coverage --threshold 100 --format json /policies > /dev/null

# Брокер с плагином после проверки удаляем, при ошибке он остаётся, чтобы посмотреть лог.
test-plugin: certs ## Собрать плагин авторизации и проверить его
	$(COMPOSE) up -d --wait --build mosquitto-plugin
	$(COMPOSE) run --rm --build -e DEVICE_ID=$(firstword $(DEVICES)) plugin-test
	$(COMPOSE) logs --no-log-prefix mosquitto-plugin | grep ztmq-authz
	$(COMPOSE) rm -sf mosquitto-plugin

test: test-policy up test-plugin ## Запустить всё и проверить: политика, PKI, брокер, доступ, плагин
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/test-pki.sh $(firstword $(DEVICES))
	@$(COMPOSE) exec -T step-ca test ! -e /home/step/secrets/root_ca_key \
	  && echo "  ok    корневой ключ недоступен работающему CA"
	@bash deploy/broker/test-broker.sh $(firstword $(DEVICES))
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-test-certs.sh $(firstword $(DEVICES))
	$(COMPOSE) run --rm --build -e DEVICE_ID=$(firstword $(DEVICES)) emulator test_access.py
