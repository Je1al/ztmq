# Основные команды проекта. Список: make help
# LAN=1 открывает брокер и identity-сервис в локальную сеть для плат ESP32 (решение 096).
COMPOSE := docker compose -f deploy/compose.yaml $(if $(filter 1,$(LAN)),-f deploy/lan.yaml)
COMPOSE_BENCH := $(COMPOSE) -f deploy/bench/compose.yaml
# Контекст указан явно: команды не должны случайно попасть в другой кластер.
K8S := kubectl --context k3d-ztmq

# Где выполнять команды для устройств и оператора: в Docker Compose или в кластере,
# например make emulator IN=k8s
IN ?= compose
ifeq ($(IN),compose)
TRUST := $(COMPOSE) exec -T trust /trust-service
IDENTITY := $(COMPOSE) exec -T identity /identity-service
CLIENT := $(COMPOSE) run --rm --build emulator
ISSUE := $(COMPOSE) run --rm issuer
CERTS := deploy/certs
else ifeq ($(IN),k8s)
TRUST := $(K8S) -n ztmq exec broker-0 -c trust -- /trust-service
IDENTITY := $(K8S) -n ztmq exec -i identity-0 -c identity -- /identity-service
CLIENT := DOCKER_ARGS="--rm -i" bash deploy/k8s/emulator.sh
ISSUE := bash deploy/k8s/pki/issue-cert.sh
CERTS := deploy/certs/k8s
else
$(error IN: нужно compose или k8s, а не "$(IN)")
endif
# Вносит в реестр сертификаты из стандартного ввода. Без этого они не действуют.
ENROLL := $(IDENTITY) enroll
# Устройства, для которых выпускаем сертификаты: make certs DEVICES="device-001 sensor-7"
DEVICES ?= device-001 device-002
# Два оператора: по одному сертификату возможно только одно соединение, и make command
# отключал бы make watch.
OPERATORS := operator-1 operator-2
# Устройство для make emulator и make command
ID ?= device-001
CMD ?= {"led": "on"}
# Почему отзываем: make revoke ID=device-001 REASON="ключ украден"
export REASON ?=
# Сколько секунд длятся make test-rotation и make test-outages
DURATION ?= 60
OUTAGES ?= 90
KIND = $(if $(filter operator-%,$(ID)),operator,device)
# Отзыв и возвращение слишком важны, чтобы срабатывать на имени по умолчанию.
NEED_ID = @[ "$(origin ID)" != file ] || { echo "Укажи клиента: make $@ ID=device-001" >&2; exit 2; }

# Выпущенные файлы должны принадлежать тебе, а не root из контейнера.
export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)
# CA, OPA и брокер читают правила и настройки только при запуске. По этим меткам make up замечает,
# что файлы изменились, и пересоздаёт контейнеры. Иначе они молча работали бы по старым правилам.
export PKI_HASH := $(shell cat deploy/pki/init-ca.sh deploy/pki/templates/* | cksum | cut -d' ' -f1)
export CONFIG_HASH := $(shell cat policies/*.rego deploy/broker/mosquitto.conf deploy/broker/run.sh | cksum | cut -d' ' -f1)
# Окно наблюдения trust-сервиса. Для показа удобно короткое: make up TRUST_WINDOW=1s
export TRUST_WINDOW ?= 10s

.DEFAULT_GOAL := help
.PHONY: help up down certs test test-images test-limits test-policy test-simulation test-trust test-identity test-faults test-restarts test-rotation test-outages trust-false-positives bench bench-flood bench-tpm experiment experiment-rotation k8s-up k8s-certs k8s-down k8s-delete test-k8s test-signed bench-k8s bench-esp32 resilience demo simulation-video ca emulator esp32 test-esp32 tpm-device tpm-device-compose tpm-device-k8s watch command trust trust-reset registry revoke reissue

help: ## Показать список команд
	@awk -F ':.*## ' '/^[a-z0-9-]+:.*## /{printf "  make %-21s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

up: certs ## Выпустить недостающие сертификаты и запустить всю систему
	$(COMPOSE) up -d --wait --build mosquitto trust identity rotator

down: ## Остановить всё, CA и сертификаты сохраняются
	$(COMPOSE) --profile tools --profile faults down --remove-orphans

ca: # Только CA, при первом запуске он создаётся
	$(COMPOSE) up -d --wait step-ca

# Выпускает только то, чего нет или что прожило две трети срока. Устройства, брокер и сервисы
# потом обновляются сами, операторам новый сертификат выдаёт эта команда.
certs: ca ## Выпустить недостающие сертификаты на 24 часа
	@mkdir -p deploy/certs deploy/certs/tpm-vendor
	$(COMPOSE) run --rm issuer broker
	$(COMPOSE) run --rm issuer identity
	@set -e; for id in $(DEVICES); do $(COMPOSE) run --rm issuer device "$$id"; done
	@set -e; for name in $(OPERATORS); do $(COMPOSE) run --rm issuer operator "$$name"; done
	@# Отозванные клиенты остаются отозванными.
	$(COMPOSE) up -d --wait --build identity
	@cat $(DEVICES:%=deploy/certs/devices/%/tls.crt) $(OPERATORS:%=deploy/certs/operators/%/tls.crt) | $(ENROLL)

# У устройства с TPM он запускается вместе с эмулятором (решение 089).
TPM_STATE = $(if $(wildcard $(CERTS)/devices/$(ID)/tpm/tpm2-00.permall),/certs/devices/$(ID)/tpm)
emulator: ## Запустить эмулятор: make emulator ID=device-002 [COUNT=3], остановка Ctrl+C
	$(if $(filter compose,$(IN)),$(COMPOSE) run --rm --build $(if $(TPM_STATE),-e TPM_STATE=$(TPM_STATE)) emulator,TPM_STATE=$(TPM_STATE) $(CLIENT)) device.py --host mosquitto --certs /certs --id $(ID) $(if $(COUNT),--count $(COUNT))

# Ключ такого устройства создаёт его TPM, а сертификат CA выпускает по запросу, подписанному этим
# ключом. Сначала identity-сервис проверяет аттестацию: TPM настоящий, и ключ в нём (решение 090).
# Шаги идут по очереди через файлы в папке attest устройства: один TPM нельзя открыть в двух
# контейнерах сразу. Задача одноразовая, поэтому файлы можно не убирать. Повторный запуск
# выпускает новый сертификат для того же ключа.
# В кластере то же делает deploy/k8s/tpm-device.sh (решение 093).
TPM_DEVICE = $(COMPOSE) run --rm -T -e TPM_STATE=/certs/devices/$(ID)/tpm emulator
ATTEST = deploy/certs/devices/$(ID)/attest
tpm-device: tpm-device-$(IN) ## Устройство с TPM: make tpm-device ID=device-tpm-1 [IN=k8s]

tpm-device-k8s:
	bash deploy/k8s/tpm-device.sh $(ID)

tpm-device-compose: ca
	@mkdir -p deploy/secrets/tpm-vendor deploy/certs/devices/$(ID)/tpm deploy/certs/tpm-vendor $(ATTEST)
	@chmod 700 deploy/secrets/tpm-vendor
	$(COMPOSE) build -q emulator
	$(COMPOSE) run --rm tpm-factory /certs/devices/$(ID)/tpm
	@# Identity-сервису нужны только сертификаты «производителя», без ключей.
	@cat deploy/secrets/tpm-vendor/swtpm-localca-rootca-cert.pem deploy/secrets/tpm-vendor/issuercert.pem \
	  > deploy/certs/tpm-vendor/vendor.pem
	$(COMPOSE) up -d --wait identity
	$(TPM_DEVICE) tpm.py attest-begin $(ID) > $(ATTEST)/begin.json
	$(IDENTITY) attest begin $(ID) < $(ATTEST)/begin.json > $(ATTEST)/challenge.json
	$(TPM_DEVICE) tpm.py attest-prove $(ID) /certs/devices/$(ID) < $(ATTEST)/challenge.json > $(ATTEST)/proof.json
	$(IDENTITY) attest finish $(ID) < $(ATTEST)/proof.json > /dev/null
	@echo "Аттестация пройдена: ключ $(ID) в TPM от известного производителя"
	$(COMPOSE) run --rm issuer --csr device $(ID)
	@$(ENROLL) < deploy/certs/devices/$(ID)/tls.crt

# Плата ESP32 (решение 096). Прошивка уже на плате (firmware/README.md), плата подключена кабелем,
# брокер открыт в локальную сеть: make up LAN=1. Ключ создаёт сама плата, сюда приходит только
# запрос на сертификат. RESTORE=1 возвращает отозванное устройство, REISSUE=1 выпускает новый
# сертификат, FORGET=1 сначала стирает с платы всё, что на ней было.
# Уже запущенные сервисы не пересоздаются: иначе пропали бы открытые в сеть порты.
ESP32_PYTHON = $(firstword $(wildcard $(HOME)/.platformio/penv/bin/python) python3)
LAN_COMPOSE := docker compose -f deploy/compose.yaml -f deploy/lan.yaml
esp32: ca ## Настроить плату ESP32: make esp32 ID=esp32-001 PORT=/dev/cu.usbserial-...
	$(NEED_ID)
	@[ -n "$(PORT)" ] || { echo "Укажи порт платы: make esp32 ID=$(ID) PORT=/dev/cu.usbserial-... (ls /dev/cu.*)" >&2; exit 2; }
	@$(LAN_COMPOSE) up -d --no-recreate --wait identity
	@$(ESP32_PYTHON) firmware/provision.py --port $(PORT) --id $(ID) $(if $(HOST),--host $(HOST)) $(if $(NTP),--ntp $(NTP)) $(if $(filter 1,$(REISSUE)),--reissue) $(if $(filter 1,$(FORGET)),--forget) \
	  --sign "$(LAN_COMPOSE) run --rm -T issuer --csr device {id}" \
	  --enroll "$(LAN_COMPOSE) exec -T identity /identity-service enroll$(if $(filter 1,$(RESTORE)), --restore)"

# Платы уже настроены (make esp32), подключены кабелем и на связи с брокером (make up LAN=1). Около
# 4,5 минуты: чаще перезапускать платы нельзя, модель доверия примет это за перехват сессии.
ESP32_RESULT := docs/measurements/esp32
bench-esp32: ca ## Замерить платы: make bench-esp32 BOARDS="esp32-001=/dev/cu... esp32-002=/dev/cu..."
	@[ -n "$(BOARDS)" ] || { echo 'Укажи платы: make bench-esp32 BOARDS="esp32-001=/dev/cu.usbmodem..." (ls /dev/cu.*)' >&2; exit 2; }
	@$(LAN_COMPOSE) up -d --no-recreate --wait identity
	@$(ESP32_PYTHON) firmware/measure.py run $(BOARDS:%=--board %) $(BENCH_ARGS) \
	  --sign "$(LAN_COMPOSE) --progress quiet run --rm -T -e CERT_NOT_BEFORE={not_before} -e CERT_LIFETIME={lifetime} issuer --csr device {id}" \
	  --enroll "$(LAN_COMPOSE) exec -T identity /identity-service enroll --restore" --out $(ESP32_RESULT)-raw.json
	@$(ESP32_PYTHON) firmware/measure.py report < $(ESP32_RESULT)-raw.json > $(ESP32_RESULT).md

test-esp32: ca ## Проверить провижининг ESP32 на подставной плате, без железа
	@$(ESP32_PYTHON) firmware/test_measure.py
	@$(COMPOSE) up -d --no-recreate --wait identity
	@$(ESP32_PYTHON) firmware/test_provision.py

watch: ## Показывать телеметрию всех устройств от имени оператора
	$(CLIENT) console.py --host mosquitto --certs /certs --id operator-1 watch

command: ## Отправить команду: make command ID=device-001 CMD='{"led": "on"}'
	$(CLIENT) console.py --host mosquitto --certs /certs --id operator-2 send $(ID) '$(CMD)'

trust: ## Показать доверие ко всем устройствам
	@$(TRUST) status

trust-reset: ## Забыть устройство, оно начнёт как новое: make trust-reset ID=device-001
	@$(TRUST) reset $(ID)

registry: ## Показать реестр сертификатов и отзывы
	@$(IDENTITY) status

revoke: ## Отозвать клиента немедленно: make revoke ID=device-001 REASON="ключ украден"
	$(NEED_ID)
	@$(IDENTITY) revoke "$(ID)" "$$REASON"

reissue: $(if $(filter compose,$(IN)),ca) ## Вернуть отозванного клиента с новым ключом: make reissue ID=device-001
	$(NEED_ID)
	$(ISSUE) --force $(KIND) "$(ID)"
	@$(ENROLL) --restore < "$(CERTS)/$(KIND)s/$(ID)/tls.crt"
	@# Доверие считалось по поведению вора тоже, поэтому начинаем заново.
	@if [ $(KIND) = device ]; then $(TRUST) reset "$(ID)"; fi

# Строгая проверка, единый формат, тесты и 100% покрытие. Docker нужен, брокер и CA нет.
test-images: ## Проверить, что версии образов во всех файлах совпадают
	@bash deploy/images/check-pins.sh

test-limits: ## Проверить, что права и память контейнеров Compose ограничены
	@bash deploy/check-limits.sh

test-policy: ## Проверить политику OPA
	$(COMPOSE) run --rm policy-test check --strict /policies
	$(COMPOSE) run --rm policy-test fmt --diff --fail /policies
	$(COMPOSE) run --rm policy-test test /policies
	$(COMPOSE) run --rm policy-test test --coverage --threshold 100 --format json /policies > /dev/null

# $(call go_check,<сервис>): формат, подозрительные места, тесты
define go_check
	@$(COMPOSE) run --rm $(1) sh -c 'test -z "$$(gofmt -l .)" || { echo "нужен gofmt:"; gofmt -l .; exit 1; }'
	$(COMPOSE) run --rm $(1) go vet ./...
	$(COMPOSE) run --rm $(1) go test -cover ./...
endef

# Симуляция (docs/simulation) повторяет правила на JavaScript. Здесь они сверяются с настоящими: доверие
# на тех же событиях, что у trust-сервиса, политика на 500 сочетаниях условий в OPA.
# Части случая вынуты заранее (i, t, d): после «with input» сам список случаев уже недоступен.
JS = $(or $(shell command -v node 2>/dev/null),/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc)
test-simulation: ## Сверить правила симуляции с trust-сервисом и политикой
	@$(JS) docs/simulation/test.js
	@result=$$($(JS) docs/simulation/policy_cases.js | $(COMPOSE) run --rm -T policy-test eval --data /policies/authz.rego --stdin-input --format raw \
	  '{"всего": count(input), "разошлись": [[i, w, r] | c := input[_]; i := c.input; t := c.trust; d := c.identity; w := c.reason; r := data.ztmq.authz.decision.reason with input as i with data.trust as t with data.identity as d; r != w]}'); \
	echo "Политика в OPA: $$result"; [ "$$result" = '{"всего":500,"разошлись":[]}' ]

test-trust: ## Проверить trust-сервис и модель доверия
	$(call go_check,trust-test)

test-identity: ## Проверить identity-сервис и реестр сертификатов
	$(call go_check,identity-test)

# Чуть больше минуты. Число устройств можно изменить: make trust-false-positives TRUST_DEVICES=500
trust-false-positives: export TRUST_DEVICES ?= 3000
trust-false-positives: ## Измерить ложные срабатывания и сравнить пределы модели доверия
	$(COMPOSE) run --rm trust-test go test -v -run 'TestFalsePositiveRate|TestThresholdChoice' ./internal/trust

# Брокер для этих тестов отдельный. При ошибке он остаётся, чтобы посмотреть лог.
test-faults: certs ## Проверить сбои OPA и trust-сервиса
	$(COMPOSE) up -d --wait --build mosquitto-faults
	$(COMPOSE) run --rm --build fault-test
	$(COMPOSE) rm -sf mosquitto-faults

# Сертификаты устройств живут 15 секунд, серверов около 40. Обычные сроки возвращаем в любом
# случае, даже если тест не прошёл.
test-rotation: ## Проверить ротацию на сжатых сутках: make test-rotation DURATION=300
	$(COMPOSE) build emulator
	@$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-test-certs.sh $(firstword $(DEVICES))
	@$(ENROLL) --restore < deploy/certs/test/enroll.pem
	@for server in broker identity; do $(COMPOSE) run --rm -e CERT_LIFETIME=40s issuer --force $$server || exit 1; done
	IDENTITY_LIFETIME=15s IDENTITY_OVERLAP=3s SERVER_CERT_LIFETIME=40s SERVER_CERT_CHECK=2 \
	  $(COMPOSE) up -d --wait identity rotator
	$(COMPOSE) run --rm -e ROTATION_SECONDS=$(DURATION) rotation-check; code=$$?; \
	  for server in broker identity; do $(COMPOSE) run --rm issuer --force $$server; done; \
	  $(COMPOSE) up -d --wait identity rotator; exit $$code

# По два устройства на каждый вид сбоя. Пока они обновляют сертификаты, сервисы по очереди убивают.
test-outages: ## Проверить ротацию при авариях сервисов и отключениях питания
	$(COMPOSE) build emulator
	@echo "Сбои во время обновления сертификатов"
	@bash deploy/rotation-experiment.sh failures $(OUTAGES) 2 > /dev/null

# Нужны сертификаты из make test: сначала хотя бы раз запусти его.
test-restarts: ## Проверить перезапуски и аварии всех частей
	@# Прошлый запуск оставил одно устройство отозванным, вернуть его может только новый сертификат.
	@$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-test-certs.sh $(firstword $(DEVICES))
	@$(ENROLL) --restore < deploy/certs/test/enroll.pem
	@bash deploy/test-restarts.sh

test: test-images test-limits test-policy test-trust test-identity test-simulation up test-faults ## Запустить всё и проверить: политика, сервисы, сбои, PKI, доступ, отзыв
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
	@# Прошлый прогон оставил отозванных клиентов, у них теперь новые сертификаты.
	@$(ENROLL) --restore < deploy/certs/test/enroll.pem
	$(COMPOSE) run --rm -e DEVICE_ID=$(firstword $(DEVICES)) access-check
	$(COMPOSE) up -d --wait trust
	$(COMPOSE) run --rm trust-check
	$(COMPOSE) run --rm identity-check
	@$(MAKE) --no-print-directory tpm-device ID=device-tpm
	@# Сертификаты прошлых запусков действуют ещё сутки, а больше пяти сразу реестр не допускает.
	@$(ENROLL) --restore < deploy/certs/devices/device-tpm/tls.crt
	$(COMPOSE) exec -T trust /trust-service reset device-tpm
	$(COMPOSE) run --rm -e TPM_STATE=/certs/devices/device-tpm/tpm tpm-check
	@bash deploy/test-restarts.sh
	@$(MAKE) --no-print-directory test-rotation
	@$(MAKE) --no-print-directory test-outages
	@# Проверки ротации подменяют серверам сертификаты на короткие. Обычные должны вернуться.
	@for server in broker identity; do \
	  $(COMPOSE) exec -T rotator step certificate needs-renewal /certs/$$server/tls.crt --expires-in 12h > /dev/null 2>&1; \
	  [ $$? -eq 1 ] || { echo "  FAIL  у $$server остался короткий сертификат"; exit 1; }; done
	@echo "  ok    после проверок серверам вернулись обычные сертификаты"

# Занимает около 12 минут. Закрой тяжёлые программы и подключи зарядку.
bench: up ## Измерить цену проверки доступа, результат в docs/measurements/
	$(COMPOSE) build emulator
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $$(printf 'bench-%03d ' $$(seq 1 50))
	@cat deploy/certs/bench/bench-*/tls.crt | $(ENROLL)
	$(COMPOSE_BENCH) up -d --wait bench-mtls bench-acl
	@mkdir -p docs/measurements
	$(COMPOSE_BENCH) up -d --wait trust mosquitto
	@# Настоящие trust-сервис и брокер возвращаем в любом случае, даже если замер сорвался.
	$(COMPOSE_BENCH) run --rm -T access-check bench.py > docs/measurements/authz-raw.json; code=$$?; \
	  $(COMPOSE) exec -T trust /trust-service status | tail -1; \
	  $(COMPOSE) up -d --wait trust mosquitto; exit $$code
	$(COMPOSE_BENCH) rm -sf bench-mtls bench-acl
	$(COMPOSE) run --rm -T emulator bench_report.py < docs/measurements/authz-raw.json > docs/measurements/authz.md

# Доверие устройств из замера после него сбрасывается.
bench-flood: up ## Измерить, как флуд мешает соседям, около 4 минут
	$(COMPOSE) build emulator
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $$(docker run --rm ztmq-emulator flood_bench.py ids)
	@cat deploy/certs/bench/flood-*/tls.crt | $(ENROLL)
	$(COMPOSE) run --rm -T trust-check flood_bench.py limit > docs/measurements/flood-raw.json
	@# Тот же брокер, но предел поднят. Обычный возвращаем в любом случае.
	$(COMPOSE_BENCH) up -d --wait mosquitto
	$(COMPOSE) run --rm -T trust-check flood_bench.py open >> docs/measurements/flood-raw.json; code=$$?; \
	  $(COMPOSE) up -d --wait mosquitto; exit $$code
	docker run --rm -i ztmq-emulator flood_bench.py report < docs/measurements/flood-raw.json > docs/measurements/flood.md

# Около 20 минут: 13 на нашу систему (из них 11 устройства зарабатывают доверие) и по 2 на
# брокеры для сравнения. Доверие остальных устройств не меняется.
EXPERIMENT := docs/experiments
experiment: up ## Провести эксперимент с атаками, результат в docs/experiments/
	$(COMPOSE) build emulator
	$(COMPOSE) run --rm --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $$(docker run --rm ztmq-emulator experiment.py ids)
	@cat deploy/certs/bench/exp-*/tls.crt | $(ENROLL)
	@mkdir -p $(EXPERIMENT)
	$(COMPOSE) run --rm -T trust-check experiment.py run --broker ztmq --warmup 660 > $(EXPERIMENT)/ztmq.json
	$(COMPOSE_BENCH) up -d --wait bench-mtls bench-acl
	$(COMPOSE_BENCH) run --rm -T emulator experiment.py run --broker mtls --warmup 5 > $(EXPERIMENT)/mtls.json
	$(COMPOSE_BENCH) run --rm -T emulator experiment.py run --broker acl --warmup 5 > $(EXPERIMENT)/acl.json
	$(COMPOSE_BENCH) rm -sf bench-mtls bench-acl
	docker run --rm -v "$(CURDIR)/$(EXPERIMENT):/data:ro" ztmq-emulator experiment_report.py /data/mtls.json /data/acl.json /data/ztmq.json > $(EXPERIMENT)/tables.md

# Около 15 минут: 5 на сбои и 5 на кражу ключа, остальное подготовка.
experiment-rotation: up ## Провести эксперимент со сбоями и кражей ключа, результат в docs/experiments/
	$(COMPOSE) build emulator
	@mkdir -p $(EXPERIMENT)
	bash deploy/rotation-experiment.sh failures 300 5 > $(EXPERIMENT)/rotation-failures.json
	bash deploy/rotation-experiment.sh theft 300 5 > $(EXPERIMENT)/rotation-theft.json
	docker run --rm -v "$(CURDIR)/$(EXPERIMENT):/data:ro" ztmq-emulator rotation_report.py /data/rotation-failures.json /data/rotation-theft.json > $(EXPERIMENT)/rotation.md

# --- Kubernetes ---
CALICO := deploy/k8s/network/calico-v3.33.1.yaml
CALICO_SUM := 3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495

$(CALICO):
	curl -fsSL -o $@.part https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml
	echo "$(CALICO_SUM)  $@.part" | shasum -a 256 -c
	mv $@.part $@

# Описания объектов SPIFFE для controller-manager SPIRE: их нет в одном файле, скачиваем три.
SPIRE_CRDS := deploy/k8s/spire/crds-v0.8.1.yaml
SPIRE_CRDS_SUM := 6c9b37a3b73d8427465ba4a9f032481a808718807ce038cd0e9b7336eb4f776d

$(SPIRE_CRDS):
	for crd in clusterspiffeids clusterfederatedtrustdomains clusterstaticentries; do \
	  curl -fsSL https://raw.githubusercontent.com/spiffe/spire-controller-manager/v0.8.1/config/crd/bases/spire.spiffe.io_$$crd.yaml || exit 1; \
	done > $@.part
	echo "$(SPIRE_CRDS_SUM)  $@.part" | shasum -a 256 -c
	mv $@.part $@

# local - собрать образы из кода; signed - кластер сам берёт последнюю конфигурацию, которую наш CI
# проверил и подписал, и запускает только подписанные образы
IMAGES ?= local
ifeq ($(filter $(IMAGES),local signed),)
$(error IMAGES: нужно local или signed, а не "$(IMAGES)")
endif
KYVERNO := deploy/k8s/signed/kyverno/kyverno-v1.20.0.yaml
KYVERNO_SUM := a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e

$(KYVERNO):
	curl -fsSL -o $@.part https://github.com/kyverno/kyverno/releases/download/v1.20.0/install.yaml
	echo "$(KYVERNO_SUM)  $@.part" | shasum -a 256 -c
	mv $@.part $@

FLUX := deploy/k8s/signed/flux/flux-v2.10.2.yaml
FLUX_SUM := 428a968ef6b2bcb3c2b9b99ec03add8cf2384374c2df3fedb2e8c32e3c8fc374

$(FLUX):
	curl -fsSL -o $@.part https://github.com/fluxcd/flux2/releases/download/v2.10.2/install.yaml
	echo "$(FLUX_SUM)  $@.part" | shasum -a 256 -c
	mv $@.part $@

# Какую подписанную конфигурацию брать: тег в реестре
CONFIG ?= main

k8s-up: $(CALICO) $(SPIRE_CRDS) $(if $(filter signed,$(IMAGES)),$(KYVERNO) $(FLUX)) ## Создать или запустить кластер Kubernetes со всей системой
	@command -v k3d > /dev/null || { echo "Нужен k3d: brew install k3d" >&2; exit 1; }
	@if k3d cluster get ztmq > /dev/null 2>&1; then k3d cluster start ztmq; \
	  else k3d cluster create --config deploy/k8s/cluster.yaml; fi
	@# Сначала сеть: без неё не запустится ни один под.
	$(K8S) apply --server-side -k deploy/k8s/network > /dev/null
	@echo "Жду сеть кластера. При первом запуске скачивается около 250 МБ, это может занять несколько минут"
	$(K8S) -n kube-system rollout status daemonset/calico-node --timeout=900s
	$(K8S) -n kube-system wait --for=condition=Available deployment/coredns --timeout=180s
	$(K8S) wait --for=condition=Ready node --all --timeout=120s
	@if [ $(IMAGES) = signed ]; then bash deploy/k8s/signed/install.sh $(CONFIG); else bash deploy/k8s/deploy.sh; fi
	@bash deploy/k8s/spire/install.sh $(IMAGES)
	@bash deploy/k8s/pki/bootstrap.sh
	@bash deploy/k8s/spire/install.sh identities
	@if [ $(IMAGES) = signed ]; then $(K8S) -n flux-system wait --for=condition=Ready ocirepository/ztmq kustomization/ztmq --timeout=600s; fi
	$(K8S) -n ztmq-pki rollout status statefulset/step-ca --timeout=600s
	$(K8S) -n ztmq rollout status statefulset/broker --timeout=600s
	$(K8S) -n ztmq rollout status statefulset/identity --timeout=600s
	@$(MAKE) --no-print-directory k8s-certs IN=k8s

# Как make certs: выпускает только то, чего нет или что скоро истечёт, и вносит в реестр.
k8s-certs: # Сертификаты устройств и операторов для кластера
	@set -e; for id in $(DEVICES); do $(ISSUE) device "$$id"; done
	@set -e; for name in $(OPERATORS); do $(ISSUE) operator "$$name"; done
	@cat $(DEVICES:%=$(CERTS)/devices/%/tls.crt) $(OPERATORS:%=$(CERTS)/operators/%/tls.crt) | $(ENROLL)

k8s-down: ## Остановить кластер, данные сохраняются
	k3d cluster stop ztmq

k8s-delete: ## Удалить кластер вместе со всеми данными
	k3d cluster delete ztmq

# Сколько стоит ключ в TPM (решение 094). Сертификат device-tpm выпускается заново: прежний мог
# истечь. Прежние сертификаты обоих устройств снимаются: замер обновляет их по три раза, а
# одновременно у устройства действуют не больше пяти. Доверие после замера сбрасывается: частые
# подключения его снижают.
bench-tpm: up ## Измерить, сколько стоит ключ в TPM, около 2 минут
	@$(MAKE) --no-print-directory tpm-device ID=device-tpm > /dev/null
	@cat deploy/certs/devices/device-001/tls.crt deploy/certs/devices/device-tpm/tls.crt | $(ENROLL) --restore > /dev/null
	@$(TRUST) reset device-001 device-tpm > /dev/null
	$(COMPOSE) run --rm -T -e TPM_STATE=/certs/devices/device-tpm/tpm emulator tpm_bench.py > docs/measurements/tpm-raw.json
	@$(TRUST) reset device-001 device-tpm > /dev/null
	@python3 emulator/tpm_bench.py report < docs/measurements/tpm-raw.json

# Сцены 1-5 и 9 идут в Docker Compose (make up), 6-8 в кластере (make k8s-up IMAGES=signed).
# Нужен agg: brew install agg. Записи в deploy/demo/out, они в git не попадают.
SCENES ?= 1-mtls 2-topics 3-trust 4-revoke 5-theft 9-tpm
demo: ## Записать сцены демонстрации: make demo [SCENES="6-signed 7-gitops 8-spiffe"]
	@$(COMPOSE) build -q emulator
	@mkdir -p deploy/demo/out
	@for s in $(SCENES); do echo "Запись: $$s"; python3 deploy/demo/record.py $$s deploy/demo/out/$$s.cast || exit 1; done
	@bash deploy/demo/render.sh deploy/demo/out

# Симуляцию смотрят в браузере: docs/simulation/index.html. Здесь она снимается на видео по кадрам в
# невидимом Chrome. MP4 идут в deploy/demo/out (не в git), GIF в docs/demo.
SIM ?= 1 2 3 4 5 6 7
simulation-video: ## Записать симуляцию: make simulation-video [SIM="4 7"]
	@mkdir -p deploy/demo/out docs/demo
	@python3 docs/simulation/record.py $(SIM)

# Занимает около 18 минут. Обе системы работают одновременно, генератор нагружает их по очереди.
# Короткая проверка: make bench-k8s BENCH_ARGS='--repeats 1 --duration 1'
bench-k8s: up k8s-up ## Сравнить скорость в Docker Compose и Kubernetes, результат в docs/measurements/
	$(COMPOSE) build emulator
	bash deploy/k8s/bench/run.sh $(BENCH_ARGS) > docs/measurements/k8s-raw.json
	docker run --rm -i ztmq-emulator bench_report.py < docs/measurements/k8s-raw.json > docs/measurements/k8s.md

# Ничего не запускает: читает журналы CI, где кластер ломали при каждом коммите. Нужен gh.
RESILIENCE := docs/measurements/resilience
resilience: ## Собрать из журналов CI перерывы при авариях и время доставки политики
	@python3 deploy/k8s/bench/resilience.py collect $(RESILIENCE)-raw.json
	@python3 deploy/k8s/bench/resilience.py report $(RESILIENCE)-raw.json > $(RESILIENCE).md

test-k8s: ## Проверить кластер: запреты, CA, удостоверения SPIFFE и всю систему
	@python3 deploy/k8s/bench/test_resilience.py
	@bash deploy/k8s/tests/test-cluster.sh
	@bash deploy/k8s/tests/test-pki.sh
	@bash deploy/k8s/tests/test-spire.sh
	@bash deploy/k8s/tests/test-ca-spiffe.sh
	@bash deploy/k8s/tests/test-system.sh

# Кластер должен быть запущен как make k8s-up IMAGES=signed
test-signed: ## Проверить подписи образов, удостоверения SPIFFE и работу по конфигурации из git
	@bash deploy/k8s/tests/test-signed.sh
	@bash deploy/k8s/tests/test-spire.sh
	@bash deploy/k8s/tests/test-ca-spiffe.sh
	@bash deploy/k8s/tests/test-gitops.sh
