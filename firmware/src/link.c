#include "link.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "board.h"
#include "cJSON.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mqtt_client.h"

static const char *TAG = "link";

#define TELEMETRY_PERIOD_MS 2000  // как у эмулятора: к такой частоте привыкает модель доверия
// Не чаще одного подключения в 5 секунд: частые подключения снижают доверие (docs/trust-model.md).
#define RECONNECT_MS 5000
// Брокер проверяет сертификат по имени mosquitto, а плата подключается к компьютеру по адресу.
#define BROKER_NAME "mosquitto"

static ztmq_config_t config;
static ztmq_credentials_t own;  // копии: esp-mqtt хранит указатели, а не сами строки
static esp_mqtt_client_handle_t client;
static SemaphoreHandle_t lock;
static char telemetry_topic[96], commands_topic[96];

static link_stats_t stats;
static int64_t connect_started_us;
static int pending_id = -1;  // показание, подтверждения которого ждём
static int64_t pending_us;

static char *copy(const char *s)
{
    return s ? strdup(s) : NULL;
}

static void handle_command(const char *data, int length)
{
    char text[128];
    int n = length < (int)sizeof(text) - 1 ? length : (int)sizeof(text) - 1;
    memcpy(text, data, n);
    text[n] = '\0';
    ESP_LOGI(TAG, "команда оператора: %s", text);
    cJSON *json = cJSON_ParseWithLength(data, length);
    const cJSON *led = cJSON_GetObjectItemCaseSensitive(json, "led");
    if (cJSON_IsString(led)) {
        board_led(strcmp(led->valuestring, "on") == 0);
    }
    cJSON_Delete(json);
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;
    esp_mqtt_event_handle_t event = data;
    switch ((esp_mqtt_event_id_t)id) {
    case MQTT_EVENT_BEFORE_CONNECT:
        connect_started_us = esp_timer_get_time();
        break;
    case MQTT_EVENT_CONNECTED:
        stats.connected = true;
        stats.connects++;
        stats.last_connect_ms = (uint32_t)((esp_timer_get_time() - connect_started_us) / 1000);
        ESP_LOGI(TAG, "подключено к брокеру за %lu мс", (unsigned long)stats.last_connect_ms);
        esp_mqtt_client_subscribe(event->client, commands_topic, 1);
        break;
    case MQTT_EVENT_DISCONNECTED:
        stats.connected = false;
        ESP_LOGW(TAG, "связь с брокером потеряна, повтор через %d с", RECONNECT_MS / 1000);
        break;
    case MQTT_EVENT_SUBSCRIBED:
        ESP_LOGI(TAG, "подписка на команды оформлена");
        break;
    case MQTT_EVENT_PUBLISHED:
        if (event->msg_id == pending_id) {
            uint32_t ms = (uint32_t)((esp_timer_get_time() - pending_us) / 1000);
            stats.sent++;
            stats.latency_last_ms = ms;
            if (stats.latency_min_ms == 0 || ms < stats.latency_min_ms) {
                stats.latency_min_ms = ms;
            }
            if (ms > stats.latency_max_ms) {
                stats.latency_max_ms = ms;
            }
            pending_id = -1;
        }
        break;
    case MQTT_EVENT_DATA:
        // Команды короткие и приходят одним куском.
        if (event->current_data_offset == 0 && event->data_len == event->total_data_len &&
            event->topic_len == (int)strlen(commands_topic) &&
            strncmp(event->topic, commands_topic, event->topic_len) == 0) {
            handle_command(event->data, event->data_len);
        }
        break;
    case MQTT_EVENT_ERROR:
        if (event->error_handle->error_type == MQTT_ERROR_TYPE_TCP_TRANSPORT) {
            ESP_LOGE(TAG, "ошибка TLS: esp 0x%x, mbedtls -0x%x, проверка сертификата 0x%x",
                     event->error_handle->esp_tls_last_esp_err, -event->error_handle->esp_tls_stack_err,
                     event->error_handle->esp_tls_cert_verify_flags);
        } else if (event->error_handle->error_type == MQTT_ERROR_TYPE_CONNECTION_REFUSED) {
            ESP_LOGE(TAG, "брокер отказал в подключении, код %d", event->error_handle->connect_return_code);
        } else {
            ESP_LOGE(TAG, "ошибка MQTT, тип %d", event->error_handle->error_type);
        }
        break;
    default:
        break;
    }
}

// Создаёт клиента на текущих копиях учётных данных. Вызывать под lock.
static void connect_client(void)
{
    char uri[96];
    snprintf(uri, sizeof(uri), "mqtts://%s:8883", config.host);
    const esp_mqtt_client_config_t mqtt = {
        .broker = {
            .address.uri = uri,
            .verification = {.certificate = own.ca, .common_name = BROKER_NAME},
        },
        .credentials = {
            // Имя брокеру всё равно сообщает плагин, а он берёт его из сертификата.
            .client_id = config.id,
            .authentication = {.certificate = own.cert, .key = own.key},
        },
        .session = {.protocol_ver = MQTT_PROTOCOL_V_5, .keepalive = 30},
        .network = {.reconnect_timeout_ms = RECONNECT_MS, .timeout_ms = 10000},
    };
    client = esp_mqtt_client_init(&mqtt);
    esp_mqtt_client_register_event(client, ESP_EVENT_ANY_ID, on_event, NULL);
    esp_mqtt_client_start(client);
}

static void telemetry_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(TELEMETRY_PERIOD_MS));
        float celsius = 0;
        if (!stats.connected || board_temperature(&celsius) != ESP_OK) {
            continue;  // без связи показание пропускаем: пачка накопленных выглядела бы как флуд
        }
        char payload[96];
        snprintf(payload, sizeof(payload), "{\"ts\": %lld, \"temperature\": %.1f}", (long long)time(NULL), celsius);
        xSemaphoreTake(lock, portMAX_DELAY);
        int id = esp_mqtt_client_publish(client, telemetry_topic, payload, 0, 1, 0);
        if (id >= 0 && pending_id < 0) {
            pending_id = id;
            pending_us = esp_timer_get_time();
        }
        xSemaphoreGive(lock);
    }
}

void link_start(const ztmq_config_t *settings, const ztmq_credentials_t *credentials)
{
    config = *settings;
    snprintf(telemetry_topic, sizeof(telemetry_topic), "devices/%s/telemetry", config.id);
    snprintf(commands_topic, sizeof(commands_topic), "devices/%s/commands", config.id);
    lock = xSemaphoreCreateMutex();
    own.cert = copy(credentials->cert);
    own.key = copy(credentials->key);
    own.ca = copy(credentials->ca);
    xSemaphoreTake(lock, portMAX_DELAY);
    connect_client();
    xSemaphoreGive(lock);
    xTaskCreate(telemetry_task, "telemetry", 4096, NULL, 5, NULL);
}

void link_restart(const ztmq_credentials_t *credentials)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    esp_mqtt_client_destroy(client);  // останавливает и освобождает клиента
    stats.connected = false;
    pending_id = -1;
    settings_free_credentials(&own);
    own.cert = copy(credentials->cert);
    own.key = copy(credentials->key);
    own.ca = copy(credentials->ca);
    connect_client();
    xSemaphoreGive(lock);
    ESP_LOGI(TAG, "переподключаемся с новым сертификатом");
}

void link_stats(link_stats_t *out)
{
    *out = stats;
}
