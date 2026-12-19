#include "net.h"

#include <string.h>
#include <time.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/event_groups.h"

static const char *TAG = "net";

#define CONNECTED BIT0
#define TIME_SET BIT1
// Пауза перед новой попыткой: частые подключения выглядели бы как неисправность.
#define RETRY_US (5 * 1000 * 1000)

static EventGroupHandle_t events;
static esp_timer_handle_t retry;
static bool started;
static int last_reason;

static void reconnect(void *arg)
{
    (void)arg;
    esp_wifi_connect();
}

static void time_synced(struct timeval *tv)
{
    (void)tv;
    ESP_LOGI(TAG, "время по NTP получено");
    xEventGroupSetBits(events, TIME_SET);
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        xEventGroupClearBits(events, CONNECTED);
        const wifi_event_sta_disconnected_t *event = data;
        last_reason = event->reason;
        // 201 - сеть не найдена, 15 и 204 - неверный пароль. Какие сети видит плата: команда scan.
        ESP_LOGW(TAG, "Wi-Fi отключён, причина %d, повтор через 5 с", event->reason);
        esp_timer_start_once(retry, RETRY_US);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = data;
        ESP_LOGI(TAG, "адрес в сети " IPSTR, IP2STR(&event->ip_info.ip));
        last_reason = 0;
        xEventGroupSetBits(events, CONNECTED);
    }
}

void net_start(const ztmq_config_t *config)
{
    if (started) {
        return;
    }
    events = xEventGroupCreate();
    const esp_timer_create_args_t timer = {.callback = reconnect, .name = "wifi-retry"};
    ESP_ERROR_CHECK(esp_timer_create(&timer, &retry));

    ESP_ERROR_CHECK(esp_netif_init());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));

    wifi_config_t wifi = {0};
    // Имя сети может занимать все 32 байта, без завершающего нуля: так его и ждёт ESP-IDF.
    memcpy(wifi.sta.ssid, config->ssid, strnlen(config->ssid, sizeof(wifi.sta.ssid)));
    memcpy(wifi.sta.password, config->pass, strnlen(config->pass, sizeof(wifi.sta.password)));
    wifi.sta.threshold.authmode = config->pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    wifi.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;  // подойдут и сети WPA3
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi));
    ESP_ERROR_CHECK(esp_wifi_start());
    // Без энергосбережения: задержка публикации на замерах не зависит от сна радио.
    esp_wifi_set_ps(WIFI_PS_NONE);

    esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG(config->ntp);
    sntp.sync_cb = time_synced;
    ESP_ERROR_CHECK(esp_netif_sntp_init(&sntp));
    started = true;
    ESP_LOGI(TAG, "подключаемся к Wi-Fi «%s»", config->ssid);
}

int net_last_reason(void)
{
    return last_reason;
}

bool net_started(void)
{
    return started;
}

bool net_time_valid(void)
{
    return time(NULL) > 1700000000;  // позже ноября 2023: часы точно выставлены
}

bool net_wait_ready(TickType_t timeout)
{
    if (!started) {
        return false;
    }
    EventBits_t bits = xEventGroupWaitBits(events, CONNECTED | TIME_SET, pdFALSE, pdTRUE, timeout);
    return (bits & (CONNECTED | TIME_SET)) == (CONNECTED | TIME_SET) || ((bits & CONNECTED) && net_time_valid());
}
