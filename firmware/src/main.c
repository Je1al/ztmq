// Устройство ZTMQ на ESP32: подключается к брокеру по mTLS, шлёт телеметрию, выполняет команды
// оператора и само обновляет свой сертификат (решение 096). Настраивается один раз по USB:
// make esp32 ID=esp32-001 PORT=/dev/cu.usbserial-... (см. firmware/README.md).
#include <string.h>
#include <time.h>

#include "board.h"
#include "console.h"
#include "esp_event.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "keys.h"
#include "link.h"
#include "net.h"
#include "renewal.h"
#include "settings.h"

static const char *TAG = "ztmq";

void app_main(void)
{
    ESP_ERROR_CHECK(settings_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    board_init();

    // Wi-Fi запускает кто-то один: у настроенной платы эта функция, у пустой консоль по команде
    // setup. Поэтому настройки читаем до консоли: она работает параллельно и может их изменить.
    ztmq_config_t config;
    bool configured = settings_load_config(&config);
    console_start();  // провижининг доступен всегда, даже у настроенной платы
    if (!configured) {
        ESP_LOGW(TAG, "плата не настроена: make esp32 ID=<имя> PORT=<порт> на компьютере с системой");
        return;
    }
    net_start(&config);

    ztmq_credentials_t credentials;
    if (!settings_load_credentials(&credentials)) {
        ESP_LOGW(TAG, "у платы %s ещё нет сертификата: make esp32 ID=%s PORT=<порт>", config.id, config.id);
        return;
    }
    cert_info_t info;
    if (keys_cert_info(credentials.cert, &info) != ESP_OK || strcmp(info.common_name, config.id) != 0) {
        ESP_LOGE(TAG, "сертификат не на имя %s: make esp32 ID=%s PORT=<порт>", config.id, config.id);
        settings_free_credentials(&credentials);
        return;
    }

    while (!net_wait_ready(pdMS_TO_TICKS(30000))) {
        ESP_LOGW(TAG, "ждём Wi-Fi и точное время, без них сертификаты не проверить");
    }
    if (time(NULL) > info.not_after) {
        ESP_LOGE(TAG, "сертификат истёк: плата была выключена дольше суток. make esp32 ID=%s PORT=<порт>", config.id);
    }
    link_start(&config, &credentials);
    renewal_start(&config);
    settings_free_credentials(&credentials);
}
