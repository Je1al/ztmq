// Wi-Fi и точное время по NTP.
#pragma once

#include <stdbool.h>
#include "freertos/FreeRTOS.h"
#include "settings.h"

// Запускает Wi-Fi: радио включается сразу, подключение и время по NTP догоняют в фоне,
// после обрыва Wi-Fi переподключается сам.
void net_start(const ztmq_config_t *config);
bool net_started(void);
// Ждёт, пока есть адрес в сети и точное время. Без времени не проверить срок сертификатов.
bool net_wait_ready(TickType_t timeout);
bool net_time_valid(void);
// Причина последнего отключения Wi-Fi (wifi_err_reason_t), 0 - отключений не было.
int net_last_reason(void);
