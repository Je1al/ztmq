// Самообновление сертификата через identity-сервис (решения 051-058).
#pragma once

#include <stdint.h>
#include <time.h>
#include "settings.h"

typedef struct {
    uint32_t renewals;      // успешных обновлений с запуска
    uint32_t last_ms;       // сколько заняло последнее: новый ключ, запрос и ответ сервиса
    time_t renew_at;        // когда следующее
    char last_refusal[48];  // последняя причина отказа сервиса
} renewal_stats_t;

// Задача, которая обновляет сертификат, когда прошло две трети его срока.
void renewal_start(const ztmq_config_t *config);
void renewal_stats(renewal_stats_t *stats);
