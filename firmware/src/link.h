// Связь с брокером: MQTT 5 поверх mTLS, телеметрия и команды оператора.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "settings.h"

typedef struct {
    bool connected;
    uint32_t connects;        // успешных подключений с запуска
    uint32_t last_connect_ms; // сколько заняло последнее подключение: TLS и ответ брокера
    uint32_t sent;            // показаний, которые брокер подтвердил
    uint32_t latency_last_ms; // от отправки показания до подтверждения брокера
    uint32_t latency_min_ms;
    uint32_t latency_max_ms;
} link_stats_t;

// Подключается и шлёт телеметрию раз в 2 секунды. Учётные данные копируются.
void link_start(const ztmq_config_t *config, const ztmq_credentials_t *credentials);
// Переподключается с новым сертификатом после его обновления.
void link_restart(const ztmq_credentials_t *credentials);
void link_stats(link_stats_t *stats);
