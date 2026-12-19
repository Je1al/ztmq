// Ключ устройства, запрос на сертификат и разбор сертификатов (mbedTLS).
#pragma once

#include <stdbool.h>
#include <time.h>
#include "esp_err.h"

typedef struct {
    time_t not_before;
    time_t not_after;
    char common_name[64];
} cert_info_t;

// Новый ключ ECDSA P-256 в PEM, в куче. Случайные числа даёт аппаратный генератор ESP32: он
// по-настоящему случаен, когда включён радиомодуль, поэтому ключ создаётся после запуска Wi-Fi.
char *keys_generate(void);

// Запрос на сертификат в PEM, в куче: CN и единственное DNS-имя - имя устройства. Только такой
// запрос примут CA и identity-сервис.
char *keys_request(const char *key_pem, const char *device_id);

// Срок и имя из первого сертификата цепочки.
esp_err_t keys_cert_info(const char *cert_pem, cert_info_t *info);

// Подходит ли сертификат к ключу: открытые ключи совпадают.
bool keys_match(const char *cert_pem, const char *key_pem);

// Разбирается ли PEM как сертификат.
bool keys_cert_valid(const char *cert_pem);
