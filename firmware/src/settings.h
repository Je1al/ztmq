// Настройки и учётные данные платы в NVS (энергонезависимая память ESP32).
//
// Ключ устройства создаётся на самой плате и наружу не выходит: на компьютер уходит только
// запрос на сертификат (решение 096). Учётных пар две, «слоты» 0 и 1: пока действует одна,
// во вторую записывается новая. Переключение - одна запись номера слота, поэтому при
// пропадании питания плата остаётся либо с прежней парой, либо с новой целиком.
#pragma once

#include <stdbool.h>
#include "esp_err.h"

typedef struct {
    char id[64];    // имя устройства, оно же CN сертификата и часть топиков
    char host[64];  // адрес компьютера с брокером и identity-сервисом
    char ntp[64];   // сервер времени
    char ssid[33];
    char pass[65];
} ztmq_config_t;

typedef struct {
    char *cert;  // сертификат с цепочкой, PEM
    char *key;   // закрытый ключ, PEM
    char *ca;    // корневой сертификат нашего CA, PEM
} ztmq_credentials_t;

esp_err_t settings_init(void);

bool settings_load_config(ztmq_config_t *config);
esp_err_t settings_save_config(const ztmq_config_t *config);

// Действующая пара. Строки в куче, освобождает settings_free_credentials.
bool settings_load_credentials(ztmq_credentials_t *credentials);
void settings_free_credentials(ztmq_credentials_t *credentials);

// Новый ключ, для которого ещё нет сертификата. Он сохраняется до отправки запроса: повтор
// запроса с тем же ключом получает тот же сертификат, а с другим ключом выглядит как кража
// (решение 054), и сервис отзовёт устройство.
char *settings_load_pending_key(void);
esp_err_t settings_save_pending_key(const char *key_pem);

// Ставит новый ключ и выданный на него сертификат действующей парой. ca может быть NULL:
// тогда корень CA прежний.
esp_err_t settings_install(const char *cert_pem, const char *ca_pem);

bool settings_revoked(void);
esp_err_t settings_set_revoked(bool revoked);

// Стирает всё: настройки, ключи и сертификаты.
esp_err_t settings_forget(void);
