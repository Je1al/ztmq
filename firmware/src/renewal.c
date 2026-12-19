#include "renewal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "keys.h"
#include "link.h"
#include "net.h"

static const char *TAG = "renewal";

// Сервис проверяет свой сертификат по имени identity, а плата подключается по адресу.
#define SERVICE_NAME "identity"
#define RESPONSE_MAX 8192
#define RETRY_MIN_S 60
#define RETRY_MAX_S 3600

static ztmq_config_t config;
static renewal_stats_t stats;

// Ответ сервиса: код HTTP и тело (цепочка сертификатов или причина отказа). -1 - нет связи.
static int post_request(const ztmq_credentials_t *own, const char *csr, char *response, size_t size)
{
    char url[96];
    snprintf(url, sizeof(url), "https://%s:8444/renew", config.host);
    const esp_http_client_config_t http = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .cert_pem = own->ca,
        .client_cert_pem = own->cert,
        .client_key_pem = own->key,
        .common_name = SERVICE_NAME,
        .timeout_ms = 20000,
    };
    esp_http_client_handle_t client = esp_http_client_init(&http);
    if (client == NULL) {
        return -1;
    }
    esp_http_client_set_header(client, "Content-Type", "application/pkcs10");
    int status = -1;
    size_t length = 0;
    if (esp_http_client_open(client, strlen(csr)) == ESP_OK &&
        esp_http_client_write(client, csr, strlen(csr)) == (int)strlen(csr) &&
        esp_http_client_fetch_headers(client) >= 0) {
        status = esp_http_client_get_status_code(client);
        int n;
        while (length < size - 1 && (n = esp_http_client_read(client, response + length, size - 1 - length)) > 0) {
            length += n;
        }
    }
    response[length] = '\0';
    esp_http_client_cleanup(client);
    return status;
}

// Одна попытка. Возвращает через сколько секунд пробовать снова, 0 - сертификат обновлён,
// -1 - устройство отозвано, пробовать бесполезно.
static int renew_once(void)
{
    ztmq_credentials_t own;
    if (!settings_load_credentials(&own)) {
        return RETRY_MAX_S;
    }
    int64_t started = esp_timer_get_time();
    // Новый ключ сохраняется до отправки: при обрыве повтор пойдёт с ним же (решение 054).
    char *key = settings_load_pending_key();
    if (key == NULL) {
        key = keys_generate();
        if (key == NULL || settings_save_pending_key(key) != ESP_OK) {
            free(key);
            settings_free_credentials(&own);
            return RETRY_MIN_S;
        }
    }
    char *csr = keys_request(key, config.id);
    char *response = malloc(RESPONSE_MAX);
    int retry = RETRY_MIN_S;
    if (csr != NULL && response != NULL) {
        int status = post_request(&own, csr, response, RESPONSE_MAX);
        cert_info_t info;
        if (status == 200 && keys_match(response, key) && keys_cert_info(response, &info) == ESP_OK &&
            strcmp(info.common_name, config.id) == 0 && settings_install(response, NULL) == ESP_OK) {
            stats.renewals++;
            stats.last_ms = (uint32_t)((esp_timer_get_time() - started) / 1000);
            ESP_LOGI(TAG, "сертификат обновлён за %lu мс, действует %lld с", (unsigned long)stats.last_ms,
                     (long long)(info.not_after - info.not_before));
            ztmq_credentials_t fresh;
            if (settings_load_credentials(&fresh)) {
                link_restart(&fresh);
                settings_free_credentials(&fresh);
            }
            retry = 0;
        } else if (status < 0) {
            ESP_LOGW(TAG, "identity-сервис недоступен");
        } else {
            response[strcspn(response, "\r\n")] = '\0';
            snprintf(stats.last_refusal, sizeof(stats.last_refusal), "%s", status == 200 ? "bad_certificate" : response);
            ESP_LOGW(TAG, "обновление отклонено: %d %s", status, stats.last_refusal);
            if (status == 403 && strcmp(response, "certificate_revoked") == 0) {
                retry = -1;
            }
        }
    }
    free(response);
    free(csr);
    free(key);
    settings_free_credentials(&own);
    return retry;
}

static time_t next_renewal(void)
{
    ztmq_credentials_t own;
    cert_info_t info;
    time_t at = 0;
    if (settings_load_credentials(&own) && keys_cert_info(own.cert, &info) == ESP_OK) {
        at = info.not_before + (info.not_after - info.not_before) * 2 / 3;
    }
    settings_free_credentials(&own);
    return at;
}

static void renewal_task(void *arg)
{
    (void)arg;
    int backoff = RETRY_MIN_S;
    for (;;) {
        if (settings_revoked()) {
            ESP_LOGE(TAG, "устройство отозвано. Вернуть его может администратор: make esp32 ID=%s", config.id);
            vTaskDelete(NULL);
        }
        stats.renew_at = next_renewal();
        time_t now = time(NULL);
        if (!net_time_valid() || stats.renew_at == 0 || now < stats.renew_at) {
            time_t wait = stats.renew_at > now ? stats.renew_at - now : 60;
            vTaskDelay(pdMS_TO_TICKS(1000 * (wait < 60 ? wait : 60)));
            continue;
        }
        int retry = renew_once();
        if (retry == 0) {
            backoff = RETRY_MIN_S;
        } else if (retry < 0) {
            settings_set_revoked(true);
        } else {
            vTaskDelay(pdMS_TO_TICKS(1000 * backoff));
            backoff = backoff * 2 < RETRY_MAX_S ? backoff * 2 : RETRY_MAX_S;
        }
    }
}

void renewal_start(const ztmq_config_t *settings)
{
    config = *settings;
    xTaskCreate(renewal_task, "renewal", 10240, NULL, 4, NULL);
}

void renewal_stats(renewal_stats_t *out)
{
    *out = stats;
}
