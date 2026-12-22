#include "console.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "keys.h"
#include "link.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"
#include "net.h"
#include "renewal.h"
#include "settings.h"

#define COMMAND_MAX 1024
#define CERT_MAX 8192

static char cert_b64[CERT_MAX], ca_b64[CERT_MAX];

static void reply(const char *kind, const char *text)
{
    printf("ZTMQ %s %s\n", kind, text);
    fflush(stdout);
}

static void restart_soon(void)
{
    vTaskDelay(pdMS_TO_TICKS(500));  // ответ успевает уйти по UART
    esp_restart();
}

// Имя устройства по тем же правилам, что у CA: оно станет частью топиков (шаблон device.tpl).
static bool valid_id(const char *id)
{
    size_t n = strlen(id);
    if (n == 0 || n > 63 || !(islower((unsigned char)id[0]) || isdigit((unsigned char)id[0]))) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (!(islower((unsigned char)id[i]) || isdigit((unsigned char)id[i]) || id[i] == '-')) {
            return false;
        }
    }
    return strncmp(id, "operator-", 9) != 0;
}

static bool decode(const char *b64, char *out, size_t size)
{
    size_t length = 0;
    if (mbedtls_base64_decode((unsigned char *)out, size - 1, &length, (const unsigned char *)b64, strlen(b64)) != 0) {
        return false;
    }
    out[length] = '\0';
    return true;
}

static void sha256_hex(const char *data, char out[65])
{
    unsigned char digest[32];
    mbedtls_sha256((const unsigned char *)data, strlen(data), digest, 0);
    for (int i = 0; i < 32; i++) {
        sprintf(out + 2 * i, "%02x", digest[i]);
    }
}

static void cmd_setup(char *args)
{
    ztmq_config_t config = {0};
    char ssid_b64[64] = {0}, pass_b64[100] = {0};
    if (sscanf(args, "%63s %63s %63s %63s %99s", config.id, config.host, config.ntp, ssid_b64, pass_b64) < 4) {
        reply("ERROR", "нужно: setup <id> <host> <ntp> <ssid base64> <пароль base64>");
        return;
    }
    if (!valid_id(config.id) || !decode(ssid_b64, config.ssid, sizeof(config.ssid)) ||
        !decode(pass_b64, config.pass, sizeof(config.pass))) {
        reply("ERROR", "недопустимое имя устройства или испорченный base64");
        return;
    }
    ztmq_config_t current;
    ztmq_credentials_t own;
    bool configured = settings_load_config(&current);
    if (configured && strcmp(current.id, config.id) != 0 && settings_load_credentials(&own)) {
        settings_free_credentials(&own);
        reply("ERROR", "у платы уже есть сертификат на другое имя: сначала forget");
        return;
    }
    if (settings_save_config(&config) != ESP_OK) {
        reply("ERROR", "не удалось сохранить настройки");
        return;
    }
    if (configured || net_started()) {
        // С прежними настройками Wi-Fi уже запущен или как раз запускается в app_main. Второй
        // запуск уронил бы плату, поэтому начинаем заново.
        reply("OK", "setup restart");
        restart_soon();
    }
    net_start(&config);
    reply("OK", "setup");
}

static void cmd_csr(void)
{
    ztmq_config_t config;
    if (!settings_load_config(&config)) {
        reply("ERROR", "сначала setup");
        return;
    }
    if (!net_started()) {
        reply("ERROR", "радио ещё не включено");
        return;
    }
    char *key = settings_load_pending_key();
    if (key == NULL) {
        key = keys_generate();
        if (key == NULL || settings_save_pending_key(key) != ESP_OK) {
            free(key);
            reply("ERROR", "ключ не создан");
            return;
        }
    }
    char *csr = keys_request(key, config.id);
    free(key);
    if (csr == NULL) {
        reply("ERROR", "запрос не создан");
        return;
    }
    size_t length = 0;
    size_t size = strlen(csr) * 4 / 3 + 8;
    unsigned char *b64 = malloc(size);
    if (b64 != NULL && mbedtls_base64_encode(b64, size, &length, (const unsigned char *)csr, strlen(csr)) == 0) {
        reply("CSR", (const char *)b64);
    } else {
        reply("ERROR", "нет памяти");
    }
    free(b64);
    free(csr);
}

static void cmd_put(char *args)
{
    char what[8], chunk[COMMAND_MAX];
    if (sscanf(args, "%7s %1000s", what, chunk) != 2) {
        reply("ERROR", "нужно: put cert|ca <base64>");
        return;
    }
    char *buffer = strcmp(what, "cert") == 0 ? cert_b64 : strcmp(what, "ca") == 0 ? ca_b64 : NULL;
    if (buffer == NULL || strlen(buffer) + strlen(chunk) >= CERT_MAX) {
        reply("ERROR", "не тот приёмник или слишком длинно");
        return;
    }
    strcat(buffer, chunk);
    char text[24];
    snprintf(text, sizeof(text), "put %u", (unsigned)strlen(buffer));
    reply("OK", text);
}

static void cmd_install(char *args)
{
    char want_cert[65], want_ca[65], got[65];
    static char cert[CERT_MAX], ca[CERT_MAX];
    ztmq_config_t config;
    if (sscanf(args, "%64s %64s", want_cert, want_ca) != 2 || !settings_load_config(&config)) {
        reply("ERROR", "нужно: install <sha256 сертификата> <sha256 корня>, после setup");
        return;
    }
    bool ok = decode(cert_b64, cert, sizeof(cert)) && decode(ca_b64, ca, sizeof(ca));
    cert_b64[0] = ca_b64[0] = '\0';
    if (!ok) {
        reply("ERROR", "испорченный base64");
        return;
    }
    sha256_hex(cert, got);
    if (strcmp(got, want_cert) != 0) {
        reply("ERROR", "сертификат дошёл с ошибкой");
        return;
    }
    sha256_hex(ca, got);
    if (strcmp(got, want_ca) != 0) {
        reply("ERROR", "корень CA дошёл с ошибкой");
        return;
    }
    char *key = settings_load_pending_key();
    cert_info_t info;
    bool fits = key != NULL && keys_match(cert, key) && keys_cert_info(cert, &info) == ESP_OK &&
                strcmp(info.common_name, config.id) == 0 && keys_cert_valid(ca);
    free(key);
    if (!fits) {
        reply("ERROR", "сертификат не к ключу этой платы или на другое имя");
        return;
    }
    if (settings_install(cert, ca) != ESP_OK) {
        reply("ERROR", "не удалось сохранить");
        return;
    }
    char text[32];
    snprintf(text, sizeof(text), "install %lld", (long long)info.not_after);
    reply("OK", text);
    restart_soon();
}

static void cmd_status(void)
{
    ztmq_config_t config;
    ztmq_credentials_t own;
    cert_info_t info = {0};
    link_stats_t link;
    renewal_stats_t renewal;
    bool configured = settings_load_config(&config);
    bool credentials = settings_load_credentials(&own);
    if (credentials) {
        keys_cert_info(own.cert, &info);
        settings_free_credentials(&own);
    }
    link_stats(&link);
    renewal_stats(&renewal);
    cJSON *json = cJSON_CreateObject();
    cJSON_AddStringToObject(json, "id", configured ? config.id : "");
    cJSON_AddStringToObject(json, "host", configured ? config.host : "");
    cJSON_AddStringToObject(json, "wifi", configured ? config.ssid : "");
    cJSON_AddBoolToObject(json, "network", net_wait_ready(0));
    cJSON_AddNumberToObject(json, "wifi_reason", net_last_reason());
    cJSON_AddBoolToObject(json, "certificate", credentials);
    cJSON_AddNumberToObject(json, "not_after", (double)info.not_after);
    cJSON_AddNumberToObject(json, "renew_at", (double)renewal.renew_at);
    cJSON_AddBoolToObject(json, "revoked", settings_revoked());
    cJSON_AddBoolToObject(json, "connected", link.connected);
    cJSON_AddNumberToObject(json, "connects", link.connects);
    cJSON_AddNumberToObject(json, "connect_ms", link.last_connect_ms);
    cJSON_AddNumberToObject(json, "sent", link.sent);
    cJSON_AddNumberToObject(json, "latency_ms", link.latency_last_ms);
    cJSON_AddNumberToObject(json, "latency_min_ms", link.latency_min_ms);
    cJSON_AddNumberToObject(json, "latency_max_ms", link.latency_max_ms);
    cJSON_AddNumberToObject(json, "renewals", renewal.renewals);
    cJSON_AddNumberToObject(json, "renewal_ms", renewal.last_ms);
    cJSON_AddStringToObject(json, "last_refusal", renewal.last_refusal);
    cJSON_AddNumberToObject(json, "free_heap", esp_get_free_heap_size());
    cJSON_AddNumberToObject(json, "min_free_heap", esp_get_minimum_free_heap_size());
    char *text = cJSON_PrintUnformatted(json);
    reply("STATUS", text ? text : "{}");
    cJSON_free(text);
    cJSON_Delete(json);
}

// Какие сети Wi-Fi видит плата: только 2,4 ГГц, точное имя каждой. Пока плата пытается
// подключиться, Wi-Fi занят, поэтому несколько попыток.
static void cmd_scan(void)
{
    if (!net_started()) {
        reply("ERROR", "радио ещё не включено");
        return;
    }
    wifi_scan_config_t scan = {0};
    esp_err_t err = ESP_FAIL;
    for (int i = 0; i < 10 && (err = esp_wifi_scan_start(&scan, true)) == ESP_ERR_WIFI_STATE; i++) {
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    uint16_t count = 20;
    wifi_ap_record_t *found = calloc(count, sizeof(*found));
    if (err != ESP_OK || found == NULL || esp_wifi_scan_get_ap_records(&count, found) != ESP_OK) {
        free(found);
        reply("ERROR", "поиск сетей не удался");
        return;
    }
    cJSON *list = cJSON_CreateArray();
    for (int i = 0; i < count; i++) {
        cJSON *item = cJSON_CreateObject();
        cJSON_AddStringToObject(item, "ssid", (const char *)found[i].ssid);
        cJSON_AddNumberToObject(item, "rssi", found[i].rssi);
        cJSON_AddNumberToObject(item, "channel", found[i].primary);
        cJSON_AddItemToArray(list, item);
    }
    free(found);
    char *text = cJSON_PrintUnformatted(list);
    reply("SCAN", text ? text : "[]");
    cJSON_free(text);
    cJSON_Delete(list);
}

static void handle(char *line)
{
    char *args = line;
    while (*args && !isspace((unsigned char)*args)) {
        args++;
    }
    if (*args) {
        *args++ = '\0';
    }
    if (strcmp(line, "setup") == 0) {
        cmd_setup(args);
    } else if (strcmp(line, "csr") == 0) {
        cmd_csr();
    } else if (strcmp(line, "put") == 0) {
        cmd_put(args);
    } else if (strcmp(line, "install") == 0) {
        cmd_install(args);
    } else if (strcmp(line, "status") == 0) {
        cmd_status();
    } else if (strcmp(line, "scan") == 0) {
        cmd_scan();
    } else if (strcmp(line, "forget") == 0) {
        settings_forget();
        reply("OK", "forget");
        restart_soon();
    } else if (strcmp(line, "reboot") == 0) {
        reply("OK", "reboot");
        restart_soon();
    } else if (line[0] != '\0') {
        reply("ERROR", "неизвестная команда");
    }
}

static void console_task(void *arg)
{
    (void)arg;
    static char line[COMMAND_MAX];
    ztmq_config_t config;
    reply("READY", settings_load_config(&config) ? config.id : "-");
    for (;;) {
        if (fgets(line, sizeof(line), stdin) == NULL) {
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        line[strcspn(line, "\r\n")] = '\0';
        handle(line);
    }
}

void console_start(void)
{
    // Чтение с UART по строкам через стандартный ввод, с буфером на целую строку.
    const uart_port_t port = CONFIG_ESP_CONSOLE_UART_NUM;
    ESP_ERROR_CHECK(uart_driver_install(port, 4096, 0, 0, NULL, 0));
    uart_vfs_dev_use_driver(port);
    uart_vfs_dev_port_set_rx_line_endings(port, ESP_LINE_ENDINGS_LF);
    uart_vfs_dev_port_set_tx_line_endings(port, ESP_LINE_ENDINGS_CRLF);
    setvbuf(stdin, NULL, _IONBF, 0);
    xTaskCreate(console_task, "console", 10240, NULL, 3, NULL);
}
