#include "settings.h"

#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "settings";
static const char *NAMESPACE = "ztmq";

// Ключи NVS: не длиннее 15 символов.
static const char *KEY[2] = {"key0", "key1"};
static const char *CERT[2] = {"crt0", "crt1"};

static esp_err_t open_nvs(nvs_handle_t *handle, nvs_open_mode_t mode)
{
    return nvs_open(NAMESPACE, mode, handle);
}

// Строка из NVS в куче, NULL если её нет. Хранится вместе с завершающим нулём.
static char *get_blob(nvs_handle_t handle, const char *name)
{
    size_t size = 0;
    if (nvs_get_blob(handle, name, NULL, &size) != ESP_OK || size == 0) {
        return NULL;
    }
    char *value = malloc(size + 1);
    if (value == NULL) {
        return NULL;
    }
    if (nvs_get_blob(handle, name, value, &size) != ESP_OK) {
        free(value);
        return NULL;
    }
    value[size] = '\0';
    return value;
}

static esp_err_t set_blob(nvs_handle_t handle, const char *name, const char *value)
{
    return nvs_set_blob(handle, name, value, strlen(value) + 1);
}

static bool get_str(nvs_handle_t handle, const char *name, char *out, size_t size)
{
    return nvs_get_str(handle, name, out, &size) == ESP_OK;
}

static int current_slot(nvs_handle_t handle)
{
    uint8_t slot = 0;
    if (nvs_get_u8(handle, "slot", &slot) != ESP_OK || slot > 1) {
        return -1;  // пары ещё нет
    }
    return slot;
}

// Если питание пропало сразу после переключения слота, новый ключ остался записан и как
// «ожидающий». Оставлять его нельзя: следующее обновление пошло бы с ключом, на который
// сертификат уже выдан, и сервис его отклонил бы.
static void finish_interrupted_install(void)
{
    nvs_handle_t handle;
    if (open_nvs(&handle, NVS_READWRITE) != ESP_OK) {
        return;
    }
    int slot = current_slot(handle);
    char *pending = get_blob(handle, "pend");
    char *key = slot >= 0 ? get_blob(handle, KEY[slot]) : NULL;
    if (pending != NULL && key != NULL && strcmp(pending, key) == 0) {
        ESP_LOGW(TAG, "заканчиваем замену ключа, прерванную отключением питания");
        nvs_erase_key(handle, "pend");
        nvs_commit(handle);
    }
    free(pending);
    free(key);
    nvs_close(handle);
}

esp_err_t settings_init(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        // Разметка NVS от другой прошивки: начинаем с чистого листа.
        ESP_LOGW(TAG, "NVS в чужом формате, стираем");
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    if (err == ESP_OK) {
        finish_interrupted_install();
    }
    return err;
}

bool settings_load_config(ztmq_config_t *config)
{
    memset(config, 0, sizeof(*config));
    nvs_handle_t handle;
    if (open_nvs(&handle, NVS_READONLY) != ESP_OK) {
        return false;
    }
    bool ok = get_str(handle, "id", config->id, sizeof(config->id)) &&
              get_str(handle, "host", config->host, sizeof(config->host)) &&
              get_str(handle, "ntp", config->ntp, sizeof(config->ntp)) &&
              get_str(handle, "ssid", config->ssid, sizeof(config->ssid)) &&
              get_str(handle, "pass", config->pass, sizeof(config->pass));
    nvs_close(handle);
    return ok;
}

esp_err_t settings_save_config(const ztmq_config_t *config)
{
    nvs_handle_t handle;
    esp_err_t err = open_nvs(&handle, NVS_READWRITE);
    if (err != ESP_OK) {
        return err;
    }
    if ((err = nvs_set_str(handle, "id", config->id)) == ESP_OK &&
        (err = nvs_set_str(handle, "host", config->host)) == ESP_OK &&
        (err = nvs_set_str(handle, "ntp", config->ntp)) == ESP_OK &&
        (err = nvs_set_str(handle, "ssid", config->ssid)) == ESP_OK &&
        (err = nvs_set_str(handle, "pass", config->pass)) == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err;
}

bool settings_load_credentials(ztmq_credentials_t *credentials)
{
    memset(credentials, 0, sizeof(*credentials));
    nvs_handle_t handle;
    if (open_nvs(&handle, NVS_READONLY) != ESP_OK) {
        return false;
    }
    int slot = current_slot(handle);
    if (slot >= 0) {
        credentials->cert = get_blob(handle, CERT[slot]);
        credentials->key = get_blob(handle, KEY[slot]);
        credentials->ca = get_blob(handle, "ca");
    }
    nvs_close(handle);
    if (credentials->cert == NULL || credentials->key == NULL || credentials->ca == NULL) {
        settings_free_credentials(credentials);
        return false;
    }
    return true;
}

void settings_free_credentials(ztmq_credentials_t *credentials)
{
    free(credentials->cert);
    free(credentials->key);
    free(credentials->ca);
    memset(credentials, 0, sizeof(*credentials));
}

char *settings_load_pending_key(void)
{
    nvs_handle_t handle;
    if (open_nvs(&handle, NVS_READONLY) != ESP_OK) {
        return NULL;
    }
    char *key = get_blob(handle, "pend");
    nvs_close(handle);
    return key;
}

esp_err_t settings_save_pending_key(const char *key_pem)
{
    nvs_handle_t handle;
    esp_err_t err = open_nvs(&handle, NVS_READWRITE);
    if (err != ESP_OK) {
        return err;
    }
    if ((err = set_blob(handle, "pend", key_pem)) == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err;
}

esp_err_t settings_install(const char *cert_pem, const char *ca_pem)
{
    nvs_handle_t handle;
    esp_err_t err = open_nvs(&handle, NVS_READWRITE);
    if (err != ESP_OK) {
        return err;
    }
    char *pending = get_blob(handle, "pend");
    if (pending == NULL) {
        nvs_close(handle);
        return ESP_ERR_INVALID_STATE;
    }
    int slot = current_slot(handle);
    int next = slot == 0 ? 1 : 0;
    // Сначала новая пара целиком во второй слот, потом переключение одной записью.
    if ((err = set_blob(handle, KEY[next], pending)) == ESP_OK &&
        (err = set_blob(handle, CERT[next], cert_pem)) == ESP_OK &&
        (ca_pem == NULL || (err = set_blob(handle, "ca", ca_pem)) == ESP_OK) &&
        (err = nvs_commit(handle)) == ESP_OK &&
        (err = nvs_set_u8(handle, "slot", (uint8_t)next)) == ESP_OK &&
        (err = nvs_commit(handle)) == ESP_OK) {
        nvs_erase_key(handle, "pend");
        nvs_erase_key(handle, "revoked");
        err = nvs_commit(handle);
    }
    free(pending);
    nvs_close(handle);
    return err;
}

bool settings_revoked(void)
{
    nvs_handle_t handle;
    uint8_t revoked = 0;
    if (open_nvs(&handle, NVS_READONLY) == ESP_OK) {
        nvs_get_u8(handle, "revoked", &revoked);
        nvs_close(handle);
    }
    return revoked != 0;
}

esp_err_t settings_set_revoked(bool revoked)
{
    nvs_handle_t handle;
    esp_err_t err = open_nvs(&handle, NVS_READWRITE);
    if (err != ESP_OK) {
        return err;
    }
    if ((err = nvs_set_u8(handle, "revoked", revoked ? 1 : 0)) == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err;
}

esp_err_t settings_forget(void)
{
    nvs_handle_t handle;
    esp_err_t err = open_nvs(&handle, NVS_READWRITE);
    if (err != ESP_OK) {
        return err;
    }
    if ((err = nvs_erase_all(handle)) == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err;
}
