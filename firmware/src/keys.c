#include "keys.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/ecp.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"

static const char *TAG = "keys";

#define PEM_SIZE 4096

static int rng(void *context, unsigned char *buffer, size_t size)
{
    (void)context;
    esp_fill_random(buffer, size);
    return 0;
}

char *keys_generate(void)
{
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    char *pem = calloc(1, PEM_SIZE);
    int ret = pem == NULL ? -1 : mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (ret == 0) {
        ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), rng, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_pk_write_key_pem(&key, (unsigned char *)pem, PEM_SIZE);
    }
    mbedtls_pk_free(&key);
    if (ret != 0) {
        ESP_LOGE(TAG, "ключ не создан: -0x%04x", (unsigned)-ret);
        free(pem);
        return NULL;
    }
    return pem;
}

static int parse_key(mbedtls_pk_context *key, const char *key_pem)
{
    return mbedtls_pk_parse_key(key, (const unsigned char *)key_pem, strlen(key_pem) + 1, NULL, 0, rng, NULL);
}

char *keys_request(const char *key_pem, const char *device_id)
{
    mbedtls_pk_context key;
    mbedtls_x509write_csr request;
    mbedtls_pk_init(&key);
    mbedtls_x509write_csr_init(&request);
    char subject[80];
    snprintf(subject, sizeof(subject), "CN=%s", device_id);
    mbedtls_x509_san_list name = {
        .node = {
            .type = MBEDTLS_X509_SAN_DNS_NAME,
            .san.unstructured_name = {.p = (unsigned char *)device_id, .len = strlen(device_id)},
        },
        .next = NULL,
    };

    char *pem = calloc(1, PEM_SIZE);
    int ret = pem == NULL ? -1 : parse_key(&key, key_pem);
    if (ret == 0) {
        mbedtls_x509write_csr_set_md_alg(&request, MBEDTLS_MD_SHA256);
        mbedtls_x509write_csr_set_key(&request, &key);
        ret = mbedtls_x509write_csr_set_subject_name(&request, subject);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_csr_set_subject_alternative_name(&request, &name);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_csr_pem(&request, (unsigned char *)pem, PEM_SIZE, rng, NULL);
    }
    mbedtls_x509write_csr_free(&request);
    mbedtls_pk_free(&key);
    if (ret != 0) {
        ESP_LOGE(TAG, "запрос на сертификат не создан: -0x%04x", (unsigned)-ret);
        free(pem);
        return NULL;
    }
    return pem;
}

// Секунды от 1970 года по дате UTC, без часовых поясов (алгоритм days_from_civil).
static time_t utc_seconds(const mbedtls_x509_time *t)
{
    int year = t->year - (t->mon <= 2);
    int era = (year >= 0 ? year : year - 399) / 400;
    int year_of_era = year - era * 400;
    int day_of_year = (153 * (t->mon + (t->mon > 2 ? -3 : 9)) + 2) / 5 + t->day - 1;
    int day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    long long days = (long long)era * 146097 + day_of_era - 719468;
    return (time_t)(days * 86400 + t->hour * 3600 + t->min * 60 + t->sec);
}

static int parse_cert(mbedtls_x509_crt *cert, const char *cert_pem)
{
    return mbedtls_x509_crt_parse(cert, (const unsigned char *)cert_pem, strlen(cert_pem) + 1);
}

esp_err_t keys_cert_info(const char *cert_pem, cert_info_t *info)
{
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    memset(info, 0, sizeof(*info));
    int ret = parse_cert(&cert, cert_pem);
    if (ret == 0) {
        info->not_before = utc_seconds(&cert.valid_from);
        info->not_after = utc_seconds(&cert.valid_to);
        for (const mbedtls_x509_name *n = &cert.subject; n != NULL; n = n->next) {
            if (MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &n->oid) == 0) {
                size_t size = n->val.len < sizeof(info->common_name) - 1 ? n->val.len : sizeof(info->common_name) - 1;
                memcpy(info->common_name, n->val.p, size);
            }
        }
    }
    mbedtls_x509_crt_free(&cert);
    return ret == 0 ? ESP_OK : ESP_FAIL;
}

// Открытый ключ в DER. mbedtls пишет его в конец буфера и возвращает длину.
static int public_der(mbedtls_pk_context *key, unsigned char *buffer, size_t size, const unsigned char **start)
{
    int length = mbedtls_pk_write_pubkey_der(key, buffer, size);
    if (length > 0) {
        *start = buffer + size - length;
    }
    return length;
}

bool keys_match(const char *cert_pem, const char *key_pem)
{
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&cert);
    mbedtls_pk_init(&key);
    unsigned char a[200], b[200];
    const unsigned char *pa = NULL, *pb = NULL;
    bool match = false;
    if (parse_cert(&cert, cert_pem) == 0 && parse_key(&key, key_pem) == 0) {
        int la = public_der(&cert.pk, a, sizeof(a), &pa);
        int lb = public_der(&key, b, sizeof(b), &pb);
        match = la > 0 && la == lb && memcmp(pa, pb, la) == 0;
    }
    mbedtls_x509_crt_free(&cert);
    mbedtls_pk_free(&key);
    return match;
}

bool keys_cert_valid(const char *cert_pem)
{
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    bool ok = parse_cert(&cert, cert_pem) == 0;
    mbedtls_x509_crt_free(&cert);
    return ok;
}
