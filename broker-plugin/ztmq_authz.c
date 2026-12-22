/*
 * Плагин авторизации ZTMQ для Mosquitto (PEP, точка применения политики).
 *
 * Брокер вызывает on_acl_check на каждую публикацию, подписку, отписку и доставку
 * сообщения клиенту. Плагин описывает операцию в JSON, спрашивает OPA и исполняет ответ.
 *
 * Главное правило: доступ есть только при явном "allow": true. Нет ответа, таймаут,
 * ошибка HTTP, испорченный JSON, нет сертификата - всё это отказ.
 *
 * Одно исключение в том, как отказ сообщается брокеру: если OPA не ответила на проверку
 * доставки, плагин возвращает ошибку, а не отказ. Тогда брокер не подтверждает публикацию
 * отправителю, и сообщение не пропадает молча, см. on_acl_check.
 *
 * Настройки в mosquitto.conf:
 *   plugin_opt_opa_socket   путь к Unix-сокету OPA (обязательно)
 *   plugin_opt_trust_socket путь к сокету trust-сервиса (обязательно)
 *   plugin_opt_timeout_ms   сколько ждать ответа, по умолчанию 200 мс
 *   plugin_opt_retry_ms     сколько не обращаться к OPA после таймаута, по умолчанию 1000 мс
 *
 * Брокер работает в одном потоке, поэтому общее состояние ниже не требует блокировок.
 */
#define _DEFAULT_SOURCE /* timegm */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <mosquitto.h>
#include <openssl/x509.h>

#include "events.h"

#define LOG_PREFIX "ztmq-authz: "
#define OPA_URL "http://opa/v1/data/ztmq/authz/decision"

#define DEFAULT_TIMEOUT_MS 200
#define MAX_TIMEOUT_MS 5000
#define DEFAULT_RETRY_MS 1000
#define MAX_RETRY_MS 60000

/* Решение OPA занимает около 60 байт. Больше этого не читаем. */
#define MAX_RESPONSE 4096

struct response {
	char data[MAX_RESPONSE + 1]; /* место для завершающего нуля */
	size_t length;
};

/* То, что известно о клиенте из его сертификата, кроме имени. */
#define MAX_ROLE 32

/* Номер по стандарту занимает до 20 байт. Запас на случай других CA, плюс нуль в конце. */
#define MAX_SERIAL_BYTES 32
#define MAX_SERIAL (MAX_SERIAL_BYTES * 2 + 1)

struct identity {
	time_t not_after; /* конец срока, Unix-время */
	char role[MAX_ROLE];
	char serial[MAX_SERIAL]; /* номер сертификата */
};

static mosquitto_plugin_id_t *plugin_id;
static CURL *http;
static struct curl_slist *http_headers;

/*
 * Предохранитель. Пока плагин ждёт зависшую OPA, брокер не обслуживает никого. Поэтому
 * после таймаута отказываем сразу, не спрашивая OPA, пока не пройдёт retry_ms.
 */
static int64_t retry_ms = DEFAULT_RETRY_MS;
static int64_t paused_until;

/* Часы, которые не прыгают при переводе системного времени. */
static int64_t now_ms(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Имя операции для запроса к политике. NULL, если операция неизвестна. */
static const char *action_name(int access)
{
	switch (access) {
	case MOSQ_ACL_WRITE:
		return "publish";
	case MOSQ_ACL_SUBSCRIBE:
		return "subscribe";
	case MOSQ_ACL_UNSUBSCRIBE:
		return "unsubscribe";
	case MOSQ_ACL_READ:
		return "receive";
	default:
		return NULL;
	}
}

/*
 * Роль клиента: поле OU сертификата, его задаёт шаблон CA. Если поля нет, их несколько
 * или значение подозрительное, роль остаётся пустой, и политика такому клиенту откажет.
 */
static void read_role(const X509 *certificate, char role[MAX_ROLE])
{
	const X509_NAME *subject = X509_get_subject_name(certificate);
	int index = X509_NAME_get_index_by_NID(subject, NID_organizationalUnitName, -1);

	role[0] = '\0';
	if (index < 0 || X509_NAME_get_index_by_NID(subject, NID_organizationalUnitName, index) >= 0) {
		return;
	}

	const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, index));
	const unsigned char *text = ASN1_STRING_get0_data(value);
	int length = ASN1_STRING_length(value);
	if (length <= 0 || length >= MAX_ROLE) {
		return;
	}
	/* Только a-z: нулевой байт внутри строки иначе обрезал бы её до чужой роли. */
	for (int i = 0; i < length; i++) {
		if (text[i] < 'a' || text[i] > 'z') {
			return;
		}
	}
	memcpy(role, text, (size_t)length);
	role[length] = '\0';
}

/*
 * Номер сертификата: строчные шестнадцатеричные цифры, два знака на байт. Точно так же его
 * записывает реестр (identity-service), иначе номера не совпали бы.
 */
static bool read_serial(const X509 *certificate, char serial[MAX_SERIAL])
{
	static const char digits[] = "0123456789abcdef";
	unsigned char bytes[MAX_SERIAL_BYTES];
	BIGNUM *number = ASN1_INTEGER_to_BN(X509_get0_serialNumber(certificate), NULL);
	int length = number != NULL && !BN_is_negative(number) ? BN_num_bytes(number) : 0;
	bool ok = length > 0 && length <= MAX_SERIAL_BYTES;

	if (ok) {
		BN_bn2bin(number, bytes);
		for (int i = 0; i < length; i++) {
			serial[2 * i] = digits[bytes[i] >> 4];
			serial[2 * i + 1] = digits[bytes[i] & 0x0f];
		}
		serial[2 * length] = '\0';
	}
	BN_free(number);
	return ok;
}

/* Читает срок, роль и номер из сертификата клиента. false, если сертификата нет. */
static bool read_identity(const struct mosquitto *client, struct identity *identity)
{
	X509 *certificate = mosquitto_client_certificate(client);
	if (certificate == NULL) {
		return false;
	}

	struct tm utc;
	bool ok = ASN1_TIME_to_tm(X509_get0_notAfter(certificate), &utc) == 1
		&& read_serial(certificate, identity->serial);
	if (ok) {
		identity->not_after = timegm(&utc);
		read_role(certificate, identity->role);
	}
	X509_free(certificate); /* брокер отдаёт копию, освобождать её должны мы */
	return ok;
}

/* Запрос к политике в виде JSON. Результат освобождает cJSON_free. NULL при нехватке памяти. */
static char *build_request(const char *id, const struct identity *identity, const char *action, const char *topic)
{
	char *text = NULL;
	cJSON *root = cJSON_CreateObject();
	cJSON *input = cJSON_AddObjectToObject(root, "input");
	cJSON *client = cJSON_AddObjectToObject(input, "client");

	if (cJSON_AddStringToObject(input, "action", action) != NULL
			&& cJSON_AddStringToObject(input, "topic", topic) != NULL
			&& cJSON_AddStringToObject(client, "id", id) != NULL
			&& cJSON_AddStringToObject(client, "role", identity->role) != NULL
			&& cJSON_AddStringToObject(client, "cert_serial", identity->serial) != NULL
			&& cJSON_AddNumberToObject(client, "cert_not_after", (double)identity->not_after) != NULL) {
		text = cJSON_PrintUnformatted(root);
	}
	cJSON_Delete(root);
	return text;
}

/* libcurl передаёт сюда ответ по частям. Вернуть не size * count значит прервать запрос. */
static size_t on_response(char *chunk, size_t size, size_t count, void *userdata)
{
	struct response *response = userdata;
	size_t length = size * count;

	if (length > MAX_RESPONSE - response->length) {
		return 0;
	}
	memcpy(response->data + response->length, chunk, length);
	response->length += length;
	return length;
}

/*
 * Спрашивает OPA. В error попадает причина, если ответа нет. silent становится true, если
 * OPA не ответила совсем: таймаут или соединение не удалось. Ответ с ошибкой HTTP не в счёт,
 * он скорее говорит о неисправности, чем о кратком сбое.
 */
static bool ask_opa(const char *request, struct response *response, const char **error, bool *silent)
{
	long status = 0;

	*silent = false;
	response->length = 0;
	curl_easy_setopt(http, CURLOPT_POSTFIELDS, request);
	curl_easy_setopt(http, CURLOPT_WRITEDATA, response);

	CURLcode rc = curl_easy_perform(http);
	/* Запрос скоро освободят, указатель на него хранить нельзя. */
	curl_easy_setopt(http, CURLOPT_POSTFIELDS, NULL);

	if (rc == CURLE_OPERATION_TIMEDOUT) {
		paused_until = now_ms() + retry_ms;
	}
	if (rc != CURLE_OK) {
		*error = curl_easy_strerror(rc);
		*silent = true;
		return false;
	}
	curl_easy_getinfo(http, CURLINFO_RESPONSE_CODE, &status);
	if (status != 200) {
		*error = "unexpected HTTP status";
		return false;
	}
	return true;
}

/*
 * Решение по одной операции. identity - клиент, о котором спрашиваем. reason указывает на строку для лога, она действительна
 * до удаления answer. answer вызывающий освобождает через cJSON_Delete. unanswered становится
 * true, если решения нет, потому что OPA не ответила или её сейчас не спрашиваем.
 */
static bool decide(const struct mosquitto_evt_acl_check *operation, const char *id,
		const struct identity *identity, const char *action, cJSON **answer, const char **reason,
		bool *unanswered)
{
	static struct response response;

	*unanswered = false;

	if (id == NULL || action == NULL || operation->topic == NULL) {
		*reason = "incomplete_request";
		return false;
	}
	if (identity == NULL) {
		*reason = "no_certificate";
		return false;
	}

	if (now_ms() < paused_until) {
		*reason = "opa_paused";
		*unanswered = true;
		return false;
	}

	char *request = build_request(id, identity, action, operation->topic);
	if (request == NULL) {
		*reason = "out_of_memory";
		return false;
	}

	const char *error = NULL;
	bool answered = ask_opa(request, &response, &error, unanswered);
	cJSON_free(request);
	if (!answered) {
		mosquitto_log_printf(MOSQ_LOG_WARNING, LOG_PREFIX "no decision from OPA: %s", error);
		*reason = "opa_unavailable";
		return false;
	}

	/* true в конце: после JSON не должно быть ничего лишнего, иначе ответ испорчен. */
	response.data[response.length] = '\0';
	*answer = cJSON_ParseWithLengthOpts(response.data, response.length + 1, NULL, true);
	const cJSON *result = cJSON_GetObjectItemCaseSensitive(*answer, "result");
	const cJSON *allow = cJSON_GetObjectItemCaseSensitive(result, "allow");
	const cJSON *why = cJSON_GetObjectItemCaseSensitive(result, "reason");

	if (!cJSON_IsBool(allow)) {
		*reason = "bad_opa_answer";
		return false;
	}
	*reason = cJSON_IsString(why) ? why->valuestring : "-";
	return cJSON_IsTrue(allow);
}

static int on_acl_check(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_acl_check *operation = event_data;
	(void)event;
	(void)userdata;

	/* Имя пользователя брокер берёт из CN проверенного сертификата. */
	const char *id = mosquitto_client_username(operation->client);
	const char *action = action_name(operation->access);
	const char *reason = "-";
	cJSON *answer = NULL;
	struct identity identity;
	bool known = read_identity(operation->client, &identity);
	bool unanswered;

	bool allowed = decide(operation, id, known ? &identity : NULL, action, &answer, &reason, &unanswered);

	/* Разрешённых операций много, они видны только при log_type debug. */
	mosquitto_log_printf(allowed ? MOSQ_LOG_DEBUG : MOSQ_LOG_NOTICE,
			LOG_PREFIX "%s client=%s action=%s topic=%s reason=%s",
			allowed ? "allow" : "deny",
			id ? id : "-",
			action ? action : "-",
			operation->topic ? operation->topic : "-",
			reason);

	/* Доставка сообщения клиенту - не его действие, о нём она ничего не говорит. */
	if (known && id != NULL && action != NULL && operation->access != MOSQ_ACL_READ) {
		events_send(&(struct event){
			.client = id, .role = identity.role, .action = action,
			.allowed = allowed, .reason = reason, .size = operation->payloadlen,
		});
	}
	cJSON_Delete(answer);

	/*
	 * Отказ в доставке брокер исполняет молча: получателя пропускает, а отправителю всё равно
	 * подтверждает публикацию, и тот забывает сообщение. Если причина отказа в том, что OPA
	 * не ответила, сообщение пропало бы из-за сбоя, а не по правилам. Поэтому здесь ошибка:
	 * на неё Mosquitto не отправляет PUBACK (QoS 1, MQTT 5) и закрывает соединение отправителя,
	 * а тот отправит сообщение снова. Получатель без разрешения его по-прежнему не получит.
	 * Mosquitto запишет в лог «out of memory», настоящая причина в строке перед ней.
	 */
	if (unanswered && operation->access == MOSQ_ACL_READ) {
		mosquitto_log_printf(MOSQ_LOG_WARNING, LOG_PREFIX "delivery to %s not checked, publication left unconfirmed",
				id ? id : "-");
		return MOSQ_ERR_UNKNOWN;
	}
	/* Остальные коды ошибок брокер обрабатывает иначе, поэтому отказ всегда один и тот же. */
	return allowed ? MOSQ_ERR_SUCCESS : MOSQ_ERR_ACL_DENIED;
}

static int on_connect(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_connect *connection = event_data;
	const char *id = mosquitto_client_username(connection->client);
	struct identity identity;
	(void)event;
	(void)userdata;

	if (id != NULL && read_identity(connection->client, &identity)) {
		events_send(&(struct event){
			.client = id, .role = identity.role, .action = "connect",
			.allowed = true, .reason = "connected",
		});
	}
	return MOSQ_ERR_SUCCESS;
}

/*
 * Второе подключение с тем же именем вытесняет первое, так требует MQTT. Имя брокер берёт из
 * сертификата, значит, второй подключился с тем же ключом. Один раз так бывает после обрыва
 * связи, а подряд - когда ключом пользуются двое (решение 098). Сколько это «подряд», решает
 * trust-сервис. Брокер вызывает нас до закрытия прежнего соединения, поэтому сертификат ещё
 * доступен.
 */
static int on_disconnect(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_disconnect *connection = event_data;
	struct identity identity;
	(void)event;
	(void)userdata;

	if (connection->reason != MOSQ_ERR_SESSION_TAKEN_OVER) {
		return MOSQ_ERR_SUCCESS;
	}
	const char *id = mosquitto_client_username(connection->client);
	if (id != NULL && read_identity(connection->client, &identity)) {
		events_send(&(struct event){
			.client = id, .role = identity.role, .action = "takeover",
			.allowed = true, .reason = "session_taken_over",
		});
	}
	return MOSQ_ERR_SUCCESS;
}

/* Одно HTTP-соединение на всё время работы: не тратим время на подключение к OPA. */
static bool http_open(const char *socket_path, long timeout_ms)
{
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
		return false;
	}
	http = curl_easy_init();
	http_headers = curl_slist_append(NULL, "Content-Type: application/json");

	return http != NULL && http_headers != NULL
		&& curl_easy_setopt(http, CURLOPT_URL, OPA_URL) == CURLE_OK
		&& curl_easy_setopt(http, CURLOPT_UNIX_SOCKET_PATH, socket_path) == CURLE_OK
		&& curl_easy_setopt(http, CURLOPT_PROXY, "") == CURLE_OK
		&& curl_easy_setopt(http, CURLOPT_HTTPHEADER, http_headers) == CURLE_OK
		&& curl_easy_setopt(http, CURLOPT_WRITEFUNCTION, on_response) == CURLE_OK
		&& curl_easy_setopt(http, CURLOPT_TIMEOUT_MS, timeout_ms) == CURLE_OK
		&& curl_easy_setopt(http, CURLOPT_NOSIGNAL, 1L) == CURLE_OK;
}

static void http_close(void)
{
	curl_easy_cleanup(http);
	curl_slist_free_all(http_headers);
	curl_global_cleanup();
	http = NULL;
	http_headers = NULL;
}

/* Читает число миллисекунд от 1 до max. Ноль нельзя: для libcurl он значит «ждать вечно». */
static bool read_ms(const struct mosquitto_opt *option, long max, long *value)
{
	char *end;

	*value = strtol(option->value, &end, 10);
	if (end == option->value || *end != '\0' || *value < 1 || *value > max) {
		mosquitto_log_printf(MOSQ_LOG_ERR, LOG_PREFIX "%s must be 1..%ld", option->key, max);
		return false;
	}
	return true;
}

/* Читает настройки. false, если сокеты не указаны или значение неверное. */
static bool read_options(const struct mosquitto_opt *options, int count,
		const char **socket_path, const char **trust_path, long *timeout_ms)
{
	*socket_path = NULL;
	*trust_path = NULL;
	*timeout_ms = DEFAULT_TIMEOUT_MS;
	long retry = DEFAULT_RETRY_MS;

	for (int i = 0; i < count; i++) {
		if (strcmp(options[i].key, "opa_socket") == 0) {
			*socket_path = options[i].value;
		} else if (strcmp(options[i].key, "trust_socket") == 0) {
			*trust_path = options[i].value;
		} else if (strcmp(options[i].key, "timeout_ms") == 0) {
			if (!read_ms(&options[i], MAX_TIMEOUT_MS, timeout_ms)) {
				return false;
			}
		} else if (strcmp(options[i].key, "retry_ms") == 0) {
			if (!read_ms(&options[i], MAX_RETRY_MS, &retry)) {
				return false;
			}
		} else {
			mosquitto_log_printf(MOSQ_LOG_ERR, LOG_PREFIX "unknown option %s", options[i].key);
			return false;
		}
	}
	if (*socket_path == NULL || *trust_path == NULL) {
		mosquitto_log_printf(MOSQ_LOG_ERR, LOG_PREFIX "plugin_opt_opa_socket and plugin_opt_trust_socket are required");
		return false;
	}
	retry_ms = retry;
	return true;
}

/* Брокер спрашивает, какую версию API поддерживает плагин. Нужна версия 5. */
int mosquitto_plugin_version(int supported_version_count, const int *supported_versions)
{
	for (int i = 0; i < supported_version_count; i++) {
		if (supported_versions[i] == 5) {
			return 5;
		}
	}
	return -1;
}

/* Если вернуть ошибку, брокер не запустится. Без проверки доступа он работать не должен. */
int mosquitto_plugin_init(mosquitto_plugin_id_t *identifier, void **userdata,
		struct mosquitto_opt *options, int option_count)
{
	const char *socket_path;
	const char *trust_path;
	long timeout_ms;
	(void)userdata;

	plugin_id = identifier;
	if (!read_options(options, option_count, &socket_path, &trust_path, &timeout_ms)) {
		return MOSQ_ERR_INVAL;
	}
	if (!http_open(socket_path, timeout_ms) || !events_open(trust_path)) {
		mosquitto_log_printf(MOSQ_LOG_ERR, LOG_PREFIX "cannot set up HTTP client or event socket");
		http_close();
		return MOSQ_ERR_UNKNOWN;
	}

	int rc = mosquitto_callback_register(plugin_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL, NULL);
	if (rc == MOSQ_ERR_SUCCESS) {
		rc = mosquitto_callback_register(plugin_id, MOSQ_EVT_CONNECT, on_connect, NULL, NULL);
	}
	if (rc == MOSQ_ERR_SUCCESS) {
		rc = mosquitto_callback_register(plugin_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL, NULL);
	}
	if (rc != MOSQ_ERR_SUCCESS) {
		http_close();
		events_close();
		return rc;
	}
	mosquitto_log_printf(MOSQ_LOG_NOTICE, LOG_PREFIX "loaded, OPA at %s, timeout %ld ms, retry after %lld ms",
			socket_path, timeout_ms, (long long)retry_ms);
	return MOSQ_ERR_SUCCESS;
}

int mosquitto_plugin_cleanup(void *userdata, struct mosquitto_opt *options, int option_count)
{
	(void)userdata;
	(void)options;
	(void)option_count;

	int rc = mosquitto_callback_unregister(plugin_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL);
	mosquitto_callback_unregister(plugin_id, MOSQ_EVT_CONNECT, on_connect, NULL);
	mosquitto_callback_unregister(plugin_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL);
	http_close();
	events_close();
	return rc;
}
