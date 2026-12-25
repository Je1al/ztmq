/*
 * Плагин авторизации ZTMQ для Mosquitto (PEP, точка применения политики).
 *
 * Брокер вызывает on_basic_auth на каждое подключение и on_acl_check на каждую публикацию,
 * подписку, отписку и доставку сообщения клиенту. Плагин описывает запрос в JSON, спрашивает
 * OPA и исполняет ответ.
 *
 * Имя клиента плагин берёт только из проверенного сертификата и сам сообщает его брокеру. То,
 * как клиент назвал себя в запросе на подключение, нигде не используется.
 *
 * Главное правило: доступ есть только при явном "allow": true. Нет ответа, таймаут,
 * ошибка HTTP, испорченный JSON, нет сертификата - всё это отказ.
 *
 * Одно исключение в том, как отказ сообщается брокеру: если OPA не ответила на проверку
 * доставки, плагин возвращает ошибку, а не отказ. Тогда брокер не подтверждает публикацию
 * отправителю, и сообщение не пропадает молча, см. on_acl_check.
 *
 * Спросить OPA стоит времени всего брокера, поэтому операций у каждого сертификата ограниченный
 * запас, см. limits.c. Кто его исчерпал, того отключаем и какое-то время не впускаем.
 *
 * Настройки в mosquitto.conf:
 *   plugin_opt_opa_socket   путь к Unix-сокету OPA (обязательно)
 *   plugin_opt_trust_socket путь к сокету trust-сервиса (обязательно)
 *   plugin_opt_timeout_ms   сколько ждать ответа, по умолчанию 200 мс
 *   plugin_opt_retry_ms     сколько не обращаться к OPA после таймаута, по умолчанию 1000 мс
 *   plugin_opt_flood_rate   сколько операций в секунду разрешено постоянно, по умолчанию 20
 *   plugin_opt_flood_burst  сколько операций разрешено подряд, по умолчанию 1000
 *   plugin_opt_flood_pause_ms  на сколько отключать того, кто превысил, по умолчанию 60000 мс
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
#include "limits.h"

#define LOG_PREFIX "ztmq-authz: "
#define OPA_URL "http://opa/v1/data/ztmq/authz/decision"

#define DEFAULT_TIMEOUT_MS 200
#define MAX_TIMEOUT_MS 5000
#define DEFAULT_RETRY_MS 1000
#define MAX_RETRY_MS 60000

/* Почему такие числа: решение 104. */
#define DEFAULT_FLOOD_RATE 20
#define DEFAULT_FLOOD_BURST 1000
#define DEFAULT_FLOOD_PAUSE_MS 60000
#define MAX_FLOOD_RATE 1000000
#define MIN_FLOOD_BURST 100 /* меньше нельзя: не хватило бы и на несколько подключений */
#define MAX_FLOOD_BURST 1000000
#define MAX_FLOOD_PAUSE_MS 3600000

/* Подключение дороже сообщения: кроме вопроса к OPA брокер ещё проверяет подписи TLS. */
#define CONNECT_COST 10

/* Решение OPA занимает около 60 байт. Больше этого не читаем. */
#define MAX_RESPONSE 4096

struct response {
	char data[MAX_RESPONSE + 1]; /* место для завершающего нуля */
	size_t length;
};

/* Имя не длиннее 63 знаков, как в политике и у CA, плюс нуль в конце. */
#define MAX_NAME 64
#define MAX_ROLE 32

/* Номер по стандарту занимает до 20 байт. Запас на случай других CA, плюс нуль в конце. */
#define MAX_SERIAL_BYTES 32
#define MAX_SERIAL (MAX_SERIAL_BYTES * 2 + 1)

/* То, что известно о клиенте из его сертификата. */
struct identity {
	time_t not_after; /* конец срока, Unix-время */
	char name[MAX_NAME];
	char role[MAX_ROLE];
	char serial[MAX_SERIAL]; /* номер сертификата */
};

/* Чем закончился вопрос к политике. Доступ даёт только ALLOWED. */
enum outcome {
	DENIED,     /* OPA запретила, или спрашивать не о ком: у клиента нет сертификата */
	ALLOWED,    /* OPA разрешила */
	UNANSWERED, /* OPA не ответила: таймаут, нет соединения, работает предохранитель */
	BROKEN,     /* ответ есть, а решения в нём нет: ошибка HTTP, испорченный JSON */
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
 * Читает поле из имени владельца сертификата. Поле должно быть ровно одно, а в нём только
 * знаки из alphabet: нулевой байт внутри строки иначе обрезал бы её до чужого имени или роли.
 * Если что-то не так, text остаётся пустым.
 */
static bool read_field(const X509 *certificate, int field, const char *alphabet, char *text, int size)
{
	const X509_NAME *subject = X509_get_subject_name(certificate);
	int index = X509_NAME_get_index_by_NID(subject, field, -1);

	text[0] = '\0';
	if (index < 0 || X509_NAME_get_index_by_NID(subject, field, index) >= 0) {
		return false;
	}

	const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, index));
	const unsigned char *bytes = ASN1_STRING_get0_data(value);
	int length = ASN1_STRING_length(value);
	if (length <= 0 || length >= size) {
		return false;
	}
	for (int i = 0; i < length; i++) {
		if (memchr(alphabet, bytes[i], strlen(alphabet)) == NULL) {
			return false;
		}
	}
	memcpy(text, bytes, (size_t)length);
	text[length] = '\0';
	return true;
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

/*
 * Читает сведения из сертификата клиента. false, если сертификата нет или имя в нём не годится.
 * Имя это поле CN, роль OU, оба задаёт CA. Без роли клиент остаётся известен, но политика ему
 * откажет.
 */
static bool read_identity(const struct mosquitto *client, struct identity *identity)
{
	X509 *certificate = mosquitto_client_certificate(client);
	if (certificate == NULL) {
		return false;
	}

	struct tm utc;
	bool ok = ASN1_TIME_to_tm(X509_get0_notAfter(certificate), &utc) == 1
		&& read_serial(certificate, identity->serial)
		&& read_field(certificate, NID_commonName, "abcdefghijklmnopqrstuvwxyz0123456789-",
				identity->name, MAX_NAME);
	if (ok) {
		identity->not_after = timegm(&utc);
		(void)read_field(certificate, NID_organizationalUnitName, "abcdefghijklmnopqrstuvwxyz",
				identity->role, MAX_ROLE);
	}
	X509_free(certificate); /* брокер отдаёт копию, освобождать её должны мы */
	return ok;
}

/*
 * Запрос к политике в виде JSON. topic равен NULL у подключения: топика у него нет.
 * Результат освобождает cJSON_free. NULL при нехватке памяти.
 */
static char *build_request(const struct identity *identity, const char *action, const char *topic)
{
	char *text = NULL;
	cJSON *root = cJSON_CreateObject();
	cJSON *input = cJSON_AddObjectToObject(root, "input");
	cJSON *client = cJSON_AddObjectToObject(input, "client");

	if (cJSON_AddStringToObject(input, "action", action) != NULL
			&& (topic == NULL || cJSON_AddStringToObject(input, "topic", topic) != NULL)
			&& cJSON_AddStringToObject(client, "id", identity->name) != NULL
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
 * Решение по одной операции или подключению. identity - клиент, о котором спрашиваем, NULL, если
 * сертификата нет. reason указывает на строку для лога, она действительна до удаления answer.
 * answer вызывающий освобождает через cJSON_Delete.
 */
static enum outcome decide(const struct identity *identity, const char *action, const char *topic,
		cJSON **answer, const char **reason)
{
	static struct response response;

	if (identity == NULL) {
		*reason = "no_certificate";
		return DENIED;
	}
	if (action == NULL) {
		*reason = "incomplete_request";
		return DENIED;
	}
	if (now_ms() < paused_until) {
		*reason = "opa_paused";
		return UNANSWERED;
	}

	char *request = build_request(identity, action, topic);
	if (request == NULL) {
		*reason = "out_of_memory";
		return BROKEN;
	}

	const char *error = NULL;
	bool silent;
	bool answered = ask_opa(request, &response, &error, &silent);
	cJSON_free(request);
	if (!answered) {
		mosquitto_log_printf(MOSQ_LOG_WARNING, LOG_PREFIX "no decision from OPA: %s", error);
		*reason = "opa_unavailable";
		return silent ? UNANSWERED : BROKEN;
	}

	/* true в конце: после JSON не должно быть ничего лишнего, иначе ответ испорчен. */
	response.data[response.length] = '\0';
	*answer = cJSON_ParseWithLengthOpts(response.data, response.length + 1, NULL, true);
	const cJSON *result = cJSON_GetObjectItemCaseSensitive(*answer, "result");
	const cJSON *allow = cJSON_GetObjectItemCaseSensitive(result, "allow");
	const cJSON *why = cJSON_GetObjectItemCaseSensitive(result, "reason");

	if (!cJSON_IsBool(allow)) {
		*reason = "bad_opa_answer";
		return BROKEN;
	}
	*reason = cJSON_IsString(why) ? why->valuestring : "-";
	return cJSON_IsTrue(allow) ? ALLOWED : DENIED;
}

/* Разрешённых операций много, они видны только при log_type debug. */
static void log_outcome(enum outcome outcome, const char *id, const char *action, const char *topic,
		const char *reason)
{
	mosquitto_log_printf(outcome == ALLOWED ? MOSQ_LOG_DEBUG : MOSQ_LOG_NOTICE,
			LOG_PREFIX "%s client=%s action=%s topic=%s reason=%s",
			outcome == ALLOWED ? "allow" : "deny", id, action ? action : "-", topic ? topic : "-", reason);
}

/*
 * Списывает операции с запаса клиента. false, если запас кончился: тогда OPA не спрашиваем.
 * В лог попадает только начало паузы: строка на каждую операцию забила бы диск.
 */
static bool within_limit(const struct identity *identity, int operations)
{
	enum limit limit = limits_spend(identity->serial, operations);

	if (limit == LIMIT_EXCEEDED) {
		mosquitto_log_printf(MOSQ_LOG_WARNING, LOG_PREFIX "flood client=%s cert=%s disconnected and paused",
				identity->name, identity->serial);
	}
	return limit == LIMIT_OK;
}

/*
 * Клиент хочет подключиться. Второе подключение с тем же именем вытесняет первое, поэтому имя
 * должно быть настоящим, а отказ должен прийти раньше вытеснения. Брокер вызывает нас как раз
 * до него (решение 099).
 *
 * Доверие к клиенту отказ не меняет, и событие о нём trust-сервису не отправляется: стучаться
 * может вор с отозванным ключом, а пострадало бы доверие к хозяину.
 */
static int on_basic_auth(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_basic_auth *connection = event_data;
	struct identity identity;
	(void)event;
	(void)userdata;

	if (!read_identity(connection->client, &identity)) {
		log_outcome(DENIED, "-", "connect", NULL, "no_certificate");
		return MOSQ_ERR_AUTH;
	}

	/* Имя назначаем до решения: иначе в логе об отказе брокер написал бы то, что выдумал клиент. */
	int rc = mosquitto_set_clientid(connection->client, identity.name);
	if (rc == MOSQ_ERR_ALREADY_EXISTS) {
		/*
		 * Так Mosquitto отвечает только про клиента, который уже подключён. Когда у брокера
		 * обновляется сертификат, он получает сигнал HUP и спрашивает нас заново обо всех сразу.
		 * Имя у них уже наше, а права проверяет каждая операция. Если спросить OPA и здесь, то
		 * при её сбое ротация оборвала бы связь всем.
		 */
		bool same = strcmp(mosquitto_client_id(connection->client), identity.name) == 0;
		return same ? MOSQ_ERR_SUCCESS : MOSQ_ERR_AUTH;
	}
	if (rc != MOSQ_ERR_SUCCESS
			|| mosquitto_set_username(connection->client, identity.name) != MOSQ_ERR_SUCCESS) {
		log_outcome(BROKEN, identity.name, "connect", NULL, "name_not_set");
		return MOSQ_ERR_AUTH;
	}

	/*
	 * Код говорит клиенту, что дело не в сертификате: надо подождать и попробовать снова. Своей
	 * строки в лог не пишем: брокер сам записывает, кого и с этим кодом он не впустил.
	 */
	if (!within_limit(&identity, CONNECT_COST)) {
		return MOSQ_ERR_CONNECTION_RATE_EXCEEDED;
	}

	const char *reason = "-";
	cJSON *answer = NULL;
	enum outcome outcome = decide(&identity, "connect", NULL, &answer, &reason);
	log_outcome(outcome, identity.name, "connect", NULL, reason);
	cJSON_Delete(answer);

	switch (outcome) {
	case ALLOWED:
		return MOSQ_ERR_SUCCESS;
	case DENIED:
		return MOSQ_ERR_AUTH;
	default:
		/* Решения нет. Клиент получит «сервер недоступен» и поймёт, что дело не в сертификате. */
		return MOSQ_ERR_SERVER_UNAVAILABLE;
	}
}

static int on_acl_check(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_acl_check *operation = event_data;
	(void)event;
	(void)userdata;

	/* Без топика операция неполная, такой же отказ. */
	const char *action = operation->topic != NULL ? action_name(operation->access) : NULL;
	const char *reason = "-";
	cJSON *answer = NULL;
	struct identity identity;
	bool known = read_identity(operation->client, &identity);
	const char *id = known ? identity.name : "-";

	/*
	 * Доставка сообщения - не действие получателя, за неё он не платит. На любую ошибку, кроме
	 * отказа, Mosquitto закрывает соединение сразу, не разбирая то, что уже прочитал. Это важно:
	 * в одном блоке TLS помещаются сотни мелких сообщений, и остальные клиенты ждали бы их всех.
	 */
	if (known && operation->access != MOSQ_ACL_READ && !within_limit(&identity, 1)) {
		return MOSQ_ERR_QUOTA_EXCEEDED;
	}

	enum outcome outcome = decide(known ? &identity : NULL, action, operation->topic, &answer, &reason);
	log_outcome(outcome, id, action, operation->topic, reason);

	/* Доставка сообщения клиенту - не его действие, о нём она ничего не говорит. */
	if (known && action != NULL && operation->access != MOSQ_ACL_READ) {
		events_send(&(struct event){
			.client = id, .role = identity.role, .action = action,
			.allowed = outcome == ALLOWED, .reason = reason, .size = operation->payloadlen,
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
	if (outcome == UNANSWERED && operation->access == MOSQ_ACL_READ) {
		mosquitto_log_printf(MOSQ_LOG_WARNING, LOG_PREFIX "delivery to %s not checked, publication left unconfirmed", id);
		return MOSQ_ERR_UNKNOWN;
	}
	/* Остальные коды ошибок брокер обрабатывает иначе, поэтому отказ всегда один и тот же. */
	return outcome == ALLOWED ? MOSQ_ERR_SUCCESS : MOSQ_ERR_ACL_DENIED;
}

static int on_connect(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_connect *connection = event_data;
	struct identity identity;
	(void)event;
	(void)userdata;

	if (read_identity(connection->client, &identity)) {
		events_send(&(struct event){
			.client = identity.name, .role = identity.role, .action = "connect",
			.allowed = true, .reason = "connected",
		});
	}
	return MOSQ_ERR_SUCCESS;
}

/*
 * Второе подключение с тем же именем вытесняет первое, так требует MQTT. Имя мы берём из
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
	if (read_identity(connection->client, &identity)) {
		events_send(&(struct event){
			.client = identity.name, .role = identity.role, .action = "takeover",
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

/* Читает число от min до max. Время ожидания не бывает нулевым: для libcurl это «ждать вечно». */
static bool read_number(const struct mosquitto_opt *option, long min, long max, long *value)
{
	char *end;

	*value = strtol(option->value, &end, 10);
	if (end == option->value || *end != '\0' || *value < min || *value > max) {
		mosquitto_log_printf(MOSQ_LOG_ERR, LOG_PREFIX "%s must be %ld..%ld", option->key, min, max);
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
	long rate = DEFAULT_FLOOD_RATE;
	long burst = DEFAULT_FLOOD_BURST;
	long pause = DEFAULT_FLOOD_PAUSE_MS;

	for (int i = 0; i < count; i++) {
		if (strcmp(options[i].key, "opa_socket") == 0) {
			*socket_path = options[i].value;
		} else if (strcmp(options[i].key, "trust_socket") == 0) {
			*trust_path = options[i].value;
		} else if (strcmp(options[i].key, "timeout_ms") == 0) {
			if (!read_number(&options[i], 1, MAX_TIMEOUT_MS, timeout_ms)) {
				return false;
			}
		} else if (strcmp(options[i].key, "retry_ms") == 0) {
			if (!read_number(&options[i], 1, MAX_RETRY_MS, &retry)) {
				return false;
			}
		} else if (strcmp(options[i].key, "flood_rate") == 0) {
			if (!read_number(&options[i], 1, MAX_FLOOD_RATE, &rate)) {
				return false;
			}
		} else if (strcmp(options[i].key, "flood_burst") == 0) {
			if (!read_number(&options[i], MIN_FLOOD_BURST, MAX_FLOOD_BURST, &burst)) {
				return false;
			}
		} else if (strcmp(options[i].key, "flood_pause_ms") == 0) {
			if (!read_number(&options[i], 1, MAX_FLOOD_PAUSE_MS, &pause)) {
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
	limits_open(rate, burst, pause);
	mosquitto_log_printf(MOSQ_LOG_NOTICE, LOG_PREFIX "flood limit %ld operations, then %ld per second, pause %ld ms",
			burst, rate, pause);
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
		rc = mosquitto_callback_register(plugin_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL, NULL);
	}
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
	mosquitto_callback_unregister(plugin_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL);
	mosquitto_callback_unregister(plugin_id, MOSQ_EVT_CONNECT, on_connect, NULL);
	mosquitto_callback_unregister(plugin_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL);
	http_close();
	events_close();
	limits_close();
	return rc;
}
