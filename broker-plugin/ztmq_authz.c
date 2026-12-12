/*
 * Плагин авторизации ZTMQ для Mosquitto (PEP, точка применения политики).
 *
 * Брокер вызывает on_acl_check на каждую публикацию, подписку, отписку и доставку
 * сообщения клиенту. Ответ плагина окончательный: ничего, кроме MOSQ_ERR_SUCCESS,
 * доступа не даёт.
 *
 * Сейчас это заготовка: операция записывается в лог и всегда запрещается.
 * Решение OPA появится на следующем шаге.
 */
#include <stddef.h>

#include <mosquitto.h>

#define LOG_PREFIX "ztmq-authz: "

static mosquitto_plugin_id_t *plugin_id;

/* Имя операции для лога и для запроса к политике. NULL, если операция неизвестна. */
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

static int on_acl_check(int event, void *event_data, void *userdata)
{
	const struct mosquitto_evt_acl_check *request = event_data;
	(void)event;
	(void)userdata;

	/* Имя пользователя брокер берёт из CN проверенного сертификата. */
	const char *device = mosquitto_client_username(request->client);
	const char *action = action_name(request->access);

	mosquitto_log_printf(MOSQ_LOG_NOTICE, LOG_PREFIX "deny device=%s action=%s topic=%s",
			device ? device : "-",
			action ? action : "-",
			request->topic ? request->topic : "-");
	return MOSQ_ERR_ACL_DENIED;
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
	(void)userdata;
	(void)options;
	(void)option_count;

	plugin_id = identifier;
	int rc = mosquitto_callback_register(plugin_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL, NULL);
	if (rc == MOSQ_ERR_SUCCESS) {
		mosquitto_log_printf(MOSQ_LOG_NOTICE, LOG_PREFIX "loaded, every operation is denied");
	}
	return rc;
}

int mosquitto_plugin_cleanup(void *userdata, struct mosquitto_opt *options, int option_count)
{
	(void)userdata;
	(void)options;
	(void)option_count;
	return mosquitto_callback_unregister(plugin_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL);
}
