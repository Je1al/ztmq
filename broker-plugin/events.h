/* События для trust-сервиса: что сделал клиент и что ему ответили. */
#ifndef ZTMQ_EVENTS_H
#define ZTMQ_EVENTS_H

#include <stdbool.h>
#include <stdint.h>

struct event {
	const char *client; /* CN сертификата */
	const char *role;   /* OU сертификата */
	const char *action; /* publish, subscribe, unsubscribe, connect, takeover */
	const char *reason; /* причина решения */
	bool allowed;
	uint32_t size;      /* размер сообщения в байтах */
};

/* Готовит отправку. Сам сервис при этом может быть ещё не запущен. */
bool events_open(const char *socket_path);

/* Отправляет и сразу возвращается. Если сервис не принимает события, они теряются. */
void events_send(const struct event *event);

void events_close(void);

#endif
