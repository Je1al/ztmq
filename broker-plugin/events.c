/*
 * Отправка событий trust-сервису.
 *
 * Брокер однопоточный, поэтому ждать сервис нельзя ни при каких условиях. Датаграммы
 * Unix-сокета подходят: нет соединения, которое надо поддерживать, а неблокирующая отправка
 * либо кладёт событие в очередь получателя, либо сразу сообщает, что не вышло.
 *
 * Потерянные события считаем и раз в несколько секунд сообщаем о них в лог. Номер seq
 * позволяет и самому сервису заметить пропуск.
 */
#define _GNU_SOURCE /* SOCK_CLOEXEC */

#include "events.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>
#include <mosquitto.h>

#define LOG_PREFIX "ztmq-authz: "
#define REPORT_INTERVAL_S 10

static int sock = -1;
static struct sockaddr_un address;
static uint64_t sequence;

static uint64_t lost;         /* потеряно с последнего сообщения в лог */
static int lost_error;        /* последняя причина */
static time_t next_report;

static int64_t clock_ms(clockid_t clock)
{
	struct timespec now;
	clock_gettime(clock, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

bool events_open(const char *socket_path)
{
	if (strlen(socket_path) >= sizeof(address.sun_path)) {
		return false;
	}
	address.sun_family = AF_UNIX;
	strcpy(address.sun_path, socket_path);
	sock = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	return sock >= 0;
}

void events_close(void)
{
	if (sock >= 0) {
		close(sock);
		sock = -1;
	}
}

/* Не чаще раза в REPORT_INTERVAL_S, чтобы недоступный сервис не забивал лог брокера. */
static void report_losses(void)
{
	time_t now = (time_t)(clock_ms(CLOCK_MONOTONIC) / 1000);
	if (lost == 0 || now < next_report) {
		return;
	}
	mosquitto_log_printf(MOSQ_LOG_WARNING, LOG_PREFIX "%llu events for trust service lost: %s",
			(unsigned long long)lost, strerror(lost_error));
	lost = 0;
	next_report = now + REPORT_INTERVAL_S;
}

static char *encode(const struct event *event)
{
	char *text = NULL;
	cJSON *root = cJSON_CreateObject();

	if (cJSON_AddNumberToObject(root, "seq", (double)sequence) != NULL
			&& cJSON_AddNumberToObject(root, "time_ms", (double)clock_ms(CLOCK_REALTIME)) != NULL
			&& cJSON_AddStringToObject(root, "client", event->client) != NULL
			&& cJSON_AddStringToObject(root, "role", event->role) != NULL
			&& cJSON_AddStringToObject(root, "action", event->action) != NULL
			&& cJSON_AddBoolToObject(root, "allowed", event->allowed) != NULL
			&& cJSON_AddStringToObject(root, "reason", event->reason) != NULL
			&& cJSON_AddNumberToObject(root, "size", event->size) != NULL) {
		text = cJSON_PrintUnformatted(root);
	}
	cJSON_Delete(root);
	return text;
}

void events_send(const struct event *event)
{
	sequence++;
	char *text = encode(event);
	if (text == NULL) {
		lost++;
		lost_error = ENOMEM;
	} else if (sendto(sock, text, strlen(text), MSG_DONTWAIT | MSG_NOSIGNAL,
			(const struct sockaddr *)&address, sizeof(address)) < 0) {
		lost++;
		lost_error = errno;
	}
	cJSON_free(text);
	report_losses();
}
