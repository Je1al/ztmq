/*
 * Предел операций на один сертификат (решение 104).
 *
 * Брокер однопоточный и о каждой операции спрашивает OPA. Без предела одно устройство, которое
 * шлёт сообщения без остановки, занимает брокер целиком, и остальные ждут. Карантин от этого не
 * спасает: на отказ уходит столько же времени, сколько на разрешение.
 *
 * Запас операций устроен как ведро с водой: каждая операция вычерпывает из него, а доливается
 * оно с постоянной скоростью. Хранить уровень воды и время последнего обращения не нужно,
 * хватает одного числа: момента full_at, когда ведро снова будет полным. Операция отодвигает
 * его на refill_us. Если до него дальше, чем нужно на наполнение пустого ведра, запас кончился.
 *
 * Счёт ведётся по номеру сертификата, а не по имени. Иначе вор со старым ключом исчерпывал бы
 * запас хозяина, у которого сертификат уже новый. Завести много номеров устройство не может:
 * сертификаты выпускает только CA, а частые обновления отклоняет identity-сервис.
 */
#define _DEFAULT_SOURCE /* clock_gettime */

#include "limits.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Таблица с цепочками. При тысяче списков поиск короткий и для десятков тысяч устройств. */
#define LISTS 1024

struct entry {
	struct entry *next;
	int64_t full_at;      /* когда запас снова будет полным */
	int64_t paused_until; /* конец паузы, 0 - паузы не было */
	char serial[];
};

static struct entry *lists[LISTS];
static int64_t refill_us;   /* за сколько восполняется одна операция */
static int64_t capacity_us; /* за сколько восполняется весь запас */
static int64_t pause_us;

/* Часы, которые не прыгают при переводе системного времени. */
static int64_t now_us(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

/* FNV-1a. Стойкость к подбору не нужна: номера случайные, и задаёт их CA. */
static size_t list_of(const char *serial)
{
	uint32_t hash = 2166136261u;
	for (; *serial != '\0'; serial++) {
		hash = (hash ^ (unsigned char)*serial) * 16777619u;
	}
	return hash % LISTS;
}

/*
 * Находит запись или заводит новую. NULL при нехватке памяти. Запись с полным запасом и без
 * паузы ничем не отличается от новой, поэтому такие по пути удаляем: память занимают только те,
 * кто работал недавно.
 */
static struct entry *entry_of(const char *serial, int64_t now)
{
	struct entry **link = &lists[list_of(serial)];

	while (*link != NULL) {
		struct entry *entry = *link;
		if (strcmp(entry->serial, serial) == 0) {
			return entry;
		}
		if (entry->full_at <= now && entry->paused_until <= now) {
			*link = entry->next;
			free(entry);
		} else {
			link = &entry->next;
		}
	}

	size_t size = strlen(serial) + 1;
	struct entry *entry = calloc(1, sizeof(*entry) + size);
	if (entry != NULL) {
		memcpy(entry->serial, serial, size);
		*link = entry;
	}
	return entry;
}

void limits_open(long rate, long burst, long pause_ms)
{
	refill_us = 1000000 / rate;
	capacity_us = refill_us * burst;
	pause_us = (int64_t)pause_ms * 1000;
}

enum limit limits_spend(const char *serial, int operations)
{
	int64_t now = now_us();
	struct entry *entry = entry_of(serial, now);

	if (entry == NULL) {
		return LIMIT_EXCEEDED; /* памяти нет, и считать негде: как и везде, отказ */
	}
	if (now < entry->paused_until) {
		return LIMIT_PAUSED;
	}

	int64_t full_at = (entry->full_at > now ? entry->full_at : now) + refill_us * operations;
	if (full_at - now > capacity_us) {
		entry->paused_until = now + pause_us;
		return LIMIT_EXCEEDED;
	}
	entry->full_at = full_at;
	return LIMIT_OK;
}

void limits_close(void)
{
	for (size_t i = 0; i < LISTS; i++) {
		while (lists[i] != NULL) {
			struct entry *entry = lists[i];
			lists[i] = entry->next;
			free(entry);
		}
	}
}
