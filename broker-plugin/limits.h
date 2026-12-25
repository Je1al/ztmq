/* Предел операций на один сертификат: защита брокера от флуда (решение 104). */
#ifndef ZTMQ_LIMITS_H
#define ZTMQ_LIMITS_H

enum limit {
	LIMIT_OK,       /* запас есть */
	LIMIT_EXCEEDED, /* запас кончился на этой операции, с неё начинается пауза */
	LIMIT_PAUSED,   /* пауза ещё идёт */
};

/*
 * rate - сколько операций в секунду можно выполнять постоянно, burst - сколько подряд после
 * тишины, pause_ms - сколько не обслуживать того, кто исчерпал запас.
 */
void limits_open(long rate, long burst, long pause_ms);

/* Списывает operations операций с запаса сертификата. serial - его номер. */
enum limit limits_spend(const char *serial, int operations);

void limits_close(void);

#endif
