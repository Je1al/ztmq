// То, что есть на самой плате: датчик температуры чипа и RGB-светодиод.
#pragma once

#include <stdbool.h>
#include "esp_err.h"

void board_init(void);
// Температура кристалла, °C. Это не температура воздуха, но для телеметрии подходит: число
// настоящее и меняется, когда плату нагружают или греют рукой.
esp_err_t board_temperature(float *celsius);
// Светодиод по команде оператора. Без светодиода (ZTMQ_LED_GPIO = -1) ничего не делает.
void board_led(bool on);
