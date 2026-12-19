#include "board.h"

#include "driver/temperature_sensor.h"
#include "esp_log.h"
#include "led_strip.h"

#ifndef ZTMQ_LED_GPIO
#define ZTMQ_LED_GPIO -1
#endif

static const char *TAG = "board";
static temperature_sensor_handle_t sensor;
static led_strip_handle_t led;

void board_init(void)
{
    temperature_sensor_config_t config = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
    if (temperature_sensor_install(&config, &sensor) != ESP_OK || temperature_sensor_enable(sensor) != ESP_OK) {
        ESP_LOGW(TAG, "датчик температуры недоступен");
        sensor = NULL;
    }
#if ZTMQ_LED_GPIO >= 0
    led_strip_config_t strip = {
        .strip_gpio_num = ZTMQ_LED_GPIO,
        .max_leds = 1,
        .led_pixel_format = LED_PIXEL_FORMAT_GRB,
        .led_model = LED_MODEL_WS2812,
    };
    led_strip_rmt_config_t rmt = {
        .resolution_hz = 10 * 1000 * 1000,
    };
    if (led_strip_new_rmt_device(&strip, &rmt, &led) != ESP_OK) {
        ESP_LOGW(TAG, "светодиод на GPIO%d недоступен", ZTMQ_LED_GPIO);
        led = NULL;
    } else {
        led_strip_clear(led);
    }
#endif
}

esp_err_t board_temperature(float *celsius)
{
    if (sensor == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    return temperature_sensor_get_celsius(sensor, celsius);
}

void board_led(bool on)
{
    if (led == NULL) {
        return;
    }
    if (on) {
        led_strip_set_pixel(led, 0, 0, 32, 0);  // неяркий зелёный
        led_strip_refresh(led);
    } else {
        led_strip_clear(led);
    }
}
