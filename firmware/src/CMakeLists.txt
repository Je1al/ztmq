idf_component_register(
    SRCS "main.c" "settings.c" "keys.c" "console.c" "net.c" "link.c" "renewal.c" "board.c"
    INCLUDE_DIRS "."
    REQUIRES nvs_flash esp_wifi esp_netif esp_event mqtt esp_http_client esp-tls mbedtls json
             esp_driver_uart esp_driver_tsens esp_timer)
