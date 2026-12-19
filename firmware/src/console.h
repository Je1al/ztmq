// Провижининг по USB: команды строками через UART, ответы с пометкой «ZTMQ ».
//
//   setup <id> <host> <ntp> <ssid base64> <пароль base64>  -> ZTMQ OK setup [restart]
//   csr                                                    -> ZTMQ CSR <PEM в base64>
//   put cert|ca <кусок base64>                             -> ZTMQ OK put <длина>
//   install <sha256 сертификата> <sha256 корня CA>         -> ZTMQ OK install <до, Unix> и перезапуск
//   status                                                 -> ZTMQ STATUS {json}
//   scan                                                   -> ZTMQ SCAN [{ssid, rssi, channel}]
//   forget | reboot
//
// Ошибка: ZTMQ ERROR <причина>. После запуска плата пишет ZTMQ READY. Ведёт диалог
// firmware/provision.py, его запускает make esp32.
#pragma once

void console_start(void);
