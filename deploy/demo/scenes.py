"""Сцены демонстрации. Каждая сцена: название и шаги.

  ("say", текст)                 подпись
  ("run", команда[, как показать]) команда, которую видно на записи
  quiet(команда)                 служебная команда, её на записи не видно
  ("pause", секунды)
"""

def quiet(command):
    return ("execute", command, False)  # см. Recorder.execute


SCENES = {
    "1-mtls": ("Подключение только по сертификату нашего CA", [
        ("say", "1. Устройство с сертификатом нашего CA подключается и отправляет телеметрию"),
        ("run", "make emulator ID=device-001 COUNT=3"),
        ("say", "Без сертификата"),
        ("run", "demo connect -"),
        ("say", "Сертификат на то же имя, но выпущенный чужим CA"),
        ("run", "demo connect test/foreign"),
        ("pause", 2),
    ]),
    "2-topics": ("Проверка каждой публикации", [
        quiet("make trust-reset ID=device-001 > /dev/null"),
        ("say", "2. Решение принимается на каждой публикации, а не один раз при подключении.\n"
                "Устройство пишет в свой топик и в чужой"),
        ("run", "demo connect devices/device-001 devices/device-001/telemetry"),
        ("run", "demo connect devices/device-001 devices/device-002/telemetry"),
        ("say", "Решение принимает OPA, причина видна в журнале брокера"),
        ("run", "denied"),
        ("pause", 2),
        quiet("make trust-reset ID=device-001 > /dev/null"),
    ]),
    "3-trust": ("Доверие по поведению и карантин", [
        quiet("make trust-reset ID=device-002 > /dev/null; demo connect devices/device-002 > /dev/null"),
        ("say", "3. Trust-сервис оценивает поведение устройства. Сейчас у device-002:"),
        ("run", "make trust | grep -E 'УСТРОЙСТВО|device-002'"),
        ("say", "Устройство начинает флуд, а через секунду отправляет обычное показание"),
        ("run", "demo flood device-002 2000"),
        ("run", "make trust | grep -E 'УСТРОЙСТВО|device-002'"),
        ("say", "Доверие упало до нуля: устройство в карантине.\nОператор разобрался и снимает карантин"),
        ("run", "make trust-reset ID=device-002"),
        ("run", "demo connect devices/device-002"),
        ("pause", 2),
    ]),
    "4-revoke": ("Мгновенный отзыв сертификата", [
        ("say", "4. Устройство работает, соединение открыто"),
        ("run", "device device-001"),
        ("pause", 5),
        ("say", "Администратор отзывает сертификат. Срока действия ждать не нужно"),
        ("run", 'make revoke ID=device-001 REASON="демонстрация"'),
        ("pause", 6),
        quiet("docker ps -q --filter name=emulator-run | xargs docker stop -t 2 > /dev/null; sleep 1"),
        ("say", "Вернуть устройство можно только с новым ключом"),
        ("run", "make reissue ID=device-001"),
        ("pause", 2),
    ]),
    "5-theft": ("Кража ключа раскрывается при обновлении сертификата", [
        quiet("make trust-reset ID=device-002 > /dev/null"),
        ("say", "5. Вор скопировал ключ device-002 и обновил его сертификат первым.\n"
                "Хозяин потом тоже пытается обновиться"),
        ("run", "demo steal device-002"),
        ("say", "Сертификат уже обновлён, а хозяин приходит со старым: значит, ключ есть у двоих.\n"
                "Система отзывает устройство целиком, вор тоже теряет доступ"),
        ("run", "make registry | grep device-002 | tr -s ' ' | fold -s -w 96"),
        ("say", "Администратор выдаёт устройству новый ключ"),
        ("run", "make reissue ID=device-002"),
        ("pause", 2),
    ]),
    "6-signed": ("Kubernetes: только подписанные образы", [
        ("say", "6. Система в Kubernetes. Её развернул Flux из конфигурации, подписанной нашим CI"),
        ("run", "kubectl -n ztmq get pods"),
        ("say", "Откуда Flux берёт конфигурацию и чья подпись на ней должна быть"),
        ("run", "kubectl -n flux-system get ocirepository ztmq "
                "-o jsonpath='{.spec.url}{\"\\n\"}{.spec.verify.matchOIDCIdentity[0].subject}{\"\\n\"}'"),
        ("say", "Образы системы: наш реестр, точная контрольная сумма, подпись проверена при запуске"),
        ("run", "kubectl -n ztmq get pod broker-0 -o jsonpath='{.spec.initContainers[*].image} "
                "{.spec.containers[*].image}' | tr ' ' '\\n' | cut -c1-80"),
        ("say", "Попробуем запустить под с образом без нашей подписи"),
        ("run", "kubectl apply -f deploy/demo/k8s/unsigned-pod.yaml"),
        ("pause", 2),
    ]),
    "7-gitops": ("Kubernetes: состояние кластера задаёт только git", [
        ("say", "7. Кто-то вручную удалил сетевое правило устройств"),
        ("run", "kubectl -n ztmq-devices delete networkpolicy to-broker"),
        ("say", "Flux раз в минуту сверяет кластер с подписанной конфигурацией"),
        ("run", "until kubectl -n ztmq-devices get networkpolicy to-broker; do date +%T; sleep 10; done"),
        ("say", "А создать новое разрешение вручную нельзя даже администратору кластера"),
        ("run", "kubectl apply -f deploy/demo/k8s/backdoor.yaml"),
        ("pause", 2),
    ]),
    "8-spiffe": ("Kubernetes: у сервисов нет паролей", [
        ("say", "8. Все секреты кластера"),
        ("run", "kubectl get secrets -A"),
        ("say", "Только ключи самих CA. Паролей, по которым сервисы получают сертификаты, нет"),
        ("say", "Брокер доказывает, кто он, удостоверением SPIFFE: SPIRE выдаёт его только этому поду, на час"),
        ("run", "kubectl -n ztmq exec broker-0 -c rotator -- step certificate inspect --short /svid/svid.pem"),
        ("say", "По удостоверению CA выдаёт брокеру его собственный сертификат, и не дольше, чем живёт оно само"),
        ("run", "request_cert broker-0 mosquitto"),
        ("say", "А сертификат identity-сервиса не выдаёт, хотя просит тот же под тем же способом"),
        ("run", "request_cert broker-0 identity"),
        ("pause", 2),
    ]),
    "9-tpm": ("Ключ в TPM: украденный файл бесполезен", [
        # Сертификат на тот же ключ из TPM: прежний мог истечь. Устройство начинает с полным доверием.
        quiet("make tpm-device ID=device-tpm > /dev/null 2>&1; make trust-reset ID=device-tpm > /dev/null"),
        ("say", "9. Ключ device-tpm создал его TPM, наружу ключ не выходит.\n"
                "Identity-сервис проверил это аттестацией, реестр помнит"),
        ("run", "make registry | grep -E 'КЛИЕНТ|device-tpm'"),
        ("say", "В файле ключа не сам ключ, а его копия, которую читает только этот TPM"),
        ("run", "head -2 deploy/certs/devices/device-tpm/tls.key | cut -c1-64"),
        ("say", "Устройство работает: подпись при подключении делает TPM"),
        ("run", "demo connect devices/device-tpm"),
        ("say", "Вор скопировал сертификат и файл ключа. TPM у него той же модели, но свой"),
        ("run", "demo thief device-tpm"),
        ("say", "Вредоносная программа на самом устройстве может пользоваться его TPM.\n"
                "Вынести ключ она не может и просит сертификат на обычный ключ"),
        ("run", "demo malware device-tpm"),
        ("say", "Это не кража: устройство не отозвано и работает дальше"),
        ("run", "demo connect devices/device-tpm"),
        ("pause", 2),
    ]),
}
