"""Ключ устройства в TPM (решения 089 и 090).

Ключ создаёт сам TPM и наружу его не отдаёт. На диск попадает только копия, зашифрованная
ключом хранилища этого TPM (формат TSS2 PRIVATE KEY): без того же TPM она бесполезна. Подпись
при подключении по mTLS делает TPM, OpenSSL и Python обращаются к нему через провайдер tpm2.

TPM запускает entrypoint.sh, если задан TPM_STATE. Ключ хранилища (SRK) и ключ EK с сертификатом
производителя кладёт в TPM «завод», deploy/tpm/manufacture.sh.

Аттестация при первом выпуске, по шагам. Ответы передаёт администратор, см. make tpm-device:

  tpm.py attest-begin <id>             сертификат EK и ключ аттестации AK в JSON
  tpm.py attest-prove <id> <папка>     решить задачу identity-сервиса (JSON из стандартного ввода),
                                       создать ключ в TPM, если его ещё нет, и запрос на сертификат
                                       <папка>/tls.csr; напечатать ответ и справку о ключе в JSON
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SRK = "0x81000001"  # постоянный ключ хранилища, под ним лежат все ключи устройства
EK = "0x81010001"  # ключ EK, его создаёт swtpm_setup
AK = "0x81000002"  # ключ аттестации: им TPM подписывает справки о ключах устройства
EK_CERTIFICATE = "0x01c00002"  # стандартный адрес сертификата EK RSA в NV
# Ключ только для подписи, привязан к этому TPM и этому SRK, создан внутри TPM. noda: пароля у
# ключа нет, подбирать нечего, а защита от подбора блокировала бы его после трёх пропаданий питания.
ATTRIBUTES = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign"


def active():
    """У устройства есть TPM: entrypoint.sh запустил его и подключил к нему tpm2-tools."""
    return "TPM2TOOLS_TCTI" in os.environ


def tool(*args):
    """Команда tpm2-tools. Менеджера ресурсов нет, и объект, который команда загрузила в TPM,
    там и остался бы, а мест у TPM всего три. Поэтому то, что загружаем сами, сами и выгружаем.
    Убирать всё подряд нельзя: заодно пропали бы объекты провайдера, через который устройство
    подключено."""
    result = subprocess.run(args, capture_output=True)
    if result.returncode != 0:
        errors = [line for line in result.stderr.decode(errors="replace").splitlines() if "ERROR" in line]
        raise RuntimeError(f"{args[0]}: {'; '.join(errors[-3:]) or 'код ' + str(result.returncode)}")
    return result.stdout


def cleanup():
    """Убирает из TPM всё временное. Только для шагов аттестации: их запускает администратор,
    и в это время TPM больше никто не использует (swtpm запирает его состояние)."""
    for kind in ("-t", "-l", "-s"):
        subprocess.run(["tpm2_flushcontext", kind], capture_output=True)


def create_key():
    """Создаёт ключ P-256 в TPM и возвращает его в формате TSS2 PRIVATE KEY (PEM)."""
    with tempfile.TemporaryDirectory() as work:
        public, private, pem = (Path(work, name) for name in ("key.pub", "key.priv", "key.pem"))
        tool("tpm2_create", "-Q", "-C", SRK, "-G", "ecc256", "-a", ATTRIBUTES, "-u", public, "-r", private)
        before = sessions()
        # -p записывает, что пароля у ключа нет. В tpm2-tools 5.7 флаг работает наоборот описанию:
        # без него OpenSSL спрашивал бы пароль, которого нет.
        tool("tpm2_encodeobject", "-C", SRK, "-u", public, "-r", private, "-o", pem, "-p")
        # tpm2_encodeobject 5.7 оставляет в TPM свою сессию. Без менеджера ресурсов её никто не
        # уберёт, а мест для сессий у TPM три: четвёртый ключ уже не создался бы, то есть
        # устройство не смогло бы обновить сертификат примерно через двое суток (решение 094).
        for handle in sessions() - before:
            tool("tpm2_flushcontext", handle)
        return pem.read_bytes()


def key_parts(pem):
    """Открытая и закрытая части ключа из файла TSS2: TPM2B_PUBLIC и TPM2B_PRIVATE. tpm2_load
    сам этот формат не читает. Внутри DER: SEQUENCE {OID, [0] emptyAuth, INTEGER parent,
    OCTET STRING public, OCTET STRING private}."""
    der = base64.b64decode("".join(line for line in pem.decode().splitlines() if not line.startswith("-----")))

    def element(data, at):
        tag, size = data[at], data[at + 1]
        at += 2
        if size & 0x80:
            count = size & 0x7F
            size, at = int.from_bytes(data[at:at + count], "big"), at + count
        return tag, data[at:at + size], at + size

    _, body, _ = element(der, 0)
    octets, at = [], 0
    while at < len(body):
        tag, value, at = element(body, at)
        if tag == 0x04:
            octets.append(value)
    public, private = octets
    return public, private


def transients():
    """Адреса временных объектов, загруженных в TPM."""
    return {word for word in tool("tpm2_getcap", "handles-transient").decode().split() if word.startswith("0x")}


def sessions():
    """Адреса сессий, загруженных в TPM."""
    return {word for word in tool("tpm2_getcap", "handles-loaded-session").decode().split() if word.startswith("0x")}


def name_of(output):
    """Имя объекта из вывода tpm2_load или tpm2_readpublic: строка «name: <hex>»."""
    for line in output.decode().splitlines():
        if line.startswith("name:"):
            return line.split(":", 1)[1].strip()
    raise ValueError("tpm2-tools не назвали имя объекта")


def certify(key_file):
    """Справка TPM2_Certify о ключе устройства, подписанная AK: открытая часть ключа, справка и
    подпись.

    tpm2_load оставляет ключ в TPM, а справка по файлу контекста загрузила бы вторую копию: вместе
    с AK трёх мест у TPM не хватает. Поэтому находим загруженный ключ по имени, делаем справку по
    его адресу и выгружаем именно его: объекты провайдера, через который устройство на связи,
    остаются на месте."""
    public, private = key_parts(Path(key_file).read_bytes())
    with tempfile.TemporaryDirectory() as work:
        files = {name: Path(work, name) for name in ("key.pub", "key.priv", "key.ctx", "attest", "signature")}
        files["key.pub"].write_bytes(public)
        files["key.priv"].write_bytes(private)
        before = transients()
        name = name_of(tool("tpm2_load", "-C", SRK, "-u", files["key.pub"], "-r", files["key.priv"], "-c", files["key.ctx"]))
        handle = next(h for h in transients() - before if name_of(tool("tpm2_readpublic", "-c", h)) == name)
        try:
            tool("tpm2_certify", "-Q", "-c", handle, "-C", AK, "-g", "sha256",
                 "-o", files["attest"], "-s", files["signature"], "-f", "tss")
        finally:
            tool("tpm2_flushcontext", handle)
        return {"key_public": public, "attest": files["attest"].read_bytes(),
                "signature": files["signature"].read_bytes()}


def ensure_ak():
    """Создаёт ключ аттестации AK, если его ещё нет, и оставляет его в TPM навсегда."""
    if AK.encode() in tool("tpm2_getcap", "handles-persistent").lower():
        return
    with tempfile.TemporaryDirectory() as work:
        files = {name: Path(work, name) for name in ("ak.pub", "ak.priv", "ak.ctx", "session")}
        # AK живёт под EK, подписывает ECDSA SHA-256 и только то, что составил сам TPM (restricted).
        # Так его делает и tpm2_createak, но без noda: после трёх пропаданий питания TPM
        # заблокировал бы AK защитой от подбора пароля, которого у AK нет.
        for step in ("create", "load"):
            tool("tpm2_startauthsession", "-Q", "--policy-session", "-S", files["session"])
            try:
                tool("tpm2_policysecret", "-Q", "-S", files["session"], "-c", "e")  # пускает EK
                auth = f"session:{files['session']}"
                if step == "create":
                    tool("tpm2_create", "-Q", "-C", EK, "-P", auth, "-G", "ecc256:ecdsa-sha256:null", "-g", "sha256",
                         "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign|noda",
                         "-u", files["ak.pub"], "-r", files["ak.priv"])
                else:
                    tool("tpm2_load", "-Q", "-C", EK, "-P", auth, "-u", files["ak.pub"], "-r", files["ak.priv"],
                         "-c", files["ak.ctx"])
            finally:
                tool("tpm2_flushcontext", files["session"])
        tool("tpm2_evictcontrol", "-Q", "-C", "o", "-c", files["ak.ctx"], AK)


def attest_begin():
    ensure_ak()
    with tempfile.TemporaryDirectory() as work:
        ak = Path(work, "ak.pub")
        tool("tpm2_readpublic", "-Q", "-c", AK, "-o", ak)
        return {"ek": tool("tpm2_nvread", EK_CERTIFICATE), "ak": ak.read_bytes()}


def attest_prove(device_id, folder, blob):
    """Решает задачу: расшифровать её может только этот TPM, и только с этим AK."""
    from renewal import create_request, save  # здесь: renewal сам обращается к этому модулю

    with tempfile.TemporaryDirectory() as work:
        files = {name: Path(work, name) for name in ("blob", "secret", "session")}
        files["blob"].write_bytes(blob)
        # EK разрешает расшифровку только по политике «знает пароль хранилища EK», а он пустой.
        tool("tpm2_startauthsession", "-Q", "--policy-session", "-S", files["session"])
        try:
            tool("tpm2_policysecret", "-Q", "-S", files["session"], "-c", "e")
            tool("tpm2_activatecredential", "-Q", "-c", AK, "-C", EK, "-i", files["blob"],
                 "-o", files["secret"], "-P", f"session:{files['session']}")
        finally:
            tool("tpm2_flushcontext", files["session"])
        secret = files["secret"].read_bytes()
    csr = create_request(device_id, folder / "tls.key")
    save(folder / "tls.csr", csr)
    return {"secret": secret, **certify(folder / "tls.key"), "csr": csr.decode()}


def without_tpm():
    """Окружение процесса, которому TPM устройства недоступен."""
    return {name: value for name, value in os.environ.items()
            if name not in ("OPENSSL_CONF", "TPM2OPENSSL_TCTI", "TPM2TOOLS_TCTI")}


def start_other(state, port):
    """TPM другого устройства той же модели, для проверок и демонстрации: такой же swtpm с ключом
    хранилища по тому же адресу, но со своим секретом. Возвращает окружение, в котором OpenSSL и
    tpm2-tools работают с ним. Остановить: stop_other(port)."""
    state = Path(state)
    state.mkdir()
    # Сам swtpm запускаем без провайдера tpm2: иначе его OpenSSL подключился бы к нему же и завис.
    subprocess.run(["swtpm_setup", "--tpm2", "--tpmstate", state], check=True, capture_output=True,
                   env=without_tpm())
    subprocess.run(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}", "--daemon",
                    "--flags", "not-need-init,startup-clear",
                    "--server", f"type=tcp,port={port},bindaddr=127.0.0.1",
                    "--ctrl", f"type=tcp,port={port + 1},bindaddr=127.0.0.1"], check=True, env=without_tpm())
    tcti = f"swtpm:host=127.0.0.1,port={port}"
    env = {**without_tpm(), "OPENSSL_CONF": os.environ["OPENSSL_CONF"],
           "TPM2OPENSSL_TCTI": tcti, "TPM2TOOLS_TCTI": tcti}
    context = state / "srk.ctx"
    subprocess.run(["tpm2_createprimary", "-Q", "-C", "o", "-G", "ecc256:aes128cfb", "-c", context,
                    "-a", "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"],
                   check=True, capture_output=True, env=env)
    subprocess.run(["tpm2_evictcontrol", "-Q", "-C", "o", "-c", context, SRK], check=True, capture_output=True, env=env)
    # Иначе чужой ключ не загрузился бы просто от нехватки места в TPM, а показать нужно другое.
    subprocess.run(["tpm2_flushcontext", "-t"], check=True, capture_output=True, env=env)
    return env


def stop_other(port):
    subprocess.run(["swtpm_ioctl", "--tcp", f"127.0.0.1:{port + 1}", "-s"], capture_output=True)


def main():
    usage = "Использование: tpm.py attest-begin <id> | attest-prove <id> <папка> < задача.json"
    if len(sys.argv) < 3 or sys.argv[1] not in ("attest-begin", "attest-prove"):
        print(usage, file=sys.stderr)
        return 2
    if not active():
        print("У устройства нет TPM: задайте TPM_STATE", file=sys.stderr)
        return 1
    try:
        if sys.argv[1] == "attest-begin":
            answer = attest_begin()
        elif len(sys.argv) == 4:
            challenge = json.load(sys.stdin)
            answer = attest_prove(sys.argv[2], Path(sys.argv[3]), base64.b64decode(challenge["blob"]))
        else:
            print(usage, file=sys.stderr)
            return 2
    finally:
        cleanup()
    # Байты в base64: так их ждёт identity-сервис (encoding/json в Go).
    json.dump({name: base64.b64encode(value).decode() if isinstance(value, bytes) else value
               for name, value in answer.items()}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
