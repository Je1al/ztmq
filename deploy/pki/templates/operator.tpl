{{- /* Сертификат оператора: отправляет команды и читает телеметрию всех устройств.
       Имя обязано начинаться с "operator-", чтобы не совпасть с именем устройства. */ -}}
{{- if not (regexMatch "^operator-[a-z0-9-]{1,54}$" .Subject.CommonName) -}}
{{- fail "invalid operator name" -}}
{{- end -}}
{
  "subject": {
    "commonName": {{ toJson .Subject.CommonName }},
    "organizationalUnit": "operator"
  },
  "sans": {{ toJson .SANs }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["clientAuth"]
}
