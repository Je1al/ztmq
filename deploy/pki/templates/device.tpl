{{- /* Сертификат устройства: годится только для роли клиента.
       Имя проверяет сам CA, потому что оно станет частью MQTT-топика:
       символы "/", "+" и "#" в нём дали бы доступ к чужим топикам.
       Роль (organizationalUnit) задаёт шаблон, из запроса она не берётся. */ -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{0,62}$" .Subject.CommonName) -}}
{{- fail "invalid device id" -}}
{{- end -}}
{{- if hasPrefix "operator-" .Subject.CommonName -}}
{{- fail "operator name is reserved" -}}
{{- end -}}
{
  "subject": {
    "commonName": {{ toJson .Subject.CommonName }},
    "organizationalUnit": "device"
  },
  "sans": {{ toJson .SANs }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["clientAuth"]
}
