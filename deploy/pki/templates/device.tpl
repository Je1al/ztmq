{{- /* Сертификат устройства: годится только для роли клиента.
       Имя проверяет сам CA, потому что оно станет частью MQTT-топика:
       символы "/", "+" и "#" в нём дали бы доступ к чужим топикам. */ -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{0,62}$" .Subject.CommonName) -}}
{{- fail "invalid device id" -}}
{{- end -}}
{
  "subject": {"commonName": {{ toJson .Subject.CommonName }}},
  "sans": {{ toJson .SANs }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["clientAuth"]
}
