{{- /* Сертификат устройства, обновлённый через identity-сервис (провижинер X5C, решение 086).
       Запрос подписан удостоверением SPIFFE, и выпускать сертификаты устройств может только
       identity-сервис: он перед этим проверил устройство и спросил OPA. Остальное как в
       deploy/pki/templates/device.tpl. Срок CA сам ограничивает сроком удостоверения. */ -}}
{{- $uris := .AuthorizationCrt.URIs -}}
{{- if ne (len $uris) 1 -}}
{{- fail "SPIFFE identity must have exactly one URI" -}}
{{- end -}}
{{- $id := (index $uris 0).String -}}
{{- if ne $id "spiffe://ztmq/ns/ztmq/sa/identity" -}}
{{- fail (printf "%s may not issue device certificates" $id) -}}
{{- end -}}
{{- /* Имя станет частью MQTT-топика: символы "/", "+" и "#" в нём дали бы доступ к чужим
       топикам. Роль (organizationalUnit) задаёт шаблон, из запроса она не берётся. */ -}}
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
