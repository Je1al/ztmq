{{- /* Сертификат сервера в кластере (провижинер X5C, решение 085). Запрос подписан
       удостоверением SPIFFE сервиса, и по имени в нём шаблон решает, какой сертификат можно
       выпустить: каждому сервису только свой. Имя и адреса берутся из запроса, только если они
       есть в списке этого сервиса. Срок CA сам ограничивает сроком удостоверения. */ -}}
{{- $uris := .AuthorizationCrt.URIs -}}
{{- if ne (len $uris) 1 -}}
{{- fail "SPIFFE identity must have exactly one URI" -}}
{{- end -}}
{{- $id := (index $uris 0).String -}}
{{- /* Первое имя в списке - имя сертификата, остальные - другие адреса того же сервера. */ -}}
{{- $own := dict
      "spiffe://ztmq/ns/ztmq/sa/broker" (list "mosquitto" "localhost" "127.0.0.1")
      "spiffe://ztmq/ns/ztmq/sa/identity" (list "identity" "localhost" "127.0.0.1") -}}
{{- $names := get $own $id -}}
{{- if not $names -}}
{{- fail (printf "%s may not get server certificates" $id) -}}
{{- end -}}
{{- if ne .Subject.CommonName (first $names) -}}
{{- fail (printf "%s may only get the certificate of %s" $id (first $names)) -}}
{{- end -}}
{{- range .SANs -}}
{{- if not (has .Value $names) -}}
{{- fail (printf "%s may not get a certificate for %s" $id .Value) -}}
{{- end -}}
{{- end -}}
{
  "subject": {"commonName": {{ toJson .Subject.CommonName }}},
  "sans": {{ toJson .SANs }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["serverAuth"]
}
