# Кто что может делать с самой OPA.
#
# Через её API можно не только спрашивать решения, но и менять политики. Ни одному из наших
# сервисов это не нужно, поэтому разрешены ровно пять действий.
#
# Входов два. Через Unix-сокет приходят соседи: брокер и trust-сервис, а в Docker Compose ещё
# и identity-сервис. По сети приходит только identity-сервис из своего пода в Kubernetes.
# Его OPA узнаёт по удостоверению SPIFFE, которое проверила при подключении
# (--authentication=tls): цепочка должна сходиться к корню SPIFFE.
# OPA проверяет это правило на каждом запросе (параметр --authorization=basic).
package system.authz

default allow := false

identity_id := "spiffe://ztmq/ns/ztmq/sa/identity"

# Без сертификата по сети не подключиться: OPA требует его ещё до запроса. Значит, запрос
# без сертификата пришёл через сокет.
local if not input.client_certificates

# Имя SPIFFE клиента: у его сертификата ровно одно имя, и это spiffe://.
spiffe_id := id if {
	uris := input.client_certificates[0].URIs
	count(uris) == 1
	uris[0].Scheme == "spiffe"
	id := concat("", ["spiffe://", uris[0].Host, uris[0].Path])
}

identity if local

identity if spiffe_id == identity_id

# Брокер спрашивает решение.
allow if {
	local
	input.method == "POST"
	input.path == ["v1", "data", "ztmq", "authz", "decision"]
}

# Identity-сервис по сети спрашивает, можно ли устройству обновить сертификат. Через сокет
# этот запрос разрешает правило выше.
allow if {
	spiffe_id == identity_id
	input.method == "POST"
	input.path == ["v1", "data", "ztmq", "authz", "decision"]
}

# Trust-сервис передаёт доверие к устройствам.
allow if {
	local
	input.method == "PUT"
	input.path == ["v1", "data", "trust"]
}

# Identity-сервис передаёт реестр действующих сертификатов.
allow if {
	identity
	input.method == "PUT"
	input.path == ["v1", "data", "identity"]
}

# Docker и Kubernetes проверяют, что OPA работает.
allow if {
	local
	input.method == "GET"
	input.path == ["health"]
}
