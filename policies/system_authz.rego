# Кто что может делать с самой OPA.
#
# Через её API можно не только спрашивать решения, но и менять политики. К сокету подключены
# брокер, trust-сервис и identity-сервис, и ни одному из них это не нужно. Поэтому разрешены
# ровно четыре действия.
# OPA проверяет это правило на каждом запросе (параметр --authorization=basic).
package system.authz

default allow := false

# Брокер спрашивает решение.
allow if {
	input.method == "POST"
	input.path == ["v1", "data", "ztmq", "authz", "decision"]
}

# Trust-сервис передаёт доверие к устройствам.
allow if {
	input.method == "PUT"
	input.path == ["v1", "data", "trust"]
}

# Identity-сервис передаёт реестр действующих сертификатов.
allow if {
	input.method == "PUT"
	input.path == ["v1", "data", "identity"]
}

# Docker проверяет, что OPA работает.
allow if {
	input.method == "GET"
	input.path == ["health"]
}
