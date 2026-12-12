# Кто что может делать с самой OPA.
#
# Через её API можно не только спрашивать решения, но и менять политики. К сокету подключены
# брокер и trust-сервис, и ни одному из них это не нужно. Поэтому разрешены ровно три действия.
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

# Docker проверяет, что OPA работает.
allow if {
	input.method == "GET"
	input.path == ["health"]
}
