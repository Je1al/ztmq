# Тесты доступа к API самой OPA.
package system.authz_test

import data.system.authz

decision := {"method": "POST", "path": ["v1", "data", "ztmq", "authz", "decision"]}

registry := {"method": "PUT", "path": ["v1", "data", "identity"]}

trust := {"method": "PUT", "path": ["v1", "data", "trust"]}

health := {"method": "GET", "path": ["health"]}

# from(запрос, имена): запрос по сети от клиента с такими именами в сертификате. Так OPA
# показывает политике сертификат, проверенный при подключении.
from(request, uris) := object.union(request, {"client_certificates": [{"URIs": uris}]})

spiffe(path) := {"Scheme": "spiffe", "Host": "ztmq", "Path": path}

identity := [spiffe("/ns/ztmq/sa/identity")]

test_needed_requests_allowed if {
	authz.allow with input as decision
	authz.allow with input as trust
	authz.allow with input as registry
	authz.allow with input as health
}

test_identity_over_network_allowed if {
	authz.allow with input as from(registry, identity)
	authz.allow with input as from(decision, identity)
}

test_identity_over_network_does_only_its_job if {
	not authz.allow with input as from(trust, identity)
	not authz.allow with input as from(health, identity)
	not authz.allow with input as from({"method": "PUT", "path": ["v1", "policies", "authz.rego"]}, identity)
}

test_other_names_over_network_denied if {
	strangers := [
		[spiffe("/ns/ztmq/sa/broker")], # сосед по сокету, но по сети ему нечего делать
		[spiffe("/ns/ztmq/sa/spiffe-check")],
		[spiffe("/ns/ztmq-devices/sa/identity")], # то же имя аккаунта в другом пространстве
		[{"Scheme": "spiffe", "Host": "other", "Path": "/ns/ztmq/sa/identity"}], # чужой домен
		[{"Scheme": "https", "Host": "ztmq", "Path": "/ns/ztmq/sa/identity"}],
		array.concat(identity, [spiffe("/ns/ztmq/sa/broker")]), # два имени сразу
		[], # сертификат без имён
	]
	every uris in strangers {
		every request in [registry, decision, trust, health] {
			not authz.allow with input as from(request, uris)
		}
	}
}

test_everything_else_denied if {
	requests := [
		# Подмена политики открыла бы доступ ко всему.
		{"method": "PUT", "path": ["v1", "policies", "policies", "authz.rego"]},
		{"method": "DELETE", "path": ["v1", "policies", "policies", "authz.rego"]},
		{"method": "PUT", "path": ["v1", "data", "ztmq", "authz"]},
		{"method": "PUT", "path": ["v1", "data"]},
		{"method": "PUT", "path": ["v1", "data", "identity", "clients", "device-001"]},
		{"method": "PATCH", "path": ["v1", "data", "trust"]},
		{"method": "DELETE", "path": ["v1", "data", "trust"]},
		{"method": "GET", "path": ["v1", "data"]},
		{"method": "POST", "path": ["v1", "query"]},
		{"method": "POST", "path": ["v1", "compile"]},
		{"method": "GET", "path": ["v1", "config"]},
		{"method": "POST", "path": []},
		{},
	]
	every request in requests {
		not authz.allow with input as request
	}
}
