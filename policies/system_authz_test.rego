# Тесты доступа к API самой OPA.
package system.authz_test

import data.system.authz

test_needed_requests_allowed if {
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "ztmq", "authz", "decision"]}
	authz.allow with input as {"method": "PUT", "path": ["v1", "data", "trust"]}
	authz.allow with input as {"method": "PUT", "path": ["v1", "data", "identity"]}
	authz.allow with input as {"method": "GET", "path": ["health"]}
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
