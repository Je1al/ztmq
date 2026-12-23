"use strict";
// Печатает все сочетания условий и ответ симуляции на каждое. make test-simulation передаёт их
// настоящей политике в OPA: ответы должны совпасть.
const { Trust, Registry, decide } = typeof require === "function" ? require("./model.js") : (load("docs/simulation/model.js"), ZTMQ);
const id = "esp32-001", cases = [];
const now = Math.floor(Date.now() / 1000);

for (const state of ["действует", "отозван", "не в реестре", "истёк"])
  for (const score of [100, 80, 79, 50, 49])
    for (const action of ["publish", "subscribe", "receive", "renew", "connect"])
      for (const topic of [`devices/${id}/telemetry`, `devices/${id}/commands`, "devices/esp32-002/telemetry", "devices/esp32-002/commands", "чужое"]) {
        const registry = new Registry(), trust = Trust.trusted(now);
        trust.score = score;
        const serial = registry.issue(id, "A", state === "истёк" ? now - 2 * 86400 : now);
        if (state !== "не в реестре") registry.enroll(id, serial, now);
        if (state === "отозван") registry.revoke(id, "", now);
        const record = registry.clients.get(id);
        cases.push({
          reason: decide({ action, client: id, topic, serial, now }, registry, trust).reason,
          input: { action, topic, client: { id, role: "device", cert_serial: serial, cert_not_after: registry.certificates.get(serial).notAfter } },
          // Время записи с запасом: через 5 секунд политика сочтёт доверие несвежим, а OPA может запускаться дольше.
          trust: { updated_at: now + 3600, scores: { [id]: score } },
          identity: { clients: record ? { [id]: { revoked: Boolean(record.revoked), certificates: Object.fromEntries(record.accepted) } } : {} },
        });
      }
(typeof require === "function" ? console.log : print)(JSON.stringify(cases));
