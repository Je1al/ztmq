"use strict";
// Проверка правил симуляции: make test-simulation. Работает в Node и в jsc, который есть на Mac.
const node = typeof require === "function";
const root = node ? require("path").resolve(__dirname, "../..") + "/" : "";
const read = path => node ? require("fs").readFileSync(root + path, "utf8") : readFile(path);
const { Trust, Registry, decide } = node ? require("./model.js") : (load("docs/simulation/model.js"), ZTMQ);
const say = node ? console.log : print;

let failed = 0;
function equal(got, want, what) {
  if (JSON.stringify(got) === JSON.stringify(want)) return;
  failed++;
  say(`  FAIL  ${what}: ${JSON.stringify(got)}, а должно быть ${JSON.stringify(want)}`);
}

// Те же события, что у Go-сервиса (simulation_test.go), должны дать то же доверие.
for (const { name, steps } of JSON.parse(read("trust-service/internal/trust/testdata/simulation.json"))) {
  let now = 1_800_000_000_000, trust = new Trust(now / 1000);
  steps.forEach((step, i) => {
    for (let n = 0; n < step.count; n++, now += step.every_ms) trust.observe(step.kind, now / 1000, step.size);
    equal(trust.score, step.score, `${name}, шаг ${i + 1}`);
  });
}

// Устройство, с которого начинаются сценарии, такое же, как проработавшее в модели больше 10 минут.
{
  const ready = Trust.trusted(0), grown = new Trust(0);
  for (let t = 0; t < 800; t += 2) grown.observe("publish", t);
  equal([ready.score, ready.rate.limit(m => Math.sqrt(m))], [grown.score, grown.rate.limit(m => Math.sqrt(m))], "готовое устройство");
}

// Политика и реестр
{
  const id = "esp32-001", topic = `devices/${id}/telemetry`, commands = `devices/${id}/commands`;
  const registry = new Registry(), trust = Trust.trusted(0);
  const first = registry.issue(id, "A", 0);
  const ask = (action, topic, serial = first, now = 1) => decide({ action, client: id, topic, serial, now }, registry, trust).reason;
  equal(ask("publish", topic), "certificate_not_registered", "сертификат в обход реестра");
  registry.enroll(id, first, 0);
  equal(ask("publish", topic), "allowed", "своя телеметрия");
  equal(ask("publish", "devices/esp32-002/telemetry"), "topic_not_permitted", "чужой топик");
  equal(ask("publish", commands), "topic_not_permitted", "команды самому себе");
  equal(ask("publish", topic, first, 24 * 3600), "certificate_expired", "срок вышел");
  trust.score = 79;
  equal([ask("publish", topic), ask("receive", commands)], ["allowed", "low_trust"], "доверие 79: только телеметрия");
  trust.score = 49;
  equal([ask("publish", topic), ask("renew"), ask("connect")], ["low_trust", "low_trust", "allowed"], "карантин");
  trust.score = 100;

  // Кража: вор обновил сертификат первым, хозяин пришёл со старым.
  const stolen = registry.renew(id, first, "B", 10);
  equal(ask("publish", topic, stolen.serial, 11), "allowed", "вор работает");
  equal(registry.renew(id, first, "B", 12).serial, stolen.serial, "повтор с тем же ключом не кража");
  equal(registry.renew(id, first, "C", 20).reuse, true, "второй ключ на тот же сертификат");
  equal(ask("publish", topic, stolen.serial, 21), "certificate_revoked", "вор отключён");
  equal(ask("connect", undefined, stolen.serial, 21), "certificate_revoked", "и подключиться не может");
  const fresh = registry.issue(id, "D", 30);
  equal(registry.enroll(id, fresh, 30), false, "обычная регистрация отзыв не снимает");
  registry.enroll(id, fresh, 30, true);
  equal([ask("publish", topic, fresh, 31), ask("publish", topic, stolen.serial, 31)], ["allowed", "certificate_not_registered"], "хозяин с новым ключом");
}

if (failed) throw new Error(`не прошло проверок: ${failed}`);
say("Симуляция: правила совпадают с системой");
