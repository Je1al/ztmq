"use strict";
// Правила ZTMQ для симуляции: доверие, политика и реестр. Рисования здесь нет.
//
// Это перенос настоящего кода, а не похожая выдумка:
//   Trust    - trust-service/internal/trust (engine.go, baseline.go, config.go)
//   decide   - policies/authz.rego
//   Registry - identity-service/internal/registry
// Доверие сверяется с Go-сервисом на одних и тех же событиях: make test-simulation.
var ZTMQ = (() => {
  // Окно, штрафы и пределы: trust-service/internal/trust/config.go
  const CONFIG = {
    initialScore: 70, window: 10, recovery: 1,
    learningWindows: 30, smoothing: 0.02, deviations: 6, maxDrift: 3,
    learningMessages: 200, learningSize: 4096,
    ratePenalty: [10, 30, 35], sizePenalty: [5, 15, 25],
    violationPenalty: 10, freeConnects: 2, connectPenalty: 10, maxCounted: 5,
    freeTakeovers: 3, takeoverWindows: 12, takeoverPenalty: 10,
  };
  const FULL = 80, MINIMAL = 50; // пороги из authz.rego

  // Обычное значение признака: среднее и разброс.
  class Baseline {
    constructor() { this.mean = 0; this.variance = 0; this.windows = 0; this.learned = 0; }
    get ready() { return this.windows >= CONFIG.learningWindows; }
    add(value) {
      this.windows++;
      const weight = this.windows <= CONFIG.learningWindows ? 1 / this.windows : CONFIG.smoothing;
      const delta = value - this.mean;
      this.mean += weight * delta;
      this.variance = (1 - weight) * (this.variance + weight * delta * delta);
      if (this.windows === CONFIG.learningWindows) this.learned = this.mean;
    }
    limit(minSpread) {
      const around = (mean, spread) => mean + CONFIG.deviations * Math.max(spread, minSpread(mean));
      const current = around(this.mean, Math.sqrt(this.variance));
      const ceiling = Math.max(around(this.learned, 0), this.learned * CONFIG.maxDrift);
      return Math.min(current, ceiling);
    }
  }

  const rateSpread = mean => Math.max(1, Math.sqrt(mean));
  const sizeSpread = mean => Math.max(8, mean / 10);
  const steps = (value, limit) => value > 4 * limit ? 3 : value > 2 * limit ? 2 : value > limit ? 1 : 0;
  const emptyWindow = start => ({ start, messages: 0, maxSize: 0, connects: 0, violations: 0, rateSteps: 0, sizeSteps: 0, suspicious: false });

  // Доверие к одному устройству. Время в секундах.
  class Trust {
    constructor(now) {
      this.score = CONFIG.initialScore;
      this.rate = new Baseline();
      this.size = new Baseline();
      this.window = emptyWindow(now);
      this.takeovers = [];
      this.last = null; // последний штраф: {reason, points, time}
    }

    // Устройство, которое давно и ровно работает: норма выучена, доверие полное.
    static trusted(now, perWindow = 5, size = 58) {
      const trust = new Trust(now);
      for (let i = 0; i < CONFIG.learningWindows; i++) { trust.rate.add(perWindow); trust.size.add(size); }
      trust.score = 100;
      return trust;
    }

    observe(kind, now, size = 58) {
      this.tick(now);
      const w = this.window;
      if (kind === "publish") {
        w.messages++;
        w.maxSize = Math.max(w.maxSize, size);
        const rateLimit = this.rate.ready ? this.rate.limit(rateSpread) : CONFIG.learningMessages;
        for (const step = steps(w.messages, rateLimit); w.rateSteps < step; w.rateSteps++) this.punish("rate", CONFIG.ratePenalty[w.rateSteps], now);
        const sizeLimit = this.size.ready ? this.size.limit(sizeSpread) : CONFIG.learningSize;
        for (const step = steps(w.maxSize, sizeLimit); w.sizeSteps < step; w.sizeSteps++) this.punish("size", CONFIG.sizePenalty[w.sizeSteps], now);
      } else if (kind === "violation") {
        if (++w.violations <= CONFIG.maxCounted) this.punish("violation", CONFIG.violationPenalty, now);
      } else if (kind === "connect") {
        const extra = ++w.connects - CONFIG.freeConnects;
        if (extra > 0 && extra <= CONFIG.maxCounted) this.punish("connects", CONFIG.connectPenalty, now);
      } else if (kind === "takeover") {
        const horizon = CONFIG.takeoverWindows * CONFIG.window;
        this.takeovers = this.takeovers.filter(at => now - at >= 0 && now - at < horizon);
        this.takeovers.push(now);
        const extra = this.takeovers.length - CONFIG.freeTakeovers;
        if (extra > 0) { this.punish("takeovers", CONFIG.takeoverPenalty, now); this.takeovers = this.takeovers.slice(extra); }
      }
    }

    // Закрывает окно, если его срок вышел.
    tick(now) {
      const passed = Math.floor((now - this.window.start) / CONFIG.window);
      if (passed < 1) return;
      const w = this.window;
      if (w.messages > 0 && !w.suspicious) { // молчание доверия не прибавляет
        if (this.rate.ready) this.score = Math.min(100, this.score + CONFIG.recovery);
        this.rate.add(w.messages);
        this.size.add(w.maxSize);
      }
      this.window = emptyWindow(w.start + passed * CONFIG.window);
    }

    punish(reason, points, now) {
      this.score = Math.max(0, this.score - points);
      this.window.suspicious = true;
      this.last = { reason, points, time: now };
    }

    get level() { return this.score < MINIMAL ? "quarantine" : this.score < FULL ? "limited" : "full"; }
  }

  // Что остаётся устройству на каждом уровне доверия.
  const ACTIONS = {
    full: ["publish", "subscribe", "receive", "renew"],
    limited: ["publish", "subscribe", "renew"],
    quarantine: [],
  };
  const TOPICS = { publish: "telemetry", subscribe: "commands", receive: "commands" };

  // Решение политики для устройства. Возвращает ответ и результат каждой проверки по порядку.
  // Проверки, до которых дело не дошло, равны null.
  function decide({ action, client, topic, serial, now }, registry, trust) {
    const record = registry.clients.get(client);
    const certificate = registry.certificates.get(serial);
    const [root, target, channel] = (topic || "").split("/");
    const checks = { valid: null, registered: null, topic: null, trust: null };
    const deny = reason => ({ allow: false, reason, checks });

    checks.valid = Boolean(certificate) && now < certificate.notAfter;
    if (!checks.valid) return deny("certificate_expired");
    checks.registered = Boolean(record) && !record.revoked && now < (record.accepted.get(serial) ?? -Infinity);
    if (!checks.registered) return deny(record && record.revoked ? "certificate_revoked" : "certificate_not_registered");
    checks.topic = action === "connect" || action === "renew" ||
      (root === "devices" && target === client && channel === TOPICS[action]);
    if (!checks.topic) return deny("topic_not_permitted");
    checks.trust = action === "connect" || ACTIONS[trust.level].includes(action);
    if (!checks.trust) return deny("low_trust");
    return { allow: true, reason: "allowed", checks };
  }

  const DAY = 24 * 3600, OVERLAP = 600; // прежний сертификат принимается ещё 10 минут

  // Реестр: чьи сертификаты действуют, кто отозван и что уже обновляли.
  class Registry {
    constructor() { this.clients = new Map(); this.certificates = new Map(); this.issued = 0; }

    issue(client, key, now) {
      const serial = (0xa3f10 + 0x1c6e3 * this.issued++).toString(16).slice(-5);
      this.certificates.set(serial, { client, key, notAfter: now + DAY });
      return serial;
    }

    // Новый сертификат. restore возвращает отозванного: действует только новый, история стирается.
    enroll(client, serial, now, restore = false) {
      let record = this.clients.get(client);
      if (record && record.revoked && !restore) return false;
      if (!record || restore) this.clients.set(client, record = { accepted: new Map(), renewals: new Map(), revoked: null });
      for (const [old, until] of record.accepted) record.accepted.set(old, Math.min(until, now + OVERLAP));
      record.accepted.set(serial, this.certificates.get(serial).notAfter);
      record.current = serial;
      return true;
    }

    revoke(client, reason, now) { this.clients.get(client).revoked = { reason, time: now }; }

    // Обновление. Каждый сертификат обновляют один раз: второй запрос с другим ключом значит, что
    // прежний ключ есть у двоих, и клиент отзывается целиком.
    renew(client, parent, key, now) {
      const record = this.clients.get(client);
      if (!record || record.revoked) return { error: "certificate_revoked" };
      const previous = record.renewals.get(parent);
      if (previous && previous.key !== key) {
        this.revoke(client, "кража ключа", now);
        return { error: "certificate_revoked", reuse: true };
      }
      if (previous) return { serial: previous.serial };
      if (!(now < (record.accepted.get(parent) ?? -Infinity))) return { error: "certificate_not_registered" };
      const serial = this.issue(client, key, now);
      this.enroll(client, serial, now);
      record.renewals.set(parent, { key, serial });
      return { serial };
    }
  }

  return { CONFIG, FULL, MINIMAL, Trust, Registry, decide };
})();
if (typeof module !== "undefined") module.exports = ZTMQ;
