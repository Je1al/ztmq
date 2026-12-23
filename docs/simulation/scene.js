"use strict";
// Сцена: что нарисовано и как движутся сообщения. Решения принимает model.js, сценарии в scenarios.js.
//
// Часов двое. visual - время зрителя: движение и подписи. now - время системы: телеметрия, окна
// доверия, сроки. Обычно они идут вместе, но флуд замедлен в 4 раза, а возврат доверия ускорен в 60.
const { Trust, Registry, decide, FULL, MINIMAL } = ZTMQ;

const NAME = "esp32-001";
const SKY = "#8fd3ff", PINK = "#ff5c8a", SOFT = "#b9cde0", INK = "#ffffff", LED = "#5dffa0", LINE = "#24476c";
const KEYS = { A: "#8fd3ff", B: "#ff5c8a", C: "#ffffff", D: "#5dffa0" }; // у каждого ключа свой цвет
const GATE = { x: 800, y: 480 }, SCREEN = { x: 1212, y: 480 }, OFFICE = { x: 280, y: 246 };
const REASONS = {
  topic_not_permitted: "чужой топик", low_trust: "мало доверия", certificate_revoked: "сертификат отозван",
  certificate_not_registered: "нет в реестре", certificate_expired: "срок вышел", no_certificate: "нет сертификата",
};

const $ = id => document.getElementById(id);
const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
const ease = t => t < 0.5 ? 2 * t * t : 1 - 2 * (1 - t) ** 2;
const comma = v => v.toFixed(1).replace(".", ",");
// Случайность повторяется: запись видео каждый раз одинаковая.
let seed = 7;
const random = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };

// ---------- Рисунок ----------

const pins = y => Array.from({ length: 20 }, (_, i) => `<rect x="${17 + i * 15.6}" y="${y}" width="8" height="8" rx="1.5" fill="#c9a24b"/>`).join("");

const board = id => `<g id="${id}">
  <rect x="-164" y="-66" width="340" height="150" rx="12" fill="#04101d" opacity=".55"/>
  <g transform="translate(-170,-75)">
    <rect x="-9" y="24" width="30" height="36" rx="6" fill="url(#metal)"/><rect x="-9" y="90" width="30" height="36" rx="6" fill="url(#metal)"/>
    <rect width="340" height="150" rx="12" fill="url(#pcb)" stroke="#3b4c60" class="edge" stroke-width="1.5"/>
    ${pins(6)}${pins(136)}
    <rect x="196" y="25" width="132" height="100" rx="4" fill="#1d2630"/>
    <path d="M304 32v86M304 34h14v12h-14v12h14v12h-14v12h14v12h-14v12h14v10" fill="none" stroke="#c9a24b" stroke-width="3"/>
    <rect x="202" y="31" width="92" height="88" rx="3" fill="url(#metal)"/>
    <text x="248" y="72" text-anchor="middle" font-size="15" font-weight="700" style="fill:#33424f">ESP32</text>
    <text x="248" y="90" text-anchor="middle" font-size="13" style="fill:#33424f">S3</text>
    <rect x="40" y="26" width="22" height="15" rx="3" fill="#39485a"/><circle cx="51" cy="33.500" r="4.500" fill="#0d1319"/>
    <rect x="40" y="109" width="22" height="15" rx="3" fill="#39485a"/><circle cx="51" cy="116.500" r="4.500" fill="#0d1319"/>
    <circle class="glow" cx="168" cy="43" r="78" fill="url(#led)" opacity="0"/>
    <rect class="lamp" x="160" y="35" width="16" height="16" rx="3" fill="#d6dde4"/>
    <circle class="power" cx="146" cy="43" r="3.500" fill="#33424f"/>
    <text x="84" y="82" font-size="19" font-weight="600" class="name">${NAME}</text>
    <g class="key" transform="translate(98,104)"><use href="#key"/><text x="22" y="6" font-size="15" class="keyname"></text></g>
  </g>
</g>`;

const row = (i, label) => `<g class="check" id="check${i}" transform="translate(584,${94 + i * 31})">
  <circle cx="10" cy="-6" r="11" fill="none" stroke="${LINE}" stroke-width="2"/><path d="" fill="none" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="34" font-size="19">${label}</text><text x="434" font-size="18" text-anchor="end" class="value"></text></g>`;

const GAUGE = { x: 1204, y: 186 };
const arc = (from, to, r = 100) => {
  const at = s => { const a = Math.PI * (1 - s / 100); return `${GAUGE.x + r * Math.cos(a)} ${GAUGE.y - r * Math.sin(a)}`; };
  return `M${at(from)}A${r} ${r} 0 0 1 ${at(to)}`;
};

$("stage").innerHTML = `<svg viewBox="0 0 1600 720" role="img" aria-label="Плата, брокер с проверкой каждого сообщения и экран оператора">
<defs>
  <linearGradient id="pcb" x2="0" y2="1"><stop stop-color="#1b232d"/><stop offset="1" stop-color="#0b1016"/></linearGradient>
  <linearGradient id="metal" x2="1" y2="1"><stop stop-color="#e4e9ee"/><stop offset=".5" stop-color="#aab6c1"/><stop offset="1" stop-color="#7f8d9b"/></linearGradient>
  <linearGradient id="post" x2="1"><stop stop-color="#2d5c8a"/><stop offset=".5" stop-color="#173e66"/><stop offset="1" stop-color="#0c2948"/></linearGradient>
  <linearGradient id="screen" x2="0" y2="1"><stop stop-color="#0c2f52"/><stop offset="1" stop-color="#061627"/></linearGradient>
  <linearGradient id="floor" x2="0" y2="1"><stop stop-color="#0a2540"/><stop offset=".55" stop-color="#103456"/><stop offset="1" stop-color="#0a2540"/></linearGradient>
  <radialGradient id="led"><stop stop-color="${LED}" stop-opacity=".95"/><stop offset=".25" stop-color="${LED}" stop-opacity=".45"/><stop offset="1" stop-color="${LED}" stop-opacity="0"/></radialGradient>
  <symbol id="key" overflow="visible"><circle r="7" fill="none" stroke="currentColor" stroke-width="4"/><path d="M7 0h-1M-8 0h-16v6M-17 0v5" fill="none" stroke="currentColor" stroke-width="4"/></symbol>
</defs>
<rect x="-2000" y="540" width="5600" height="180" fill="url(#floor)"/>
<g fill="#071b30"><rect x="40" y="16" width="480" height="222" rx="14"/><rect x="560" y="16" width="480" height="222" rx="14"/><rect x="1080" y="16" width="480" height="222" rx="14"/></g>

<g id="identity"><text x="64" y="50" font-size="21" font-weight="600">Сертификаты: CA и реестр</text><g id="certs"></g><text id="identity-off" x="64" y="222" font-size="16" style="fill:${SOFT}"></text></g>

<text id="policy-title" x="584" y="50" font-size="21" font-weight="600"></text>
${row(0, "Срок сертификата")}${row(1, "Есть в реестре")}${row(2, "Топик разрешён")}${row(3, "Доверие")}
<text id="verdict" x="584" y="224" font-size="19"></text>

<g id="trust"><text x="1104" y="50" font-size="21" font-weight="600">Доверие по поведению</text>
  <path d="${arc(0, 49)}" stroke="${PINK}" stroke-width="16" fill="none"/><path d="${arc(50.8, 79)}" stroke="#4d7ba6" stroke-width="16" fill="none"/><path d="${arc(80.8, 100)}" stroke="${SKY}" stroke-width="16" fill="none"/>
  <path id="needle" d="M-5 0L0 -84L5 0Z" fill="${INK}"/><circle cx="${GAUGE.x}" cy="${GAUGE.y}" r="9" fill="${INK}"/>
  <text id="score" x="${GAUGE.x}" y="226" font-size="30" font-weight="700" text-anchor="middle"></text>
  <g id="rights" font-size="18"></g><text id="rights-note" x="1334" y="214" font-size="19"></text></g>

<path id="ask" d="M800 238V318" stroke="${LINE}" stroke-width="3" stroke-dasharray="2 9" stroke-linecap="round"/>
<g id="links"></g>
<path id="lane2" d="M840 480H1212" stroke-width="54" stroke="#0e3154" fill="none"/>
<g id="curtain"><rect id="light" x="774" y="352" width="52" height="250" opacity=".3"/></g>
<rect x="742" y="600" width="116" height="20" rx="5" fill="#0c2948"/>
<rect x="752" y="336" width="24" height="268" rx="5" fill="url(#post)"/><rect x="824" y="336" width="24" height="268" rx="5" fill="url(#post)"/>
<rect x="736" y="318" width="128" height="26" rx="7" fill="#2d5c8a"/><circle id="beacon" cx="800" cy="331" r="7"/>
<text x="800" y="650" font-size="20" font-weight="600" text-anchor="middle">Брокер Mosquitto</text>
<text id="blocked" x="800" y="704" font-size="19" font-weight="600" text-anchor="middle" style="fill:${PINK}"></text>
<text id="gate-note" x="800" y="676" font-size="17" text-anchor="middle" style="fill:${SOFT}"></text>

<g><path d="M1360 622h50l14 38h-78z" fill="#1b3a5a"/><rect x="1318" y="658" width="134" height="10" rx="5" fill="#2d5c8a"/>
  <rect x="1212" y="346" width="348" height="278" rx="14" fill="#1b3a5a"/><rect x="1224" y="358" width="324" height="254" rx="6" fill="url(#screen)"/>
  <text x="1242" y="388" font-size="19" font-weight="600">Оператор</text><text id="got" x="1530" y="388" font-size="17" text-anchor="end" style="fill:${SOFT}"></text>
  <text id="value" x="1242" y="436" font-size="40" font-weight="300"></text>
  <path id="chart" fill="none" stroke="${SKY}" stroke-width="3" stroke-linejoin="round"/><g id="bars" fill="${SKY}"></g>
  <text id="bars-note" x="1242" y="602" font-size="14" style="fill:${SOFT}">сообщений в секунду</text></g>

${board("thief")}${board("owner")}
<g id="stamp" opacity="0"><rect x="-122" y="-30" width="244" height="60" rx="8" fill="#071b30" stroke="${PINK}" stroke-width="5"/><text y="12" text-anchor="middle" font-size="34" font-weight="700" style="fill:${PINK}">ОТОЗВАН</text></g>
<g id="pace" opacity="0"><rect x="560" y="258" width="196" height="40" rx="20" fill="#071b30"/><text x="658" y="284" font-size="18" font-weight="600" text-anchor="middle"></text></g>
<g id="timer" opacity="0"><text x="876" y="292" font-size="36" font-weight="700"></text></g>
</svg><canvas></canvas>`;

const canvas = $("stage").querySelector("canvas"), ctx = canvas.getContext("2d");
new ResizeObserver(() => {
  const ratio = Math.min(2, devicePixelRatio || 1), box = $("stage").getBoundingClientRect();
  canvas.width = Math.round(box.width * ratio); canvas.height = Math.round(box.height * ratio);
}).observe($("stage"));

const set = (id, attributes, text) => {
  const node = typeof id === "string" ? $(id) : id;
  for (const [name, value] of Object.entries(attributes)) if (node.getAttribute(name) !== String(value)) node.setAttribute(name, value);
  if (text !== undefined && node.textContent !== text) node.textContent = text;
};

// ---------- Система ----------

class World {
  constructor() { this.reset(); }

  // Начальное состояние. По умолчанию плата давно работает и ей полностью доверяют, а
  // выключенная (on: false) для системы новая и начинает с доверия 70.
  reset({ mode = "zt", on = true, score = 100 } = {}) {
    Object.assign(this, {
      visual: this.visual || 0, now: 0, pace: 1, mode, registry: new Registry(), trust: on ? Trust.trusted(0) : new Trust(0),
      packets: [], sparks: [], timers: [], notes: [], readings: [], arrivals: [], got: 0, blocked: 0,
      check: null, pulse: null, flash: null, hold: 0.5, stampAt: null, quarantinedAt: null, floodFrom: null,
    });
    if (on) this.trust.score = score;
    this.jump = true; // стрелку доверия переставить сразу
    this.owner = this.device("owner", 480);
    this.thief = Object.assign(this.device("thief", 610), { shown: 0, target: 0, rogue: true });
    if (on) {
      const { owner } = this;
      owner.key = "A"; owner.serial = this.registry.issue(NAME, "A", 0); this.registry.enroll(NAME, owner.serial, 0);
      owner.on = owner.connected = owner.telemetry = true; owner.link = 1; owner.next = 0.4;
      for (let age = 13; age > 0; age -= 2) { // плата работала и до начала показа
        owner.temp = clamp(owner.temp + (random() - 0.5) * 0.8, 21, 24);
        this.readings.push({ at: this.visual - age, value: owner.temp });
        this.arrivals.push(this.visual - age);
      }
    }
  }

  device(id, y) {
    return { id, x: 230, y, toY: y, on: false, key: null, keyShown: 0, serial: null, connected: false, link: 0, telemetry: false,
      next: Infinity, led: 0, light: false, flood: 0, wave: -9, shown: 1, target: 1, rogue: false, temp: 22.4 };
  }

  // Устройство взломали: сообщений в секунду столько, что их поток приходится замедлять
  flood(device, perSecond) {
    device.flood = perSecond; device.next = this.now;
    this.pace = perSecond ? 0.25 : 1;
    if (perSecond) this.floodFrom = this.quarantinedAt = null; // секундомер пойдёт с первого сообщения у брокера
  }

  after(seconds, action) { this.timers.push({ at: this.visual + seconds, action }); }
  say(text, note = "") { this.caption = { text, note, at: this.visual }; }
  note(x, y, text, color, align) { this.notes.push({ x, y, text, color, align, at: this.visual }); }

  // Сообщение от устройства к брокеру
  send(device, { topic = `devices/${NAME}/telemetry`, label, small = false } = {}) {
    device.temp = clamp(device.temp + (random() - 0.5) * 0.5, 21, 24);
    device.wave = this.visual;
    const jitter = small ? (random() - 0.5) * 40 : 0;
    this.packets.push({
      from: [device.x + 178, device.y + jitter], to: [GATE.x - (small ? 20 : 0), GATE.y + jitter], at: this.visual, time: small ? 0.7 : 0.9, lane: device, jitter,
      label: label || `${comma(device.temp)}°`, small, color: device.rogue ? PINK : SKY, value: device.temp,
      done: packet => this.arrive(device, topic, packet),
    });
  }

  // Сообщение у брокера: решение, событие для trust-сервиса и ответ
  arrive(device, topic, packet) {
    if (!device.connected) return;
    const answer = this.decide("publish", device.serial, topic);
    if (packet.small && device.flood && this.floodFrom === null) this.floodFrom = this.now;
    const pass = () => {
      if (this.mode === "zt") { // плагин сообщает trust-сервису о каждой публикации, и об отклонённой тоже
        const before = this.trust.level;
        this.trust.observe(answer.reason === "topic_not_permitted" ? "violation" : "publish", this.now);
        if (before !== "quarantine" && this.trust.level === "quarantine") this.quarantinedAt = this.now;
      }
      if (!answer.allow) return this.reject(packet, answer.reason);
      this.flash = { color: SKY, at: this.visual };
      this.packets.push({ ...packet, lane: null, from: [GATE.x + 20, packet.to[1]], to: [SCREEN.x, packet.to[1]], at: this.visual, time: 0.7, done: () => this.deliver(packet.value) });
    };
    this.show(answer, packet, pass);
  }

  // Показывает проверку. Обычное сообщение ждёт ответа на глазах, при флуде ждать некогда.
  show(answer, packet, then) {
    const hold = packet.small ? 0 : this.hold;
    this.check = { answer, at: this.visual, hold, score: this.trust.score };
    if (!hold) return then();
    if (this.mode === "zt") this.pulse = { at: this.visual, hold, color: answer.allow ? SKY : PINK };
    this.packets.push({ ...packet, lane: null, from: [GATE.x, packet.to[1]], to: [GATE.x, packet.to[1]], at: this.visual, time: hold, done: then });
  }

  decide(action, serial, topic) {
    if (this.mode === "zt") return decide({ action, client: NAME, topic, serial, now: this.now }, this.registry, this.trust);
    // Статический список: права заданы заранее, больше ничего не проверяется.
    const own = (topic || "").startsWith(`devices/${NAME}/`);
    return { allow: own, reason: own ? "allowed" : "topic_not_permitted", checks: { valid: null, registered: null, topic: own, trust: null } };
  }

  deliver(value) {
    this.got++;
    this.readings.push({ at: this.visual, value });
    this.arrivals.push(this.visual);
  }

  reject(packet, reason) {
    this.blocked++;
    this.flash = { color: PINK, at: this.visual };
    const [x, y] = packet.to, count = packet.small ? 3 : 12, back = packet.back ? -1 : 1;
    for (let i = 0; i < count; i++) {
      const speed = 90 + random() * 210, turn = (random() - 0.5) * 2.2;
      this.sparks.push({ x: x - 14 * back, y, vx: -Math.cos(turn) * speed * back, vy: Math.sin(turn) * speed, at: this.visual, life: 0.4 + random() * 0.5 });
    }
    if (!packet.small) this.note(GATE.x - 84 * back, GATE.y - 74, `Отказ: ${REASONS[reason]}`, PINK, back > 0 ? "right" : "left");
  }

  // Оператор отправляет команду. Брокер спрашивает политику, можно ли доставить её этому устройству.
  command(on = true) {
    const device = this.owner, topic = `devices/${NAME}/commands`;
    const packet = { from: [SCREEN.x, GATE.y], to: [GATE.x, GATE.y], at: this.visual, time: 0.8, label: on ? "led: on" : "led: off", color: INK, back: true };
    packet.done = () => {
      const answer = this.decide("receive", device.serial, topic);
      if (!device.connected) return;
      this.show(answer, packet, () => {
        if (!answer.allow) return this.reject(packet, answer.reason);
        this.flash = { color: SKY, at: this.visual };
        this.packets.push({ ...packet, lane: device, from: [GATE.x - 20, GATE.y], to: [device.x + 178, device.y], at: this.visual, time: 0.8, done: () => { device.light = on; } });
      });
    };
    this.packets.push(packet);
  }

  connect(device, then) {
    if (this.mode === "zt" && !decide({ action: "connect", client: NAME, serial: device.serial, now: this.now }, this.registry, this.trust).allow) {
      return this.knock(device, this.registry.clients.get(NAME).revoked ? "certificate_revoked" : "certificate_not_registered");
    }
    // Плата и брокер показывают друг другу сертификаты.
    const middle = (device.x + 178 + GATE.x) / 2, from = [device.x + 178, device.y], gate = [GATE.x - 30, GATE.y];
    this.packets.push({ from, to: [middle + 60, (device.y + GATE.y) / 2 - 16], at: this.visual, time: 0.9, label: "сертификат платы", color: SKY });
    this.packets.push({ from: gate, to: [middle - 60, (device.y + GATE.y) / 2 + 24], at: this.visual, time: 0.9, label: "сертификат брокера", color: INK });
    this.after(1.1, () => {
      if (this.mode === "zt") this.trust.observe("connect", this.now);
      device.connected = true;
      device.next = this.now + 0.5;
      if (then) then();
    });
  }

  // Попытка подключиться, которую брокер отклонит
  knock(device, reason) {
    device.wave = this.visual;
    const packet = { from: [device.x + 178, device.y], to: [GATE.x - 30, GATE.y], at: this.visual, time: 0.9, label: "подключение", color: device.rogue ? PINK : SKY };
    packet.done = () => this.reject(packet, reason);
    this.packets.push(packet);
  }

  // Запрос к CA и ответ. answer() выполняется, когда запрос дошёл, и возвращает номер или null.
  ask(device, label, answer, then) {
    const up = [device.x + 40, device.y - 80];
    this.packets.push({ from: up, to: [OFFICE.x, OFFICE.y], at: this.visual, time: 0.9, label, color: KEYS[device.next_key] || SKY, done: () => {
      const serial = answer();
      if (!serial) return;
      this.after(0.5, () => this.packets.push({ from: [OFFICE.x, OFFICE.y], to: up, at: this.visual, time: 0.9, label: "сертификат на 24 ч", color: INK, done: () => {
        device.serial = serial; device.key = device.next_key; if (then) then();
      } }));
    } });
  }

  revoke(reason = "администратор") {
    this.registry.revoke(NAME, reason, this.now);
    this.stampAt = this.visual;
  }

  // Новый ключ и сертификат от администратора: возвращает отозванное устройство.
  rekey(device, key, then) {
    device.connected = false; device.next_key = key; device.key = key; device.keyShown = 0;
    this.ask(device, "запрос на сертификат", () => {
      const serial = this.registry.issue(NAME, key, this.now);
      this.registry.enroll(NAME, serial, this.now, true);
      this.stampAt = null;
      return serial;
    }, () => this.connect(device, then));
  }

  // ---------- Ход времени ----------

  tick(dt) {
    this.visual += dt;
    this.now += dt * this.pace;
    for (const timer of this.timers.filter(t => t.at <= this.visual)) { this.timers.splice(this.timers.indexOf(timer), 1); timer.action(); }
    this.trust.tick(this.now);

    for (const device of [this.owner, this.thief]) {
      device.y += (device.toY - device.y) * Math.min(1, dt * 5);
      device.shown += (device.target - device.shown) * Math.min(1, dt * 5);
      device.keyShown += ((device.key ? 1 : 0) - device.keyShown) * Math.min(1, dt * 6);
      device.link += ((device.connected ? 1 : 0) - device.link) * Math.min(1, dt * 6);
      device.led += ((device.light && device.on ? 1 : 0) - device.led) * Math.min(1, dt * 7);
      if (!device.connected || !device.on) continue;
      if (device.flood) {
        while (device.next <= this.now) { this.send(device, { small: true }); device.next += 1 / device.flood; }
      } else if (device.telemetry) {
        while (device.next <= this.now) {
          // При ускорении сообщений слишком много: считаем все, а рисуем только часть.
          if (this.pace < 5) this.send(device);
          else {
            const answer = this.decide("publish", device.serial, `devices/${NAME}/telemetry`);
            this.trust.observe("publish", this.now);
            this.check = { answer, at: this.visual, hold: 0, score: this.trust.score };
            if (answer.allow && random() < 0.12) this.packets.push({ from: [device.x + 178, device.y], to: [SCREEN.x, GATE.y], at: this.visual, time: 0.9, small: true, color: SKY, done: () => this.deliver(device.temp) });
          }
          device.next += 2;
        }
      }
    }

    const finished = this.packets.filter(p => this.visual >= p.at + p.time);
    this.packets = this.packets.filter(p => this.visual < p.at + p.time);
    for (const packet of finished) if (packet.done) packet.done(packet);
    for (const spark of this.sparks) { spark.x += spark.vx * dt; spark.y += spark.vy * dt; spark.vy += 420 * dt; }
    this.sparks = this.sparks.filter(s => this.visual < s.at + s.life);
    this.notes = this.notes.filter(n => this.visual < n.at + 2.4);
    this.readings = this.readings.filter(r => this.visual < r.at + 14);
    this.arrivals = this.arrivals.filter(at => this.visual < at + 14);
  }
}

// ---------- Показ состояния ----------

let shownScore = 100;

function drawDevice(world, device) {
  const group = $(device.id), edge = group.querySelector(".edge");
  set(group, { transform: `translate(${(device.x - (1 - device.shown) * 520).toFixed(1)},${device.y.toFixed(1)})`, opacity: device.on || device.rogue ? 1 : 0.55, visibility: device.shown < 0.02 ? "hidden" : "visible" });
  set(edge, { stroke: device.rogue ? PINK : "#3b4c60", "stroke-width": device.rogue ? 3 : 1.5 });
  set(group.querySelector(".glow"), { opacity: device.led.toFixed(2) });
  set(group.querySelector(".lamp"), { fill: device.led > 0.5 ? LED : "#d6dde4" });
  set(group.querySelector(".power"), { fill: device.on ? "#ff4d4d" : "#33424f" });
  const key = group.querySelector(".key"), size = device.keyShown < 0.99 ? 1 + 0.9 * Math.sin(Math.PI * device.keyShown) : 1;
  set(key, { transform: `translate(110,104) scale(${size.toFixed(2)})`, opacity: device.keyShown.toFixed(2), style: `color:${KEYS[device.key] || SKY}` });
  set(group.querySelector(".keyname"), {}, "ключ");
  set(group.querySelector(".name"), {}, !device.rogue ? NAME : device.key ? "плата вора" : "чужая плата");
}

function drawPanels(world, dt) {
  const zt = world.mode === "zt", { registry, trust } = world, record = registry.clients.get(NAME);

  // Сертификаты: последние три, новый сверху
  const rows = [...registry.certificates].filter(([, c]) => c.client === NAME).slice(-3).reverse().map(([serial, c], i) => {
    const until = record && record.accepted.get(serial);
    const [state, color] = record && record.revoked ? ["отозван", PINK] : until === undefined ? ["не действует", SOFT] : serial === record.current ? ["действует 24 часа", SKY] : ["заменён новым", SOFT];
    return `<g transform="translate(64,${68 + i * 48})"><rect width="432" height="40" rx="6" fill="${i ? "none" : "#12365a"}" stroke="${LINE}"/>
      <g transform="translate(34,20)" style="color:${KEYS[c.key]}"><use href="#key"/></g><text x="56" y="26" font-size="18">№ ${serial}</text>
      <text x="418" y="26" font-size="17" text-anchor="end" style="fill:${color}">${state}</text></g>`;
  }).join("");
  if ($("certs").dataset.rows !== rows) { $("certs").dataset.rows = rows; $("certs").innerHTML = rows; }
  set("mode-acl", { "aria-pressed": !zt }); set("mode-zt", { "aria-pressed": zt });
  set("identity", { opacity: zt ? 1 : 0.4 });
  set("identity-off", {}, zt ? "" : "проверяется только при подключении");
  set("trust", { opacity: zt ? 1 : 0.25 });

  const age = world.stampAt === null ? -1 : world.visual - world.stampAt;
  set("stamp", age < 0 ? { opacity: 0 } : { opacity: clamp(age * 8, 0, 1), transform: `translate(290,132) rotate(-8) scale(${(1 + 1.4 * (1 - clamp(age * 4, 0, 1)) ** 2).toFixed(2)})` });

  // Политика: проверки зажигаются по очереди
  set("policy-title", {}, zt ? "Политика OPA: четыре проверки" : "Статический список прав");
  const { check } = world, results = check ? Object.values(check.answer.checks) : [];
  const values = [check && results[0] !== null ? "ещё действует" : "", check && results[1] !== null ? (results[1] ? "да" : check.answer.reason === "certificate_revoked" ? "отозван" : "нет") : "",
    check && results[2] !== null ? (results[2] ? "свой" : "чужой") : "", check && results[3] !== null ? `${check.score} из 100` : ""];
  for (let i = 0; i < 4; i++) {
    const group = $(`check${i}`), revealed = check && world.visual >= check.at + check.hold * (i + 0.5) / 5;
    const result = revealed ? results[i] : null, color = result === null ? LINE : result ? SKY : PINK;
    const unused = !zt && i !== 2;
    set(group, { opacity: unused ? 0.3 : 1 });
    set(group.querySelector("circle"), { stroke: color });
    set(group.querySelector("path"), { stroke: color, d: result === null ? "" : result ? "M4 -6l4 5l8 -10" : "M5 -11l10 10M15 -11l-10 10" });
    set(group.querySelector(".value"), { style: `fill:${result === false ? PINK : SOFT}` }, unused ? "не проверяется" : revealed ? values[i] || "" : "");
  }
  const ready = check && world.visual >= check.at + check.hold * 0.9;
  set("verdict", { style: `fill:${ready && !check.answer.allow ? PINK : SKY}`, "font-weight": 600 }, !ready ? "" : check.answer.allow ? "Можно" : `Нельзя: ${REASONS[check.answer.reason]}`);

  // Доверие
  shownScore = world.jump ? trust.score : shownScore + (trust.score - shownScore) * Math.min(1, dt * 7);
  world.jump = false;
  set("needle", { transform: `translate(${GAUGE.x},${GAUGE.y}) rotate(${(shownScore * 1.8 - 90).toFixed(1)})` });
  set("score", { style: `fill:${trust.score < MINIMAL ? PINK : INK}` }, String(Math.round(shownScore)));
  const revoked = Boolean(record && record.revoked), limited = !revoked && trust.score >= MINIMAL;
  const rights = [["Отправлять показания", limited], ["Получать команды", !revoked && trust.score >= FULL], ["Обновить сертификат", limited]];
  const html = rights.map(([label, ok], i) => `<g transform="translate(1334,${94 + i * 34})"><path d="${ok ? "M0 -6l4 5l8 -10" : "M1 -11l10 10M11 -11l-10 10"}" stroke="${ok ? SKY : PINK}" stroke-width="3" fill="none" stroke-linecap="round"/><text x="22" style="fill:${ok ? INK : SOFT}">${label}</text></g>`).join("");
  if ($("rights").dataset.html !== html) { $("rights").dataset.html = html; $("rights").innerHTML = html; }
  const [level, color] = revoked ? ["прав нет: отозван", PINK] : { full: ["полные права", SKY], limited: ["только показания", SOFT], quarantine: ["карантин", PINK] }[trust.level];
  set("rights-note", { style: `fill:${color}`, "font-weight": 600 }, level);
}

function drawPlace(world) {
  const zt = world.mode === "zt";
  // Связь платы с брокером: сплошная после взаимной проверки
  const links = [world.thief, world.owner].filter(d => d.shown > 0.5).map(d => {
    const path = `M${d.x + 170} ${d.y.toFixed(0)}C${d.x + 330} ${d.y.toFixed(0)} 620 480 760 480`;
    return `<path d="${path}" fill="none" stroke="#0e3154" stroke-width="54" opacity="${(0.25 + 0.75 * d.link).toFixed(2)}"/>
      <path d="${path}" fill="none" stroke="${d.link > 0.5 ? (d.rogue ? PINK : SKY) : LINE}" stroke-width="2" stroke-dasharray="${d.link > 0.5 ? "none" : "4 10"}" opacity=".7"/>`;
  }).join("");
  if ($("links").dataset.html !== links) { $("links").dataset.html = links; $("links").innerHTML = links; }

  const flash = world.flash && world.visual - world.flash.at < 0.6 ? world.flash : null;
  const strength = flash ? 0.75 * (1 - (world.visual - flash.at) / 0.6) : 0;
  const shut = zt && (world.trust.level === "quarantine" || (world.registry.clients.get(NAME) || {}).revoked);
  set("light", { fill: flash ? flash.color : shut ? PINK : SKY, opacity: Math.max(strength, shut ? 0.42 : zt ? 0.16 : 0.05).toFixed(2) });
  set("beacon", { fill: shut ? PINK : SKY });
  set("gate-note", {}, zt ? "плагин спрашивает о каждом сообщении" : "права заданы заранее");
  set("ask", { opacity: zt ? 1 : 0.2 });

  // Экран оператора: график показаний и сколько сообщений приходит
  const last = world.readings[world.readings.length - 1], X = at => 1240 + 290 * (1 - (world.visual - at) / 14);
  set("chart", { d: world.readings.filter((r, i, all) => i === 0 || r.at - all[i - 1].at > 0.02).map((r, i) => `${i ? "L" : "M"}${X(r.at).toFixed(1)} ${(510 - (r.value - 22.5) * 26).toFixed(1)}`).join("") });
  const buckets = Array(28).fill(0);
  for (const at of world.arrivals) buckets[clamp(Math.floor((1 - (world.visual - at) / 14) * 28), 0, 27)]++;
  $("bars").innerHTML = buckets.map((n, i) => n ? `<rect x="${1240 + i * 10.4}" y="${(586 - clamp(n * 3, 3, 44)).toFixed(1)}" width="8" height="${clamp(n * 3, 3, 44)}" ${n > 4 ? `fill="${PINK}"` : ""}/>` : "").join("");
  const silent = !last || world.visual - last.at > 3.4;
  set("value", { style: `fill:${silent ? PINK : INK}`, "font-size": silent ? 26 : 40 }, silent ? "показаний нет" : `${comma(last.value)} °C`);
  set("got", {}, `принято ${world.got}`);
  set("blocked", {}, world.blocked ? `отклонено: ${world.blocked}` : "");

  const pace = $("pace"), label = world.pace < 1 ? `замедлено ×${1 / world.pace}` : `ускорено ×${world.pace}`;
  set(pace, { opacity: world.pace === 1 ? 0 : 1 });
  if (world.pace !== 1) set(pace.querySelector("text"), {}, label);
  // Секундомер атаки: останавливается, когда устройство попало в карантин
  const timer = $("timer"), { floodFrom, quarantinedAt } = world;
  set(timer, { opacity: floodFrom !== null && (world.owner.flood || quarantinedAt !== null) ? 1 : 0 });
  if (floodFrom !== null) set(timer.querySelector("text"), { style: `fill:${quarantinedAt === null ? INK : PINK}` },
    `${((quarantinedAt ?? world.now) - floodFrom).toFixed(2).replace(".", ",")} с`);
}

// Точка на линии связи: та же кривая, что нарисована между платой и брокером.
function along({ lane, jitter = 0 }, t) {
  const curve = (a, b, c, d) => a * (1 - t) ** 3 + 3 * b * t * (1 - t) ** 2 + 3 * c * t * t * (1 - t) + d * t ** 3;
  return [curve(lane.x + 178, lane.x + 330, 620, GATE.x), curve(lane.y, lane.y, GATE.y, GATE.y) + jitter];
}

function drawMoving(world) {
  // Масштаб и отступы те же, что у рисунка SVG: он вписан целиком и стоит посередине.
  const scale = Math.min(canvas.width / 1600, canvas.height / 720);
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.setTransform(scale, 0, 0, scale, (canvas.width - 1600 * scale) / 2, (canvas.height - 720 * scale) / 2);
  ctx.textAlign = "center"; ctx.textBaseline = "middle";

  // Радиоволны от антенны
  for (const device of [world.owner, world.thief]) {
    const age = world.visual - device.wave;
    if (age > 0.7 || device.shown < 0.5) continue;
    ctx.strokeStyle = device.rogue ? PINK : SKY; ctx.lineWidth = 3;
    for (let i = 0; i < 3; i++) {
      ctx.globalAlpha = clamp(1 - Math.abs(age * 4 - i), 0, 1) * 0.8;
      ctx.beginPath(); ctx.arc(device.x + 172, device.y, 16 + i * 13, -0.7, 0.7); ctx.stroke();
    }
  }
  ctx.globalAlpha = 1;

  // Вопрос к политике и ответ
  if (world.pulse) {
    const t = (world.visual - world.pulse.at) / world.pulse.hold;
    if (t < 1) {
      const y = t < 0.35 ? 318 - 80 * (t / 0.35) : t > 0.65 ? 238 + 80 * ((t - 0.65) / 0.35) : 238;
      ctx.fillStyle = t > 0.65 ? world.pulse.color : INK;
      ctx.beginPath(); ctx.arc(800, y, 8, 0, 7); ctx.fill();
    }
  }

  for (const packet of world.packets) {
    const t = ease(clamp((world.visual - packet.at) / packet.time, 0, 1));
    const [x, y] = packet.lane ? along(packet, packet.back ? 1 - t : t) : [packet.from[0] + (packet.to[0] - packet.from[0]) * t, packet.from[1] + (packet.to[1] - packet.from[1]) * t];
    ctx.fillStyle = packet.color;
    if (packet.small) { ctx.beginPath(); ctx.arc(x, y, 6, 0, 7); ctx.fill(); continue; }
    ctx.font = '600 19px "Hanken Grotesk", system-ui, sans-serif';
    const width = ctx.measureText(packet.label).width + 28;
    ctx.beginPath(); ctx.roundRect(x - width / 2, y - 18, width, 36, 18); ctx.fill();
    ctx.fillStyle = "#071b30"; ctx.fillText(packet.label, x, y + 1);
  }

  ctx.fillStyle = PINK;
  for (const spark of world.sparks) {
    ctx.globalAlpha = 1 - (world.visual - spark.at) / spark.life;
    ctx.beginPath(); ctx.arc(spark.x, spark.y, 4, 0, 7); ctx.fill();
  }
  ctx.font = '700 22px "Hanken Grotesk", system-ui, sans-serif';
  for (const note of world.notes) {
    const age = world.visual - note.at;
    ctx.globalAlpha = clamp(age * 6, 0, 1) * clamp((2.4 - age) * 2, 0, 1);
    ctx.fillStyle = note.color; ctx.textAlign = note.align;
    ctx.fillText(note.text, note.x, note.y - age * 7);
  }
  ctx.globalAlpha = 1;
}

function draw(world, dt) {
  drawPanels(world, dt); drawPlace(world);
  drawDevice(world, world.thief); drawDevice(world, world.owner);
  drawMoving(world);
  const { caption } = world;
  if (caption) {
    set("say", {}, caption.text); set("note", {}, caption.note);
    $("say").style.opacity = $("note").style.opacity = clamp((world.visual - caption.at) * 4, 0, 1);
  }
}
