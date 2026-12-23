"use strict";
// Сценарии и управление. Сценарий - генератор: yield 2 ждёт две секунды, yield () => условие ждёт,
// пока оно не выполнится. Числа в подписях измерены на настоящей системе: docs/measurements и
// docs/experiments.

const SCENARIOS = [
  ["Подключение", function* (w) {
    w.reset({ on: false });
    const { owner, thief } = w;
    w.say("Плата включается и создаёт ключ", "Наружу ключ не уходит, его не видит даже центр сертификации");
    yield 1;
    owner.on = true;
    yield 0.6;
    owner.key = owner.next_key = "A";
    yield 2.4;
    w.say("Она просит у нашего CA сертификат", "Уходит только запрос, без ключа. Сертификат живёт 24 часа и обновляется сам");
    w.ask(owner, "запрос на сертификат", () => {
      const serial = w.registry.issue(NAME, "A", w.now);
      w.registry.enroll(NAME, serial, w.now);
      return serial;
    });
    yield () => owner.serial;
    yield 0.8;
    w.say("Плата и брокер проверяют друг друга", "На настоящей ESP32 подключение занимает 1,6 с. Новое устройство начинает с доверия 70");
    w.connect(owner, () => { owner.telemetry = true; });
    yield 5;
    owner.toY = 400; thief.toY = thief.y = 610; thief.target = 1; thief.on = true;
    w.say("Чужая плата без нашего сертификата не подключится");
    yield 1.4;
    w.knock(thief, "no_certificate");
    yield 3.4;
    thief.target = 0; owner.toY = 480;
    yield 1;
  }],

  ["Каждое сообщение", function* (w) {
    w.reset();
    w.hold = 1.3;
    w.say("Каждое сообщение останавливается у брокера", "Политика отвечает на четыре вопроса, и только потом сообщение идёт дальше");
    yield 7;
    w.say("Теперь плата пишет в чужой топик", "Сертификат действует, соединение открыто");
    w.owner.telemetry = false;
    yield 1.8;
    w.send(w.owner, { topic: "devices/esp32-002/telemetry", label: "топик esp32-002" });
    yield () => w.blocked;
    w.say("Отказ. Доверие снижается на 10", "Работать плата продолжает: одна ошибка ещё не атака");
    yield 2.4;
    w.owner.telemetry = true; w.owner.next = w.now;
    yield 4;
  }],

  ["Команда", function* (w) {
    w.reset();
    w.say("Оператор включает светодиод на плате", "Команду брокер тоже проверяет: можно ли доставить её этому устройству");
    yield 2;
    w.command(true);
    yield () => w.owner.led > 0.9;
    w.say("Доверие 100: команда доставлена", "Команды получает только устройство с доверием от 80");
    yield 4;
  }],

  ["Флуд", function* (w) {
    w.reset({ mode: "acl" });
    w.say("Сначала обычная защита: сертификат и список топиков", "Плату взломали. Она шлёт 100 сообщений в секунду");
    yield 3.4;
    w.flood(w.owner, 100);
    yield 2.6;
    w.say("Топик разрешён, поэтому проходит всё", "В эксперименте за 2 минуты прошло 11 999 сообщений");
    yield 4.4;
    w.reset();
    w.say("Та же атака, но с ZTMQ");
    yield 3;
    w.flood(w.owner, 100);
    yield () => w.trust.score < 100;
    w.say("Поток не похож на обычный: доверие падает");
    yield () => w.quarantinedAt !== null;
    w.say("Карантин меньше чем через секунду", "В эксперименте: через 0,7 с, прошло 72 сообщения вместо 11 999");
    yield 4;
    w.flood(w.owner, 0);
    w.say("Соединение то же самое, а прав уже нет", "Обычное показание теперь тоже отклонено");
    yield 5;
  }],

  ["Возврат доверия", function* (w) {
    w.reset({ score: 25 });
    w.say("Плату починили, оператор снимает карантин", "Устройство начинает как новое, с доверия 70");
    yield 3;
    w.trust = new Trust(w.now);
    yield 3;
    w.say("При 70 показания принимаются, а команды ещё нет");
    w.command(true);
    yield 4;
    w.say("Доверие растёт, только пока плата ровно работает", "Пять минут система изучает её норму, потом плюс 1 каждые 10 секунд");
    w.pace = 60;
    yield () => w.trust.score >= FULL;
    w.pace = 1; w.owner.next = w.now + 1;
    w.say("80: вернулись все права");
    yield 0.8;
    w.command(true);
    yield () => w.owner.led > 0.9;
    yield 3;
  }],

  ["Отзыв", function* (w) {
    w.reset();
    const { owner } = w;
    w.say("Плату потеряли. Администратор отзывает сертификат", "До конца срока ещё сутки, соединение открыто");
    yield 3.4;
    w.revoke();
    yield () => w.blocked;
    w.say("Следующее же сообщение отклонено", "При обычном mTLS открытое соединение работало бы дальше");
    yield 4;
    w.say("Подключиться заново тоже нельзя");
    owner.connected = false;
    yield 1;
    w.connect(owner);
    yield 3.4;
    w.say("Вернуть плату можно только с новым ключом", "Его снова создаёт она сама");
    w.rekey(owner, "D");
    yield () => owner.connected;
    yield 5;
  }],

  ["Кража ключа", function* (w) {
    w.reset();
    const { owner, thief } = w;
    owner.toY = 400; thief.y = thief.toY = 610; thief.target = 1; thief.on = true;
    w.say("Вор подключился к плате кабелем и скопировал ключ", "С настоящей ESP32 без шифрования памяти это заняло 6 секунд");
    yield 2.2;
    w.packets.push({ from: [230, 440], to: [230, 580], at: w.visual, time: 1, label: "копия ключа", color: PINK, done: () => { thief.key = "A"; thief.serial = owner.serial; } });
    yield 2.6;
    w.say("Хозяин выключен. Вор обновляет сертификат первым", "Ключ при обновлении новый, и он только у вора");
    owner.on = owner.connected = false;
    yield 1.4;
    const stolen = owner.serial;
    thief.next_key = "B";
    w.ask(thief, "обновить", () => w.registry.renew(NAME, stolen, "B", w.now).serial, () => w.connect(thief, () => { thief.telemetry = true; }));
    yield () => w.got > 4 && thief.connected;
    w.say("По поведению вора не отличить", "Доверие 100, ни одного отказа");
    yield 4.4;
    w.say("Хозяин включается и тоже обновляет сертификат");
    owner.on = true; owner.next_key = "C";
    yield 1.4;
    w.ask(owner, "обновить", () => {
      const result = w.registry.renew(NAME, stolen, "C", w.now);
      if (result.reuse) w.stampAt = w.visual;
      return result.serial;
    });
    yield () => w.stampAt !== null;
    w.say("Один сертификат обновляют с двумя разными ключами", "Значит, он у двоих. На двух платах ESP32 отзыв сработал через 7 с после включения хозяина");
    yield 5.5;
    w.say("Хозяину выдают новый ключ, а копия вора бесполезна");
    thief.connected = false;
    w.rekey(owner, "D");
    yield () => owner.connected;
    yield 1;
    w.connect(thief);
    yield 4.5;
    thief.target = 0; owner.toY = 480;
    yield 1;
  }],
];

// ---------- Управление ----------

const world = new World();
let scenario = null, waiting = null, current = -1, chain = false, paused = false;

function play(index, all = false) {
  current = index; chain = all; paused = false;
  scenario = SCENARIOS[index][1](world);
  waiting = null;
  controls();
}

function free(action) {
  scenario = null; current = -1; chain = false; paused = false;
  world.pace = world.owner.flood ? 0.25 : 1; world.hold = 0.5;
  if (world.owner.toY !== 480 || !world.owner.connected || !world.owner.serial) { const { mode } = world; world.reset({ mode }); }
  action();
  controls();
}

// Один шаг: сначала сценарий, потом система. dt всегда невелик, даже если вкладка спала.
function step(dt) {
  if (scenario) {
    while (scenario && (waiting === null || (typeof waiting === "function" ? waiting() : world.visual >= waiting))) {
      const { value, done } = scenario.next();
      if (done) {
        scenario = null;
        if (chain && current < SCENARIOS.length - 1) play(current + 1, true); else { chain = false; controls(); }
        break;
      }
      waiting = typeof value === "function" ? value : world.visual + value;
    }
  }
  world.tick(dt);
}

const ACTIONS = [
  ["Чужой топик", () => { world.say("Плата пишет в чужой топик"); world.send(world.owner, { topic: "devices/esp32-002/telemetry", label: "топик esp32-002" }); }],
  ["Флуд", () => {
    const { owner } = world;
    world.flood(owner, owner.flood ? 0 : 100);
    world.say(owner.flood ? "Плата шлёт 100 сообщений в секунду" : "Флуд закончился", owner.flood ? "Нажмите ещё раз, чтобы остановить" : "");
  }],
  ["Светодиод", () => { const on = !world.owner.light; world.say(on ? "Оператор включает светодиод" : "Оператор выключает светодиод"); world.command(on); }],
  ["Отозвать", () => { world.say("Администратор отозвал сертификат", world.mode === "acl" ? "Обычная защита узнает об этом только при новом подключении" : ""); world.revoke(); }],
  ["Новый ключ", () => { world.say("Плата создаёт новый ключ и получает сертификат"); world.flood(world.owner, 0); world.rekey(world.owner, "D"); }],
  ["Снять карантин", () => { world.say("Доверие сброшено, устройство начинает с 70"); world.trust = new Trust(world.now); world.floodFrom = null; }],
];

SCENARIOS.forEach(([name], i) => $("scenes").insertAdjacentHTML("beforeend", `<button id="scene${i + 1}">${i + 1}. ${name}</button>`));
ACTIONS.forEach(([name], i) => $("actions").insertAdjacentHTML("beforeend", `<button id="action${i + 1}">${name}</button>`));
SCENARIOS.forEach((_, i) => { $(`scene${i + 1}`).onclick = () => play(i); });
ACTIONS.forEach(([, action], i) => { $(`action${i + 1}`).onclick = () => free(action); });
$("all").onclick = () => play(0, true);
for (const mode of ["acl", "zt"]) $(`mode-${mode}`).onclick = () => free(() => {
  world.reset({ mode });
  world.say(mode === "zt" ? "ZTMQ: каждое сообщение проверяется заново" : "Обычная защита: сертификат при подключении и список топиков", "Попробуйте флуд или отзыв и сравните");
});

function controls() {
  SCENARIOS.forEach((_, i) => $(`scene${i + 1}`).setAttribute("aria-current", i === current));
}

addEventListener("keydown", event => {
  if (event.metaKey || event.ctrlKey || event.altKey) return;
  const digit = Number(event.key);
  if (digit >= 1 && digit <= SCENARIOS.length) play(digit - 1);
  // PageUp и PageDown шлёт кликер для презентаций.
  else if (event.key === "ArrowRight" || event.key === "PageDown") play(Math.min(current + 1, SCENARIOS.length - 1));
  else if (event.key === "ArrowLeft" || event.key === "PageUp") play(Math.max(current - 1, 0));
  else if (event.key === " " && event.target.tagName !== "BUTTON") paused = !paused;
  else if (event.code === "KeyF") document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen();
  else return;
  event.preventDefault();
});

world.say("Плата работает: каждое её сообщение проходит проверку", "Нажмите «Показать всё» или выберите сценарий");

if (new URLSearchParams(location.search).has("record")) {
  // Запись видео (record.py): время двигает программа записи, по кадру.
  document.documentElement.classList.add("record");
  window.recorder = { play, frame(dt) { step(dt); draw(world, dt); return Boolean(scenario); }, world };
} else {
  let before = performance.now();
  const loop = at => {
    const dt = Math.min(0.05, (at - before) / 1000);
    before = at;
    if (!paused) step(dt);
    draw(world, paused ? 0 : dt);
    requestAnimationFrame(loop);
  };
  requestAnimationFrame(loop);
}
