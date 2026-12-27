"use strict";

const el = selector => document.querySelector(selector);
const money = number => number.toLocaleString("ru-RU") + " ₽";
const form = el("#purchase");
let products = [], orders = [], limit = 5, role = null, busy = false;

function message(text, kind = "") {
  el("#status").textContent = text;
  el("#status").dataset.kind = kind;
}

function controls() {
  for (const button of el("#account").querySelectorAll("button")) {
    button.disabled = busy;
    if (button.value) button.setAttribute("aria-pressed", String(role === button.value));
  }
  el("#logout").hidden = !role;
  el("#access").textContent = role
    ? "Обе роли могут оформлять заказы. Скачать CSV может только менеджер."
    : "Выберите роль, чтобы оформить заказ и проверить выгрузку.";
  el("#export").disabled = el("#submit").disabled = busy || !role;
}

function showOrders() {
  const tbody = el("tbody");
  tbody.replaceChildren();
  el("table").hidden = !orders.length;
  el("#more").hidden = orders.length <= limit;
  el("#count").textContent = role ? orders.length : "";
  for (const order of orders.slice(-limit).reverse()) {
    const row = tbody.insertRow();
    const item = products.find(p => p.id === order.product_id);
    for (const value of [order.id, item.name, order.quantity, money(order.total)]) {
      row.insertCell().textContent = value;
    }
  }
}

const proxyMarker = "modsecurity-crs/4.32.0";
const wafButton = el("#waf-check");
const wafResult = el("#waf-result");

function applicationDecision(response, expected) {
  return response.headers.get("X-Decision") === expected &&
    /^[a-f0-9]{32}$/.test(response.headers.get("X-Evidence-ID") || "") &&
    !response.headers.has("X-Panicless-Blocked-Operation");
}

wafButton.onclick = async () => {
  wafButton.disabled = true;
  wafResult.dataset.kind = "";
  wafResult.textContent = "Проверяем, где остановится запрос…";
  try {
    const operation = crypto.randomUUID().replaceAll("-", "");
    const response = await fetch("/api/control", {
      credentials: "omit", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(5000),
      headers: {"X-Panicless-Operation": operation}
    });
    const blocked = response.status === 403 &&
      response.headers.get("X-Panicless-Proxy") === proxyMarker &&
      response.headers.get("X-Panicless-Blocked-Operation") === operation &&
      !response.headers.has("X-Decision") && !response.headers.has("X-Evidence-ID");
    wafResult.dataset.kind = blocked ? "confirmed" : "unknown";
    wafResult.textContent = blocked
      ? "403 · WAF остановил проверочный запрос до передачи в магазин."
      : "Блокировка не подтверждена. Проверьте конфигурацию прокси и его журнал.";
  } catch {
    wafResult.dataset.kind = "unknown";
    wafResult.textContent = "Не удалось получить ответ прокси. Повторите проверку.";
  } finally {
    wafButton.disabled = false;
  }
};
wafButton.disabled = false;

async function request(path, data) {
  const response = await fetch(path, data ? {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)
  } : {cache: "no-store"});
  if (response.status === 401) {
    role = null;
    orders = [];
    showOrders();
    throw new Error("Сессия истекла. Выберите роль заново.");
  }
  if (response.status === 429 && response.headers.get("X-Panicless-Proxy") === proxyMarker) {
    const reason = response.headers.get("X-Panicless-Guard");
    const seconds = response.headers.get("Retry-After");
    const wait = /^(?:[1-9]|1[0-5])$/.test(seconds) ? " на " + seconds + " с" : "";
    if (path === "/api/orders/export" && !data && reason === "export-cooldown") {
      throw new Error("429 · Повторная выгрузка приостановлена" + wait +
        ". Оформлять заказы можно. CSV доступен менеджеру.");
    }
    if (path === "/api/orders" && data && reason === "checkout-cooldown") {
      throw new Error("429 · Повтор отклонённого заказа приостановлен" + wait +
        ". Исправьте товар или количество и отправьте заказ сразу.");
    }
    if (path === "/api/orders" && !data && reason === "orders-cooldown") {
      role = null;
      orders = [];
      showOrders();
      throw new Error("429 · Запросы списка со старой сессией приостановлены" +
        wait + ". Выберите роль заново, ждать не нужно.");
    }
  }
  if (path === "/api/orders" && data && [404, 422].includes(response.status)) {
    throw new Error("Заказ не принят. Проверьте товар и количество от 1 до 99 пачек.");
  }
  if (response.status === 403) {
    const roleDenied = path === "/api/orders/export" && applicationDecision(response, "deny");
    throw new Error(roleDenied ? "403 · Выгрузка запрещена для этой роли."
      : "403 · Запрос отклонён. Решение магазина не подтверждено.");
  }
  if (!response.ok) throw new Error("Не удалось выполнить операцию. Обновите страницу.");
  return response;
}

async function perform(action) {
  if (busy) return;
  busy = true;
  controls();
  try {
    await action();
  } catch (error) {
    message(error instanceof TypeError ? "Магазин недоступен. Обновите страницу." : error.message, "deny");
  } finally {
    busy = false;
    controls();
  }
}

async function loadOrders() {
  orders = [];
  limit = 5;
  showOrders();
  if (role) {
    orders = await (await request("/api/orders")).json();
    showOrders();
    message("Вы вошли как " + (role === "manager" ? "менеджер." : "просмотрщик."));
  } else {
    message("Войдите в демо-аккаунт, чтобы увидеть заказы.");
  }
}

function updatePrice() {
  const item = products.find(p => p.id === Number(el("#product").value));
  el("#submit").textContent = item && form.checkValidity()
    ? "Заказать за " + money(item.price * el("#quantity").value) : "Заказать";
}

el("#account").onsubmit = event => {
  event.preventDefault();
  const next = event.submitter.value;
  perform(async () => {
    const response = next ? await request("/api/login", {role: next}) : await request("/api/logout", {});
    role = (await response.json()).role;
    await loadOrders();
  });
};
form.oninput = updatePrice;
form.onsubmit = event => {
  event.preventDefault();
  perform(async () => {
    const data = {product_id: Number(el("#product").value), quantity: Number(el("#quantity").value)};
    const order = await (await request("/api/orders", data)).json();
    const confirmed = "Заказ №" + order.id + " оформлен на " + money(order.total) + ".";
    try {
      await loadOrders();
      message(confirmed, "allow");
    } catch (error) {
      // The write already succeeded. Never invite the customer to order twice.
      const detail = error instanceof TypeError ? "Список пока недоступен." : error.message;
      message(confirmed + " Повторять заказ не нужно. " + detail, "allow");
    }
  });
};
el("#more").onclick = () => { limit += 10; showOrders(); };
el("#export").onclick = () => perform(async () => {
  const response = await request("/api/orders/export");
  if (response.status !== 200 || !applicationDecision(response, "allow") ||
      response.headers.get("Content-Type")?.split(";")[0] !== "text/csv") {
    throw new Error("Магазин не подтвердил выгрузку CSV.");
  }
  const link = document.createElement("a");
  link.href = URL.createObjectURL(await response.blob());
  link.download = "orders.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  message("200 · Выгрузка разрешена. Файл orders.csv передан браузеру.", "allow");
});

perform(async () => {
  const health = await request("/health");
  if (health.headers.get("X-Panicless-Proxy") === proxyMarker) {
    el("#waf-name").textContent = "ModSecurity";
    el("#waf-version").textContent = "OWASP CRS 4.32.0";
  }
  const info = await health.json();
  el("#build").textContent = "Panicless  /  " + info.ingress + "  /  сборка " + info.build;
  products = await (await request("/api/products")).json();
  for (const item of products) {
    el("#product").add(new Option(item.name + " · " + money(item.price), item.id));
  }
  updatePrice();
  role = (await (await request("/api/me")).json()).role;
  await loadOrders();
});
