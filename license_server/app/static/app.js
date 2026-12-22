"use strict";
const $ = (id) => document.getElementById(id);
const STATUS = { active: "Attiva", not_activated: "Da attivare", released: "Rilasciata", expired: "Scaduta", revoked: "Revocata" };
const PLANS = { "1M": "1 mese", "6M": "6 mesi", "12M": "12 mesi", LIFE: "A vita" };
const ACTIONS = {
  created: "Creata", activated: "Attivata", deactivated: "Disattivata dal cliente", released: "Rilasciata", revoked: "Revocata",
  unrevoked: "Revoca annullata", extended: "Estesa", deleted: "Eliminata", code_revealed: "Codice mostrato",
  activation_rejected: "Attivazione rifiutata (altra installazione)", ip_changed: "Indirizzo IP cambiato",
  entitlements_changed: "Moduli o limiti modificati", customer_saved: "Cliente salvato", backup_downloaded: "Backup scaricato",
};
const PAGE_SIZE = 25;
const DAY = 86400000;
const state = { licenses: [], customers: [], status: "", sort: "created_at", dir: "desc", page: 0, generated: null };

// I testi finiscono sempre in nodi di testo: nessun HTML costruito da stringhe.
function h(tag, props = {}, ...children) {
  const element = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) element.addEventListener(key.slice(2), value);
    else if (key === "class") element.className = value;
    else element.setAttribute(key, value === true ? "" : value);
  }
  element.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
  return element;
}

function errorText(detail, status) {
  if (Array.isArray(detail)) return detail.map((item) => `${item.loc?.at(-1) ?? "campo"}: ${item.msg}`).join("; ");
  return detail || `Errore HTTP ${status}`;
}

async function api(path, { method = "GET", body } = {}) {
  const response = await fetch(path, { method, credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) showLogin();
  if (!response.ok) throw new Error(errorText(data.detail, response.status));
  return data;
}

let toastTimer;
function toast(message, bad = false) {
  const element = $("toast");
  element.textContent = message;
  element.className = bad ? "toast bad" : "toast";
  // Il popover sta sopra le finestre di dialogo aperte.
  if (element.matches(":popover-open")) element.hidePopover();
  element.showPopover();
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => element.hidePopover(), 3500);
}
const run = (task) => async (event) => {
  event?.preventDefault();
  try { await task(event); } catch (error) { toast(error.message, true); }
};

async function copy(text, message = "Copiato") {
  if (!navigator.clipboard) throw new Error("Copia non disponibile: serve una connessione HTTPS");
  await navigator.clipboard.writeText(text);
  toast(message);
}

function download(name, rows) {
  // L'apostrofo impedisce a Excel di eseguire celle che iniziano come formule.
  const cell = (value) => `"${String(value ?? "").replace(/^[=+\-@\t\r]/, "'$&").replaceAll('"', '""')}"`;
  const blob = new Blob(["\ufeff" + rows.map((row) => row.map(cell).join(";")).join("\r\n")], { type: "text/csv" });
  const link = h("a", { href: URL.createObjectURL(blob), download: name });
  link.click();
  URL.revokeObjectURL(link.href);
}

const day = (value) => (value ? new Intl.DateTimeFormat("it-IT", { dateStyle: "medium" }).format(new Date(value)) : "—");
const moment = (value) => (value ? new Intl.DateTimeFormat("it-IT", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value)) : "Mai");
const daysLeft = (license) => (license.expires_at ? Math.ceil((new Date(license.expires_at) - Date.now()) / DAY) : null);
const isExpiring = (license) => ["active", "released"].includes(license.status) && daysLeft(license) !== null && daysLeft(license) <= 30;
const badge = (status, text) => h("span", { class: `badge ${status}` }, text ?? STATUS[status]);

function expiry(license) {
  if (license.plan === "LIFE") return "Mai";
  if (!license.expires_at) return "—";
  return isExpiring(license) ? h("span", { class: "warn" }, `Tra ${daysLeft(license)} giorni`) : day(license.expires_at);
}

function visible() {
  const query = $("search").value.trim().toLowerCase();
  const plan = $("filterPlan").value;
  const rows = state.licenses.filter((license) =>
    (!state.status || (state.status === "expiring" ? isExpiring(license) : license.status === state.status)) &&
    (!plan || license.plan === plan) &&
    (!query || [license.customer, license.code_suffix, license.instance_id].some((value) => (value || "").toLowerCase().includes(query))));
  const sign = state.dir === "asc" ? 1 : -1;
  return rows.sort((a, b) => sign * String(a[state.sort] ?? "").localeCompare(String(b[state.sort] ?? ""), "it"));
}

function renderStats() {
  const count = (status) => state.licenses.filter((license) => license.status === status).length;
  const cards = [["", "Totali", state.licenses.length], ...Object.entries(STATUS).map(([key, label]) => [key, label, count(key)]),
    ["expiring", "In scadenza (30 gg)", state.licenses.filter(isExpiring).length]];
  $("stats").replaceChildren(...cards.map(([key, label, total]) =>
    h("button", { type: "button", class: `stat${state.status === key ? " on" : ""}`, "aria-pressed": String(state.status === key),
      onclick: () => { state.status = key; state.page = 0; renderStats(); renderList(); } }, h("span", {}, label), h("strong", {}, String(total)))));
}

function renderList() {
  const rows = visible();
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  state.page = Math.min(state.page, pages - 1);
  const cell = (label, content) => h("td", { "data-label": label }, content);
  $("licenseRows").replaceChildren(...rows.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE).map((license) => h("tr", {},
    cell("Codice", h("span", { class: "mono" }, `••••-${license.code_suffix}`)),
    cell("Azienda", license.customer || "—"),
    cell("Piano", PLANS[license.plan]),
    cell("Stato", badge(license.status)),
    cell("Scadenza", expiry(license)),
    cell("Ultimo contatto", moment(license.last_seen_at)),
    cell("", h("button", { type: "button", class: "btn ghost small", onclick: run(() => openDrawer(license.id)) }, "Gestisci")))));
  $("empty").classList.toggle("hidden", rows.length > 0);
  $("resultCount").textContent = `${rows.length} risultat${rows.length === 1 ? "o" : "i"}`;
  $("pageInfo").textContent = `${state.page + 1} / ${pages}`;
  $("prev").disabled = state.page === 0;
  $("next").disabled = state.page >= pages - 1;
  document.querySelectorAll("[data-sort]").forEach((button) => { button.dataset.dir = button.dataset.sort === state.sort ? state.dir : ""; });
}

function renderRenewals() {
  const format = new Intl.DateTimeFormat("it-IT", { month: "long", year: "numeric" });
  const start = new Date();
  const months = Array.from({ length: 12 }, (_, index) => new Date(start.getFullYear(), start.getMonth() + index, 1));
  const upcoming = state.licenses.filter((license) => license.expires_at && ["active", "released"].includes(license.status));
  $("timeline").replaceChildren(...months.map((month) => {
    const items = upcoming.filter((license) => {
      const date = new Date(license.expires_at);
      return date.getFullYear() === month.getFullYear() && date.getMonth() === month.getMonth();
    }).sort((a, b) => a.expires_at.localeCompare(b.expires_at));
    return h("div", { class: "month" }, h("h3", {}, format.format(month)), items.length ? items.map((license) =>
      h("button", { type: "button", onclick: run(() => openDrawer(license.id)) }, `${day(license.expires_at)} · ${license.customer || license.code_suffix}`))
      : h("span", { class: "muted" }, "Nessuna"));
  }));
  const silent = state.licenses.filter((license) => license.status === "active" && (!license.last_seen_at || Date.now() - new Date(license.last_seen_at) > 14 * DAY));
  $("silent").replaceChildren(...(silent.length ? silent.map((license) => h("div", { class: "item" },
    h("span", {}, `${license.customer || "—"} · ••••-${license.code_suffix}`), h("span", { class: "muted" }, `Ultimo contatto: ${moment(license.last_seen_at)}`),
    h("button", { type: "button", class: "btn ghost small", onclick: run(() => openDrawer(license.id)) }, "Gestisci"))) : [h("div", { class: "empty" }, "Tutti i clienti attivi si sono collegati di recente.")]));
}

function renderCustomers() {
  $("customerNames").replaceChildren(...state.customers.map((customer) => h("option", { value: customer.name })));
  $("customers").replaceChildren(...(state.customers.length ? state.customers.map((customer) => h("div", { class: "item" },
    h("div", {}, h("strong", {}, customer.name), h("div", { class: "muted" }, [customer.email, customer.phone, customer.contract].filter(Boolean).join(" · ") || "Nessun contatto")),
    h("span", {}, `${customer.active} attive su ${customer.licenses}`),
    h("div", { class: "row" },
      h("button", { type: "button", class: "btn ghost small", onclick: () => { $("search").value = customer.name; state.status = ""; showTab("licenses"); renderStats(); renderList(); } }, "Licenze"),
      h("button", { type: "button", class: "btn ghost small", onclick: () => editCustomer(customer) }, "Modifica"))))
    : [h("div", { class: "empty" }, "Nessun cliente.")]));
}

function renderActivity(anomalies, events) {
  $("alertCount").textContent = anomalies.length;
  $("alertCount").classList.toggle("hidden", !anomalies.length);
  $("anomalies").replaceChildren(...(anomalies.length ? anomalies.map((item) => h("div", { class: "item" },
    h("div", {}, h("strong", {}, `${item.customer || "—"} · ••••-${item.code_suffix}`), h("div", { class: "warn" }, item.reasons.join(". "))),
    h("button", { type: "button", class: "btn ghost small", onclick: run(() => openDrawer(item.id)) }, "Gestisci")))
    : [h("div", { class: "empty" }, "Nessuna anomalia.")]));
  $("events").replaceChildren(...(events.length ? events.map(eventLine) : [h("div", { class: "empty" }, "Ancora nessun evento.")]));
}

function eventLine(event) {
  return h("div", { class: "item" },
    h("div", {}, h("strong", {}, ACTIONS[event.action] || event.action), h("div", { class: "muted" },
      [event.customer, event.detail, event.ip, event.actor === "client" ? "dal cliente" : "da amministratore"].filter(Boolean).join(" · "))),
    h("span", { class: "muted" }, moment(event.created_at)));
}

async function refresh() {
  const [licenses, customers, anomalies, events] = await Promise.all([
    api("/v1/admin/licenses"), api("/v1/admin/customers"), api("/v1/admin/anomalies"), api("/v1/admin/events")]);
  state.licenses = licenses.licenses;
  state.customers = customers.customers;
  renderStats(); renderList(); renderRenewals(); renderCustomers(); renderActivity(anomalies.anomalies, events.events);
}

function showTab(name) {
  document.querySelectorAll("[data-view]").forEach((view) => view.classList.toggle("hidden", view.dataset.view !== name));
  document.querySelectorAll("[data-tab]").forEach((tab) => tab.classList.toggle("on", tab.dataset.tab === name));
}

function modal(title, fields, submitLabel, onSubmit, { danger = false } = {}) {
  const dialog = $("modal");
  const submit = h("button", { type: "submit", class: danger ? "btn danger" : "btn" }, submitLabel);
  dialog.replaceChildren(h("h2", {}, title), h("form", {
    onsubmit: run(async () => {
      submit.disabled = true;
      try { await onSubmit(); dialog.close(); } finally { submit.disabled = false; }
    }),
  }, fields, h("div", { class: "row between" }, h("button", { type: "button", class: "btn ghost", onclick: () => dialog.close() }, "Annulla"), submit)));
  dialog.showModal();
}

function editCustomer(customer = {}) {
  const inputs = {};
  const field = (key, label, extra = {}) => h("label", {}, label, (inputs[key] = h(key === "notes" ? "textarea" : "input", extra)));
  const fields = [field("name", "Ragione sociale", { required: true, maxlength: 200, readonly: Boolean(customer.name) }),
    field("email", "Email", { type: "email" }), field("phone", "Telefono"), field("contract", "Contratto"), field("notes", "Note", { rows: 3 })];
  for (const [key, input] of Object.entries(inputs)) input.value = customer[key] || "";
  modal(customer.name ? "Modifica cliente" : "Nuovo cliente", fields, "Salva", async () => {
    await api("/v1/admin/customers", { method: "PUT", body: Object.fromEntries(Object.entries(inputs).map(([key, input]) => [key, input.value.trim() || null])) });
    toast("Cliente salvato"); await refresh();
  });
}

const parseFeatures = (text) => text.split(",").map((item) => item.trim()).filter(Boolean);

async function openDrawer(id) {
  const license = await api(`/v1/admin/licenses/${id}`);
  const drawer = $("drawer");
  const act = async (path, options, message) => {
    await api(`/v1/admin/licenses/${id}${path}`, options);
    toast(message);
    await refresh();
    if (options.method === "DELETE") drawer.close(); else await openDrawer(id);
  };
  const button = (label, handler, kind = "ghost") => h("button", { type: "button", class: `btn small ${kind}`, onclick: run(handler) }, label);
  const confirmAct = (title, text, path, message) => () => modal(title, [h("p", {}, text)], "Conferma", () => act(path, { method: "POST" }, message));

  const codeBox = h("div", { class: "code-line" });
  const showCode = async () => {
    const { code } = await api(`/v1/admin/licenses/${id}/code`);
    codeBox.replaceChildren(h("code", {}, code), button("Copia", () => copy(code, "Codice copiato")), button("Nascondi", () => resetCode()));
  };
  const resetCode = () => codeBox.replaceChildren(h("code", {}, `••••-${license.code_suffix}`),
    license.code_available ? button("Mostra", showCode) : h("span", { class: "muted" }, "Codice non recuperabile"));
  resetCode();

  const facts = [["Piano", PLANS[license.plan]], ["Creata", moment(license.created_at)], ["Attivata", license.activated_at ? moment(license.activated_at) : "—"],
    ["Scadenza", license.plan === "LIFE" ? "Mai" : day(license.expires_at)], ["Ultimo contatto", moment(license.last_seen_at)],
    ["Indirizzo IP", license.last_seen_ip || "—"], ["Versione client", license.client_version || "—"],
    ["Moduli", license.features.join(", ") || "—"], ["Max utenti", license.max_users || "Illimitati"]];
  const instance = license.instance_id
    ? [h("dt", {}, "Istanza"), h("dd", {}, license.instance_id, " ", button("Copia", () => copy(license.instance_id)))]
    : [h("dt", {}, "Istanza"), h("dd", {}, "—")];

  const actions = [];
  if (license.status === "revoked") {
    actions.push(button("Annulla revoca", confirmAct("Annullare la revoca?", "La licenza tornerà utilizzabile dal cliente.", "/unrevoke", "Revoca annullata")));
  } else {
    if (license.expires_at) actions.push(button("Estendi", () => {
      const months = h("input", { type: "number", min: 1, max: 60, value: 12, required: true });
      modal("Estendi la scadenza", [h("label", {}, "Mesi da aggiungere", months), h("p", { class: "muted" }, "Il cliente riceve la nuova data alla prossima validazione.")],
        "Estendi", () => act("/extend", { method: "POST", body: { months: Number(months.value) } }, "Scadenza estesa"));
    }, ""));
    if (license.instance_id) actions.push(button("Rilascia", confirmAct("Rilasciare la licenza?", "L'installazione attuale perde la licenza e il codice può essere usato altrove. La scadenza non cambia.", "/release", "Licenza rilasciata")));
    actions.push(button("Revoca", confirmAct("Revocare la licenza?", "Il cliente non potrà più usarla finché non annulli la revoca.", "/revoke", "Licenza revocata"), "danger"));
  }
  actions.push(button("Moduli e limiti", () => {
    const features = h("input", { value: license.features.join(", ") });
    const users = h("input", { type: "number", min: 1, value: license.max_users || "", placeholder: "Illimitati" });
    modal("Moduli e limiti", [h("label", {}, "Moduli abilitati, separati da virgola", features), h("label", {}, "Max utenti", users)], "Salva",
      () => act("/entitlements", { method: "PUT", body: { features: parseFeatures(features.value), max_users: users.value ? Number(users.value) : null } }, "Salvato"));
  }));
  actions.push(button("Elimina", () => {
    const expected = license.customer || license.code_suffix;
    const typed = h("input", { required: true, autocomplete: "off" });
    modal("Eliminare definitivamente?", [h("p", {}, license.status === "active" ? "ATTENZIONE: la licenza è attiva. L'operazione non può essere annullata." : "L'operazione non può essere annullata."),
      h("label", {}, `Scrivi “${expected}” per confermare`, typed)], "Elimina", async () => {
      if (typed.value.trim() !== expected.trim()) throw new Error("Il testo non corrisponde");
      await act(license.status === "active" ? "?force=true" : "", { method: "DELETE" }, "Licenza eliminata");
    }, { danger: true });
  }, "danger"));

  drawer.replaceChildren(
    h("div", { class: "row between" }, h("h2", {}, license.customer || "Senza nome"), button("Chiudi", () => drawer.close())),
    badge(license.status), codeBox,
    h("dl", { class: "facts" }, facts.flatMap(([label, value]) => [h("dt", {}, label), h("dd", {}, String(value))]), instance),
    h("div", { class: "row" }, actions),
    h("h3", {}, "Cronologia"),
    h("div", {}, license.events.length ? license.events.map(eventLine) : h("p", { class: "muted" }, "Nessun evento registrato.")));
  if (!drawer.open) drawer.showModal();
}

function showLogin(message = "") {
  // Alla disconnessione non deve restare nulla di sensibile nella pagina.
  state.licenses = []; state.customers = []; state.generated = null; state.status = "";
  $("drawer").close(); $("modal").close();
  for (const id of ["drawer", "modal", "generatedCodes", "licenseRows", "stats", "timeline", "silent", "customers", "anomalies", "events", "customerNames"]) $(id).replaceChildren();
  $("generated").classList.add("hidden");
  $("generateForm").reset(); $("search").value = "";
  $("app").classList.add("hidden"); $("login").classList.remove("hidden"); $("loginError").textContent = message;
}
function showApp() { $("login").classList.add("hidden"); $("app").classList.remove("hidden"); showTab("licenses"); }

$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault(); $("loginError").textContent = "";
  const button = event.submitter; button.disabled = true;
  try { await api("/v1/admin/session", { method: "POST", body: { admin_key: $("adminKey").value } }); $("adminKey").value = ""; showApp(); await refresh(); }
  catch (error) { showLogin(error.message); }
  finally { button.disabled = false; }
});
$("generateForm").addEventListener("submit", run(async (event) => {
  const button = event.submitter; button.disabled = true;
  try {
    const customer = $("customer").value.trim();
    const data = await api("/v1/admin/licenses", { method: "POST", body: { plan: $("plan").value, customer, quantity: Number($("quantity").value),
      features: parseFeatures($("features").value), max_users: $("maxUsers").value ? Number($("maxUsers").value) : null } });
    state.generated = { ...data, customer };
    $("generatedCodes").replaceChildren(...data.codes.map((code) => h("div", { class: "code-line" }, h("code", {}, code),
      h("button", { type: "button", class: "btn ghost small", onclick: run(() => copy(code, "Codice copiato")) }, "Copia"))));
    $("generated").classList.remove("hidden"); toast("Licenze generate"); await refresh();
  } finally { button.disabled = false; }
}));
$("copyAll").addEventListener("click", run(() => copy(state.generated.codes.join("\n"), "Codici copiati")));
$("copyMail").addEventListener("click", run(() => copy(
  `Gentile ${state.generated.customer},\n\necco ${state.generated.codes.length === 1 ? "il codice" : "i codici"} di licenza Autify (durata: ${PLANS[state.generated.plan]}):\n\n${state.generated.codes.join("\n")}\n\nLa durata decorre dalla prima attivazione.\n\nCordiali saluti`, "Testo email copiato")));
$("downloadCodes").addEventListener("click", run(() => download("codici-autify.csv",
  [["Azienda", "Piano", "Codice"], ...state.generated.codes.map((code) => [state.generated.customer, PLANS[state.generated.plan], code])])));
$("exportList").addEventListener("click", run(() => download("licenze-autify.csv",
  [["Suffisso", "Azienda", "Piano", "Stato", "Creata", "Attivata", "Scadenza", "Istanza", "Ultimo contatto"],
    ...visible().map((l) => [l.code_suffix, l.customer, PLANS[l.plan], STATUS[l.status], l.created_at, l.activated_at, l.expires_at, l.instance_id, l.last_seen_at])])));
for (const id of ["search", "filterPlan"]) $(id).addEventListener("input", () => { state.page = 0; renderList(); });
$("prev").addEventListener("click", () => { state.page -= 1; renderList(); });
$("next").addEventListener("click", () => { state.page += 1; renderList(); });
document.querySelectorAll("[data-sort]").forEach((button) => button.addEventListener("click", () => {
  state.dir = state.sort === button.dataset.sort && state.dir === "asc" ? "desc" : "asc";
  state.sort = button.dataset.sort; renderList();
}));
document.querySelectorAll("[data-tab]").forEach((tab) => tab.addEventListener("click", () => showTab(tab.dataset.tab)));
$("newCustomer").addEventListener("click", () => editCustomer());
$("refresh").addEventListener("click", run(async () => { await refresh(); toast("Dati aggiornati"); }));
$("logout").addEventListener("click", async () => { await api("/v1/admin/session", { method: "DELETE" }).catch(() => {}); showLogin(); });

(async () => {
  try {
    const health = await (await fetch("/health", { cache: "no-store" })).json();
    document.querySelectorAll(".app-version").forEach((element) => { element.textContent = `v${health.version}`; });
  } catch { /* la versione è solo informativa */ }
  try { await api("/v1/admin/session"); showApp(); await refresh(); } catch { showLogin(); }
})();
