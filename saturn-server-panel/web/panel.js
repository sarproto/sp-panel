const theme = document.getElementById("theme");
const storedTheme = localStorage.getItem("saturn-theme");
if (storedTheme) {
  document.documentElement.dataset.theme = storedTheme;
  if (theme) theme.value = storedTheme;
}
theme?.addEventListener("change", () => {
  document.documentElement.dataset.theme = theme.value;
  localStorage.setItem("saturn-theme", theme.value);
});

const selected = document.getElementById(location.hash.slice(1));
if (selected instanceof HTMLDetailsElement) selected.open = true;

for (const form of document.querySelectorAll("form[data-confirm]")) {
  form.addEventListener("submit", event => {
    const message = event.submitter?.dataset.confirm || form.dataset.confirm;
    if (message && !window.confirm(message)) event.preventDefault();
  });
}

const count = new Intl.NumberFormat();
for (const filter of document.querySelectorAll("[data-client-filter]")) {
  const inbound = filter.closest("details");
  const rows = inbound.querySelectorAll("[data-filter-text]");
  const empty = inbound.querySelector("[data-filter-empty]");
  filter.addEventListener("input", () => {
    const query = filter.value.trim().toLowerCase();
    let matches = 0;
    for (const row of rows) {
      row.hidden = !row.dataset.filterText.toLowerCase().includes(query);
      if (row.hidden) row.querySelector('input[name="selected"]').checked = false;
      if (!row.hidden) matches++;
    }
    empty.hidden = matches !== 0;
  });
}
for (const button of document.querySelectorAll("[data-metrics]")) {
  button.addEventListener("click", async () => {
    const params = new URLSearchParams({ id: button.dataset.metrics });
    const rows = button.closest("details").querySelectorAll("[data-client]");
    button.disabled = true;
    try {
      const response = await fetch("/inbounds/metrics?" + params);
      if (!response.ok || response.redirected) throw new Error("Statistics unavailable");
      const counters = new Map((await response.json() ?? []).map(client => [client.username, client]));
      for (const row of rows) {
        const current = counters.get(row.dataset.client);
        row.querySelector(".client-metrics").textContent = current
          ? `${current.sessions === null ? "Saved totals" : count.format(current.sessions) + " sessions"} · ↓ ${count.format(current.inbound)} B · ↑ ${count.format(current.outbound)} B` +
            (current.rate ? ` · ↓ ${count.format(current.rate.inbound_bytes_per_second)} B/s · ↑ ${count.format(current.rate.outbound_bytes_per_second)} B/s` : "")
          : "";
      }
      document.getElementById("status").textContent = "Statistics updated.";
    } catch {
      for (const row of rows) row.querySelector(".client-metrics").textContent = "";
      document.getElementById("status").textContent = "Statistics unavailable.";
    } finally {
      button.disabled = false;
    }
  });
}

for (const form of document.querySelectorAll("form[data-copy]")) {
  form.addEventListener("submit", async (event) => {
    if (!navigator.clipboard) return;
    event.preventDefault();
    const status = document.getElementById("status");
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      const response = await fetch(form.action, {
        method: "POST",
        body: new URLSearchParams(new FormData(form))
      });
      if (!response.ok || response.redirected) throw new Error("Export failed.");
      const link = (await response.text()).trim();
      if (!link.startsWith("tt://?") && !link.startsWith("sar://?") && !link.startsWith("saturn://?")) throw new Error("Invalid link.");
      await navigator.clipboard.writeText(link);
      status.textContent = "Connection link copied.";
    } catch {
      status.textContent = "Could not copy the connection link.";
    } finally {
      button.disabled = false;
    }
  });
}
