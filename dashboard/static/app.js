const tokenKey = "adaptivesec-token";
const pages = [
  ["upload", "Upload and protect", false],
  ["files", "My encrypted files", false],
  ["annotate", "Annotate dataset", false],
  ["activity", "Account activity", false],
  ["overview", "Security overview", true],
  ["sensitivity", "Sensitivity distribution", true],
  ["risk", "Authentication risk", true],
  ["review", "Review queue", true],
  ["policy", "Policy management", true],
  ["keys", "Key management", true],
  ["storage", "Storage", true],
  ["audit", "Audit log", true],
  ["performance", "Performance", true],
];

let me = null;

function token() {
  return sessionStorage.getItem(tokenKey);
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (token()) headers.set("Authorization", `Bearer ${token()}`);
  if (options.json) {
    headers.set("Content-Type", "application/json");
    options.body = JSON.stringify(options.json);
  }
  const response = await fetch(`/api${path}`, { ...options, headers });
  if (!response.ok) {
    let detail = await response.text();
    try { detail = JSON.parse(detail).detail || detail; } catch (_error) { /* keep text */ }
    const error = new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    error.status = response.status;
    throw error;
  }
  if (options.raw) return response;
  const type = response.headers.get("content-type") || "";
  return type.includes("application/json") ? response.json() : response;
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function clear(node) {
  node.replaceChildren();
}

function table(columns, rows) {
  const wrap = document.createElement("div");
  wrap.className = "table-scroll";
  const node = document.createElement("table");
  const head = document.createElement("tr");
  columns.forEach(([label]) => head.append(el("th", label)));
  node.append(head);
  if (!rows.length) {
    const row = document.createElement("tr");
    const cell = el("td", "No records yet.");
    cell.colSpan = columns.length;
    row.append(cell);
    node.append(row);
    wrap.append(node);
    return wrap;
  }
  rows.forEach((item) => {
    const row = document.createElement("tr");
    columns.forEach(([, key]) => {
      const value = item[key];
      const text = value == null ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
      row.append(el("td", text));
    });
    node.append(row);
  });
  wrap.append(node);
  return wrap;
}

function showError(error) {
  const main = document.querySelector("#main");
  main.prepend(el("p", `${error.status || ""} ${error.message}`.trim(), "error"));
}

async function boot() {
  const health = document.querySelector("#health-line");
  try {
    const payload = await api("/health");
    const list = document.createElement("ul");
    list.className = "health";
    [
      ["API", "up"],
      ["Sensitivity model", payload.sensitivity_model.loaded ? "loaded" : "not loaded"],
      ["Risk model", payload.risk_model.loaded ? "loaded" : "not loaded"],
      ["MinIO", payload.minio_reachable ? "reachable" : "unreachable"],
    ].forEach(([name, value]) => {
      const item = document.createElement("li");
      item.append(el("span", name), el("span", value));
      list.append(item);
    });
    const details = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "Model details";
    details.append(summary);
    [payload.sensitivity_model.reason, payload.risk_model.reason].filter(Boolean).forEach((reason) => {
      details.append(el("p", reason));
    });
    list.append(details);
    health.replaceChildren(list);
  } catch (error) {
    health.textContent = `The API is not responding (${error.message}).`;
  }
  if (!token()) return;
  try {
    me = await api("/auth/me");
    showApp();
  } catch (_error) {
    sessionStorage.removeItem(tokenKey);
  }
}

function showApp() {
  document.querySelector("#login-view").hidden = true;
  document.querySelector("#app-view").hidden = false;
  document.querySelector("#who").textContent = `${me.username} (${me.role})`;
  const nav = document.querySelector("#nav");
  clear(nav);
  pages.filter(([, , admin]) => !admin || me.role === "security_admin").forEach(([id, label]) => {
    const button = el("button", label);
    button.type = "button";
    button.addEventListener("click", () => openPage(id, button));
    nav.append(button);
  });
  openPage("upload", nav.querySelector("button"));
}

async function openPage(id, button) {
  document.querySelectorAll("#nav button").forEach((item) => item.classList.remove("active"));
  if (button) button.classList.add("active");
  const main = document.querySelector("#main");
  clear(main);
  try {
    await views[id](main);
  } catch (error) {
    showError(error);
  }
}

function predictionBlock(prediction, decision) {
  const box = el("div", null, "card");
  if (prediction.source === "rule_prototype") {
    box.append(el("p", "This suggestion comes from the keyword prototype. The sensitivity classifier is not loaded, so this is not a model prediction and it is not ground truth.", "warn"));
  } else if (prediction.source === "unreadable_content") {
    const extraction = decision.extraction || {};
    box.append(el("p", extraction.message || "The file could not be read as text.", "warn"));
    box.append(el("p", "The confidential floor is a handling rule, not a predicted class.", "warn"));
  }
  const metrics = el("div", null, "metrics");
  const className = prediction.source === "ml" ? "Predicted class" : "Suggested class";
  const classValue = prediction.source === "unreadable_content" ? "not predicted" : (prediction.label || "unavailable");
  [[className, classValue], ["Uncertain", prediction.uncertain ? "yes" : "no"], ["Protection level", decision.effective_sensitivity || ""], ["Policy", decision.selected_policy_id || ""]].forEach(([label, value]) => {
    const metric = el("div", null, "metric");
    metric.append(el("span", label), el("strong", String(value)));
    metrics.append(metric);
  });
  box.append(metrics);
  const uncertainty = decision.uncertainty || {};
  box.append(el("p", `Entropy ${uncertainty.normalized_entropy ?? "n/a"} · max probability ${uncertainty.max_probability ?? "n/a"} · margin ${uncertainty.margin ?? "n/a"} · calibrated ${uncertainty.probabilities_calibrated}`, "muted"));
  (decision.notes || []).forEach((note) => box.append(el("p", note)));
  if (decision.candidates) box.append(table([["Policy", "policy_id"], ["Feasible", "feasible"], ["Cost", "estimated_cost"], ["Rejected", "reject_reason"]], decision.candidates));
  return box;
}

const views = {
  async upload(main) {
    main.append(el("h1", "Upload and protect"));
    main.append(el("p", "The server classifies, selects a policy, encrypts with AES-GCM, and stores ciphertext.", "muted"));
    const form = el("form", null, "card");
    const requirement = document.createElement("select");
    ["auto", "confidential_handling", "restricted_handling"].forEach((value) => requirement.append(new Option(value, value)));
    const text = document.createElement("textarea");
    form.append(el("label", "Security requirement"), requirement, el("label", "Preview text"), text);
    const preview = el("button", "Preview policy");
    preview.type = "submit";
    form.append(preview);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const result = await api("/predict/sensitivity", { method: "POST", json: { text: text.value, security_requirement: requirement.value } });
        main.querySelector("#preview")?.remove();
        const shown = predictionBlock(result.prediction, result.decision);
        shown.id = "preview";
        main.append(shown);
      } catch (error) { showError(error); }
    });
    const upload = el("form", null, "card");
    const file = document.createElement("input");
    file.type = "file";
    file.required = true;
    const store = el("button", "Encrypt and store");
    store.type = "submit";
    upload.append(el("label", "File"), file, store);
    upload.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = new FormData();
      body.append("upload", file.files[0]);
      body.append("security_requirement", requirement.value);
      try {
        const result = await api("/files", { method: "POST", body });
        main.querySelector("#stored")?.remove();
        const shown = predictionBlock(
          { label: result.predicted_label, source: result.sensitivity_source, uncertain: result.uncertain },
          result.explanation,
        );
        shown.id = "stored";
        shown.prepend(el("p", `Stored ${result.filename} with ${result.policy_id}.`));
        main.append(shown);
      } catch (error) { showError(error); }
    });
    main.append(form, upload);
  },

  async files(main) {
    main.append(el("h1", "My encrypted files"));
    const payload = await api("/files");
    if (!payload.files.length) {
      main.append(el("p", "No encrypted files yet.", "muted"));
      return;
    }
    main.append(table(
      [["File", "filename"], ["Protection", "effective_sensitivity"], ["Source", "sensitivity_source"], ["Uncertain", "uncertain"], ["Policy", "policy_id"], ["Tier", "storage_tier"], ["Backend", "storage_backend"], ["MFA", "require_mfa"], ["Review", "review_flagged"]],
      payload.files,
    ));
    const picker = document.createElement("select");
    payload.files.forEach((file) => picker.append(new Option(file.filename, file.id)));
    const detail = el("div");
    async function draw() {
      const file = payload.files.find((item) => item.id === picker.value);
      clear(detail);
      if (file.needs_reprotect) detail.append(el("p", "A human label differs from the applied protection level. Re-protect to apply that verified label.", "warn"));
      const download = el("button", "Download and decrypt");
      download.type = "button";
      download.addEventListener("click", async () => {
        try {
          const response = await api(`/files/${file.id}/download`, { raw: true });
          const blob = await response.blob();
          const link = document.createElement("a");
          link.href = URL.createObjectURL(blob);
          link.download = file.filename;
          link.click();
          URL.revokeObjectURL(link.href);
        } catch (error) { showError(error); }
      });
      detail.append(download);
      if (file.human_verified) {
        const again = el("button", "Re-protect with the verified label", "secondary");
        again.type = "button";
        again.addEventListener("click", async () => {
          try {
            const updated = await api(`/files/${file.id}/reprotect`, { method: "POST" });
            detail.prepend(el("p", `Re-protected with ${updated.policy_id}.`));
          } catch (error) { showError(error); }
        });
        detail.append(again);
      }
      const share = document.createElement("form");
      share.className = "row";
      const username = document.createElement("input");
      username.placeholder = "Grant read access to username";
      const grant = el("button", "Grant");
      grant.type = "submit";
      share.append(username, grant);
      share.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
          await api(`/files/${file.id}/grants`, { method: "POST", json: { username: username.value } });
          detail.prepend(el("p", "Grant recorded."));
        } catch (error) { showError(error); }
      });
      const explanation = el("pre", JSON.stringify(file.explanation, null, 2));
      detail.append(share, el("h3", "Policy explanation"), explanation);
    }
    picker.addEventListener("change", draw);
    main.append(picker, detail);
    draw();
  },

  async annotate(main) {
    main.append(el("h1", "Sensitivity annotation"));
    main.append(el("p", "Provisional labels are not ground truth. Choose Public, Internal, Confidential, or Restricted, then confirm the label.", "warn"));
    const stats = await api("/annotations/stats");
    main.append(el("p", `${stats.total} emails loaded. ${stats.verified} human-verified. ${stats.unverified} waiting for a human label.`));
    main.append(el("p", "Training uses only exported human-verified rows. It needs at least 20 verified emails, at least two classes, and at least four verified emails in each class.", "muted"));
    main.append(el("pre", JSON.stringify(stats, null, 2)));
    const status = el("p", "");
    const exporter = el("button", "Download verified training CSV");
    exporter.type = "button";
    exporter.addEventListener("click", async () => {
      try {
        const response = await api("/annotations/export", { raw: true });
        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "sensitivity_verified.csv";
        link.click();
        URL.revokeObjectURL(url);
      } catch (error) { showError(error); }
    });
    const pager = el("div", null, "row");
    const list = el("div");
    const limit = 20;
    let offset = 0;
    async function load(nextOffset) {
      offset = Math.max(0, nextOffset);
      const page = await api(`/annotations?verified=false&limit=${limit}&offset=${offset}`);
      clear(pager);
      clear(list);
      const start = page.total ? offset + 1 : 0;
      pager.append(el("span", `Unverified emails ${start}–${offset + page.items.length} of ${page.total}`));
      const previous = el("button", "Previous");
      previous.type = "button";
      previous.disabled = offset === 0;
      previous.addEventListener("click", () => load(offset - limit).catch(showError));
      const next = el("button", "Next");
      next.type = "button";
      next.disabled = offset + page.items.length >= page.total;
      next.addEventListener("click", () => load(offset + limit).catch(showError));
      pager.append(previous, next);
      if (!page.items.length) {
        list.append(el("p", stats.total ? "Every loaded email on this page has a human-verified label." : "No emails are loaded. Import the annotation CSV below, or use scripts/import_annotations.py.", "muted"));
        return;
      }
      const picker = document.createElement("select");
      page.items.forEach((item) => {
        const subject = (item.subject || "(no subject)").replace(/\s+/g, " ").slice(0, 72);
        picker.append(new Option(`${subject} — provisional: ${item.suggested_label}`, item.id));
      });
      const body = el("div");
      function draw() {
        const item = page.items.find((row) => row.id === picker.value);
        clear(body);
        body.append(el("p", item.subject || "(no subject)"));
        body.append(el("p", item.message_id, "muted"));
        body.append(el("p", `Provisional label: ${item.suggested_label}. ${item.suggestion_reason}`, "warn"));
        body.append(el("pre", (item.body_clean || "").slice(0, 4000)));
      }
      picker.addEventListener("change", draw);
      const form = document.createElement("form");
      form.className = "card";
      const label = document.createElement("select");
      label.append(new Option("Choose a label", ""));
      [["public", "Public"], ["internal", "Internal"], ["confidential", "Confidential"], ["restricted", "Restricted"]].forEach(([value, name]) => {
        label.append(new Option(name, value));
      });
      const confirm = document.createElement("input");
      confirm.type = "checkbox";
      const save = el("button", "Save verified label");
      save.type = "submit";
      form.append(el("label", "Human label"), label, el("label", "I verify this label"), confirm, save);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
          await api(`/annotations/${picker.value}/verify`, { method: "POST", json: { human_label: label.value, confirm: confirm.checked } });
          status.textContent = "Verified label saved. Only this confirmed label can be exported for training.";
          await load(offset);
        } catch (error) { showError(error); }
      });
      list.append(picker, body, form);
      draw();
    }
    main.append(status, exporter, pager, list);
    await load(0);
    const importer = document.createElement("form");
    importer.className = "card";
    const csv = document.createElement("input");
    csv.type = "file";
    csv.accept = ".csv,text/csv";
    csv.required = true;
    const accept = document.createElement("input");
    accept.type = "checkbox";
    const button = el("button", "Import CSV");
    button.type = "submit";
    importer.append(el("h2", "Import processed messages"), el("label", "CSV"), csv, el("label", "Accept rows that already have a human label and is_verified"), accept, button);
    importer.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = new FormData();
      body.append("upload", csv.files[0]);
      body.append("accept_verified", accept.checked ? "true" : "false");
      try {
        const report = await api("/annotations/import", { method: "POST", body });
        importer.prepend(el("p", JSON.stringify(report)));
      } catch (error) { showError(error); }
    });
    main.append(importer);
  },

  async activity(main) {
    main.append(el("h1", "Account activity"));
    const payload = await api("/activity");
    main.append(el("h2", "Audit"), table([["When", "created_at"], ["Action", "action"], ["Outcome", "outcome"], ["Resource", "resource_id"], ["Detail", "detail"]], payload.audit));
    main.append(el("h2", "Logins"), table([["When", "created_at"], ["Success", "success"], ["Risk", "risk_score"], ["Source", "risk_source"]], payload.logins));
    if (!me.totp_enabled) {
      const setup = el("button", "Set up authenticator MFA");
      setup.type = "button";
      setup.addEventListener("click", async () => {
        try {
          const result = await api("/auth/totp/setup", { method: "POST" });
          main.append(el("p", "Provisioning URI"), el("pre", result.provisioning_uri), el("p", "Secret, shown once for enrollment"), el("pre", result.secret));
        } catch (error) { showError(error); }
      });
      main.append(setup);
    }
    const form = document.createElement("form");
    form.className = "row";
    const code = document.createElement("input");
    code.placeholder = "Authenticator code";
    const button = el("button", me.totp_enabled ? "Step up MFA" : "Enable MFA");
    button.type = "submit";
    form.append(code, button);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await api(me.totp_enabled ? "/auth/totp/step-up" : "/auth/totp/enable", { method: "POST", json: { otp: code.value } });
        me = await api("/auth/me");
        form.prepend(el("p", "MFA session verified."));
      } catch (error) { showError(error); }
    });
    main.append(form);
  },

  async overview(main) {
    main.append(el("h1", "Security overview"));
    const payload = await api("/admin/overview");
    main.append(table(Object.keys(payload).map((key) => [key, key]), [payload]));
  },

  async sensitivity(main) {
    main.append(el("h1", "Sensitivity distribution"));
    const payload = await api("/admin/sensitivity");
    const files = payload.files_by_effective_sensitivity || {};
    const labels = Object.keys(files);
    if (!labels.length) main.append(el("p", "No stored files yet.", "muted"));
    else {
      const max = Math.max(...Object.values(files), 1);
      const bars = el("div", null, "bars");
      labels.forEach((label) => {
        const row = el("div", null, "bar");
        const mark = document.createElement("i");
        mark.style.width = `${(files[label] / max) * 100}%`;
        row.append(el("span", label), mark, el("span", String(files[label])));
        bars.append(row);
      });
      main.append(bars);
    }
    main.append(el("h2", "Verified annotation labels"), el("pre", JSON.stringify(payload.verified_annotations_by_label || {}, null, 2)));
    main.append(el("p", payload.model.reason, "muted"));
  },

  async risk(main) {
    main.append(el("h1", "Authentication risk"));
    const payload = await api("/admin/risk");
    main.append(el("p", payload.note));
    const metrics = el("div", null, "metrics");
    [["Recorded logins", payload.login_events], ["Mean recorded risk", payload.mean_recorded_risk == null ? "n/a" : Number(payload.mean_recorded_risk).toFixed(3)]].forEach(([label, value]) => {
      const metric = el("div", null, "metric");
      metric.append(el("span", label), el("strong", String(value)));
      metrics.append(metric);
    });
    main.append(metrics, el("pre", JSON.stringify(payload.model, null, 2)));
  },

  async review(main) {
    main.append(el("h1", "Uncertain document review"));
    const payload = await api("/admin/review");
    if (!payload.files.length) {
      main.append(el("p", "The review queue is empty.", "muted"));
      return;
    }
    const picker = document.createElement("select");
    payload.files.forEach((file) => picker.append(new Option(file.filename, file.id)));
    const label = document.createElement("select");
    ["public", "internal", "confidential", "restricted"].forEach((value) => label.append(new Option(value, value)));
    const confirm = document.createElement("input");
    confirm.type = "checkbox";
    const form = document.createElement("form");
    form.className = "card";
    const save = el("button", "Save review decision");
    save.type = "submit";
    form.append(picker, el("label", "Verified label"), label, el("label", "I verify this file label"), confirm, save);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await api(`/admin/review/${picker.value}`, { method: "POST", json: { human_label: label.value, confirm: confirm.checked } });
        form.prepend(el("p", "Review recorded. The owner must re-protect before the encryption policy changes."));
      } catch (error) { showError(error); }
    });
    main.append(form);
  },

  async policy(main) {
    main.append(el("h1", "Adaptive policy"));
    const current = await api("/admin/policy");
    main.append(el("p", current.cost_note, "muted"));
    (current.floor_summary || []).forEach((line) => main.append(el("p", line)));
    const form = document.createElement("form");
    form.className = "card";
    const keys = ["aes_128_cost", "aes_256_cost", "tier_standard_cost", "tier_internal_cost", "tier_confidential_cost", "tier_restricted_cost", "mfa_cost", "review_cost", "entropy_threshold", "max_proba_threshold", "margin_threshold", "risk_mfa_threshold", "risk_elevated_threshold"];
    const inputs = {};
    keys.forEach((key) => {
      const input = document.createElement("input");
      input.type = "number";
      input.step = "0.0001";
      input.min = "0";
      input.value = current[key];
      input.required = true;
      inputs[key] = input;
      const field = el("label", key);
      field.append(input);
      form.append(field);
    });
    const save = el("button", "Save cost estimates and thresholds");
    save.type = "submit";
    form.append(save);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {};
      keys.forEach((key) => { body[key] = Number(inputs[key].value); });
      try {
        await api("/admin/policy", { method: "PUT", json: body });
        form.prepend(el("p", "Policy configuration saved. Mandatory floors were not disabled."));
      } catch (error) { showError(error); }
    });
    main.append(form);
  },

  async keys(main) {
    main.append(el("h1", "Key management"));
    const payload = await api("/admin/keys");
    main.append(table([["Version", "version"], ["Status", "status"], ["Fingerprint", "fingerprint"], ["Created", "created_at"]], payload.keys));
    const button = el("button", "Rotate the key-encryption key and rewrap DEKs");
    button.type = "button";
    button.addEventListener("click", async () => {
      try {
        const result = await api("/admin/keys/rotate", { method: "POST" });
        main.prepend(el("p", `Active KEK version ${result.active_version}; rewrapped ${result.rewrapped_deks} data keys.`));
      } catch (error) { showError(error); }
    });
    main.append(button);
  },

  async storage(main) {
    main.append(el("h1", "Storage"));
    const payload = await api("/admin/storage");
    main.append(table([["Backend", "backend"], ["Tier", "tier"], ["Files", "files"], ["Ciphertext bytes", "ciphertext_bytes"]], payload.database));
    main.append(el("h2", "MinIO"), el("pre", JSON.stringify(payload.minio, null, 2)));
  },

  async audit(main) {
    main.append(el("h1", "Audit log"));
    const payload = await api("/admin/audit");
    if (!payload.events.length) main.append(el("p", "No audit events yet.", "muted"));
    main.append(table([["When", "created_at"], ["Actor", "actor_id"], ["Action", "action"], ["Outcome", "outcome"], ["Resource", "resource_id"], ["Detail", "detail"]], payload.events));
  },

  async performance(main) {
    main.append(el("h1", "Performance"));
    const payload = await api("/admin/performance");
    main.append(el("p", payload.note, "muted"));
    main.append(el("h2", "Encryption milliseconds"), el("pre", JSON.stringify(payload.encryption_ms || "No files have been encrypted yet.", null, 2)));
    main.append(el("h2", "Authorized decryption milliseconds"), el("pre", JSON.stringify(payload.authorized_decryption_ms || "No authorized decryptions have been recorded yet.", null, 2)));
    if (payload.benchmark_summary) main.append(el("h2", "Benchmark summary"), table(Object.keys(payload.benchmark_summary[0]).map((key) => [key, key]), payload.benchmark_summary));
    else main.append(el("p", "No benchmark CSV is present. Run python benchmarks/evaluate.py to measure the four approaches.", "muted"));
  },
};

document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(event.target);
  const error = document.querySelector("#login-error");
  error.hidden = true;
  try {
    const body = { username: data.get("username"), password: data.get("password") };
    if (data.get("otp")) body.otp = data.get("otp");
    const result = await api("/auth/login", { method: "POST", json: body });
    sessionStorage.setItem(tokenKey, result.token);
    me = await api("/auth/me");
    showApp();
  } catch (failure) {
    error.hidden = false;
    error.textContent = failure.message;
  }
});

document.querySelector("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(event.target);
  const message = document.querySelector("#register-message");
  try {
    await api("/auth/register", { method: "POST", json: { username: data.get("username"), password: data.get("password") } });
    message.hidden = false;
    message.textContent = "Employee account created. Log in on the left.";
  } catch (failure) {
    message.hidden = false;
    message.textContent = failure.message;
  }
});

document.querySelector("#logout").addEventListener("click", async () => {
  try { await api("/auth/logout", { method: "POST" }); } catch (_error) { /* local session still ends */ }
  sessionStorage.removeItem(tokenKey);
  location.reload();
});

boot();
