(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  let busy = false;
  let latestStatus = null;

  function text(value) {
    return value === null || value === undefined ? "" : String(value);
  }

  async function fetchJSON(url, options) {
    const res = await fetch(url, Object.assign({ cache: "no-store" }, options || {}));
    if (!res.ok) {
      let detail = "";
      try { detail = (await res.json()).error || ""; } catch (_) { detail = ""; }
      throw new Error("HTTP " + res.status + (detail ? ": " + detail : ""));
    }
    return res.json();
  }

  function formatTime(ts, withDate) {
    if (!ts) return "--:--:--";
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    const time = d.toLocaleTimeString([], { hour12: false });
    if (withDate) return d.toLocaleDateString() + " " + time;
    return time;
  }

  function formatDuration(seconds) {
    seconds = Math.max(0, Math.floor(Number(seconds) || 0));
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    if (d) return d + "d " + String(h).padStart(2, "0") + "h";
    if (h) return h + "h " + String(m).padStart(2, "0") + "m";
    if (m) return m + "m " + String(s).padStart(2, "0") + "s";
    return s + "s";
  }

  function setConn(ok, label) {
    const badge = $("connBadge");
    badge.textContent = label;
    badge.classList.toggle("off", !ok);
  }

  function makeEl(tag, className, value) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (value !== undefined) el.textContent = text(value);
    return el;
  }

  function setBanner(alert) {
    const box = $("latestAlert");
    box.classList.remove("clear", "info", "low", "medium", "high", "critical");
    if (!alert) {
      box.classList.add("clear");
      $("bannerIcon").textContent = "✓";
      $("bannerKicker").textContent = "SYSTEM CLEAR";
      $("bannerTitle").textContent = "No unacknowledged attacks";
      $("bannerSummary").textContent = "Monitoring is running. Alerts will appear here.";
      $("bannerTime").textContent = "";
      return;
    }
    box.classList.add(alert.severity || "info");
    $("bannerIcon").textContent = (alert.severity === "high" || alert.severity === "critical") ? "!" :
      (alert.severity === "medium" ? "▲" : "i");
    $("bannerKicker").textContent = text(alert.severity).toUpperCase() + " · " + text(alert.source).toUpperCase();
    $("bannerTitle").textContent = text(alert.title);
    $("bannerSummary").textContent = text(alert.summary);
    $("bannerTime").textContent = formatTime(alert.ts, true);
  }

  function renderStatus(status) {
    latestStatus = status;
    $("demoBadge").classList.toggle("hidden", !status.demo);
    const alerts = status.alerts || {};
    const attackCount = Number(alerts.unacked_attack || 0);
    $("statAttacks").textContent = attackCount;
    $("statAttacks").parentElement.classList.toggle("has-alert", attackCount > 0);
    $("statAttacksSub").textContent = (alerts.unacked || 0) + " unacked total";
    $("statUnacked").textContent = alerts.unacked || 0;
    $("statTotal").textContent = (alerts.total || 0) + " total alerts";
    $("statWifiFrames").textContent = ((status.wifi.stats || {}).frames_total || 0);
    $("statBleAds").textContent = ((status.ble.stats || {}).advertisements || 0);
    $("statBleSub").textContent = (status.ble.device_count || 0) + " devices";
    $("statAps").textContent = status.wifi.known_aps || 0;
    $("statApsSub").textContent = "--";
    $("statApsSub").textContent = status.wifi.learning ? "baseline learning" : (status.wifi.baseline_ready ? "baseline ready" : "baseline pending");
    $("statUptime").textContent = formatDuration(status.uptime_seconds || 0);
    $("statIfaces").textContent = (status.interface || "wlan1") + " · hci0";
    $("footerVersion").textContent = "Air Watch " + (status.version || "") + " · " + (status.wifi.unique_aps || 0) + " APs seen";
    setBanner(alerts.latest_unacked || null);
    renderAi(status.ai || {});
    renderWifi(status.wifi || {});
    renderBle(status.ble || {});
    if (status.lcd && status.lcd.available === false && status.lcd.enabled) {
      // Keep the dashboard usable even when the LCD driver is not present.
    }
  }

  function kvRow(container, key, value, cls) {
    container.appendChild(makeEl("div", "k", key));
    container.appendChild(makeEl("div", "v" + (cls ? " " + cls : ""), value));
  }

  function renderAi(ai) {
    const box = $("aiStatus");
    box.replaceChildren();
    if (!ai.enabled) {
      kvRow(box, "State", ai.last_action || "disabled", "warn");
      kvRow(box, "Positioning", "Tiny AI is disabled in config", "warn");
      return;
    }
    const modeLabels = {
      learning: "learning radio place",
      stationary: "still at a known place",
      moving: "moving / new place",
      unknown: "no radio landmarks",
    };
    const mode = ai.mode || "learning";
    const modeClass = mode === "moving" ? "warn" : (mode === "unknown" ? "warn" : "good");
    kvRow(box, "Mode", modeLabels[mode] || mode, modeClass);
    const confidence = Math.round((Number(ai.confidence) || 0) * 100);
    kvRow(box, "Place", ai.place_id ? ai.place + " · " + confidence + "% match" : "not learned yet");
    kvRow(box, "Known places", ai.places_known || 0);
    const policy = ai.policy || {};
    let control = "hop every " + (policy.hop_interval_ms || 300) + " ms";
    if (policy.focus_channel) {
      control += " · focus ch " + policy.focus_channel + " for " + Math.ceil(policy.focus_remaining_seconds || 0) + "s";
    }
    kvRow(box, "Scanner control", control, policy.focus_channel ? "warn" : "good");
    kvRow(box, "Positioning", ai.positioning || "Radio fingerprint only; no GPS");
    kvRow(box, "Last action", ai.last_action || "--");
    const llm = ai.llm || {};
    if (llm.configured) {
      const modelName = (llm.model || "").split(/[\\/]/).pop() || "model";
      if (llm.available) {
        kvRow(box, "LLM controller", modelName + " · " + (llm.choice_source || "llm") + " chose " + (llm.action || "--"), "good");
        kvRow(box, "AI learning", (llm.updates || 0) + " updates · reward " + (llm.last_reward !== undefined ? llm.last_reward : "--"));
      } else {
        kvRow(box, "LLM controller", "fallback to rules: " + (llm.error || "model not loaded"), "warn");
      }
    }
  }

  function renderWifi(wifi) {
    const box = $("wifiStatus");
    box.replaceChildren();
    const src = wifi.source || {};
    const stats = wifi.stats || {};
    let state = "starting";
    let cls = "warn";
    if (src.error) { state = "error: " + src.error; cls = "bad"; }
    else if (src.ready) { state = "listening"; cls = "good"; }
    else if (src.stopped) { state = "stopped"; cls = "bad"; }
    let mode = src.monitor_mode === false ? "already monitor" : "monitor mode";
    if (src.ready) {
      kvRow(box, "Interface", (src.iface || "--") + " · " + mode + " · ch " + (src.channel || "--") + (src.hopping ? " (hopping)" : " (fixed)"), "good");
    } else {
      kvRow(box, "Interface", (src.iface || "--") + " · " + mode, cls);
    }
    kvRow(box, "State", state, cls);
    kvRow(box, "Frames", (stats.frames_total || 0) + " total · " + (stats.beacons || 0) + " beacons · " + (stats.deauth || 0) + " deauth");
    kvRow(box, "Mgmt / Ctrl", (stats.management || 0) + " / " + (stats.control || 0));
    if (stats.parse_errors) kvRow(box, "Parse errors", stats.parse_errors, "warn");
    if (wifi.learning) {
      kvRow(box, "Baseline", "learning · " + Math.ceil(wifi.learning_remaining_seconds || 0) + "s left", "warn");
    } else {
      kvRow(box, "Baseline", (wifi.baseline_ready ? "ready" : "pending") + " · " + (wifi.known_aps || 0) + " known / " + (wifi.unique_aps || 0) + " seen",
        wifi.baseline_ready ? "good" : "warn");
    }
  }

  function renderBle(ble) {
    const box = $("bleStatus");
    box.replaceChildren();
    const src = ble.source || {};
    const stats = ble.stats || {};
    let state = "starting";
    let cls = "warn";
    if (src.error) { state = "error: " + src.error; cls = "bad"; }
    else if (src.ready) { state = "scanning (" + (src.scanning_mode || "passive") + ")"; cls = "good"; }
    else if (src.stopped) { state = "stopped"; cls = "bad"; }
    kvRow(box, "State", state, cls);
    kvRow(box, "Advertisements", (stats.advertisements || 0) + " total · " + (ble.device_count || 0) + " devices");
    const families = ble.family_counts || {};
    const familyText = Object.keys(families).length
      ? Object.keys(families).sort().map((k) => k + ": " + families[k]).join(" · ")
      : "none detected yet";
    kvRow(box, "Popup signatures", familyText);
    if (src.last_ad_ts) kvRow(box, "Last advert", formatTime(src.last_ad_ts, true));
  }

  function renderAlerts(data) {
    const body = $("alertsBody");
    body.replaceChildren();
    const alerts = data.alerts || [];
    $("alertsEmpty").classList.toggle("hidden", alerts.length > 0);
    alerts.forEach((alert) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", formatTime(alert.ts, false)));
      const sevCell = document.createElement("td");
      sevCell.appendChild(makeEl("span", "sev " + alert.severity, alert.severity));
      tr.appendChild(sevCell);
      tr.appendChild(makeEl("td", "src", alert.source));
      const info = document.createElement("td");
      info.appendChild(makeEl("div", "alert-title", alert.title));
      info.appendChild(makeEl("div", "alert-summary", alert.summary));
      const metaParts = [];
      if (alert.details && alert.details.category_label) metaParts.push(alert.details.category_label);
      if (alert.type) metaParts.push(alert.type);
      if (alert.details && alert.details.count !== undefined) metaParts.push("count " + alert.details.count);
      if (alert.details && alert.details.ssid) metaParts.push("ssid " + alert.details.ssid);
      if (metaParts.length) info.appendChild(makeEl("div", "alert-meta", metaParts.join(" · ")));
      const ai = alert.details && alert.details.ai;
      if (ai && ai.place) {
        info.appendChild(makeEl(
          "div",
          "alert-meta",
          "AI priority " + (ai.priority !== undefined ? ai.priority : "--") +
            " · " + ai.place + " · " + (ai.novelty || "seen") + " · " + (ai.motion || "unknown")
        ));
      }
      tr.appendChild(info);
      const stateCell = document.createElement("td");
      if (alert.acknowledged) {
        stateCell.appendChild(makeEl("span", "state-ack", "acknowledged"));
      } else {
        stateCell.appendChild(makeEl("span", "state-open", "unacknowledged"));
        const btn = makeEl("button", "mini", "ACK");
        btn.type = "button";
        btn.dataset.ackId = alert.id;
        stateCell.appendChild(document.createElement("br"));
        stateCell.appendChild(btn);
      }
      tr.appendChild(stateCell);
      body.appendChild(tr);
    });
  }

  function renderAps(data) {
    const body = $("apsBody");
    body.replaceChildren();
    const aps = data.aps || [];
    $("apsEmpty").classList.toggle("hidden", aps.length > 0);
    aps.forEach((ap) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", ap.ssid || "<hidden>"));
      tr.appendChild(makeEl("td", "", ap.bssid));
      tr.appendChild(makeEl("td", "", ap.channel === null || ap.channel === undefined ? "--" : ap.channel));
      tr.appendChild(makeEl("td", "", ap.security || "Unknown"));
      tr.appendChild(makeEl("td", "", ap.rssi === null || ap.rssi === undefined ? "--" : ap.rssi + " dBm"));
      tr.appendChild(makeEl("td", "", formatTime(ap.last_seen, false)));
      const st = document.createElement("td");
      st.appendChild(makeEl("span", "pill " + (ap.known ? "known" : "new"), ap.known ? "known" : "new"));
      tr.appendChild(st);
      body.appendChild(tr);
    });
  }

  function renderBleDevices(data) {
    const body = $("bleBody");
    body.replaceChildren();
    const devices = data.devices || [];
    $("bleEmpty").classList.toggle("hidden", devices.length > 0);
    devices.forEach((d) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", d.address));
      tr.appendChild(makeEl("td", "", d.name || "--"));
      tr.appendChild(makeEl("td", "", d.family || "--"));
      tr.appendChild(makeEl("td", "", d.ad_count || 0));
      tr.appendChild(makeEl("td", "", d.rssi === null || d.rssi === undefined ? "--" : d.rssi + " dBm"));
      tr.appendChild(makeEl("td", "", formatTime(d.last_seen, false)));
      body.appendChild(tr);
    });
  }

  async function refresh() {
    if (busy) return;
    busy = true;
    try {
      const alertsParams = new URLSearchParams({ limit: "100" });
      if ($("unackedOnly").checked) alertsParams.set("unacked", "1");
      const severity = $("severityFilter").value;
      if (severity) alertsParams.set("severity", severity);
      const [status, alerts, aps, ble] = await Promise.all([
        fetchJSON("/api/status"),
        fetchJSON("/api/alerts?" + alertsParams.toString()),
        fetchJSON("/api/aps?limit=150"),
        fetchJSON("/api/ble?limit=100"),
      ]);
      setConn(true, "LIVE");
      renderStatus(status);
      renderAlerts(alerts);
      renderAps(aps);
      renderBleDevices(ble);
    } catch (err) {
      setConn(false, "OFFLINE");
      $("actionMsg").textContent = "Connection error: " + err.message;
    } finally {
      busy = false;
    }
  }

  async function post(url, payload) {
    return fetchJSON(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
  }

  $("ackAll").addEventListener("click", async () => {
    try {
      await post("/api/alerts/ack", {});
      $("actionMsg").textContent = "All alerts acknowledged.";
      await refresh();
    } catch (err) {
      $("actionMsg").textContent = "Ack failed: " + err.message;
    }
  });

  $("learnBaseline").addEventListener("click", async () => {
    try {
      const result = await post("/api/baseline/learn", { seconds: 90 });
      if (result.learning) {
        $("actionMsg").textContent = "Learning baseline for " + Math.round(result.remaining_seconds || 90) + "s. Keep normal devices nearby.";
      } else {
        $("actionMsg").textContent = result.error || "Could not start baseline learning.";
      }
      await refresh();
    } catch (err) {
      $("actionMsg").textContent = "Baseline failed: " + err.message;
    }
  });

  $("resetPlaces").addEventListener("click", async () => {
    try {
      const result = await post("/api/ai/reset", {});
      $("actionMsg").textContent = result.ok
        ? "AI places cleared. It will learn the radio around you again."
        : (result.error || "Could not reset AI places.");
      await refresh();
    } catch (err) {
      $("actionMsg").textContent = "AI reset failed: " + err.message;
    }
  });

  $("alertsBody").addEventListener("click", async (event) => {
    const target = event.target;
    if (!(target instanceof HTMLElement) || !target.dataset.ackId) return;
    try {
      await post("/api/alerts/ack", { id: Number(target.dataset.ackId) });
      $("actionMsg").textContent = "Alert acknowledged.";
      await refresh();
    } catch (err) {
      $("actionMsg").textContent = "Ack failed: " + err.message;
    }
  });

  $("unackedOnly").addEventListener("change", refresh);
  $("severityFilter").addEventListener("change", refresh);

  refresh();
  setInterval(refresh, 2000);
})();
