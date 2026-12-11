"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const escape = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const numeric = (value) => typeof value === "number" && Number.isFinite(value);
  const number = (value) => numeric(value) ? new Intl.NumberFormat().format(value) : "—";
  const decimal = (value) => numeric(value) ? value.toFixed(1) : "—";
  const percent = (value, total) => numeric(value) && numeric(total) && total > 0 ? Math.max(0, Math.min(100, value / total * 100)) : null;
  const time = (value, seconds = true) => {
    const date = new Date(value);
    return value && Number.isFinite(date.getTime()) ? date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}) }) : "—";
  };
  const dateTime = (value) => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : "Not reported";
  const color = (value) => /^#[0-9a-f]{6}$/i.test(value || "") ? value : "#8296ad";
  const text = (id, value) => { $(id).textContent = value; };
  const validDate = (value) => typeof value === "string" && Number.isFinite(Date.parse(value));
  const state = {
    stats: null, admin: null, floor: 1,
    statsError: "", adminError: "", statsStale: true, adminStale: true,
    selectedTab: "live", announcementKey: ""
  };

  function activateTab(name, focus = false) {
    state.selectedTab = name;
    for (const tab of document.querySelectorAll(".tabs [role=tab]")) {
      const active = tab.id === `tab-${name}`;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      $(tab.getAttribute("aria-controls")).hidden = !active;
      if (active && focus) tab.focus();
    }
  }

  function keyboardTabs(container, select) {
    const tabs = [...container.querySelectorAll("[role=tab]")];
    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => select(tab, false));
      tab.addEventListener("keydown", (event) => {
        let next;
        if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
        if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
        if (event.key === "Home") next = 0;
        if (event.key === "End") next = tabs.length - 1;
        if (next !== undefined) {
          event.preventDefault();
          select(tabs[next], true);
        }
      });
    });
  }
  keyboardTabs(document.querySelector(".tabs"), (tab, focus) => activateTab(tab.id.slice(4), focus));
  keyboardTabs(document.querySelector(".floor-tabs"), (tab, focus) => {
    state.floor = Number(tab.dataset.floor);
    document.querySelectorAll(".floor-tab").forEach((item) => {
      const active = item === tab;
      item.classList.toggle("active", active);
      item.setAttribute("aria-selected", String(active));
      item.tabIndex = active ? 0 : -1;
    });
    $("floor-view").setAttribute("aria-labelledby", tab.id);
    renderFloor();
    if (focus) tab.focus();
    text("live-announcement", `Floor ${state.floor} selected. ${state.stats ? "Aggregate readings updated." : "Awaiting live data."}`);
  });
  $("explore-journey").addEventListener("click", () => activateTab("journey", true));

  function releasedCount(department) {
    const threshold = state.stats?.privacy.minimumDepartmentGroup;
    return numeric(department.count) && department.count >= threshold ? department.count : null;
  }

  function renderStats() {
    const data = state.stats;
    const { building, simulation, pipeline, privacy } = data;
    const utilization = percent(building.occupancy, building.capacity);
    text("building-name", building.name);
    text("building-occupancy", number(building.occupancy));
    text("building-capacity", `of ${number(building.capacity)} total capacity`);
    text("occupancy-percent", utilization === null ? "—" : `${Math.round(utilization)}% in use`);
    $("occupancy-meter").style.width = `${utilization ?? 0}%`;
    text("building-temperature", decimal(building.averageTemperature));
    text("device-count", number(simulation.devices));
    text("event-count", number(simulation.eventsProcessed));
    text("ingestion-status", pipeline.ingestion === "healthy" ? "Ingestion reporting healthy" : "Ingestion unavailable");
    $("ingestion-status").className = pipeline.ingestion === "healthy" ? "positive" : "negative";
    const hours = Math.floor(simulation.uptimeSeconds / 3600);
    const minutes = Math.floor(simulation.uptimeSeconds % 3600 / 60);
    text("uptime", `Simulation running ${hours}h ${minutes}m`);
    text("department-total", number(building.occupancy));
    text("group-notice", `Department groups below ${number(privacy.minimumDepartmentGroup)} are suppressed. Counts are building-wide, not individual records.`);
    const departments = data.departments;
    $("department-list").innerHTML = departments.map((department) => {
      const count = releasedCount(department);
      return `<div class="department-row"><span class="department-name"><i class="department-dot" style="--department-color:${color(department.color)}" aria-hidden="true"></i>${escape(department.name)}</span><span class="department-count${count === null ? " suppressed" : ""}">${count === null ? "Suppressed" : number(count)}</span></div>`;
    }).join("");
    const released = departments.reduce((sum, department) => sum + (releasedCount(department) ?? 0), 0);
    const other = Math.max(0, building.occupancy - released);
    $("department-stacked").innerHTML = departments.map((department) => {
      const count = releasedCount(department);
      return count ? `<span style="width:${percent(count, building.occupancy) ?? 0}%;background:${color(department.color)}"></span>` : "";
    }).join("") + (other > 0 ? `<span style="width:${percent(other, building.occupancy) ?? 0}%;background:#53677d"></span>` : "");
    text("occupancy-current", `${number(building.occupancy)} people`);
    text("temperature-current", `${decimal(building.averageTemperature)} °C`);
    renderChart("occupancy-chart", "occupancy", "#66e2c1", "people");
    renderChart("temperature-chart", "temperature", "#f0bb83", "°C");
    $("activity-list").innerHTML = data.activity.length ? data.activity.slice(0, 7).map((activity) => {
      const icon = { badge: "⇥", motion: "⌁", temperature: "♧" }[activity.event] || "·";
      return `<li><span class="event-icon ${escape(activity.event)}" aria-hidden="true">${icon}</span><div class="activity-copy"><strong>${escape(activity.message)}</strong><span>Floor ${number(activity.floor)} · ${escape(activity.room)} · ${escape(activity.event)}</span></div><time datetime="${escape(activity.at)}" title="${escape(dateTime(activity.at))}">${escape(time(activity.at))}</time></li>`;
    }).join("") : '<li class="muted">No aggregate activity has been reported.</li>';
    text("pipeline-ingestion", pipeline.ingestion === "healthy" ? "Healthy · direct" : "Unavailable");
    $("pipeline-ingestion").className = pipeline.ingestion === "healthy" ? "positive" : "negative";
    text("database-connection", pipeline.database.connected ? "Connected" : "Disconnected");
    $("database-connection").className = pipeline.database.connected ? "positive" : "negative";
    text("snapshot-count", number(pipeline.database.snapshots));
    text("processing-time", `${number(pipeline.processingMs)} ms`);
    text("last-write", pipeline.database.lastWriteAt ? time(pipeline.database.lastWriteAt) : "No write reported");
    $("last-write").title = dateTime(pipeline.database.lastWriteAt);
    text("signal-counts", `${number(simulation.badgeScans)} badge scans · ${number(simulation.motionReadings)} motion · ${number(simulation.temperatureReadings)} temperature`);
    text("journey-devices", `${number(simulation.devices)} synthetic devices`);
    text("journey-database", pipeline.database.connected ? "SQL connected · aggregate storage" : "SQL disconnected");
    text("identity-count", `${number(privacy.identityFieldsReleased)} identity fields released`);
    text("minimum-group", `Minimum department group: ${number(privacy.minimumDepartmentGroup)}`);
    text("retention", `Raw retention: ${number(privacy.rawRetentionSeconds)} seconds`);
    text("privacy-notice", privacy.notice);
    text("footer-ticks", `Tick ${number(simulation.ticks)} · ${number(simulation.people)} synthetic people`);
    renderFloor();
    updateFreshness();
  }

  function renderFloor() {
    const floor = state.stats?.floors.find((item) => item.id === state.floor);
    text("plan-title", `Floor ${state.floor} aggregate room plan`);
    $("plan-empty").hidden = Boolean(floor);
    if (!floor) {
      $("plan-content").innerHTML = "";
      text("plan-description", `No readings available for floor ${state.floor}.`);
      text("plan-empty", state.stats ? "No snapshot reported for this floor." : "Your live floor plan will appear when the API connects.");
      ["floor-occupancy", "floor-utilization", "floor-temperature", "floor-rooms"].forEach((id) => text(id, "—"));
      $("room-readings").innerHTML = '<tr><td colspan="4">Awaiting floor readings</td></tr>';
      return;
    }
    const usage = percent(floor.occupancy, floor.capacity);
    text("floor-occupancy", `${number(floor.occupancy)} people`);
    text("floor-utilization", usage === null ? "—" : `${Math.round(usage)}%`);
    text("floor-temperature", `${decimal(floor.averageTemperature)} °C`);
    text("floor-rooms", number(floor.rooms.length));
    text("plan-description", `${floor.name}: ${number(floor.occupancy)} people, ${decimal(floor.averageTemperature)} degrees Celsius. ${floor.rooms.map((room) => `${room.name}: ${room.occupancy} occupied, ${decimal(room.temperature)} degrees`).join(". ")}. Dots are illustrative aggregate counts, not individual positions. Department groups below the privacy threshold are suppressed.`);
    const corridor = '<rect x="18" y="12" width="964" height="536" rx="14" fill="#0c1725" stroke="#30455b" stroke-width="2"/><path d="M25 242H975M25 298H975" stroke="#24374a" stroke-dasharray="6 7"/><text x="500" y="276" text-anchor="middle" fill="#61778c" font-size="12" letter-spacing="4">SHARED CIRCULATION</text><path d="M50 270h72m-10-6 10 6-10 6M878 270h72m-10-6 10 6-10 6" fill="none" stroke="#486d69" stroke-width="1.5"/>';
    const rooms = floor.rooms.map((room) => {
      const { x, y, width, height } = room;
      const departmentCounts = room.departments.map((department) => ({ count: releasedCount(department), color: color(department.color) })).filter((department) => department.count !== null && department.count > 0);
      const dots = Math.min(60, Math.max(0, Math.round(room.occupancy)));
      const known = departmentCounts.reduce((sum, department) => sum + department.count, 0);
      let dotMarkup = "";
      // These fixed schematic positions are re-created from counts; no position history exists.
      for (let i = 0; i < dots; i++) {
        const aggregateIndex = (i + 0.5) * room.occupancy / dots;
        let cumulative = 0;
        let dotColor = "#6c8095";
        for (const department of departmentCounts) {
          cumulative += department.count;
          if (aggregateIndex < cumulative && aggregateIndex < known) {
            dotColor = department.color;
            break;
          }
        }
        const col = i % 12;
        const row = Math.floor(i / 12);
        const cx = x + 24 + col * (width - 48) / 11 + (row % 2 ? 3 : -2);
        const cy = y + 91 + row * Math.max(10, (height - 118) / 4);
        dotMarkup += `<circle class="room-dot" cx="${cx}" cy="${cy}" r="3.3" fill="${dotColor}" style="--delay:-${((i * 7 + state.floor) % 40) / 10}s"/>`;
      }
      const tint = percent(room.occupancy, room.capacity) ?? 0;
      const fill = tint > 65 ? "#153735" : tint > 30 ? "#142d31" : "#142432";
      const doorX = x + width / 2;
      const doorY = y < 230 ? y + height : y;
      return `<g><rect x="${x}" y="${y}" width="${width}" height="${height}" rx="7" fill="${fill}" stroke="#3b5d65" stroke-width="1.4"/><path d="M${x + 12} ${y + 13}h23m-23 0v23" stroke="#6b948b" fill="none" opacity=".55"/><text x="${x + 22}" y="${y + 34}" fill="#d2e3e7" font-size="17" font-weight="500">${escape(room.name)}</text><text x="${x + 22}" y="${y + 60}" fill="#92abb7" font-size="12">${number(room.occupancy)} / ${number(room.capacity)} occupied</text><text x="${x + width - 18}" y="${y + 59}" text-anchor="end" fill="#e1c49f" font-size="14">${decimal(room.temperature)}°C</text><path d="M${x + 18} ${y + 73}h${width - 36}" stroke="#3a5e624d"/>${dotMarkup}<rect x="${doorX - 18}" y="${doorY - 3}" width="36" height="6" fill="#0c1725"/><path d="M${doorX - 18} ${doorY}h36" stroke="#66e2c1" stroke-width="2" stroke-dasharray="4 3"/></g>`;
    }).join("");
    $("plan-content").innerHTML = corridor + rooms;
    $("room-readings").innerHTML = floor.rooms.map((room) => `<tr><th scope="row">${escape(room.name)}</th><td>${number(room.occupancy)} / ${number(room.capacity)}</td><td>${decimal(room.temperature)} °C</td><td>${number(room.motion)}</td></tr>`).join("");
  }

  function renderChart(id, key, stroke, unit) {
    const samples = state.stats.history.filter((point) => numeric(point[key]) && validDate(point.at)).slice(-90).sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
    if (!samples.length) {
      $(id).innerHTML = '<p class="chart-empty">No snapshot history reported</p>';
      return;
    }
    const w = 650, h = 168, left = 44, right = 18, top = 14, bottom = 29;
    const values = samples.map((sample) => sample[key]);
    const minimum = key === "occupancy" ? 0 : Math.floor(Math.min(...values) - 0.5);
    const maximum = key === "occupancy" ? Math.max(10, Math.ceil(Math.max(...values) / 10) * 10) : Math.ceil(Math.max(...values) + 0.5);
    const firstAt = Date.parse(samples[0].at), lastAt = Date.parse(samples[samples.length - 1].at);
    const px = (point) => lastAt === firstAt ? left + (w - left - right) / 2 : left + (Date.parse(point.at) - firstAt) / (lastAt - firstAt) * (w - left - right);
    const py = (value) => top + (maximum - value) / (maximum - minimum) * (h - top - bottom);
    const points = samples.map((point) => `${px(point).toFixed(2)},${py(point[key]).toFixed(2)}`).join(" ");
    const grid = [0, 0.5, 1].map((fraction) => {
      const value = minimum + (maximum - minimum) * fraction;
      return `<line x1="${left}" y1="${py(value)}" x2="${w - right}" y2="${py(value)}" stroke="#2b3d50" stroke-dasharray="3 5"/><text x="${left - 10}" y="${py(value) + 4}" fill="#97a9bd" font-size="10" text-anchor="end">${key === "temperature" ? value.toFixed(1) : Math.round(value)}</text>`;
    }).join("");
    const last = samples[samples.length - 1];
    const area = `${left},${h - bottom} ${points} ${px(last)},${h - bottom}`;
    const label = `${key === "occupancy" ? "Occupancy" : "Temperature"} history: ${samples.length} snapshots, from ${dateTime(samples[0].at)} to ${dateTime(last.at)}. Latest ${last[key]} ${unit}; minimum ${Math.min(...values)}, maximum ${Math.max(...values)}.`;
    $(id).innerHTML = `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="${escape(label)}"><defs><linearGradient id="${id}-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="${stroke}" stop-opacity=".16"/><stop offset="100%" stop-color="${stroke}" stop-opacity="0"/></linearGradient></defs>${grid}${samples.length > 1 ? `<polygon points="${area}" fill="url(#${id}-fill)"/><polyline points="${points}" fill="none" stroke="${stroke}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>` : ""}<circle cx="${px(last)}" cy="${py(last[key])}" r="3.5" fill="${stroke}" stroke="#142636" stroke-width="2"/><text x="${left}" y="${h - 7}" fill="#97a9bd" font-size="10">${escape(time(samples[0].at, false))}</text>${samples.length > 1 ? `<text x="${w - right}" y="${h - 7}" fill="#97a9bd" font-size="10" text-anchor="end">${escape(time(last.at, false))}</text>` : ""}</svg>`;
  }

  function evidenceStatus(attestation, reportStale) {
    if (reportStale) return { label: "Stale evidence", className: "caution" };
    if (attestation.status !== "verified") return { label: "Unavailable", className: "caution" };
    if (!validDate(attestation.verifiedAt) || !validDate(attestation.expiresAt)) return { label: "Verification time missing", className: "caution" };
    if (Date.parse(attestation.expiresAt) <= Date.now()) return { label: "Evidence expired", className: "caution" };
    if (Date.parse(attestation.verifiedAt) > Date.now() + 30000) return { label: "Evidence time invalid", className: "caution" };
    return { label: "Verified", className: "positive" };
  }

  // Claims are evidence, not a place to echo any accidentally included credentials.
  function publicClaims(value) {
    if (Array.isArray(value)) return value.map(publicClaims);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      key, /password|secret|credential|private.?key|access.?token|refresh.?token|authorization/i.test(key) ? "[redacted]" : publicClaims(item)
    ]));
    return value;
  }

  function evidenceCard(kind, resource, reportStale) {
    const aci = kind === "aci";
    const attestation = resource.attestation;
    const status = evidenceStatus(attestation, reportStale);
    const row = (label, value, className = "") => `<div><dt>${escape(label)}</dt><dd class="${className}">${escape(value)}</dd></div>`;
    const boolean = (value, yes, no) => value === true ? yes : value === false ? no : "Not reported";
    let rows = row(aci ? "Container group" : "Virtual machine", aci ? resource.resourceName : resource.vmName);
    rows += row("Security type", aci ? resource.sku : resource.securityType);
    if (aci) {
      const matchingHashes = resource.policyMatches === true && typeof resource.policyHash === "string" && resource.policyHash.length > 0 && resource.policyHash === resource.expectedPolicyHash;
      rows += row("Policy match", reportStale ? "Stale report" : matchingHashes ? "Matches expected policy" : "Not verified / mismatch", reportStale ? "caution" : matchingHashes ? "positive" : "negative");
      rows += row("Actual policy hash", resource.policyHash || "Not reported", "hash");
      rows += row("Expected policy hash", resource.expectedPolicyHash || "Not reported", "hash");
      const exec = resource.exec;
      const execLabels = { blocked: "Blocked", "not-tested": "Not tested", "unexpectedly-allowed": "Unexpectedly allowed" };
      rows += row("Exec test", `${execLabels[exec.status] || "Not reported"}${reportStale ? " · stale" : ""}`, exec.status === "unexpectedly-allowed" ? "negative" : exec.status === "blocked" && !reportStale ? "positive" : "caution");
      rows += row("Exec tested at", dateTime(exec.testedAt));
      rows += row("Standard I/O", boolean(resource.stdioDisabled, "Disabled", "Not disabled"));
      rows += row("Images", boolean(resource.imagesPinned, "Pinned by digest", "Not pinned"));
    } else {
      rows += row("Private address", resource.privateAddress || "Not reported");
      rows += row("Public SQL port", boolean(resource.sqlPortPublic, "Public — unexpected", "Not exposed"), resource.sqlPortPublic === false ? "positive" : "negative");
    }
    rows += row("Attestation reported status", attestation.status);
    rows += row("Verified at", dateTime(attestation.verifiedAt));
    rows += row("Expires at", dateTime(attestation.expiresAt));
    rows += row("Issuer", attestation.issuer || "Not reported");
    const details = aci ? `<div class="evidence-note"><strong>Exec test detail</strong><br>${escape(resource.exec.detail || "No test detail reported.")}</div>` : '<div class="evidence-note"><strong>Credentials never enter this browser.</strong><br>Retrieved inside ACI using managed identity; never sent to the browser.</div>';
    const claims = attestation.claims && typeof attestation.claims === "object" ? JSON.stringify(publicClaims(attestation.claims), null, 2) : "No claims reported.";
    return `<article class="card evidence-card"><div class="card-heading"><div><p class="eyebrow">${aci ? "COMPUTE BOUNDARY" : "STORAGE BOUNDARY"}</p><h2>${aci ? "Confidential ACI" : "Confidential SQL VM"}</h2></div><span class="evidence-state ${status.className}">${status.label}</span></div><dl class="key-values">${rows}</dl>${details}${attestation.error ? `<div class="evidence-note negative"><strong>Attestation error</strong><br>${escape(attestation.error)}</div>` : ""}<details class="claims" data-claims="${kind}"><summary>Inspect reported attestation claims</summary><p class="claims-caption">Actual claims from the API, not sample evidence. Credential-like fields are redacted. A report is not an independent browser verification.</p><pre>${escape(claims)}</pre></details></article>`;
  }

  function renderAdmin() {
    if (!state.admin) return;
    const expanded = [...document.querySelectorAll("[data-claims][open]")].map((item) => item.dataset.claims);
    const focusedClaims = document.activeElement?.closest("[data-claims]")?.dataset.claims;
    $("admin-content").innerHTML = evidenceCard("aci", state.admin.aci, state.adminStale) + evidenceCard("database", state.admin.database, state.adminStale);
    document.querySelectorAll("[data-claims]").forEach((item) => {
      item.open = expanded.includes(item.dataset.claims);
      if (item.dataset.claims === focusedClaims) item.querySelector("summary").focus({ preventScroll: true });
    });
    $("trust-boundaries").innerHTML = state.admin.boundaries.length ? state.admin.boundaries.map((item) => `<li>${escape(item)}</li>`).join("") : "<li>No trust boundaries reported.</li>";
    $("limitations").innerHTML = state.admin.limitations.length ? state.admin.limitations.map((item) => `<li>${escape(item)}</li>`).join("") : "<li>No limitations reported. This does not imply the absence of limitations.</li>";
    text("admin-updated", `${state.adminStale ? "Last report" : "Report generated"} ${dateTime(state.admin.generatedAt)}`);
  }

  function freshness(data, maximumAge) {
    if (!data) return true;
    const age = Date.now() - Date.parse(data.generatedAt);
    return !Number.isFinite(age) || age > maximumAge || age < -30000;
  }

  function updateFreshness() {
    const previousAdminStale = state.adminStale;
    state.statsStale = Boolean(state.statsError) || freshness(state.stats, 12000);
    state.adminStale = Boolean(state.adminError) || freshness(state.admin, 75000);
    document.body.classList.toggle("data-stale", state.statsStale);
    const banner = $("stats-banner");
    let status = "Connecting to live data";
    let bannerMessage = "";
    if (state.statsError) {
      status = state.stats ? "Live data unavailable · stale snapshot" : "Live data unavailable";
      bannerMessage = `Live data unavailable: ${state.statsError} ${state.stats ? `Showing the last API snapshot from ${dateTime(state.stats.generatedAt)}; values are not live.` : "No data is displayed until the API responds."} Retrying every 3 seconds.`;
    } else if (state.stats && state.statsStale) {
      status = "Stale snapshot · updates delayed";
      bannerMessage = `The API snapshot is stale or its timestamp is invalid. Showing data generated ${dateTime(state.stats.generatedAt)}. This is not a live view.`;
    } else if (state.stats?.pipeline.ingestion === "unavailable") {
      status = "Connected · ingestion unavailable";
      bannerMessage = "The API is reachable, but signal ingestion is unavailable. These are the latest reported aggregates, not proof of new sensor activity.";
    } else if (state.stats && !state.stats.pipeline.database.connected) {
      status = "Live simulation · SQL disconnected";
      bannerMessage = "Simulation data is available, but SQL is disconnected. Persistence is unavailable; these values are not evidence of a successful database write.";
    } else if (state.stats) status = "Live aggregate feed · every 3s";
    banner.hidden = !bannerMessage;
    banner.textContent = bannerMessage;
    $("connection-dot").className = `status-dot${state.statsError ? " failed" : state.statsStale || bannerMessage ? " pending" : ""}`;
    text("connection-label", status);
    if (state.stats) text("last-updated", `${state.statsStale ? "Last snapshot" : "Snapshot"} ${time(state.stats.generatedAt)}`);
    const healthy = Boolean(state.stats && !state.statsStale && state.stats.pipeline.ingestion === "healthy" && state.stats.pipeline.database.connected);
    $("journey-flow").classList.toggle("is-flowing", healthy);
    text("journey-status", healthy ? "Pipeline reports healthy · flow is illustrative, not a packet trace." : "Flow paused · waiting for fresh, healthy ingestion and a connected database.");
    const announcementKey = `${status}|${Boolean(state.stats)}`;
    if (state.announcementKey !== announcementKey) {
      state.announcementKey = announcementKey;
      text("live-announcement", status);
    }
    const adminBanner = $("admin-banner");
    if (state.adminError) {
      adminBanner.hidden = false;
      adminBanner.textContent = `Security evidence unavailable: ${state.adminError} ${state.admin ? "The last report is stale; no current verification is claimed." : "No security status is assumed."} Retrying every 30 seconds.`;
    } else if (state.admin && state.adminStale) {
      adminBanner.hidden = false;
      adminBanner.textContent = "The security report is stale or its timestamp is invalid. Inspect the reported evidence below; current verification is not claimed.";
    } else if (state.admin) {
      adminBanner.hidden = true;
    }
    if (state.admin && previousAdminStale !== state.adminStale) renderAdmin();
    // Attestation expiry can occur between polls even when the report itself is fresh.
    if (state.admin) {
      const statuses = [...document.querySelectorAll(".evidence-state")];
      [state.admin.aci, state.admin.database].forEach((resource, index) => {
        if (!statuses[index]) return;
        const current = evidenceStatus(resource.attestation, state.adminStale);
        statuses[index].textContent = current.label;
        statuses[index].className = `evidence-state ${current.className}`;
      });
    }
  }

  function assert(condition) {
    if (!condition) throw new Error("The API returned an unsupported data shape.");
  }

  function validateStats(data) {
    assert(data && validDate(data.generatedAt) && data.simulation?.synthetic === true);
    assert(data.building && numeric(data.building.occupancy) && numeric(data.building.capacity) && numeric(data.building.averageTemperature));
    assert(["people", "devices", "ticks", "eventsProcessed", "badgeScans", "motionReadings", "temperatureReadings", "uptimeSeconds"].every((key) => numeric(data.simulation[key]) && data.simulation[key] >= 0));
    assert(Array.isArray(data.departments) && Array.isArray(data.floors) && Array.isArray(data.history) && Array.isArray(data.activity));
    assert(data.pipeline?.database && ["healthy", "unavailable"].includes(data.pipeline.ingestion) && typeof data.pipeline.database.connected === "boolean");
    assert(data.privacy && numeric(data.privacy.minimumDepartmentGroup) && data.privacy.minimumDepartmentGroup >= 1 && data.privacy.identityFieldsReleased === 0);
    const departmentsValid = (items) => Array.isArray(items) && items.every((department) => department && typeof department.name === "string" && (department.count === null || numeric(department.count) && department.count >= 0));
    assert(departmentsValid(data.departments));
    assert(data.floors.every((floor) => floor && Number.isInteger(floor.id) && floor.id >= 1 && floor.id <= 4 && numeric(floor.occupancy) && numeric(floor.capacity) && numeric(floor.averageTemperature) && Array.isArray(floor.rooms) && floor.rooms.every((room) =>
      room && ["x", "y", "width", "height", "occupancy", "capacity", "temperature", "motion"].every((key) => numeric(room[key])) && room.x >= 0 && room.y >= 0 && room.width > 0 && room.height > 0 && room.x + room.width <= 1000 && room.y + room.height <= 560 && departmentsValid(room.departments)
    )));
    assert(data.activity.every((item) => item && validDate(item.at) && ["badge", "motion", "temperature"].includes(item.event) && typeof item.message === "string"));
    assert(data.history.every((item) => item && validDate(item.at) && numeric(item.occupancy) && numeric(item.temperature)));
    return data;
  }

  function validateAdmin(data) {
    assert(data && validDate(data.generatedAt) && data.aci?.exec && data.database && Array.isArray(data.boundaries) && Array.isArray(data.limitations));
    for (const resource of [data.aci, data.database]) {
      assert(resource.attestation && ["verified", "unavailable"].includes(resource.attestation.status));
    }
    return data;
  }

  async function poll(kind) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), kind === "stats" ? 2500 : 10000);
    try {
      const response = await fetch(`/api/${kind}`, { cache: "no-store", credentials: "omit", signal: controller.signal, headers: { Accept: "application/json" } });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      const validated = kind === "stats" ? validateStats(data) : validateAdmin(data);
      // Commit only validated responses. A failed poll never replaces the last good snapshot.
      state[kind] = validated;
      state[`${kind}Error`] = "";
      updateFreshness();
      if (kind === "stats") renderStats();
      else renderAdmin();
    } catch (error) {
      state[`${kind}Error`] = error.name === "AbortError" ? "Request timed out." : error instanceof SyntaxError ? "The API did not return valid JSON." : error.message === "The API returned an unsupported data shape." || /^HTTP \d+$/.test(error.message) ? error.message : "The endpoint could not be reached.";
      updateFreshness();
    } finally {
      clearTimeout(timeout);
    }
  }

  // Each endpoint has at most one in-flight request; a slow server never builds a polling queue.
  function startPolling(kind, interval) {
    let nextAt = Date.now();
    async function tick() {
      await poll(kind);
      nextAt += interval;
      const now = Date.now();
      if (nextAt < now) nextAt = now + interval;
      setTimeout(tick, Math.max(0, nextAt - now));
    }
    tick();
  }
  renderFloor();
  updateFreshness();
  startPolling("stats", 3000);
  startPolling("admin", 30000);
  setInterval(updateFreshness, 1000);
})();
