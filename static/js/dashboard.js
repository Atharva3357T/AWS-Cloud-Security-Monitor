(() => {
  "use strict";

  const SEVERITY_COLORS = {
    Critical: "#ef4444",
    High: "#f97316",
    Medium: "#f59e0b",
    Low: "#3b82f6",
    Info: "#64748b",
  };

  const bodyDataset = document.body ? document.body.dataset : {};
  const AUTO_REFRESH_INTERVAL_SEC = Math.max(
    15,
    Number(bodyDataset.autoRefreshSeconds) || 60
  );

  const state = {
    mode: bodyDataset.defaultMode === "live" ? "live" : "offline",
    region: bodyDataset.defaultRegion || "ap-south-1",
    search: "",
    severity: "All",
    category: "All",
    service: "All",
    user_type: "All",
    read_only: "all",
    start_date: "",
    end_date: "",
    sort_by: "time",
    sort_dir: "desc",
    page: 1,
    page_size: 25,
  };

  const charts = {
    timeline: null,
    risk: null,
    services: null,
  };

  let searchTimer = null;
  let filterOptionsPopulated = false;
  let autoRefreshTimerId = null;
  let countdownSeconds = AUTO_REFRESH_INTERVAL_SEC;
  let syncInFlight = false;

  const el = {
    btnModeOffline: document.getElementById("btn-mode-offline"),
    btnModeLive: document.getElementById("btn-mode-live"),
    selectRegion: document.getElementById("select-region"),

    metaConnection: document.getElementById("meta-connection"),
    metaSync: document.getElementById("meta-sync"),
    metaAutoRefresh: document.getElementById("meta-auto-refresh"),
    metaFormat: document.getElementById("meta-format"),

    connectionBanner: document.getElementById("connection-banner"),
    connectionBannerBadge: document.getElementById("connection-banner-badge"),
    connectionBannerText: document.getElementById("connection-banner-text"),

    warningsBanner: document.getElementById("warnings-banner"),
    warningsList: document.getElementById("warnings-list"),

    kpiTotal: document.getElementById("kpi-total"),
    kpiTotalSub: document.getElementById("kpi-total-sub"),
    kpiHighRisk: document.getElementById("kpi-high-risk"),
    kpiHighRiskSub: document.getElementById("kpi-high-risk-sub"),
    kpiFailedLogins: document.getElementById("kpi-failed-logins"),
    kpiFailedSub: document.getElementById("kpi-failed-sub"),
    kpiServices: document.getElementById("kpi-services"),
    kpiServicesSub: document.getElementById("kpi-services-sub"),

    timelineGranularity: document.getElementById("timeline-granularity"),
    tableCountSummary: document.getElementById("table-count-summary"),
    eventsTbody: document.getElementById("events-tbody"),
    paginationInfo: document.getElementById("pagination-info"),
    btnPrevPage: document.getElementById("btn-prev-page"),
    btnNextPage: document.getElementById("btn-next-page"),

    filterSearch: document.getElementById("filter-search"),
    filterSeverity: document.getElementById("filter-severity"),
    filterCategory: document.getElementById("filter-category"),
    filterService: document.getElementById("filter-service"),
    filterUserType: document.getElementById("filter-user-type"),
    filterReadOnly: document.getElementById("filter-read-only"),
    filterStartDate: document.getElementById("filter-start-date"),
    filterEndDate: document.getElementById("filter-end-date"),
    filterPageSize: document.getElementById("filter-page-size"),

    btnClearFilters: document.getElementById("btn-clear-filters"),
    btnRefresh: document.getElementById("btn-refresh"),
    refreshSpinner: document.getElementById("refresh-spinner"),
    btnExport: document.getElementById("btn-export"),
    btnRules: document.getElementById("btn-rules"),

    eventModal: document.getElementById("event-modal"),
    modalSeverityBadge: document.getElementById("modal-severity-badge"),
    modalEventTitle: document.getElementById("modal-event-title"),
    modalEventSubtitle: document.getElementById("modal-event-subtitle"),
    modalEventBody: document.getElementById("modal-event-body"),
    btnCloseEventModal: document.getElementById("btn-close-event-modal"),

    rulesModal: document.getElementById("rules-modal"),
    modalRulesBody: document.getElementById("modal-rules-body"),
    btnCloseRulesModal: document.getElementById("btn-close-rules-modal"),
  };

  function formatNumber(val) {
    return Number(val || 0).toLocaleString("en-US");
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function severityBadgeClass(severity) {
    const key = String(severity || "Info").toLowerCase();
    return `badge badge-${key}`;
  }

  function buildQueryParams(includePagination = true) {
    const params = new URLSearchParams();
    params.set("mode", state.mode);
    params.set("region", state.region);

    if (state.search.trim()) params.set("search", state.search.trim());
    if (state.severity !== "All") params.set("severity", state.severity);
    if (state.category !== "All") params.set("category", state.category);
    if (state.service !== "All") params.set("service", state.service);
    if (state.user_type !== "All") params.set("user_type", state.user_type);
    if (state.read_only !== "all") params.set("read_only", state.read_only);
    if (state.start_date) params.set("start_date", state.start_date);
    if (state.end_date) params.set("end_date", state.end_date);
    params.set("sort_by", state.sort_by);
    params.set("sort_dir", state.sort_dir);

    if (includePagination) {
      params.set("page", String(state.page));
      params.set("page_size", String(state.page_size));
    }
    return params;
  }

  function updateModeControlsUi() {
    const isLive = state.mode === "live";
    el.btnModeOffline.classList.toggle("active", !isLive);
    el.btnModeLive.classList.toggle("active", isLive);
    el.selectRegion.value = state.region;
    el.selectRegion.disabled = !isLive;
    el.metaAutoRefresh.hidden = !isLive;
    if (isLive) {
      el.metaAutoRefresh.textContent = `Auto-Sync: ${countdownSeconds}s`;
    }
  }

  function stopAutoRefreshTimer() {
    if (autoRefreshTimerId !== null) {
      clearInterval(autoRefreshTimerId);
      autoRefreshTimerId = null;
    }
  }

  function startAutoRefreshTimer() {
    stopAutoRefreshTimer();
    if (state.mode !== "live") {
      return;
    }
    countdownSeconds = AUTO_REFRESH_INTERVAL_SEC;
    updateModeControlsUi();

    autoRefreshTimerId = setInterval(() => {
      if (state.mode !== "live") {
        stopAutoRefreshTimer();
        return;
      }
      if (syncInFlight) {
        return;
      }
      countdownSeconds -= 1;
      if (countdownSeconds <= 0) {
        countdownSeconds = AUTO_REFRESH_INTERVAL_SEC;
        handleManualRefresh(true);
      } else {
        el.metaAutoRefresh.textContent = `Auto-Sync: ${countdownSeconds}s`;
      }
    }, 1000);
  }

  function renderConnectionMeta(meta) {
    if (!meta) return;

    el.metaFormat.textContent = `Format: ${meta.format || "--"}`;

    const lastSync = meta.last_successful_sync || meta.loaded_at || "Never";
    el.metaSync.textContent =
      meta.mode === "live" ? `Last Sync: ${lastSync}` : `Loaded: ${lastSync}`;

    const conn = meta.connection_status || "offline";
    el.metaConnection.className = "pill";

    if (conn === "connected" && !meta.is_stale) {
      el.metaConnection.classList.add("pill-connected");
      el.metaConnection.textContent = `Connected · ${meta.region}`;
    } else if (conn === "stale" || (meta.mode === "live" && meta.is_stale && !meta.session_expired)) {
      el.metaConnection.classList.add("pill-stale");
      el.metaConnection.textContent = `Stale Data · ${meta.region}`;
    } else if (meta.session_expired || conn === "expired" || conn === "disconnected") {
      el.metaConnection.classList.add("pill-expired");
      el.metaConnection.textContent =
        conn === "disconnected" ? "Not Authenticated" : "Session Expired";
    } else if (conn === "error") {
      el.metaConnection.classList.add("pill-expired");
      el.metaConnection.textContent = `Sync Error · ${meta.region}`;
    } else {
      el.metaConnection.classList.add("pill-offline");
      el.metaConnection.textContent = "Offline JSON";
    }

    if (meta.mode !== "live") {
      el.connectionBanner.hidden = true;
      return;
    }

    el.connectionBanner.hidden = false;
    el.connectionBanner.className = "status-banner";

    if (meta.session_expired || conn === "expired" || conn === "disconnected") {
      el.connectionBanner.classList.add("status-banner-expired");
      el.connectionBannerBadge.textContent =
        conn === "disconnected" ? "AUTH REQUIRED" : "SESSION EXPIRED";
      const staleNote = meta.is_stale
        ? " Cached events below may be stale."
        : "";
      el.connectionBannerText.textContent = `${meta.status_message}${staleNote}`;
    } else if (meta.is_stale || conn === "stale" || conn === "error") {
      el.connectionBanner.classList.add("status-banner-stale");
      el.connectionBannerBadge.textContent = "STALE DATA";
      el.connectionBannerText.textContent = meta.status_message;
    } else {
      el.connectionBanner.classList.add("status-banner-connected");
      el.connectionBannerBadge.textContent = "LIVE AWS";
      const stats = meta.sync_stats || {};
      el.connectionBannerText.textContent =
        `${meta.status_message} Cached events: ${formatNumber(stats.total_cached || 0)} ` +
        `(Pages: ${stats.pages_fetched || 0}, Rate Limit: <2 req/s per region).`;
    }
  }

  function syncSelectOptions(selectEl, values, defaultLabel) {
    const currentValue = selectEl.value || "All";
    selectEl.innerHTML = "";
    const defaultOpt = document.createElement("option");
    defaultOpt.value = "All";
    defaultOpt.textContent = defaultLabel;
    selectEl.appendChild(defaultOpt);

    values.forEach((val) => {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = val;
      selectEl.appendChild(opt);
    });

    if (values.includes(currentValue)) {
      selectEl.value = currentValue;
    } else {
      selectEl.value = "All";
    }
  }

  function populateFilterDropdowns(filterOptions) {
    if (!filterOptions) return;
    syncSelectOptions(el.filterSeverity, filterOptions.severities || [], "All Severities");
    syncSelectOptions(el.filterCategory, filterOptions.categories || [], "All Categories");
    syncSelectOptions(el.filterService, filterOptions.services || [], "All Services");
    syncSelectOptions(el.filterUserType, filterOptions.user_types || [], "All Identities");

    if (!filterOptionsPopulated && filterOptions.date_bounds) {
      const { min, max } = filterOptions.date_bounds;
      el.filterStartDate.min = min || "";
      el.filterEndDate.min = min || "";
      el.filterStartDate.max = max || "";
      el.filterEndDate.max = max || "";
      filterOptionsPopulated = true;
    }
  }

  function renderWarnings(warnings) {
    if (!warnings || warnings.length === 0) {
      el.warningsBanner.hidden = true;
      el.warningsList.innerHTML = "";
      return;
    }
    el.warningsBanner.hidden = false;
    el.warningsList.innerHTML = warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("");
  }

  function renderKpis(kpis) {
    el.kpiTotal.textContent = formatNumber(kpis.total_events);
    if (kpis.total_events !== kpis.unfiltered_total) {
      el.kpiTotalSub.textContent = `Filtered from ${formatNumber(kpis.unfiltered_total)} total events`;
    } else {
      el.kpiTotalSub.textContent =
        state.mode === "live"
          ? `Synced CloudTrail events (${state.region})`
          : "All parsed CloudTrail events";
    }

    el.kpiHighRisk.textContent = formatNumber(kpis.high_risk_events);
    el.kpiHighRiskSub.textContent = `Critical: ${formatNumber(kpis.critical_events)} · High: ${formatNumber(kpis.high_events)}`;

    el.kpiFailedLogins.textContent = formatNumber(kpis.failed_logins);
    el.kpiFailedSub.textContent = `Access Denied: ${formatNumber(kpis.access_denied_events)}`;

    el.kpiServices.textContent = formatNumber(kpis.active_services);
    el.kpiServicesSub.textContent = `Root Events: ${formatNumber(kpis.root_events)}`;
  }

  function renderTimelineChart(timeline) {
    const ctx = document.getElementById("timelineChart");
    if (!ctx || typeof Chart === "undefined") return;

    const granularityLabel = timeline.granularity === "hour" ? "Hourly (UTC)" : "Daily (UTC)";
    el.timelineGranularity.textContent = granularityLabel;

    if (charts.timeline) {
      charts.timeline.destroy();
    }

    charts.timeline = new Chart(ctx, {
      type: "bar",
      data: {
        labels: timeline.labels || [],
        datasets: [
          {
            label: "High / Critical Risk",
            data: timeline.high_risk || [],
            backgroundColor: "rgba(239, 68, 68, 0.85)",
            borderColor: "#ef4444",
            borderWidth: 1,
            borderRadius: 4,
            order: 1,
          },
          {
            label: "Medium Risk",
            data: timeline.medium_risk || [],
            backgroundColor: "rgba(245, 158, 11, 0.78)",
            borderColor: "#f59e0b",
            borderWidth: 1,
            borderRadius: 4,
            order: 2,
          },
          {
            label: "Total Events",
            data: timeline.total || [],
            type: "line",
            borderColor: "#22d3ee",
            backgroundColor: "rgba(34, 211, 238, 0.12)",
            borderWidth: 2,
            pointRadius: 2.5,
            tension: 0.25,
            fill: true,
            order: 0,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: {
            labels: { color: "#9fb0cc", boxWidth: 12, font: { size: 11 } },
          },
        },
        scales: {
          x: {
            ticks: { color: "#6c7f9e", maxRotation: 35, autoSkip: true, maxTicksLimit: 12 },
            grid: { color: "rgba(30, 45, 74, 0.45)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#6c7f9e" },
            grid: { color: "rgba(30, 45, 74, 0.45)" },
          },
        },
      },
    });
  }

  function renderRiskChart(riskDistribution) {
    const ctx = document.getElementById("riskChart");
    if (!ctx || typeof Chart === "undefined") return;

    const labels = Object.keys(riskDistribution || {});
    const values = labels.map((label) => riskDistribution[label]);
    const colors = labels.map((label) => SEVERITY_COLORS[label] || "#64748b");

    if (charts.risk) {
      charts.risk.destroy();
    }

    charts.risk = new Chart(ctx, {
      type: "doughnut",
      data: {
        labels,
        datasets: [
          {
            data: values,
            backgroundColor: colors,
            borderColor: "#0d1424",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "62%",
        onClick: (_event, elements) => {
          if (!elements || elements.length === 0) return;
          const clickedSeverity = labels[elements[0].index];
          state.severity = state.severity === clickedSeverity ? "All" : clickedSeverity;
          el.filterSeverity.value = state.severity;
          state.page = 1;
          loadDashboard();
        },
        plugins: {
          legend: {
            position: "right",
            labels: { color: "#cbd5e1", boxWidth: 12, padding: 12, font: { size: 11 } },
          },
        },
      },
    });
  }

  function renderServicesChart(topServices) {
    const ctx = document.getElementById("servicesChart");
    if (!ctx || typeof Chart === "undefined") return;

    const labels = (topServices || []).map((item) => item.service);
    const values = (topServices || []).map((item) => item.count);

    if (charts.services) {
      charts.services.destroy();
    }

    charts.services = new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Events",
            data: values,
            backgroundColor: "rgba(59, 130, 246, 0.8)",
            borderColor: "#3b82f6",
            borderWidth: 1,
            borderRadius: 4,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        onClick: (_event, elements) => {
          if (!elements || elements.length === 0) return;
          const clickedService = labels[elements[0].index];
          state.service = state.service === clickedService ? "All" : clickedService;
          el.filterService.value = state.service;
          state.page = 1;
          loadDashboard();
        },
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            beginAtZero: true,
            ticks: { color: "#6c7f9e" },
            grid: { color: "rgba(30, 45, 74, 0.45)" },
          },
          y: {
            ticks: { color: "#cbd5e1", font: { size: 11 } },
            grid: { display: false },
          },
        },
      },
    });
  }

  function renderEventsTable(events, pagination) {
    const total = pagination.total_items;
    const startIdx = total === 0 ? 0 : (pagination.page - 1) * pagination.page_size + 1;
    const endIdx = Math.min(total, pagination.page * pagination.page_size);

    el.tableCountSummary.textContent =
      total === 0
        ? "No events match the current view"
        : `Showing ${formatNumber(startIdx)}–${formatNumber(endIdx)} of ${formatNumber(total)} matching events (click any row to inspect)`;

    el.paginationInfo.textContent = `Page ${pagination.page} of ${pagination.total_pages}`;
    el.btnPrevPage.disabled = pagination.page <= 1;
    el.btnNextPage.disabled = pagination.page >= pagination.total_pages;

    if (!events || events.length === 0) {
      el.eventsTbody.innerHTML =
        '<tr><td colspan="9" class="empty-cell">No CloudTrail events available for the selected mode and filters.</td></tr>';
      return;
    }

    el.eventsTbody.innerHTML = events
      .map((ev) => {
        const statusHtml = ev.errorCode
          ? `<span class="status-err">${escapeHtml(ev.errorCode)}</span>`
          : `<span class="status-ok">${ev.readOnly === false ? "Write OK" : "Read OK"}</span>`;

        return `
          <tr data-event-id="${escapeHtml(ev.eventID)}">
            <td class="mono">${escapeHtml(ev.eventTime)}</td>
            <td><span class="${severityBadgeClass(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
            <td>${escapeHtml(ev.risk_category)}</td>
            <td>
              <span class="mono">${escapeHtml(ev.eventName)}</span>
              <span class="sub-meta">${escapeHtml(ev.awsRegion)}</span>
            </td>
            <td class="mono">${escapeHtml(ev.service)}</td>
            <td>
              <span>${escapeHtml(ev.actor)}</span>
              <span class="sub-meta">${escapeHtml(ev.userType)}</span>
            </td>
            <td class="mono">${escapeHtml(ev.sourceIPAddress)}</td>
            <td>${statusHtml}</td>
            <td class="reason-cell">${escapeHtml(ev.risk_reason)}</td>
          </tr>
        `;
      })
      .join("");
  }

  function updateSortIndicators() {
    document.querySelectorAll(".sort-btn").forEach((btn) => {
      const indicator = btn.querySelector(".sort-indicator");
      if (!indicator) return;
      if (btn.dataset.sort === state.sort_by) {
        indicator.textContent = state.sort_dir === "asc" ? "▲" : "▼";
      } else {
        indicator.textContent = "";
      }
    });
  }

  async function loadDashboard() {
    updateModeControlsUi();
    const params = buildQueryParams(true);
    try {
      const response = await fetch(`/api/dashboard?${params.toString()}`);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data = await response.json();

      renderConnectionMeta(data.meta);
      renderWarnings(data.meta.warnings);
      populateFilterDropdowns(data.summary.filter_options);
      renderKpis(data.summary.kpis);
      renderTimelineChart(data.summary.timeline);
      renderRiskChart(data.summary.risk_distribution);
      renderServicesChart(data.summary.top_services);
      renderEventsTable(data.events, data.pagination);
      updateSortIndicators();
    } catch (err) {
      renderWarnings([`Failed to load dashboard telemetry: ${err.message}`]);
    }
  }

  async function openEventDetail(eventId) {
    el.eventModal.hidden = false;
    el.modalEventTitle.textContent = "Loading event...";
    el.modalEventSubtitle.textContent = eventId;
    el.modalEventBody.innerHTML = "<p>Fetching normalized event and raw CloudTrail record...</p>";

    try {
      const params = new URLSearchParams({ mode: state.mode, region: state.region });
      const response = await fetch(
        `/api/events/${encodeURIComponent(eventId)}?${params.toString()}`
      );
      if (!response.ok) {
        throw new Error(`Event not found (HTTP ${response.status})`);
      }
      const { event } = await response.json();

      el.modalSeverityBadge.className = severityBadgeClass(event.severity);
      el.modalSeverityBadge.textContent = `${event.severity} · ${event.risk_category}`;
      el.modalEventTitle.textContent = `${event.eventName} (${event.service})`;
      el.modalEventSubtitle.textContent = `Event ID: ${event.eventID} · ${event.eventTime}`;

      const rulesHtml = (event.triggered_rules || [])
        .map(
          (r) => `
          <div class="rule-card">
            <div class="rule-card-head">
              <span class="${severityBadgeClass(r.severity)}">${escapeHtml(r.severity)}</span>
              <span class="mono">${escapeHtml(r.rule_id)}</span>
              <strong>${escapeHtml(r.title)}</strong>
            </div>
          </div>`
        )
        .join("");

      el.modalEventBody.innerHTML = `
        <div class="advisory-banner" style="margin-bottom: 14px;">
          <span class="advisory-badge">ASSESSMENT</span>
          <span>${escapeHtml(event.risk_reason)}</span>
        </div>

        <div class="detail-grid">
          <div class="detail-item"><strong>Actor / Identity</strong><span>${escapeHtml(event.actor)} (${escapeHtml(event.userType)})</span></div>
          <div class="detail-item"><strong>Event Source &amp; Region</strong><span class="mono">${escapeHtml(event.eventSource)} · ${escapeHtml(event.awsRegion)}</span></div>
          <div class="detail-item"><strong>Source IP</strong><span class="mono">${escapeHtml(event.sourceIPAddress)}</span></div>
          <div class="detail-item"><strong>Access Mode / Account</strong><span>${event.readOnly === false ? "Write / Mutating" : "Read-Only"} · Account ${escapeHtml(event.accountId || "Unknown")}</span></div>
          <div class="detail-item"><strong>Error Code</strong><span class="mono">${escapeHtml(event.errorCode || "None")}</span></div>
          <div class="detail-item"><strong>User Agent</strong><span class="mono">${escapeHtml(event.userAgent || "N/A")}</span></div>
        </div>

        ${event.errorMessage ? `<div class="warning-banner" style="margin-bottom:14px;"><strong>Error Message:</strong> ${escapeHtml(event.errorMessage)}</div>` : ""}

        <div class="detail-section-title">Triggered Classification Rules</div>
        <div class="rule-list">${rulesHtml}</div>

        <div class="detail-section-title">Raw CloudTrail JSON Record</div>
        <pre class="code-block">${escapeHtml(JSON.stringify(event.rawEvent, null, 2))}</pre>
      `;
    } catch (err) {
      el.modalEventBody.innerHTML = `<div class="warning-banner">${escapeHtml(err.message)}</div>`;
    }
  }

  async function openRulesModal() {
    el.rulesModal.hidden = false;
    try {
      const response = await fetch("/api/rules");
      const data = await response.json();
      el.modalRulesBody.innerHTML = `
        <div class="rule-list">
          ${(data.rules || [])
            .map(
              (r) => `
            <div class="rule-card">
              <div class="rule-card-head">
                <span class="${severityBadgeClass(r.severity)}">${escapeHtml(r.severity)}</span>
                <span class="mono">${escapeHtml(r.rule_id)}</span>
                <strong>${escapeHtml(r.title)}</strong>
                <span class="pill">${escapeHtml(r.category)}</span>
              </div>
              <p>${escapeHtml(r.description)}</p>
            </div>
          `
            )
            .join("")}
        </div>
      `;
    } catch (err) {
      el.modalRulesBody.innerHTML = `<div class="warning-banner">Unable to load rules: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function handleManualRefresh(isAuto = false) {
    if (syncInFlight) return;
    syncInFlight = true;
    el.btnRefresh.disabled = true;
    el.refreshSpinner.hidden = false;
    filterOptionsPopulated = false;
    if (!isAuto) {
      countdownSeconds = AUTO_REFRESH_INTERVAL_SEC;
    }

    try {
      const params = new URLSearchParams({ mode: state.mode, region: state.region });
      await fetch(`/api/refresh?${params.toString()}`, { method: "POST" });
      await loadDashboard();
    } finally {
      syncInFlight = false;
      el.btnRefresh.disabled = false;
      el.refreshSpinner.hidden = true;
      if (state.mode === "live") {
        countdownSeconds = AUTO_REFRESH_INTERVAL_SEC;
        el.metaAutoRefresh.textContent = `Auto-Sync: ${countdownSeconds}s`;
      }
    }
  }

  function handleExportCsv() {
    const params = buildQueryParams(false);
    window.location.href = `/api/export.csv?${params.toString()}`;
  }

  function resetFilters(reload = true) {
    state.search = "";
    state.severity = "All";
    state.category = "All";
    state.service = "All";
    state.user_type = "All";
    state.read_only = "all";
    state.start_date = "";
    state.end_date = "";
    state.page = 1;

    el.filterSearch.value = "";
    el.filterSeverity.value = "All";
    el.filterCategory.value = "All";
    el.filterService.value = "All";
    el.filterUserType.value = "All";
    el.filterReadOnly.value = "all";
    el.filterStartDate.value = "";
    el.filterEndDate.value = "";
    if (reload) {
      loadDashboard();
    }
  }

  function switchMode(newMode) {
    if (state.mode === newMode) return;
    state.mode = newMode;
    filterOptionsPopulated = false;
    resetFilters(false);
    if (newMode === "live") {
      startAutoRefreshTimer();
    } else {
      stopAutoRefreshTimer();
    }
    loadDashboard();
  }

  function bindEvents() {
    el.btnModeOffline.addEventListener("click", () => switchMode("offline"));
    el.btnModeLive.addEventListener("click", () => switchMode("live"));

    el.selectRegion.addEventListener("change", () => {
      state.region = el.selectRegion.value || "ap-south-1";
      filterOptionsPopulated = false;
      resetFilters(false);
      countdownSeconds = AUTO_REFRESH_INTERVAL_SEC;
      loadDashboard();
    });

    el.filterSearch.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.search = el.filterSearch.value;
        state.page = 1;
        loadDashboard();
      }, 250);
    });

    const filterBindings = [
      [el.filterSeverity, "severity"],
      [el.filterCategory, "category"],
      [el.filterService, "service"],
      [el.filterUserType, "user_type"],
      [el.filterReadOnly, "read_only"],
      [el.filterStartDate, "start_date"],
      [el.filterEndDate, "end_date"],
    ];

    filterBindings.forEach(([inputEl, key]) => {
      inputEl.addEventListener("change", () => {
        state[key] = inputEl.value;
        state.page = 1;
        loadDashboard();
      });
    });

    el.filterPageSize.addEventListener("change", () => {
      state.page_size = Number(el.filterPageSize.value) || 25;
      state.page = 1;
      loadDashboard();
    });

    document.querySelectorAll(".sort-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const col = btn.dataset.sort;
        if (state.sort_by === col) {
          state.sort_dir = state.sort_dir === "desc" ? "asc" : "desc";
        } else {
          state.sort_by = col;
          state.sort_dir = "desc";
        }
        state.page = 1;
        loadDashboard();
      });
    });

    el.eventsTbody.addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-event-id]");
      if (row) {
        openEventDetail(row.dataset.eventId);
      }
    });

    el.btnPrevPage.addEventListener("click", () => {
      if (state.page > 1) {
        state.page -= 1;
        loadDashboard();
      }
    });

    el.btnNextPage.addEventListener("click", () => {
      state.page += 1;
      loadDashboard();
    });

    el.btnClearFilters.addEventListener("click", () => resetFilters(true));
    el.btnRefresh.addEventListener("click", () => handleManualRefresh(false));
    el.btnExport.addEventListener("click", handleExportCsv);
    el.btnRules.addEventListener("click", openRulesModal);

    el.btnCloseEventModal.addEventListener("click", () => {
      el.eventModal.hidden = true;
    });
    el.btnCloseRulesModal.addEventListener("click", () => {
      el.rulesModal.hidden = true;
    });

    [el.eventModal, el.rulesModal].forEach((modal) => {
      modal.addEventListener("click", (event) => {
        if (event.target === modal) {
          modal.hidden = true;
        }
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        el.eventModal.hidden = true;
        el.rulesModal.hidden = true;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    updateModeControlsUi();
    if (state.mode === "live") {
      startAutoRefreshTimer();
    }
    loadDashboard();
  });
})();
