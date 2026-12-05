/*
 * dashboard.js - draws the dashboard from the JSON built by dashboard_data.py.
 * IPs, ports and attack names originate in uploaded files, so everything that goes into the page is
 * inserted with textContent / dataset (never innerHTML).
 */
(function () {
    if (typeof dashboardData === "undefined" || typeof Chart === "undefined") return;

    const C = { green: "#00e5a0", red: "#ff5a63", blue: "#3fb1ff", yellow: "#ffcc4d", purple: "#b58cff",
                orange: "#ff9f43", pink: "#ff7ab6", grid: "rgba(255,255,255,0.06)", text: "#8b98a5" };
    const TYPE_COLORS = { "Normal": C.green, "Port Scan": C.blue, "DoS": C.red, "Brute Force": C.yellow,
                          "Data Exfiltration": C.purple, "Unknown Anomaly": C.orange, "Other Attack": C.pink, "Anomaly": C.red };
    const FALLBACK = [C.blue, C.red, C.yellow, C.purple, C.orange, C.pink];
    const typeColor = (name, i) => TYPE_COLORS[name] || FALLBACK[i % FALLBACK.length];
    const SERVICES = { 21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB",
                       3306: "MySQL", 3389: "RDP", 8080: "HTTP-alt" };
    const alpha = (hex, a) => { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };

    Chart.defaults.color = C.text;
    Chart.defaults.font.family = "Segoe UI, Roboto, Helvetica, Arial, sans-serif";
    Chart.defaults.plugins.tooltip.backgroundColor = "#0b0f14";
    Chart.defaults.plugins.tooltip.borderColor = "#22303c";
    Chart.defaults.plugins.tooltip.borderWidth = 1;
    Chart.defaults.plugins.tooltip.padding = 10;
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
    Chart.defaults.plugins.legend.labels.boxWidth = 8;

    const charts = {};
    function make(id, cfg) {
        const canvas = document.getElementById(id);
        if (!canvas) return;
        if (charts[id]) charts[id].destroy();
        charts[id] = new Chart(canvas, cfg);
    }
    const scale = (extra) => Object.assign({ grid: { color: C.grid }, ticks: { color: C.text } }, extra || {});
    const $ = (id) => document.getElementById(id);

    function countUp(node, to, suffix) {
        const from = Number(node.dataset.v || 0), t0 = performance.now(), dur = 650;
        node.dataset.v = to;
        const step = (now) => {
            const p = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - p, 3);
            node.textContent = Math.round(from + (to - from) * e).toLocaleString() + (suffix || "");
            if (p < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
    }

    // ---------- KPI cards ----------
    function sparkline(id, values, color) {
        make(id, { type: "line",
            data: { labels: values.map((_, i) => i), datasets: [{ data: values, borderColor: color, borderWidth: 1.6, pointRadius: 0,
                    tension: 0.35, fill: true, backgroundColor: alpha(color, 0.12) }] },
            options: { responsive: true, maintainAspectRatio: false, animation: false, events: [],
                plugins: { legend: { display: false }, tooltip: { enabled: false } },
                scales: { x: { display: false }, y: { display: false, beginAtZero: true } } } });
    }
    function renderKpis(d) {
        const k = d.kpis;
        countUp($("kTotal"), k.total); countUp($("kAnom"), k.anomalies);
        countUp($("kHigh"), k.high_risk); countUp($("kAtt"), k.unique_attackers);
        $("kAvg").textContent = "avg anomaly risk " + k.avg_risk;
        $("kOpen").textContent = d.open_alerts + " open alert" + (d.open_alerts === 1 ? "" : "s");
        sparkline("sparkTotal", d.timeline.total, C.blue);
        sparkline("sparkAnom", d.timeline.anomalies, C.red);
        $("gaugeVal").textContent = k.anomaly_rate + "%";
        const rate = Math.min(100, k.anomaly_rate), col = rate < 15 ? C.green : rate < 35 ? C.yellow : C.red;
        make("chartGauge", { type: "doughnut",
            data: { datasets: [{ data: [rate, 100 - rate], backgroundColor: [col, "rgba(255,255,255,0.07)"], borderWidth: 0, borderRadius: 4 }] },
            options: { responsive: true, maintainAspectRatio: false, rotation: -90, circumference: 180, cutout: "78%", animation: { duration: 700 },
                plugins: { legend: { display: false }, tooltip: { enabled: false } } } });
    }

    // ---------- timeline ----------
    function renderTimeline(d) {
        const t = d.timeline, types = Object.keys(t.by_type);
        $("timelineNote").textContent = t.bucket === "hour" ? "per hour" : "per day";
        const sets = types.map((name, i) => ({ type: "bar", label: name, data: t.by_type[name], stack: "a",
            backgroundColor: typeColor(name, i), borderRadius: 2, yAxisID: "y", order: 2 }));
        sets.push({ type: "line", label: "All traffic", data: t.total, borderColor: "rgba(230,237,243,0.75)", borderWidth: 1.5,
            borderDash: [5, 4], pointRadius: 0, tension: 0.3, yAxisID: "y1", order: 1 });
        make("chartTimeline", { data: { labels: t.labels, datasets: sets },
            options: { responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
                plugins: { legend: { position: "bottom" } },
                scales: { x: scale({ stacked: true, grid: { display: false }, ticks: { color: C.text, maxTicksLimit: 12, maxRotation: 0 } }),
                          y: scale({ stacked: true, beginAtZero: true, title: { display: true, text: "Anomalies", color: C.text } }),
                          y1: scale({ position: "right", beginAtZero: true, grid: { drawOnChartArea: false },
                                      title: { display: true, text: "All flows", color: C.text } }) } } });
    }

    // ---------- small charts ----------
    function renderTypes(d) {
        const names = Object.keys(d.attack_types), vals = names.map(n => d.attack_types[n]), sum = vals.reduce((a, b) => a + b, 0);
        make("chartTypes", { type: "doughnut",
            data: { labels: names, datasets: [{ data: vals, backgroundColor: names.map(typeColor), borderWidth: 0, hoverOffset: 6 }] },
            options: { responsive: true, maintainAspectRatio: false, cutout: "62%",
                plugins: { legend: { position: "bottom" },
                    tooltip: { callbacks: { label: (c) => ` ${c.label}: ${c.parsed} (${sum ? Math.round(100 * c.parsed / sum) : 0}%)` } } } } });
    }
    function renderHist(d) {
        const h = d.risk_hist;
        make("chartHist", { type: "bar",
            data: { labels: h.labels, datasets: [
                { label: "Normal", data: h.normal, backgroundColor: alpha(C.green, 0.8), borderRadius: 3 },
                { label: "Anomaly", data: h.anomaly, backgroundColor: alpha(C.red, 0.9), borderRadius: 3 }] },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom" } },
                scales: { x: scale({ stacked: true, grid: { display: false }, title: { display: true, text: "Risk score", color: C.text } }),
                          y: scale({ stacked: true, beginAtZero: true }) } } });
    }
    function renderProto(d) {
        const p = d.protocols;
        make("chartProto", { type: "bar",
            data: { labels: p.map(x => x.protocol), datasets: [
                { label: "Normal", data: p.map(x => x.total - x.anomalies), backgroundColor: alpha(C.blue, 0.85), borderRadius: 3 },
                { label: "Anomaly", data: p.map(x => x.anomalies), backgroundColor: alpha(C.red, 0.9), borderRadius: 3 }] },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom" } },
                scales: { x: scale({ stacked: true, grid: { display: false } }), y: scale({ stacked: true, beginAtZero: true }) } } });
    }
    function renderTalkers(d) {
        const t = d.top_talkers;
        make("chartTalkers", { type: "bar",
            data: { labels: t.map(x => x.src_ip), datasets: [
                { label: "Normal flows", data: t.map(x => x.flows - x.anomalies), backgroundColor: alpha(C.blue, 0.85), borderRadius: 3 },
                { label: "Anomalous flows", data: t.map(x => x.anomalies), backgroundColor: alpha(C.red, 0.9), borderRadius: 3 }] },
            options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom" } },
                scales: { x: scale({ stacked: true, beginAtZero: true }), y: scale({ stacked: true, grid: { display: false } }) } } });
    }
    function renderPorts(d) {
        const p = d.top_ports;
        make("chartPorts", { type: "bar",
            data: { labels: p.map(x => SERVICES[x.port] ? `${x.port} (${SERVICES[x.port]})` : String(x.port)),
                    datasets: [{ label: "Anomalous flows", data: p.map(x => x.attacks), borderRadius: 4,
                                 backgroundColor: p.map((_, i) => alpha(C.red, Math.max(0.35, 0.95 - i * 0.07))) }] },
            options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
                scales: { x: scale({ beginAtZero: true }), y: scale({ grid: { display: false } }) } } });
    }
    function renderScatter(d) {
        const names = Object.keys(d.scatter).sort((a, b) => (b === "Normal") - (a === "Normal"));   // Normal first, so attacks are drawn on top
        make("chartScatter", { type: "scatter",
            data: { datasets: names.map((n, i) => ({ label: n, data: d.scatter[n], pointRadius: n === "Normal" ? 2.5 : 3.5,
                backgroundColor: alpha(typeColor(n, i), n === "Normal" ? 0.28 : 0.75), borderColor: "transparent" })) },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom" },
                    tooltip: { callbacks: { label: (c) => ` ${c.dataset.label}: ${c.raw.x} packets, ${c.raw.y.toLocaleString()} bytes` } } },
                scales: { x: scale({ type: "logarithmic", title: { display: true, text: "Packets", color: C.text } }),
                          y: scale({ type: "logarithmic", title: { display: true, text: "Bytes", color: C.text } }) } } });
    }
    function renderRadar(d) {
        const names = Object.keys(d.radar.datasets);
        make("chartRadar", { type: "radar",
            data: { labels: d.radar.labels, datasets: names.map((n, i) => ({ label: n, data: d.radar.datasets[n],
                borderColor: typeColor(n, i), backgroundColor: alpha(typeColor(n, i), 0.12), borderWidth: 1.8, pointRadius: 2 })) },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom" } },
                scales: { r: { min: 0, max: 100, grid: { color: C.grid }, angleLines: { color: C.grid },
                               pointLabels: { color: "#c5d0da", font: { size: 12 } }, ticks: { display: false } } } } });
    }

    // ---------- heatmap (plain DOM grid) ----------
    function renderHeatmap(d) {
        const box = $("heatmap"), h = d.heatmap;
        box.replaceChildren();
        const add = (cls, text) => { const e = document.createElement("div"); e.className = cls; if (text !== undefined) e.textContent = text; box.appendChild(e); return e; };
        add("hm-corner");
        for (let hr = 0; hr < 24; hr++) add("hm-hour", hr % 3 === 0 ? String(hr).padStart(2, "0") : "");
        h.days.forEach((day, di) => {
            add("hm-day", day);
            for (let hr = 0; hr < 24; hr++) {
                const v = h.grid[di][hr], cell = add("hm-cell");
                cell.style.background = v ? alpha(C.red, 0.12 + 0.88 * v / h.max) : "rgba(255,255,255,0.04)";
                cell.title = `${day} ${String(hr).padStart(2, "0")}:00 - ${v} anomal${v === 1 ? "y" : "ies"}`;
            }
        });
    }

    // ---------- recent alerts ----------
    function renderAlerts(d) {
        const body = $("alertRows"); body.replaceChildren();
        if (!d.recent_alerts.length) {
            const tr = document.createElement("tr"), td = document.createElement("td");
            td.colSpan = 9; td.textContent = "No alerts yet."; td.style.color = C.text; tr.appendChild(td); body.appendChild(tr); return;
        }
        d.recent_alerts.forEach(a => {
            const tr = document.createElement("tr");
            [a.created_at, a.src_ip, a.dst_ip, a.dst_port, a.protocol].forEach(v => { const td = document.createElement("td"); td.textContent = v; tr.appendChild(td); });
            const t1 = document.createElement("td"), b1 = document.createElement("span");
            b1.className = "badge badge-attack"; b1.textContent = a.attack_type; t1.appendChild(b1); tr.appendChild(t1);
            const t2 = document.createElement("td"); t2.textContent = a.risk_score; tr.appendChild(t2);
            const t3 = document.createElement("td"), b3 = document.createElement("span");
            b3.className = "badge badge-" + String(a.risk_level).toLowerCase(); b3.textContent = a.risk_level; t3.appendChild(b3); tr.appendChild(t3);
            const t4 = document.createElement("td"); t4.textContent = a.status; tr.appendChild(t4);
            body.appendChild(tr);
        });
    }

    function renderAll(d) {
        renderKpis(d); renderTimeline(d); renderTypes(d); renderHist(d); renderProto(d); renderHeatmap(d);
        renderTalkers(d); renderPorts(d); renderScatter(d); renderRadar(d); renderAlerts(d);
        $("updatedAt").textContent = "Updated " + new Date().toLocaleTimeString();
    }

    // ---------- controls ----------
    let currentRange = typeof dashboardRange === "string" ? dashboardRange : "all", timer = null;
    async function refresh() {
        try {
            const r = await fetch(`${dashboardApi}?range=${encodeURIComponent(currentRange)}`, { headers: { Accept: "application/json" } });
            const j = await r.json();
            if (!j.success) throw new Error(j.error || "request failed");
            if (j.data.empty) { location.reload(); return; }
            renderAll(j.data);
        } catch (e) { $("updatedAt").textContent = "Refresh failed - " + e.message; }
    }
    document.querySelectorAll("#rangeSeg button").forEach(b => b.addEventListener("click", () => {
        const u = new URL(location.href); u.searchParams.set("range", b.dataset.range); location.href = u.toString();
    }));
    $("refreshBtn").addEventListener("click", refresh);
    $("autoRefresh").addEventListener("change", (e) => {
        clearInterval(timer);
        if (e.target.checked) timer = setInterval(() => { if (!document.hidden) refresh(); }, 30000);
    });

    renderAll(dashboardData);
})();
