/*
 * geo_map.js - draws attacker locations on a Leaflet map.
 * Data comes from /api/geo-map. IP strings and country names come from
 * uploaded files, so they are inserted with textContent (never innerHTML).
 */
const map = L.map("geoMap", { worldCopyJump: true }).setView([20, 10], 2);
L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    maxZoom: 8,
    attribution: "&copy; OpenStreetMap contributors",
}).addTo(map);

function riskColor(score) {
    if (score >= 70) return "#ff5a63";
    if (score >= 40) return "#ffcc4d";
    return "#00e5a0";
}

function line(parent, label, value) {
    const row = document.createElement("div");
    const b = document.createElement("strong");
    b.textContent = label + " ";
    row.appendChild(b);
    row.appendChild(document.createTextNode(value));
    parent.appendChild(row);
}

function popupFor(m) {
    const box = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = m.city ? `${m.city}, ${m.country}` : m.country;
    box.appendChild(title);
    line(box, "Attack events:", String(m.events));
    line(box, "Max risk score:", String(m.max_risk));
    const types = Object.entries(m.types).sort((a, b) => b[1] - a[1])
        .map(([t, c]) => `${t} (${c})`).join(", ");
    line(box, "Types:", types);
    const more = m.ip_count > m.ips.length ? ` +${m.ip_count - m.ips.length} more` : "";
    line(box, m.ip_count === 1 ? "Source IP:" : "Source IPs:", m.ips.join(", ") + more);
    return box;
}

fetch("/api/geo-map", { headers: { "Accept": "application/json" } })
    .then(r => r.json())
    .then(data => {
        if (!data.available) {
            document.getElementById("geoNote").textContent = data.message || "Map data unavailable.";
            return;
        }
        const s = data.summary;
        document.getElementById("statLocations").textContent = s.locations;
        document.getElementById("statEvents").textContent = data.markers.reduce((a, m) => a + m.events, 0);
        document.getElementById("statPrivate").textContent = s.skipped_private;
        document.getElementById("statUnlocated").textContent = s.unlocated;

        const maxEvents = Math.max(1, ...data.markers.map(m => m.events));
        const bounds = [];
        data.markers.forEach(m => {
            const radius = 6 + 18 * Math.sqrt(m.events / maxEvents);
            const color = riskColor(m.max_risk);
            L.circleMarker([m.lat, m.lon], {
                radius, color, weight: 1.5, fillColor: color, fillOpacity: 0.45,
            }).bindPopup(popupFor(m)).addTo(map);
            bounds.push([m.lat, m.lon]);
        });
        if (bounds.length) map.fitBounds(bounds, { padding: [40, 40], maxZoom: 5 });

        document.getElementById("geoNote").textContent = data.markers.length
            ? "Circle size = number of attack events. Colour = highest risk score seen (green < 40, yellow < 70, red ≥ 70)."
            : "No public attacker IPs to plot yet. Upload traffic that contains public source IP addresses.";

        const tbody = document.getElementById("countryRows");
        s.top_countries.forEach(c => {
            const tr = document.createElement("tr");
            [c.country, c.events].forEach(v => {
                const td = document.createElement("td");
                td.textContent = v;
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
    })
    .catch(() => {
        document.getElementById("geoNote").textContent = "Could not load map data.";
    });
