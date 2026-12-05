/* evaluation.js - charts for the Evaluation page (uses `evalMetrics` from the template). */
const C = { green: "#00e5a0", red: "#ff5a63", blue: "#3fb1ff", yellow: "#ffcc4d",
            grid: "rgba(255,255,255,0.06)", text: "#8b98a5" };
Chart.defaults.color = C.text;
Chart.defaults.font.family = "Segoe UI, Roboto, sans-serif";
const axes = (extra = {}) => ({
    x: { grid: { color: C.grid }, ticks: { color: C.text }, ...(extra.x || {}) },
    y: { grid: { color: C.grid }, ticks: { color: C.text }, ...(extra.y || {}) },
});

// 1. ROC curves
const roc = evalMetrics.binary.roc;
const toPts = r => r.fpr.map((x, i) => ({ x, y: r.tpr[i] }));
new Chart(document.getElementById("chartRoc"), {
    type: "line",
    data: { datasets: [
        { label: `Random Forest (AUC ${evalMetrics.binary.random_forest.roc_auc})`, data: toPts(roc.random_forest),
          borderColor: C.green, pointRadius: 0, borderWidth: 2, tension: 0 },
        { label: `Isolation Forest (AUC ${evalMetrics.binary.isolation_forest.roc_auc})`, data: toPts(roc.isolation_forest),
          borderColor: C.blue, pointRadius: 0, borderWidth: 2, tension: 0 },
        { label: "Chance", data: [{ x: 0, y: 0 }, { x: 1, y: 1 }],
          borderColor: C.text, borderDash: [6, 6], pointRadius: 0, borderWidth: 1 },
    ] },
    options: {
        maintainAspectRatio: false, parsing: false,
        scales: axes({ x: { type: "linear", min: 0, max: 1, title: { display: true, text: "False positive rate", color: C.text } },
                       y: { min: 0, max: 1, title: { display: true, text: "True positive rate", color: C.text } } }),
    },
});

// 2. per-class precision / recall / F1
const labels = evalMetrics.attack_type.labels;
const pc = evalMetrics.attack_type.per_class;
new Chart(document.getElementById("chartClass"), {
    type: "bar",
    data: { labels, datasets: [
        { label: "Precision", data: labels.map(l => pc[l].precision), backgroundColor: C.blue, borderRadius: 4 },
        { label: "Recall", data: labels.map(l => pc[l].recall), backgroundColor: C.green, borderRadius: 4 },
        { label: "F1", data: labels.map(l => pc[l]["f1-score"]), backgroundColor: C.yellow, borderRadius: 4 },
    ] },
    options: { maintainAspectRatio: false, scales: axes({ y: { min: 0, max: 1 } }) },
});

// 3. feature importance (horizontal bars)
const fi = evalMetrics.attack_type.feature_importance;
new Chart(document.getElementById("chartImportance"), {
    type: "bar",
    data: { labels: fi.map(d => d.feature), datasets: [
        { label: "Importance", data: fi.map(d => d.importance), backgroundColor: C.green, borderRadius: 4 },
    ] },
    options: { indexAxis: "y", maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: axes() },
});
