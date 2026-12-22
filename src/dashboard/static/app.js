"use strict";

// Draws the charts and keeps the page up to date. Without JavaScript, every page
// still works: the server renders all data, also as tables.

const style = getComputedStyle(document.documentElement);
const color = (name) => style.getPropertyValue(name).trim();
const readable = (name) => name.charAt(0) + name.slice(1).toLowerCase().replaceAll("_", " ");
const charts = {};

function chartData(source) {
  const element = source.getElementById("chart-data");
  return element ? JSON.parse(element.textContent) : null;
}

function drawCharts(data) {
  Chart.defaults.font.family = style.fontFamily;
  Chart.defaults.font.size = 12;
  Chart.defaults.color = color("--text-secondary");
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.animation.duration = matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 300;
  Chart.defaults.plugins.legend.display = false; // the page has its own, readable by everyone
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: color("--raised"),
    borderColor: color("--border"),
    borderWidth: 1,
    padding: 10,
    titleColor: color("--text"),
    bodyColor: color("--text"),
    boxWidth: 10,
    boxHeight: 3,
    boxPadding: 4,
  });

  const counts = { beginAtZero: true, ticks: { precision: 0, maxTicksLimit: 6 }, border: { display: false }, grid: { color: color("--grid") } };
  const names = { grid: { display: false }, border: { color: color("--axis") } };
  // A line in the color of the surface separates stacked parts.
  const part = (label, values, name) => ({
    label,
    data: values,
    backgroundColor: color(name),
    borderColor: color("--surface"),
    borderWidth: { top: 2 },
    borderSkipped: false,
    borderRadius: { topLeft: 4, topRight: 4 },
    maxBarThickness: 24,
  });
  charts.timeline = new Chart("timeline", {
    type: "bar",
    data: {
      labels: data.moments,
      datasets: [
        part("Medium and lower", data.lower, "--lower"),
        part("High", data.high, "--high"),
        part("Critical", data.critical, "--critical"),
      ],
    },
    options: {
      interaction: { mode: "index", intersect: false },
      plugins: { tooltip: { itemSort: (a, b) => b.datasetIndex - a.datasetIndex } },
      scales: {
        x: { ...names, stacked: true, ticks: { maxRotation: 0, autoSkipPadding: 12, callback: shortMoment } },
        y: { ...counts, stacked: true },
      },
    },
  });
  charts.types = new Chart("types", {
    type: "bar",
    data: {
      labels: data.types.map(readable),
      datasets: [
        {
          label: "Events",
          data: data.typeCounts,
          backgroundColor: color("--lower"),
          borderRadius: 4,
          maxBarThickness: 20,
        },
      ],
    },
    options: {
      indexAxis: "y",
      interaction: { mode: "index", axis: "y", intersect: false },
      scales: { x: counts, y: { ...names, ticks: { autoSkip: false } } },
    },
  });
}

// "2026-12-31 14:00" becomes "14:00", and "2026-12-31" becomes "12-31".
function shortMoment(value) {
  const label = this.getLabelForValue(value);
  return label.includes(" ") ? label.split(" ")[1] : label.slice(5);
}

function updateCharts(data) {
  charts.timeline.data.labels = data.moments;
  [data.lower, data.high, data.critical].forEach((values, index) => {
    charts.timeline.data.datasets[index].data = values;
  });
  charts.types.data.labels = data.types.map(readable);
  charts.types.data.datasets[0].data = data.typeCounts;
  Object.values(charts).forEach((chart) => chart.update());
}

async function refresh() {
  if (document.hidden) return;
  let response;
  try {
    // The header tells the server that nobody is necessarily at the computer.
    response = await fetch(location.href, { headers: { "X-Refresh": "1" } });
  } catch {
    document.body.classList.add("offline");
    return;
  }
  if (response.status === 401) {
    location.reload(); // the session has ended, so this shows the login page
    return;
  }
  document.body.classList.toggle("offline", !response.ok);
  if (!response.ok) return;
  // The server escaped the page, exactly as when the browser loads it directly.
  const page = new DOMParser().parseFromString(await response.text(), "text/html");
  if (document.querySelector("[data-reload-when-done]")) {
    if (!page.querySelector("[data-reload-when-done]")) location.reload();
    return;
  }
  for (const element of document.querySelectorAll("[id^=live-]")) {
    const updated = page.getElementById(element.id);
    // Not while someone uses it with the keyboard, who would lose their place.
    if (updated && !element.contains(document.activeElement)) element.replaceWith(updated);
  }
  if (charts.timeline) updateCharts(chartData(page));
}

const data = chartData(document);
if (data && window.Chart) drawCharts(data);
// The next refresh waits for the previous one, however long the server takes.
const refreshed = document.querySelector("[data-refresh]");
const pause = refreshed ? Number(refreshed.dataset.refresh) * 1000 : 0;
const repeat = () => setTimeout(() => refresh().finally(repeat), pause);
if (refreshed) repeat();
