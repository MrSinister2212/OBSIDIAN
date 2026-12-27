/* ============================================================================
 * QuantumEncryptor Lab — Interactive Frontend Controller & Quantum Visualizers
 * ============================================================================ */

const state = {
  symEnc: null,
  symLastCiphertext: "",
  symGrover: null,
  symCircuitSource: "grover",
  groverMode: "coa", // 'coa' (paste any encrypted text) or 'kpa' (known P0 -> C0)
  bb84Sim: null,
  bb84Enc: null,
  qotpMode: "state",
  qotpPreset: "plus",
  qotpStateRes: null,
  qotpTextRes: null,
  rsaKeys: null,
  rsaEnc: null,
  shorRes: null,
  inspectors: {
    sym: { view: "svg", circuit: null },
    bb84: { view: "svg", circuit: null },
    qotp: { view: "svg", circuit: null },
    shor: { view: "svg", circuit: null },
    qnn: { view: "svg", circuit: null },
    aesgcm: { view: "svg", circuit: null },
    vault: { view: "svg", circuit: null },
  },
  vaultMode: "qrng_raw",
  vaultPayload: "text",
  vaultFile: null, // { b64, name, mime, size }
  vaultLastEnc: null,
  vaultLastDecFile: null,
  vaultBB84BobBits: "",
  qnnStatus: null,
  mlLayers: [
    { type: "caesar", key: "7" },
    { type: "qspn", key: "27", key_bits: 6 },
    { type: "xor_single", key: "0x6B" },
    { type: "base64", key: "" },
  ],
};

const $ = (id) => document.getElementById(id);

async function apiPost(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

function setLoading(btn, loading, loadingText) {
  if (!btn) return;
  if (loading) {
    btn.dataset.origText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `<span class="mono">${loadingText || "Simulating Qiskit circuit..."}</span>`;
  } else {
    btn.disabled = false;
    if (btn.dataset.origText) btn.innerHTML = btn.dataset.origText;
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/* ============================================================================
 * 1. INTERACTIVE SVG QUANTUM CIRCUIT RENDERER & INSPECTOR
 * ============================================================================ */

function initCircuitInspectors() {
  document.querySelectorAll(".circuit-actions").forEach((bar) => {
    const key = bar.dataset.inspector;
    bar.innerHTML = `
      <div class="pill-switch" data-view-switch="${key}">
        <button class="pill active" data-view="svg">SVG Circuit</button>
        <button class="pill" data-view="ascii">Qiskit ASCII</button>
        <button class="pill" data-view="qasm">OpenQASM 2.0</button>
      </div>
      <button class="btn btn-secondary btn-xs" data-copy-qasm="${key}">Copy QASM</button>
      <button class="btn btn-secondary btn-xs" data-dl-qasm="${key}">Download .qasm</button>
    `;

    bar.querySelectorAll("[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        bar.querySelectorAll("[data-view]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.inspectors[key].view = btn.dataset.view;
        renderCircuitInspector(key);
      });
    });

    bar.querySelector(`[data-copy-qasm="${key}"]`).addEventListener("click", async (e) => {
      const c = state.inspectors[key].circuit;
      if (!c) return;
      await navigator.clipboard.writeText(c.qasm || "");
      const orig = e.target.textContent;
      e.target.textContent = "Copied!";
      setTimeout(() => (e.target.textContent = orig), 1200);
    });

    bar.querySelector(`[data-dl-qasm="${key}"]`).addEventListener("click", () => {
      const c = state.inspectors[key].circuit;
      if (!c) return;
      const blob = new Blob([c.qasm || ""], { type: "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `${(c.name || "circuit").replace(/[^a-z0-9_-]+/gi, "_").toLowerCase()}.qasm`;
      a.click();
    });
  });
}

function setInspectorCircuit(key, circuit) {
  state.inspectors[key].circuit = circuit;
  const titleEl = $(`${key}-circuit-title`);
  if (titleEl && circuit && circuit.name) {
    titleEl.textContent = circuit.name;
  }
  renderCircuitInspector(key);
}

function renderCircuitInspector(key) {
  const container = $(`${key}-circuit-body`);
  const { view, circuit } = state.inspectors[key];
  if (!container) return;

  if (!circuit) {
    container.innerHTML = `<div class="empty-state">Run a quantum operation above to inspect its Qiskit circuit.</div>`;
    return;
  }

  const statsHtml = `
    <div class="circuit-meta-bar">
      <div class="circuit-stats">
        <span class="stat-pill">Qubits: <strong>${circuit.num_qubits}</strong></span>
        <span class="stat-pill">Clbits: <strong>${circuit.num_clbits}</strong></span>
        <span class="stat-pill">Depth: <strong>${circuit.depth}</strong></span>
        <span class="stat-pill">Total Gates: <strong>${circuit.gate_count}</strong></span>
      </div>
    </div>
    ${circuit.note ? `<div class="circuit-note">${escapeHtml(circuit.note)}</div>` : ""}
  `;

  if (view === "ascii") {
    container.innerHTML = `${statsHtml}<pre class="circuit-pre">${escapeHtml(circuit.ascii_diagram)}</pre>`;
    return;
  }
  if (view === "qasm") {
    container.innerHTML = `${statsHtml}<pre class="circuit-pre">${escapeHtml(circuit.qasm)}</pre>`;
    return;
  }

  // Interactive SVG View
  const svgMarkup = buildCircuitSVG(circuit);
  container.innerHTML = `${statsHtml}<div class="svg-circuit-scroll">${svgMarkup}</div>`;
  attachSvgTooltips(container);
}

function buildCircuitSVG(circuit) {
  const numQ = circuit.qubit_labels.length;
  const maxStep = circuit.gates.reduce((m, g) => Math.max(m, g.step), 0);
  const labelW = 92;
  const colW = 54;
  const rowH = 40;
  const padTop = 22;
  const padRight = 36;
  const width = Math.max(560, labelW + (maxStep + 1) * colW + padRight);
  const height = padTop * 2 + Math.max(1, numQ - 1) * rowH + 24;

  const yOf = (q) => padTop + 12 + q * rowH;
  const xOf = (step) => labelW + step * colW + colW / 2;

  let wires = "";
  for (let q = 0; q < numQ; q++) {
    const y = yOf(q);
    wires += `
      <text x="${labelW - 12}" y="${y + 4}" text-anchor="end" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="11">${escapeHtml(circuit.qubit_labels[q])}</text>
      <line x1="${labelW}" y1="${y}" x2="${width - 16}" y2="${y}" stroke="#263859" stroke-width="1.5" />
    `;
  }

  let elems = "";
  for (const g of circuit.gates) {
    const x = xOf(g.step);
    const tip = escapeHtml(
      `${g.label} (${g.name}) | Qubits: ${g.qubits.map((i) => circuit.qubit_labels[i]).join(", ")}${
        g.params.length ? ` | Params: ${g.params.join(", ")}` : ""
      } | Step ${g.step}`
    );

    if (g.name === "barrier") {
      const y1 = yOf(Math.min(...g.qubits)) - 14;
      const y2 = yOf(Math.max(...g.qubits)) + 14;
      elems += `<line x1="${x}" y1="${y1}" x2="${x}" y2="${y2}" stroke="#475569" stroke-width="1.5" stroke-dasharray="4 4" />`;
      continue;
    }

    if (g.name === "measure") {
      const y = yOf(g.qubits[0]);
      elems += `
        <g class="gate-node" data-tip="${tip}">
          <rect x="${x - 16}" y="${y - 14}" width="32" height="28" rx="6" fill="#0f172a" stroke="#f59e0b" stroke-width="1.6" />
          <path d="M ${x - 8} ${y + 5} A 8 8 0 0 1 ${x + 8} ${y + 5}" fill="none" stroke="#f59e0b" stroke-width="1.5" />
          <line x1="${x}" y1="${y + 5}" x2="${x + 6}" y2="${y - 6}" stroke="#f59e0b" stroke-width="1.6" />
          <circle cx="${x}" cy="${y + 5}" r="1.8" fill="#f59e0b" />
        </g>
      `;
      continue;
    }

    if (g.name === "reset") {
      const y = yOf(g.qubits[0]);
      elems += `
        <g class="gate-node" data-tip="${tip}">
          <rect x="${x - 16}" y="${y - 13}" width="32" height="26" rx="6" fill="#1e1b4b" stroke="#818cf8" stroke-width="1.4" />
          <text x="${x}" y="${y + 4}" text-anchor="middle" fill="#e0e7ff" font-family="JetBrains Mono, monospace" font-size="11" font-weight="600">|0⟩</text>
        </g>
      `;
      continue;
    }

    if (g.name === "swap") {
      const y1 = yOf(g.qubits[0]);
      const y2 = yOf(g.qubits[1]);
      elems += `
        <g class="gate-node" data-tip="${tip}">
          <line x1="${x}" y1="${y1}" x2="${x}" y2="${y2}" stroke="#22d3ee" stroke-width="1.8" />
          ${[y1, y2]
            .map(
              (yy) => `
              <line x1="${x - 6}" y1="${yy - 6}" x2="${x + 6}" y2="${yy + 6}" stroke="#22d3ee" stroke-width="2" />
              <line x1="${x + 6}" y1="${yy - 6}" x2="${x - 6}" y2="${yy + 6}" stroke="#22d3ee" stroke-width="2" />
            `
            )
            .join("")}
        </g>
      `;
      continue;
    }

    if (g.name === "cx" || g.name === "ccx" || g.name === "mcx" || g.name === "mcx_gray") {
      const controls = g.qubits.slice(0, -1);
      const target = g.qubits[g.qubits.length - 1];
      const yMin = yOf(Math.min(...g.qubits));
      const yMax = yOf(Math.max(...g.qubits));
      const yt = yOf(target);
      const color = g.name === "cx" ? "#22d3ee" : "#10b981";
      elems += `
        <g class="gate-node" data-tip="${tip}">
          <line x1="${x}" y1="${yMin}" x2="${x}" y2="${yMax}" stroke="${color}" stroke-width="1.8" />
          ${controls.map((c) => `<circle cx="${x}" cy="${yOf(c)}" r="4.8" fill="${color}" />`).join("")}
          <circle cx="${x}" cy="${yt}" r="11" fill="#050811" stroke="${color}" stroke-width="1.9" />
          <line x1="${x - 6}" y1="${yt}" x2="${x + 6}" y2="${yt}" stroke="${color}" stroke-width="1.8" />
          <line x1="${x}" y1="${yt - 6}" x2="${x}" y2="${yt + 6}" stroke="${color}" stroke-width="1.8" />
        </g>
      `;
      continue;
    }

    if (g.name === "cp" || g.name === "cz") {
      const y1 = yOf(g.qubits[0]);
      const y2 = yOf(g.qubits[1]);
      const paramLbl = g.params.length ? g.params[0] : "Z";
      elems += `
        <g class="gate-node" data-tip="${tip}">
          <line x1="${x}" y1="${y1}" x2="${x}" y2="${y2}" stroke="#a78bfa" stroke-width="1.8" />
          <circle cx="${x}" cy="${y1}" r="4.8" fill="#a78bfa" />
          <rect x="${x - 19}" y="${y2 - 12}" width="38" height="24" rx="5" fill="#1e1538" stroke="#a78bfa" stroke-width="1.5" />
          <text x="${x}" y="${y2 + 4}" text-anchor="middle" fill="#ede9fe" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="600">${escapeHtml(paramLbl)}</text>
        </g>
      `;
      continue;
    }

    // Multi-qubit custom unitary (e.g. Shor controlled modular multiplication c-U(a^k))
    if (g.category === "unitary" && g.qubits.length > 1) {
      const label = g.label || "U";
      const isControlledModMul = label.startsWith("c-U");
      if (isControlledModMul) {
        const ctrlQ = g.qubits[g.qubits.length - 1];
        const workQs = g.qubits.slice(0, -1);
        const yCtrl = yOf(ctrlQ);
        const yTop = yOf(Math.min(...workQs)) - 15;
        const yBot = yOf(Math.max(...workQs)) + 15;
        const yMid = (yTop + yBot) / 2;
        elems += `
          <g class="gate-node" data-tip="${tip}">
            <line x1="${x}" y1="${yCtrl}" x2="${x}" y2="${yTop}" stroke="#a78bfa" stroke-width="2" />
            <circle cx="${x}" cy="${yCtrl}" r="5" fill="#a78bfa" />
            <rect x="${x - 22}" y="${yTop}" width="44" height="${yBot - yTop}" rx="7" fill="url(#uGrad)" stroke="#a78bfa" stroke-width="1.6" />
            <text x="${x}" y="${yMid + 4}" text-anchor="middle" fill="#f5f3ff" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="700">${escapeHtml(label.replace("c-", ""))}</text>
          </g>
        `;
      } else {
        const yTop = yOf(Math.min(...g.qubits)) - 14;
        const yBot = yOf(Math.max(...g.qubits)) + 14;
        elems += `
          <g class="gate-node" data-tip="${tip}">
            <rect x="${x - 20}" y="${yTop}" width="40" height="${yBot - yTop}" rx="7" fill="#1e1538" stroke="#a78bfa" stroke-width="1.5" />
            <text x="${x}" y="${(yTop + yBot) / 2 + 4}" text-anchor="middle" fill="#ede9fe" font-family="JetBrains Mono, monospace" font-size="10">${escapeHtml(label.slice(0, 7))}</text>
          </g>
        `;
      }
      continue;
    }

    // Standard Single-Qubit Gates (H, X, Y, Z, S, RY, RZ, ...)
    const y = yOf(g.qubits[0]);
    const nameL = g.name.toLowerCase();
    let fill = "#16203a";
    let stroke = "#60a5fa";
    let textCol = "#eff6ff";
    if (nameL === "h") {
      fill = "#0c2b3c";
      stroke = "#22d3ee";
      textCol = "#cffafe";
    } else if (nameL === "x") {
      fill = "#2a1228";
      stroke = "#f43f5e";
      textCol = "#ffe4e6";
    } else if (nameL === "z" || nameL === "s" || nameL === "sdg") {
      fill = "#1e163a";
      stroke = "#a78bfa";
      textCol = "#ede9fe";
    }
    const shortLbl = g.params.length ? `${g.label}(${g.params[0]})` : g.label;
    const boxW = shortLbl.length > 3 ? 44 : 30;
    elems += `
      <g class="gate-node" data-tip="${tip}">
        <rect x="${x - boxW / 2}" y="${y - 13}" width="${boxW}" height="26" rx="6" fill="${fill}" stroke="${stroke}" stroke-width="1.6" />
        <text x="${x}" y="${y + 4}" text-anchor="middle" fill="${textCol}" font-family="JetBrains Mono, monospace" font-size="${shortLbl.length > 5 ? 8.5 : 11}" font-weight="700">${escapeHtml(shortLbl)}</text>
      </g>
    `;
  }

  return `
    <svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
      <defs>
        <linearGradient id="uGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#312e81" />
          <stop offset="100%" stop-color="#1e1b4b" />
        </linearGradient>
      </defs>
      ${wires}
      ${elems}
    </svg>
  `;
}

function attachSvgTooltips(container) {
  const tipEl = $("svg-tooltip");
  container.querySelectorAll(".gate-node").forEach((node) => {
    node.style.cursor = "pointer";
    node.addEventListener("mouseenter", (e) => {
      tipEl.textContent = node.dataset.tip;
      tipEl.classList.remove("hidden");
      positionTip(e);
    });
    node.addEventListener("mousemove", positionTip);
    node.addEventListener("mouseleave", () => tipEl.classList.add("hidden"));
  });

  function positionTip(e) {
    tipEl.style.left = `${Math.min(window.innerWidth - 290, e.clientX + 14)}px`;
    tipEl.style.top = `${Math.max(12, e.clientY - 36)}px`;
  }
}

/* ============================================================================
 * 2. INTERACTIVE SVG CHARTS (AMPLITUDE CURVE & PROBABILITY HISTOGRAMS)
 * ============================================================================ */

function renderAmplitudeChart(container, data) {
  const w = 540;
  const h = 230;
  const pad = { l: 46, r: 20, t: 22, b: 36 };
  const plotW = w - pad.l - pad.r;
  const plotH = h - pad.t - pad.b;
  const maxIter = Math.max(1, data[data.length - 1].iteration);

  const xOf = (it) => pad.l + (it / maxIter) * plotW;
  const yOf = (p) => pad.t + (1 - Math.min(1, Math.max(0, p))) * plotH;

  let grid = "";
  for (const v of [0, 0.25, 0.5, 0.75, 1.0]) {
    const y = yOf(v);
    grid += `
      <line x1="${pad.l}" y1="${y}" x2="${w - pad.r}" y2="${y}" stroke="#1e2d4a" stroke-dasharray="3 3" />
      <text x="${pad.l - 8}" y="${y + 4}" text-anchor="end" fill="#64748b" font-family="JetBrains Mono, monospace" font-size="10">${Math.round(v * 100)}%</text>
    `;
  }

  const theoPts = data.map((d) => `${xOf(d.iteration)},${yOf(d.theoretical_probability)}`).join(" ");
  const simPts = data.map((d) => `${xOf(d.iteration)},${yOf(d.simulated_probability)}`).join(" ");

  const dots = data
    .map((d) => {
      const cx = xOf(d.iteration);
      const cy = yOf(d.simulated_probability);
      return `
        <circle cx="${cx}" cy="${cy}" r="4.5" fill="#22d3ee" stroke="#070b14" stroke-width="1.5">
          <title>Iter ${d.iteration}: Sim ${(d.simulated_probability * 100).toFixed(2)}% | Theory ${(d.theoretical_probability * 100).toFixed(2)}%</title>
        </circle>
        <text x="${cx}" y="${h - 12}" text-anchor="middle" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="10">${d.iteration}</text>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">
      ${grid}
      <polyline points="${theoPts}" fill="none" stroke="#a78bfa" stroke-width="2" stroke-dasharray="5 4" />
      <polyline points="${simPts}" fill="none" stroke="#22d3ee" stroke-width="2.5" />
      ${dots}
      <text x="${w / 2}" y="${h - 1}" text-anchor="middle" fill="#64748b" font-size="10" font-family="JetBrains Mono, monospace">Grover Iterations (t)</text>
      <g transform="translate(${pad.l + 8}, 12)">
        <line x1="0" y1="0" x2="16" y2="0" stroke="#22d3ee" stroke-width="2.5" />
        <text x="22" y="3" fill="#cbd5e1" font-size="10" font-family="JetBrains Mono, monospace">Qiskit Simulated</text>
        <line x1="138" y1="0" x2="154" y2="0" stroke="#a78bfa" stroke-width="2" stroke-dasharray="4 3" />
        <text x="160" y="3" fill="#cbd5e1" font-size="10" font-family="JetBrains Mono, monospace">Theoretical sin²((2t+1)θ)</text>
      </g>
    </svg>
  `;
}

function renderBarChart(container, items, { labelKey, valueKey, highlightKey, subLabelKey, xTitle }) {
  const w = Math.max(540, items.length * 42 + 60);
  const h = 230;
  const pad = { l: 46, r: 16, t: 24, b: 56 };
  const plotW = w - pad.l - pad.r;
  const plotH = h - pad.t - pad.b;
  const maxVal = Math.max(0.1, ...items.map((it) => it[valueKey]));
  const barW = Math.min(34, Math.max(16, (plotW / Math.max(1, items.length)) * 0.64));
  const stepX = plotW / Math.max(1, items.length);

  let grid = "";
  for (const frac of [0, 0.25, 0.5, 0.75, 1.0]) {
    const val = maxVal * frac;
    const y = pad.t + (1 - frac) * plotH;
    grid += `
      <line x1="${pad.l}" y1="${y}" x2="${w - pad.r}" y2="${y}" stroke="#1e2d4a" stroke-dasharray="3 3" />
      <text x="${pad.l - 7}" y="${y + 4}" text-anchor="end" fill="#64748b" font-family="JetBrains Mono, monospace" font-size="10">${(val * 100).toFixed(0)}%</text>
    `;
  }

  let bars = "";
  items.forEach((it, idx) => {
    const cx = pad.l + idx * stepX + stepX / 2;
    const bh = (it[valueKey] / maxVal) * plotH;
    const y = pad.t + plotH - bh;
    const isHi = Boolean(it[highlightKey]);
    const fill = isHi ? "#10b981" : "#38bdf8";
    const stroke = isHi ? "#6ee7b7" : "#22d3ee";
    const pct = (it[valueKey] * 100).toFixed(1) + "%";
    bars += `
      <g>
        <rect x="${cx - barW / 2}" y="${y}" width="${barW}" height="${Math.max(2, bh)}" rx="4" fill="${fill}" fill-opacity="${isHi ? 0.88 : 0.45}" stroke="${stroke}" stroke-width="1.2">
          <title>${escapeHtml(String(it[labelKey]))}: ${pct}${subLabelKey ? ` (${it[subLabelKey]})` : ""}</title>
        </rect>
        <text x="${cx}" y="${y - 5}" text-anchor="middle" fill="${isHi ? "#6ee7b7" : "#94a3b8"}" font-family="JetBrains Mono, monospace" font-size="9">${pct}</text>
        <text x="${cx}" y="${pad.t + plotH + 15}" text-anchor="middle" fill="${isHi ? "#6ee7b7" : "#cbd5e1"}" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="${isHi ? 700 : 400}">${escapeHtml(String(it[labelKey]))}</text>
        ${
          subLabelKey
            ? `<text x="${cx}" y="${pad.t + plotH + 29}" text-anchor="middle" fill="#a78bfa" font-family="JetBrains Mono, monospace" font-size="9">${escapeHtml(String(it[subLabelKey]))}</text>`
            : ""
        }
      </g>
    `;
  });

  container.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">
      ${grid}
      ${bars}
      <text x="${w / 2}" y="${h - 6}" text-anchor="middle" fill="#64748b" font-size="10" font-family="JetBrains Mono, monospace">${escapeHtml(xTitle || "")}</text>
    </svg>
  `;
}

/* ============================================================================
 * 3. 3D-PROJECTED INTERACTIVE BLOCH SPHERE CANVAS RENDERER
 * ============================================================================ */

function drawBlochSphere(canvasId, coords, accentColor = "#22d3ee") {
  const canvas = $(canvasId);
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const W = canvas.width;
  const H = canvas.height;
  const cx = W / 2;
  const cy = H / 2;
  const R = 82;

  ctx.clearRect(0, 0, W, H);

  // Isometric-ish 3D projection: x forward-left, y right, z up
  const proj = (x, y, z) => {
    const px = cx + R * (y * 0.92 - x * 0.42);
    const py = cy + R * (-z * 0.95 + x * 0.34);
    return [px, py];
  };

  // Subtle sphere glow
  const grad = ctx.createRadialGradient(cx - 22, cy - 22, 10, cx, cy, R);
  grad.addColorStop(0, "rgba(34, 211, 238, 0.14)");
  grad.addColorStop(1, "rgba(15, 23, 42, 0.25)");
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, Math.PI * 2);
  ctx.fillStyle = grad;
  ctx.fill();
  ctx.strokeStyle = "#334155";
  ctx.lineWidth = 1.4;
  ctx.stroke();

  // Equator ellipse (z = 0)
  ctx.beginPath();
  for (let i = 0; i <= 72; i++) {
    const a = (i / 72) * Math.PI * 2;
    const [px, py] = proj(Math.cos(a), Math.sin(a), 0);
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.strokeStyle = "rgba(148, 163, 184, 0.32)";
  ctx.setLineDash([3, 3]);
  ctx.lineWidth = 1;
  ctx.stroke();
  ctx.setLineDash([]);

  // Prime meridian (y = 0)
  ctx.beginPath();
  for (let i = 0; i <= 72; i++) {
    const a = (i / 72) * Math.PI * 2;
    const [px, py] = proj(Math.sin(a), 0, Math.cos(a));
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.strokeStyle = "rgba(148, 163, 184, 0.18)";
  ctx.stroke();

  // Coordinate axes
  const drawAxis = (x, y, z, label, col) => {
    const [x1, y1] = proj(-x, -y, -z);
    const [x2, y2] = proj(x, y, z);
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.strokeStyle = col;
    ctx.lineWidth = 1.1;
    ctx.stroke();

    const [lx, ly] = proj(x * 1.18, y * 1.18, z * 1.18);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "11px JetBrains Mono, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, lx, ly);
  };

  drawAxis(1, 0, 0, "|+⟩ X", "rgba(148,163,184,0.45)");
  drawAxis(0, 1, 0, "|+i⟩ Y", "rgba(148,163,184,0.45)");
  drawAxis(0, 0, 1, "|0⟩ Z", "rgba(148,163,184,0.55)");

  const [lx1, ly1] = proj(0, 0, -1.16);
  ctx.fillStyle = "#64748b";
  ctx.fillText("|1⟩", lx1, ly1);

  // State Vector Arrow
  const [vx, vy] = proj(coords.x, coords.y, coords.z);
  ctx.beginPath();
  ctx.moveTo(cx, cy);
  ctx.lineTo(vx, vy);
  ctx.strokeStyle = accentColor;
  ctx.lineWidth = 3;
  ctx.stroke();

  // Glowing tip
  ctx.beginPath();
  ctx.arc(vx, vy, 5.5, 0, Math.PI * 2);
  ctx.fillStyle = accentColor;
  ctx.shadowColor = accentColor;
  ctx.shadowBlur = 12;
  ctx.fill();
  ctx.shadowBlur = 0;

  // Origin dot
  ctx.beginPath();
  ctx.arc(cx, cy, 2.5, 0, Math.PI * 2);
  ctx.fillStyle = "#e2e8f0";
  ctx.fill();
}

/* ============================================================================
 * 4. MODULE 1 HANDLERS: SYMMETRIC CIPHER + GROVER'S ALGORITHM
 * ============================================================================ */

const SAMPLE_CIPHERTEXTS = {
  qspn16: "QSPN1.16.ctr.23826.48.0715d37f73e01e8757ca5257bca0ed3197ded7a25314c69df2a81edeffa9ed2097d116b7a078910ba829aaa1e12f531e",
  repxor: "1e373227303c2c6e2c2b212a3120353d6f20212c2522613c2a32362830202f296229363064110e1c6f202a69363c2f20262c34693428332f232e3625640e3321392721692b3b202d232720692b27612b39272130643a2820282e36692f2c386e2d3b272c65",
  vigenere: "Goaamoy simcnnqhm acifk qgpybngty azifuvccnmcad ucehme upeer waboma hz m Lcgrgydu wicaydjyxg mi duwoixl fxy fhef euwrrm eqoqoew!",
  xor: "12333e3e3f347a293f39283f2e7a2f34363539313f3e7a38237a1d28352c3f287b",
  caesar: "Haahjr ha khdu dpao xbhuabt jpyjbpaz!",
};

function initSymmetricModule() {
  const slider = $("sym-key-bits");
  const modeSel = $("sym-mode");

  const updateEncryptControls = () => {
    const mode = modeSel.value;
    const isQspn = mode === "ctr" || mode === "ecb";
    const isStringKey = mode === "repeating_xor" || mode === "vigenere";
    $("sym-key-bits-wrap").classList.toggle("hidden", !isQspn);
    $("sym-key-int-wrap").classList.toggle("hidden", isStringKey);
    $("sym-key-str-wrap").classList.toggle("hidden", !isStringKey);

    if (isQspn) {
      const n = Number(slider.value);
      const space = 1 << n;
      const iters = Math.max(1, Math.floor((Math.PI / 4) * Math.sqrt(space)));
      $("sym-key-bits-val").textContent = `${n} bits`;
      $("sym-keyspace-label").textContent = `${space.toLocaleString()} keys, ~${iters} iters`;
      $("sym-key-int").max = space - 1;
      $("sym-key-int").placeholder = `Auto random (0–${space - 1})`;
    } else if (mode === "xor_hex") {
      $("sym-key-int").max = 255;
      $("sym-key-int").placeholder = "Auto random (1–255)";
    } else if (mode === "caesar") {
      $("sym-key-int").max = 25;
      $("sym-key-int").placeholder = "Auto random shift (1–25)";
    } else if (mode === "repeating_xor") {
      $("sym-key-str").placeholder = "Multi-byte key (e.g. OBSIDIAN)";
    } else if (mode === "vigenere") {
      $("sym-key-str").placeholder = "Keyword A-Z (e.g. QUANTUM)";
    }
  };
  slider.addEventListener("input", updateEncryptControls);
  modeSel.addEventListener("change", updateEncryptControls);
  updateEncryptControls();

  // Grover Mode Switch: Ciphertext-Only (Paste Any Text) vs Known-Plaintext Pair
  $("grover-mode-switch").querySelectorAll("[data-gmode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.groverMode = btn.dataset.gmode;
      $("grover-mode-switch").querySelectorAll("[data-gmode]").forEach((b) => {
        b.classList.toggle("active", b.dataset.gmode === state.groverMode);
      });
      $("grover-coa-inputs").classList.toggle("hidden", state.groverMode !== "coa");
      $("grover-kpa-inputs").classList.toggle("hidden", state.groverMode !== "kpa");
      $("btn-grover-attack").innerHTML =
        state.groverMode === "coa"
          ? "&#9889; Brute-Force Pasted Ciphertext with Grover's Circuit"
          : "&#9889; Launch Known-Plaintext Grover Circuit";
    });
  });

  // Show conditional format fields (raw Q-SPN hex params or multi-byte key length override)
  const syncExtraBruteOpts = () => {
    const ctype = $("grover-cipher-type").value;
    const val = $("grover-paste-ct").value.trim();
    const showQspn = ctype === "qspn" && !val.startsWith("QSPN1.");
    const showKeyLen = ctype === "repeating_xor" || ctype === "vigenere";
    $("grover-qspn-raw-opts").classList.toggle("hidden", !showQspn);
    $("grover-keylen-wrap").classList.toggle("hidden", !showKeyLen);
  };
  $("grover-cipher-type").addEventListener("change", syncExtraBruteOpts);
  $("grover-paste-ct").addEventListener("input", syncExtraBruteOpts);

  // Sample challenge buttons (test blind cracking with zero plaintext!)
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.sample;
      $("grover-paste-ct").value = SAMPLE_CIPHERTEXTS[kind] || "";
      $("grover-cipher-type").value = "auto";
      $("grover-crib").value = "";
      $("grover-key-len").value = "";
      syncExtraBruteOpts();
    });
  });

  // Encrypt button (supports 3–16 bit Q-SPN CTR/ECB, 8-bit XOR, Repeating-Key XOR, Caesar, Vigenère)
  $("btn-sym-encrypt").addEventListener("click", async () => {
    const btn = $("btn-sym-encrypt");
    setLoading(btn, true, "Encrypting...");
    try {
      const mode = modeSel.value;
      const rawKey = $("sym-key-int").value.trim();
      const rawKeyStr = $("sym-key-str").value.trim();
      const plaintext = $("sym-plaintext").value;

      if (mode === "ctr" || mode === "ecb") {
        const res = await apiPost("/api/symmetric/encrypt", {
          plaintext,
          key_bits: Number(slider.value),
          key_int: rawKey === "" ? null : Number(rawKey),
          mode,
        });
        state.symEnc = res;
        state.symLastCiphertext = res.encrypted_token;

        $("sym-enc-output").classList.remove("hidden");
        $("sym-out-key").textContent = `${res.key_int} (${res.key_hex} · ${res.key_bits}b)`;
        $("sym-out-nonce").textContent = res.mode === "ctr" ? `CTR Nonce ${res.nonce}` : "ECB (No Nonce)";
        $("sym-out-pair-wrap").classList.remove("hidden");
        $("sym-out-pair").textContent = `${res.known_plaintext_block} → ${res.known_ciphertext_block}`;
        $("sym-out-meta").textContent = `${res.block_count} blocks / ${res.original_byte_length} bytes`;
        $("sym-out-ct").textContent = res.encrypted_token;

        $("sym-dec-ct").value = res.encrypted_token;
        $("sym-dec-key").value = String(res.key_int);
        $("grover-known-p").value = res.known_plaintext_block;
        $("grover-known-c").value = res.known_ciphertext_block;
        $("sym-dec-result").classList.add("hidden");

        state.symCircuitSource = "cipher";
        updateSymCircuitToggleUI();
        setInspectorCircuit("sym", res.circuit);
      } else {
        const res = await apiPost("/api/symmetric/encrypt-classic", {
          plaintext,
          cipher: mode,
          key_int: mode === "xor_hex" || mode === "caesar" ? (rawKey === "" ? null : Number(rawKey)) : null,
          key_str: mode === "repeating_xor" || mode === "vigenere" ? rawKeyStr || null : null,
        });
        state.symEnc = null;
        const ctOut =
          mode === "xor_hex" || mode === "repeating_xor" ? res.ciphertext_hex : res.ciphertext_text;
        state.symLastCiphertext = ctOut;

        $("sym-enc-output").classList.remove("hidden");
        if (mode === "xor_hex") {
          $("sym-out-key").textContent = `${res.key_int} (${res.key_hex}${res.key_char ? ` '${res.key_char}'` : ""})`;
          $("sym-out-nonce").textContent = "8-bit Single-Byte XOR";
          $("sym-dec-key").value = String(res.key_int);
        } else if (mode === "repeating_xor") {
          $("sym-out-key").textContent = `"${res.key_str}" (${res.key_length} bytes / 0x${res.key_hex})`;
          $("sym-out-nonce").textContent = `Repeating-Key XOR (${res.key_bits}-bit)`;
          $("sym-dec-key").value = res.key_str;
        } else if (mode === "vigenere") {
          $("sym-out-key").textContent = `"${res.key_str}" (${res.key_length} letters)`;
          $("sym-out-nonce").textContent = "Vigenère Keyword Cipher";
          $("sym-dec-key").value = res.key_str;
        } else {
          $("sym-out-key").textContent = `Shift +${res.key_int} (${res.key_hex})`;
          $("sym-out-nonce").textContent = "Caesar Shift (26)";
          $("sym-dec-key").value = String(res.key_int);
        }
        $("sym-out-pair-wrap").classList.add("hidden");
        $("sym-out-meta").textContent = `${ctOut.length} chars`;
        $("sym-out-ct").textContent = ctOut;

        $("sym-dec-ct").value = ctOut;
        $("sym-dec-result").classList.add("hidden");
      }
    } catch (err) {
      alert(`Encryption error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-sym-copy-ct").addEventListener("click", async (e) => {
    const txt = $("sym-out-ct").textContent.trim();
    if (!txt || txt === "—") return;
    await navigator.clipboard.writeText(txt);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  $("btn-sym-send-ct").addEventListener("click", () => {
    const txt = $("sym-out-ct").textContent.trim();
    if (!txt || txt === "—") return;
    state.groverMode = "coa";
    $("grover-mode-switch").querySelectorAll("[data-gmode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.gmode === "coa");
    });
    $("grover-coa-inputs").classList.remove("hidden");
    $("grover-kpa-inputs").classList.add("hidden");
    $("grover-paste-ct").value = txt;
    $("grover-cipher-type").value = "auto";
    $("grover-key-len").value = "";
    syncExtraBruteOpts();
    $("grover-paste-ct").focus();
  });

  // Standalone Decryptor (numeric key OR string keyword!)
  $("btn-sym-decrypt").addEventListener("click", async () => {
    const ct = $("sym-dec-ct").value.trim();
    const keyRaw = $("sym-dec-key").value.trim();
    if (!ct || keyRaw === "") {
      alert("Paste an encrypted text and enter a key (number or keyword) to decrypt.");
      return;
    }
    try {
      const mode = modeSel.value;
      const isPureInt = /^\d+$/.test(keyRaw);
      const cipherType = ct.startsWith("QSPN1.")
        ? "qspn"
        : mode === "xor_hex" || mode === "repeating_xor" || mode === "caesar" || mode === "vigenere"
          ? mode
          : "auto";
      const res = await apiPost("/api/symmetric/decrypt-pasted", {
        ciphertext_input: ct,
        key_int: isPureInt ? Number(keyRaw) : null,
        key_str: isPureInt ? null : keyRaw,
        cipher_type: cipherType,
        key_bits: Number(slider.value),
        mode: mode === "ecb" ? "ecb" : "ctr",
        nonce: state.symEnc ? state.symEnc.nonce : 0,
      });
      const box = $("sym-dec-result");
      box.classList.remove("hidden", "error");
      const keyLbl = res.key_str ? `"${res.key_str}"` : String(res.key_int);
      box.innerHTML = `<strong>Decrypted Output (Key ${escapeHtml(keyLbl)} / ${escapeHtml(res.mode)}):</strong> ${escapeHtml(res.plaintext)}`;
    } catch (err) {
      const box = $("sym-dec-result");
      box.classList.remove("hidden");
      box.classList.add("error");
      box.textContent = err.message;
    }
  });

  // Grover Brute-Force Attack Button (Ciphertext-Only OR Known-Plaintext Pair)
  $("btn-grover-attack").addEventListener("click", async () => {
    const btn = $("btn-grover-attack");
    const customIters = $("grover-iters").value.trim();
    const shots = Number($("grover-shots").value);

    if (state.groverMode === "coa") {
      const pasted = $("grover-paste-ct").value.trim();
      if (!pasted) {
        alert("Paste any encrypted text or click one of the Try sample buttons.");
        return;
      }
      setLoading(btn, true, "Running Qiskit Grover Quantum Circuit(s)...");
      try {
        const rawNonce = $("grover-raw-nonce").value.trim();
        const rawKeyLen = $("grover-key-len").value.trim();
        const res = await apiPost("/api/symmetric/grover-bruteforce", {
          ciphertext_input: pasted,
          cipher_type: $("grover-cipher-type").value,
          key_bits: Number($("grover-raw-bits").value),
          mode: $("grover-raw-mode").value,
          nonce: rawNonce === "" ? null : Number(rawNonce),
          known_crib: $("grover-crib").value.trim() || null,
          key_len: rawKeyLen === "" ? null : Number(rawKeyLen),
          shots,
          iterations: customIters === "" ? null : Number(customIters),
        });
        state.symGrover = res;
        renderGroverResults(res, true);
      } catch (err) {
        if (String(err.message).includes("404") || String(err.message).includes("Not Found")) {
          alert("Backend needs a restart: stop run.py (Ctrl+C) and start it again.");
        } else {
          alert(`Grover brute-force error: ${err.message}`);
        }
      } finally {
        setLoading(btn, false);
      }
      return;
    }

    const kp = $("grover-known-p").value.trim();
    const kc = $("grover-known-c").value.trim();
    if (kp === "" || kc === "") {
      alert("Encrypt a Q-SPN message first or enter a known (P₀, C₀) block pair.");
      return;
    }
    setLoading(btn, true, "Running Qiskit Grover KPA Circuit...");
    try {
      const keyBits = state.symEnc ? state.symEnc.key_bits : Number(slider.value);
      const res = await apiPost("/api/symmetric/grover-attack", {
        key_bits: keyBits,
        known_plaintext_block: Number(kp),
        known_ciphertext_block: Number(kc),
        ciphertext_hex: state.symEnc ? state.symEnc.ciphertext_hex : null,
        nonce: state.symEnc ? state.symEnc.nonce : 0,
        mode: state.symEnc ? state.symEnc.mode : "ctr",
        original_byte_length: state.symEnc ? state.symEnc.original_byte_length : null,
        shots,
        iterations: customIters === "" ? null : Number(customIters),
      });
      state.symGrover = res;
      renderGroverResults(res, false);
    } catch (err) {
      alert(`Grover KPA error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  function renderGroverResults(res, isCoa) {
    $("grover-result").classList.remove("hidden");
    const verdict = $("grover-verdict");
    verdict.className = `verdict-banner ${res.success ? "success" : "warn"}`;

    if (res.infeasible && res.infeasible_report) {
      const rep = res.infeasible_report;
      verdict.className = "verdict-banner danger";
      verdict.textContent = `POST-QUANTUM / HIGH-BIT CIPHER DETECTED (${rep.cipher_name}) — ${rep.reason}`;
      $("grover-working-key-full").textContent = `Classical: ${rep.classical_queries} keys  |  Grover Quantum: ${rep.grover_queries} steps  |  ${rep.logical_qubits_needed}`;
      $("grover-key").textContent = `${rep.key_bits}-bit key`;
      $("grover-prob").textContent = "Infeasible";
      $("grover-speedup").textContent = `${rep.grover_queries} vs ${rep.classical_queries}`;
      $("grover-perf").textContent = `${rep.logical_qubits_needed}`;
      $("grover-key-tiles-wrap").classList.add("hidden");
      $("grover-decrypted-box").classList.add("hidden");
      $("grover-candidates-wrap").classList.add("hidden");
      $("grover-charts").classList.add("hidden");
      return;
    }

    if (isCoa) {
      if (res.success && res.confidence !== "LOW") {
        const circuitsTxt = res.circuits_executed
          ? `${res.circuits_executed} batched Grover circuits (${res.quantum_oracle_calls} total oracle calls)`
          : `${res.iterations_used} Grover iterations`;
        verdict.textContent = `CIPHERTEXT CRACKED (${res.detected_cipher_label} · Confidence: ${res.confidence}) via ${circuitsTxt}!`;
      } else {
        verdict.className = "verdict-banner warn";
        verdict.textContent = `No key in the ${res.detected_cipher_label} space produced high-confidence plaintext. Supported: 3–16 bit Q-SPN, 8-bit & Multi-Byte XOR (hex/Base64), Caesar, Vigenère.`;
      }
      $("grover-working-key-full").textContent = res.winning_key_display;
    } else {
      verdict.textContent = res.success
        ? `KEY CRACKED! Grover oracle recovered ${res.key_bits}-bit key ${res.recovered_key_int} (${res.recovered_key_hex}) in ${res.iterations_used} iterations.`
        : `Oracle ran ${res.iterations_used} iterations — try optimal iterations = ${res.optimal_iterations}.`;
      $("grover-working-key-full").textContent = `Key ${res.recovered_key_int} (${res.recovered_key_binary} / ${res.recovered_key_hex})`;
    }

    // Parallel key tiles for Multi-Byte XOR / Vigenère
    if (res.per_position_keys && res.per_position_keys.length > 0) {
      $("grover-key-tiles-wrap").classList.remove("hidden");
      $("grover-key-tiles").innerHTML = res.per_position_keys
        .map(
          (p) => `
          <div class="key-tile" title="${escapeHtml(p.label)} · Binary ${p.key_binary}">
            <span class="pos">#${p.position}</span>
            <span class="ch">${escapeHtml(p.char)}</span>
            <span class="sub">${escapeHtml(p.key_hex)} · ${(p.probability * 100).toFixed(0)}%</span>
          </div>
        `
        )
        .join("");
      $("grover-key").textContent = `"${res.recovered_key_str}" (${res.recovered_key_length} pos)`;
      $("grover-perf").textContent = `${res.circuits_executed}×${res.num_qubits}q / ${res.elapsed_ms} ms`;
    } else {
      $("grover-key-tiles-wrap").classList.add("hidden");
      $("grover-key").textContent =
        res.key_bits > 8
          ? `${res.recovered_key_int} (${res.recovered_key_hex})`
          : `${res.recovered_key_int} (${res.recovered_key_binary})`;
      $("grover-perf").textContent = `${res.num_qubits}q / ${res.elapsed_ms} ms`;
    }

    $("grover-prob").textContent = `${(res.top_measured_probability * 100).toFixed(2)}%`;
    $("grover-speedup").textContent = `${res.quantum_oracle_calls} vs ${res.classical_avg_queries} (${res.speedup_vs_classical_avg}×)`;

    if (res.decrypted_plaintext !== null && res.decrypted_plaintext !== undefined) {
      $("grover-decrypted-box").classList.remove("hidden");
      $("grover-decrypted-text").textContent = res.decrypted_plaintext;
    } else {
      $("grover-decrypted-box").classList.add("hidden");
    }

    if (isCoa && res.top_candidates && res.top_candidates.length > 0) {
      $("grover-candidates-wrap").classList.remove("hidden");
      $("grover-candidates-table").innerHTML = `
        <table class="cand-table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Prob</th>
              <th>Score</th>
              <th>Decrypted Preview / Position</th>
            </tr>
          </thead>
          <tbody>
            ${res.top_candidates
              .map(
                (c) => `
              <tr class="${c.is_winner ? "winner-row" : ""}">
                <td>${escapeHtml(c.key_display)}</td>
                <td>${(c.probability * 100).toFixed(1)}%</td>
                <td>${c.score.toFixed(2)}</td>
                <td class="preview-cell" title="${escapeHtml(c.plaintext_preview)}">${escapeHtml(c.plaintext_preview)}</td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      `;
    } else {
      $("grover-candidates-wrap").classList.add("hidden");
    }

    $("grover-charts").classList.remove("hidden");
    renderAmplitudeChart($("grover-amp-chart"), res.amplitude_evolution);
    renderBarChart($("grover-hist-chart"), res.measurement_distribution, {
      labelKey: "key_binary",
      valueKey: "probability",
      highlightKey: "is_solution",
      subLabelKey: "key_hex",
      xTitle: "Measured Key Register States (Green = Grover-Amplified Working Key)",
    });

    state.symCircuitSource = "grover";
    updateSymCircuitToggleUI();
    setInspectorCircuit("sym", res.circuit);
  }

  $("sym-circuit-source").querySelectorAll("[data-src]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.symCircuitSource = btn.dataset.src;
      updateSymCircuitToggleUI();
      if (state.symCircuitSource === "grover" && state.symGrover) {
        setInspectorCircuit("sym", state.symGrover.circuit);
      } else if (state.symCircuitSource === "cipher" && state.symEnc) {
        setInspectorCircuit("sym", state.symEnc.circuit);
      }
    });
  });

  function updateSymCircuitToggleUI() {
    $("sym-circuit-source").querySelectorAll("[data-src]").forEach((b) => {
      b.classList.toggle("active", b.dataset.src === state.symCircuitSource);
    });
  }
}

/* ============================================================================
 * 5. MODULE 2 HANDLERS: BB84 QKD + OTP
 * ============================================================================ */

function initBB84Module() {
  $("bb84-qubits").addEventListener("input", (e) => ($("bb84-qubits-val").textContent = e.target.value));
  $("bb84-threshold").addEventListener("input", (e) => ($("bb84-threshold-val").textContent = `${e.target.value}%`));
  $("bb84-eve-rate").addEventListener("input", (e) => ($("bb84-eve-rate-val").textContent = `${e.target.value}%`));

  $("bb84-eve-toggle").addEventListener("change", (e) => {
    const on = e.target.checked;
    $("bb84-eve-rate").disabled = !on;
    $("bb84-eve-rate-wrap").classList.toggle("disabled-group", !on);
  });

  $("btn-bb84-sim").addEventListener("click", async () => {
    const btn = $("btn-bb84-sim");
    setLoading(btn, true, "Simulating Photons in Qiskit Aer...");
    try {
      const res = await apiPost("/api/bb84/simulate", {
        num_qubits: Number($("bb84-qubits").value),
        eve_present: $("bb84-eve-toggle").checked,
        eve_intercept_rate: Number($("bb84-eve-rate").value) / 100.0,
        qber_threshold: Number($("bb84-threshold").value) / 100.0,
      });
      state.bb84Sim = res;

      $("bb84-summary").classList.remove("hidden");
      const verdict = $("bb84-verdict");
      verdict.className = `verdict-banner ${res.eavesdropper_detected ? "danger" : "success"}`;
      verdict.textContent = res.eavesdropper_detected
        ? `EAVESDROPPER DETECTED! Measured QBER ${res.qber_percent}% exceeded ${res.qber_threshold_percent}% threshold — quantum channel compromised!`
        : `QUANTUM CHANNEL SECURE! Measured QBER ${res.qber_percent}% is within ${res.qber_threshold_percent}% threshold (${res.key_length_bits}-bit shared key established).`;

      $("bb84-qber").textContent = `${res.qber_percent}%`;
      $("bb84-qber").className = `mono ${res.eavesdropper_detected ? "rose-text" : "emerald-text"}`;
      $("bb84-expected-qber").textContent = `${res.expected_qber_percent}%`;
      $("bb84-keylen").textContent = `${res.sifted_count} / ${res.key_length_bits} bits`;
      $("bb84-mismatch").textContent = `${res.final_key_mismatches} bits`;
      $("bb84-mismatch").className = `mono ${res.final_key_mismatches > 0 ? "rose-text" : "emerald-text"}`;

      $("bb84-alice-key").textContent = res.alice_key_bits || "(too few sifted bits)";
      $("bb84-bob-key").textContent = res.bob_key_bits || "(too few sifted bits)";

      $("btn-bb84-encrypt").disabled = res.key_length_bits < 4;
      renderPhotonTable(res.photons, res.eve_present);
      setInspectorCircuit("bb84", res.circuit);
    } catch (err) {
      alert(`BB84 simulation error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-bb84-send-vault").addEventListener("click", () => {
    if (!state.bb84Sim || !state.bb84Sim.alice_key_bits || state.bb84Sim.alice_key_bits.length < 8) {
      alert("Run a BB84 exchange first (need at least 8 sifted bits).");
      return;
    }
    if (state.bb84Sim.eavesdropper_detected) {
      if (!confirm("Warning: Eve was detected on this BB84 channel! Transfer anyway to test Bob's mismatched-key GCM tag failure?")) {
        return;
      }
    }
    state.vaultBB84BobBits = state.bb84Sim.bob_key_bits || "";
    $("vault-bb84-bits").value = state.bb84Sim.alice_key_bits;
    const stBar = $("vault-bb84-status");
    stBar.classList.remove("hidden");
    stBar.innerHTML = `
      <span class="chip ${state.bb84Sim.eavesdropper_detected ? "rose" : "emerald"}">Imported from Tab 02 (${state.bb84Sim.alice_key_bits.length} sifted bits)</span>
      <span class="chip">QBER: ${state.bb84Sim.qber_percent}%</span>
      <span class="chip cyan">Bob's key pre-loaded for Decryptor</span>
    `;
    setVaultKeyMode("bb84_qkd");
    switchTab("vault");
  });

  $("btn-bb84-encrypt").addEventListener("click", async () => {
    if (!state.bb84Sim) return;
    const keyChoice = $("bb84-enc-key-choice").value;
    const keyStr = keyChoice === "alice" ? state.bb84Sim.alice_key_bits : state.bb84Sim.bob_key_bits;
    try {
      const res = await apiPost("/api/bb84/encrypt", {
        plaintext: $("bb84-plaintext").value,
        key_bits_str: keyStr,
      });
      state.bb84Enc = res;
      $("bb84-enc-output").classList.remove("hidden");
      $("bb84-scheme-badge").textContent = res.scheme;
      $("bb84-out-ct").textContent = res.ciphertext_hex;
      $("bb84-xor-preview").innerHTML = `
        <div><span class="muted">Plaintext (first 32b): </span><span class="cyan-text">${res.bit_preview.plaintext_bits}</span></div>
        <div><span class="muted">XOR Keystream:         </span><span class="violet-text">${res.bit_preview.keystream_bits}</span></div>
        <div><span class="muted">= Ciphertext Bits:     </span><span class="emerald-text">${res.bit_preview.ciphertext_bits}</span></div>
      `;
      $("bb84-dec-result").classList.add("hidden");
    } catch (err) {
      alert(`BB84 encryption error: ${err.message}`);
    }
  });

  $("btn-bb84-decrypt").addEventListener("click", async () => {
    if (!state.bb84Sim || !state.bb84Enc) return;
    const keyChoice = $("bb84-dec-key-choice").value;
    const keyStr = keyChoice === "alice" ? state.bb84Sim.alice_key_bits : state.bb84Sim.bob_key_bits;
    try {
      const res = await apiPost("/api/bb84/decrypt", {
        ciphertext_hex: state.bb84Enc.ciphertext_hex,
        key_bits_str: keyStr,
      });
      const box = $("bb84-dec-result");
      const ok = res.plaintext === $("bb84-plaintext").value;
      box.classList.remove("hidden", "error");
      if (!ok) box.classList.add("error");
      box.innerHTML = `<strong>${ok ? "Recovered Plaintext:" : "Decryption Corrupted (Eve Induced Key Mismatch!):"}</strong> ${escapeHtml(res.plaintext)}`;
    } catch (err) {
      alert(`BB84 decryption error: ${err.message}`);
    }
  });
}

function renderPhotonTable(photons, evePresent) {
  $("bb84-photons-card").classList.remove("hidden");
  const shown = photons.slice(0, 32);
  const roleClass = (p) => {
    if (p.bit_error) return "cell-error";
    if (p.role === "final_key") return "cell-key";
    if (p.role === "qber_sample") return "cell-sample";
    return "cell-discard";
  };

  let html = `<table class="photon-table"><thead><tr><th class="row-label">Photon #</th>`;
  shown.forEach((p) => (html += `<th>${p.index}</th>`));
  html += `</tr></thead><tbody>`;

  const addRow = (title, fn) => {
    html += `<tr><td class="row-label">${title}</td>`;
    shown.forEach((p) => {
      const { text, cls } = fn(p);
      html += `<td class="${cls || ""}">${escapeHtml(text)}</td>`;
    });
    html += `</tr>`;
  };

  addRow("Alice Bit", (p) => ({ text: p.alice_bit, cls: roleClass(p) }));
  addRow("Alice Basis", (p) => ({ text: p.alice_basis === "Z" ? "+ (Z)" : "× (X)", cls: roleClass(p) }));
  addRow("State Sent", (p) => ({ text: p.state_sent, cls: roleClass(p) }));
  if (evePresent) {
    addRow("Eve Intercept", (p) => ({
      text: p.eve_intercepted ? `${p.eve_basis}:${p.eve_bit}` : "—",
      cls: p.eve_intercepted ? "cell-eve" : "cell-discard",
    }));
  }
  addRow("Bob Basis", (p) => ({ text: p.bob_basis === "Z" ? "+ (Z)" : "× (X)", cls: roleClass(p) }));
  addRow("Bob Measured", (p) => ({ text: p.bob_bit, cls: roleClass(p) }));
  addRow("Status", (p) => ({
    text: p.bit_error ? "ERR!" : p.role === "final_key" ? "KEY" : p.role === "qber_sample" ? "CHK" : "—",
    cls: roleClass(p),
  }));

  html += `</tbody></table>`;
  if (photons.length > 32) {
    html += `<div class="muted" style="font-size:0.75rem; margin-top:6px;">Showing first 32 of ${photons.length} simulated photons.</div>`;
  }
  $("bb84-photons-table").innerHTML = html;
}

/* ============================================================================
 * 6. MODULE 3 HANDLERS: QUANTUM ONE-TIME PAD (QOTP)
 * ============================================================================ */

function initQOTPModule() {
  $("qotp-mode-switch").querySelectorAll("[data-qmode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("qotp-mode-switch").querySelectorAll("[data-qmode]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.qotpMode = btn.dataset.qmode;
      $("qotp-state-panel").classList.toggle("hidden", state.qotpMode !== "state");
      $("qotp-text-panel").classList.toggle("hidden", state.qotpMode !== "text");
      if (state.qotpMode === "state" && state.qotpStateRes) setInspectorCircuit("qotp", state.qotpStateRes.circuit);
      if (state.qotpMode === "text" && state.qotpTextRes) setInspectorCircuit("qotp", state.qotpTextRes.circuit);
    });
  });

  $("qotp-presets").querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("qotp-presets").querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.qotpPreset = btn.dataset.preset;
      $("qotp-custom-angles").classList.toggle("hidden", state.qotpPreset !== "custom");
      runQOTPState();
    });
  });

  $("qotp-theta").addEventListener("input", (e) => {
    $("qotp-theta-val").textContent = `${Number(e.target.value).toFixed(2)} rad`;
  });
  $("qotp-phi").addEventListener("input", (e) => {
    $("qotp-phi-val").textContent = `${Number(e.target.value).toFixed(2)} rad`;
  });

  $("btn-qotp-run").addEventListener("click", runQOTPState);
  $("btn-qotp-wrong").addEventListener("click", () => {
    $("qotp-dx").checked = !$("qotp-kx").checked;
    $("qotp-dz").checked = !$("qotp-kz").checked;
    runQOTPState();
  });
  $("btn-qotp-match").addEventListener("click", () => {
    $("qotp-dx").checked = $("qotp-kx").checked;
    $("qotp-dz").checked = $("qotp-kz").checked;
    runQOTPState();
  });

  $("btn-qotp-text-encrypt").addEventListener("click", async () => {
    const btn = $("btn-qotp-text-encrypt");
    setLoading(btn, true, "Encrypting Qubits in Qiskit...");
    try {
      const res = await apiPost("/api/qotp/text/encrypt", {
        plaintext: $("qotp-text-input").value,
        wrong_key_test: $("qotp-wrong-test").checked,
      });
      state.qotpTextRes = res;
      $("qotp-text-output").classList.remove("hidden");
      $("qotp-txt-qubits").textContent = `${res.num_qubits_total} qubits (${res.elapsed_ms} ms)`;
      $("qotp-txt-keybits").textContent = `${res.key_bits_total} bits (2 per qubit)`;
      $("qotp-txt-key").textContent = res.key_hex;
      $("qotp-txt-ct").textContent = res.ciphertext_hex;

      $("qotp-dec-ct").value = res.ciphertext_hex;
      $("qotp-dec-key").value = res.key_hex;

      $("qotp-txt-verify").innerHTML = `
        <div><strong class="emerald-text">Verified Valid-Key Decryption:</strong> ${escapeHtml(res.verified_decrypted_plaintext)}</div>
        ${
          res.wrong_key_plaintext !== null
            ? `<div style="margin-top:6px;"><strong class="rose-text">Eve's Wrong-Key Decryption:</strong> ${escapeHtml(res.wrong_key_plaintext)}</div>`
            : ""
        }
      `;
      setInspectorCircuit("qotp", res.circuit);
    } catch (err) {
      alert(`QOTP text error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-qotp-text-decrypt").addEventListener("click", async () => {
    const ct = $("qotp-dec-ct").value.trim();
    const key = $("qotp-dec-key").value.trim();
    if (!ct || !key) return;
    try {
      const res = await apiPost("/api/qotp/text/decrypt", {
        ciphertext_hex: ct,
        key_hex: key,
        num_bits: (ct.length / 2) * 8,
      });
      const box = $("qotp-txt-dec-res");
      box.classList.remove("hidden", "error");
      box.innerHTML = `<strong>QOTP Circuit Decrypted Output:</strong> ${escapeHtml(res.plaintext)}`;
    } catch (err) {
      const box = $("qotp-txt-dec-res");
      box.classList.remove("hidden");
      box.classList.add("error");
      box.textContent = err.message;
    }
  });
}

async function runQOTPState() {
  try {
    const res = await apiPost("/api/qotp/state", {
      preset: state.qotpPreset,
      theta: Number($("qotp-theta").value),
      phi: Number($("qotp-phi").value),
      key_x: $("qotp-kx").checked ? 1 : 0,
      key_z: $("qotp-kz").checked ? 1 : 0,
      decrypt_key_x: $("qotp-dx").checked ? 1 : 0,
      decrypt_key_z: $("qotp-dz").checked ? 1 : 0,
    });
    state.qotpStateRes = res;

    const sp = res.security_proof;
    const fid = res.decrypted.fidelity_to_original;
    const fidClass = fid > 0.999 ? "success" : "danger";

    $("qotp-proof-area").innerHTML = `
      <div class="verdict-banner ${fidClass}">
        ${
          fid > 0.999
            ? `EXACT QUANTUM RECOVERY! Decryption state fidelity = ${fid.toFixed(5)} (Keys match: ${res.encrypt_key.operator} &rarr; ${res.decrypt_key.operator}).`
            : `STATE CORRUPTED BY WRONG KEY! Decryption state fidelity dropped to ${fid.toFixed(5)} (Encrypt: ${res.encrypt_key.operator}, Decrypt: ${res.decrypt_key.operator}).`
        }
      </div>
      <div class="density-matrix-box">
        <div>
          <div class="cyan-text">&rho;<sub>avg</sub> = &frac14;&Sigma; X<sup>a</sup>Z<sup>b</sup>&rho;Z<sup>b</sup>X<sup>a</sup> =</div>
          <small class="muted">Perfectly Maximally Mixed (I/2)</small>
        </div>
        <div class="matrix-grid">
          <span>${sp.ensemble_density_matrix_real[0][0].toFixed(2)}</span>
          <span>${sp.ensemble_density_matrix_real[0][1].toFixed(2)}</span>
          <span>${sp.ensemble_density_matrix_real[1][0].toFixed(2)}</span>
          <span>${sp.ensemble_density_matrix_real[1][1].toFixed(2)}</span>
        </div>
      </div>
      <div class="kv-grid">
        <div class="kv"><span>Von Neumann Entropy S(&rho;<sub>avg</sub>)</span><strong class="mono emerald-text">${sp.von_neumann_entropy_bits.toFixed(5)} bit</strong></div>
        <div class="kv"><span>Trace Distance from I/2</span><strong class="mono cyan-text">${sp.trace_distance_from_maximally_mixed.toFixed(6)}</strong></div>
        <div class="kv"><span>Encrypted Z-Basis (|0⟩ / |1⟩)</span><strong class="mono">${(res.encrypted.measurements.z_basis["|0⟩"] * 100).toFixed(1)}% / ${(res.encrypted.measurements.z_basis["|1⟩"] * 100).toFixed(1)}%</strong></div>
        <div class="kv"><span>Encrypted X-Basis (|+⟩ / |-⟩)</span><strong class="mono">${(res.encrypted.measurements.x_basis["|+⟩"] * 100).toFixed(1)}% / ${(res.encrypted.measurements.x_basis["|-⟩"] * 100).toFixed(1)}%</strong></div>
      </div>
    `;

    $("qotp-bloch-card").classList.remove("hidden");
    $("bloch-enc-op").textContent = res.encrypt_key.operator;
    $("bloch-dec-op").textContent = res.decrypt_key.operator;

    drawBlochSphere("bloch-orig", res.original.bloch, "#22d3ee");
    drawBlochSphere("bloch-enc", res.encrypted.bloch, "#a78bfa");
    drawBlochSphere("bloch-dec", res.decrypted.bloch, fid > 0.999 ? "#10b981" : "#f43f5e");

    const fmtC = (b) => `x=${b.x.toFixed(2)}, y=${b.y.toFixed(2)}, z=${b.z.toFixed(2)}`;
    $("bloch-orig-coords").textContent = `${res.state_label} | ${fmtC(res.original.bloch)}`;
    $("bloch-enc-coords").textContent = `F=${res.encrypted.fidelity_to_original.toFixed(2)} | ${fmtC(res.encrypted.bloch)}`;
    $("bloch-dec-coords").textContent = `F=${fid.toFixed(3)} | ${fmtC(res.decrypted.bloch)}`;

    setInspectorCircuit("qotp", res.circuit);
  } catch (err) {
    console.error(err);
  }
}

/* ============================================================================
 * 7. MODULE 4 HANDLERS: SMALL-KEY RSA + SHOR'S ALGORITHM
 * ============================================================================ */

function initRSAModule() {
  $("rsa-presets").querySelectorAll("[data-p]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("rsa-presets").querySelectorAll("[data-p]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("rsa-p").value = btn.dataset.p;
      $("rsa-q").value = btn.dataset.q;
      generateRSA();
    });
  });

  $("btn-rsa-keygen").addEventListener("click", generateRSA);

  $("btn-rsa-encrypt").addEventListener("click", async () => {
    if (!state.rsaKeys) await generateRSA();
    if (!state.rsaKeys) return;
    try {
      const res = await apiPost("/api/rsa/encrypt", {
        plaintext: $("rsa-plaintext").value,
        e: state.rsaKeys.e,
        n: state.rsaKeys.n,
      });
      state.rsaEnc = res;
      $("rsa-enc-output").classList.remove("hidden");
      $("rsa-out-ct").textContent = res.encrypted_token;
      $("btn-rsa-decrypt").disabled = false;
      $("rsa-dec-result").classList.add("hidden");
    } catch (err) {
      alert(`RSA encryption error: ${err.message}`);
    }
  });

  $("btn-rsa-copy-token").addEventListener("click", async (e) => {
    const txt = $("rsa-out-ct").textContent.trim();
    if (!txt || txt === "—") return;
    await navigator.clipboard.writeText(txt);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  $("btn-rsa-send-token").addEventListener("click", () => {
    const txt = $("rsa-out-ct").textContent.trim();
    if (!txt || txt === "—") return;
    $("shor-paste-token").value = txt;
    $("shor-paste-token").focus();
  });

  $("btn-rsa-decrypt").addEventListener("click", async () => {
    if (!state.rsaKeys || !state.rsaEnc) return;
    try {
      const res = await apiPost("/api/rsa/decrypt", {
        ciphertext_blocks: state.rsaEnc.ciphertext_blocks,
        d: state.rsaKeys.d,
        n: state.rsaKeys.n,
        chunk_bits: state.rsaEnc.chunk_bits,
        original_byte_length: state.rsaEnc.original_byte_length,
      });
      const box = $("rsa-dec-result");
      box.classList.remove("hidden", "error");
      box.innerHTML = `<strong>Decrypted with Private d=${state.rsaKeys.d}:</strong> ${escapeHtml(res.plaintext)}`;
    } catch (err) {
      alert(`RSA decrypt error: ${err.message}`);
    }
  });

  $("btn-shor-attack").addEventListener("click", async () => {
    const btn = $("btn-shor-attack");
    const algo = $("shor-algo").value;
    setLoading(btn, true, algo === "iqpe" ? "Running Iterative QPE (n+1 Qubits)..." : "Running Parallel QPE + Inverse QFT...");
    try {
      const pastedToken = $("shor-paste-token").value.trim();
      const nVal = Number($("shor-n").value);
      const eRaw = $("shor-e").value.trim();
      const aRaw = $("shor-a").value.trim();
      const matchesEnc = !pastedToken && state.rsaEnc && state.rsaEnc.n === nVal;

      const res = await apiPost("/api/rsa/shor-attack", {
        n: pastedToken ? null : nVal,
        e: pastedToken ? null : eRaw === "" ? null : Number(eRaw),
        a: aRaw === "" ? null : Number(aRaw),
        shots: Number($("shor-shots").value),
        algorithm: algo,
        encrypted_token: pastedToken || null,
        ciphertext_blocks: matchesEnc ? state.rsaEnc.ciphertext_blocks : null,
        chunk_bits: matchesEnc ? state.rsaEnc.chunk_bits : null,
        original_byte_length: matchesEnc ? state.rsaEnc.original_byte_length : null,
      });
      state.shorRes = res;

      $("shor-result").classList.remove("hidden");
      const verdict = $("shor-verdict");
      verdict.className = `verdict-banner ${res.success ? "success" : "warn"}`;
      verdict.textContent = res.success
        ? `RSA-${res.modulus_bits}b MODULUS FACTORED via ${res.algorithm.toUpperCase()}! N=${res.n.toLocaleString()} = ${res.recovered_p} × ${res.recovered_q} (base a=${res.a_used}, order r=${res.order_r !== null ? res.order_r.toLocaleString() : "GCD"}).`
        : `Base a=${res.a_used} did not yield non-trivial factors (order r=${res.order_r || "none"}) — try auto base or another coprime.`;

      const savBar = $("shor-iqpe-savings");
      if (res.algorithm === "iqpe") {
        savBar.classList.remove("hidden");
        savBar.innerHTML = `
          <span class="chip cyan">IQPE: ${res.total_qubits}q (1 recycled + ${res.work_qubits} work)</span>
          <span class="chip violet">Std QPE: ${res.standard_qpe_qubits}q &rarr; Saved ${res.qubits_saved} Qubits</span>
          <span class="chip">RAM Reduction: ${escapeHtml(res.ram_reduction_factor)}</span>
          <span class="chip">${res.phase_precision_bits}-bit Phase Precision</span>
        `;
      } else {
        savBar.classList.add("hidden");
      }

      $("shor-factors").textContent = res.success ? `${res.recovered_p} × ${res.recovered_q}` : "Not found";
      $("shor-order").textContent = res.order_r !== null ? `r = ${res.order_r.toLocaleString()} (a=${res.a_used})` : `GCD shortcut`;
      $("shor-d").textContent = res.recovered_d !== null ? `d = ${res.recovered_d.toLocaleString()}` : "—";
      $("shor-perf").textContent = `${res.total_qubits}q (${res.counting_qubits}+${res.work_qubits}) / ${res.elapsed_ms} ms`;

      if (res.decrypted_plaintext !== null) {
        $("shor-decrypted-box").classList.remove("hidden");
        $("shor-decrypted-text").textContent = res.decrypted_plaintext;
      } else {
        $("shor-decrypted-box").classList.add("hidden");
      }

      $("shor-attempts").innerHTML = res.attempts
        .map(
          (at, i) => `
          <div class="attempt-item ${at.success ? "ok" : "retry"}">
            Attempt #${i + 1} [a=${at.a}, ${at.method}]: ${escapeHtml(at.outcome)}
          </div>
        `
        )
        .join("");

      if (res.phase_peaks && res.phase_peaks.length > 0) {
        $("shor-chart-card").classList.remove("hidden");
        renderBarChart($("shor-phase-chart"), res.phase_peaks.slice(0, 12), {
          labelKey: "phase",
          valueKey: "probability",
          highlightKey: "satisfies_order",
          subLabelKey: "fraction",
          xTitle: `Measured ${res.algorithm.toUpperCase()} Phases φ = m / 2^${res.phase_precision_bits} & Continued Fractions s/r (Green = Exact Order r)`,
        });
      }

      const traceWrap = $("shor-iqpe-trace-wrap");
      if (res.iqpe_trace && res.iqpe_trace.length > 0) {
        traceWrap.classList.remove("hidden");
        $("shor-iqpe-trace-meta").textContent = `${res.iqpe_trace.length} recycled rounds · ${res.execution_backend}`;
        const shown =
          res.iqpe_trace.length <= 16
            ? res.iqpe_trace
            : [...res.iqpe_trace.slice(0, 8), { ellipsis: true }, ...res.iqpe_trace.slice(-8)];
        $("shor-iqpe-trace").innerHTML = shown
          .map((t) =>
            t.ellipsis
              ? `<span class="chip">... (${res.iqpe_trace.length - 16} middle rounds) ...</span>`
              : `<span class="chip ${t.measured_bit ? "cyan" : ""}">R${t.step}: b=${t.measured_bit} · P(1)=${(t.prob_one * 100).toFixed(0)}% · &phi;=${t.feedback_angle_rad.toFixed(2)}</span>`
          )
          .join("");
      } else {
        traceWrap.classList.add("hidden");
      }

      setInspectorCircuit("shor", res.circuit);
    } catch (err) {
      alert(`Shor attack error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });
}

async function generateRSA() {
  try {
    const res = await apiPost("/api/rsa/keygen", {
      p: Number($("rsa-p").value),
      q: Number($("rsa-q").value),
    });
    state.rsaKeys = res;
    state.rsaEnc = null;
    $("rsa-keys-box").classList.remove("hidden");
    $("rsa-pub").textContent = `(e=${res.e}, N=${res.n.toLocaleString()})`;
    $("rsa-priv").textContent = `(d=${res.d.toLocaleString()}, N=${res.n.toLocaleString()})`;
    $("rsa-phi").textContent = `${res.phi.toLocaleString()}`;
    $("rsa-chunk").textContent = `${res.iqpe_qubits}q IQPE vs ${res.standard_qpe_qubits}q Std (${res.modulus_bits}-bit)`;
    $("shor-n").value = res.n;
    $("shor-e").value = res.e;
    $("btn-rsa-decrypt").disabled = true;
    $("rsa-enc-output").classList.add("hidden");
  } catch (err) {
    alert(`RSA keygen error: ${err.message}`);
  }
}

/* ============================================================================
 * 8. MODULE 5 HANDLERS: 6-QUBIT QNN CLASSIFIER & MULTI-LAYER ONION PEELER
 * ============================================================================ */

const QNN_MULTI_SAMPLES = {
  ml4: "M2EzODNiMjU1YTQ1NWQ0NTA4MWYxOTQ1NTk1ZTQ1NWE1YjVmNDU1ZTVmMGEwZjVhMDkwZTVjMGEwZTVmNTg1YTU4NWQwOTBkMGUwYTBkNWMwYTVjNWIwZTVmNWU1YzUyNTI1ODA5NTgwOTVlMGE1YTViMGEwODVmMDkwYTUyNTkwODBkNTM1MzBmNTM1YTBlMGE1ZTVmMDg1OTA5NWM1ODUyMDg1YTBkNWY1MjVlNTk1MjA4MGYwODBmNTg1ZTA5MDgwYTBhMGQ1OTBlNWUwZjVkNWQ1MjVlNTM1ZjBmNWI1ZTVhMGY1YzBhMDkwYTVlNTgwZTVhMGE1YzVmNWM1YjA5NTg1OTBkNWEwZTU4NWM1YjVjMDgwZTVjNWI1ZjBmNWM1OTA4NTk1YzVlNWI1YTUzMGQwYTVjMDgwYTU5NTk1YjA5MDk1MjVhNTI1ODBhNWQ1ZjA5MGY1ODA5MGU1ODBlMDg1ZTBhNWY1MzVhNTgwZDUyNWMwODBmNTkwZDBkNWMwZDBmMGQ1OTBkMDgwODBkNTg1YjVlNTk1ZTUyNWI1MzVhNWY1ZDBhMGUwZDViNWIwZDBhMGE1MjVmMGY1YTBlNWQwYTUzNWI=",
  ml3_vig: "MWQzNTNiM2IzNzM1MjM3YTNlMjMyZjNmMmUzYzdhMjAyZjM0MmQzODMxM2YzZjdhMjMyMjNmM2IzNzM5MjgzNTdhMzIzZjNjMzcyMzJhN2EyZjMyMzkzZjI4MzAzYzIzMzMzNDdhMjMyZTI5MmIzMjM3N2EzYjNiMmQ3YTNiM2QyMzIyM2Y3YTBlMzEzMzMyMmYzNjdhMzkyYzMxMmQzZDIzMzQyOTdhM2QzMjdhMzAyYjJmM2M3YTNmMzMyMjM2MzE3YTM4MmYyMzI4MzE3Yg==",
  ml3_rep: "MGMzNTM2M2YzNDI2MjQ2MzI0M2EzNTJmMjAyYzY1M2YyNjIyMjIzMzJmM2EzNTY1MzgyNzM3MmIzNjI0MjcyMTY1M2YyNjIzMjEyNTMzNjkyZTM0MjIzMTI5MmQzNjI0M2UzMjY1M2QyMjI5M2EzMDJlNjkyYTM0MjU2MzIyMjEzNDIwM2U2MzBhM2MzNDMzM2IyNTY1MmQyMjNmMmYyMDJjMmUyNDY1M2MyNDY1MzEyYjI4MjU2MzM3MjMyNTJmMmU2MzJhMjAzYTM3MmY2Mg==",
};

const ML_PRESETS = {
  deep4: [
    { type: "caesar", key: "7" },
    { type: "qspn", key: "27", key_bits: 6 },
    { type: "xor_single", key: "0x6B" },
    { type: "base64", key: "" },
  ],
  vig3: [
    { type: "vigenere", key: "QUANTUM" },
    { type: "xor_single", key: "0x5A" },
    { type: "base64", key: "" },
  ],
  qspn3: [
    { type: "qspn", key: "42", key_bits: 6 },
    { type: "xor_single", key: "0x3C" },
    { type: "base64", key: "" },
  ],
  rep3: [
    { type: "vigenere", key: "OBSIDIAN" },
    { type: "xor_repeating", key: "ICE" },
    { type: "base64", key: "" },
  ],
};

function initQNNModule() {
  renderMLLayersEditor();

  document.querySelectorAll("[data-ml-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = ML_PRESETS[btn.dataset.mlPreset];
      if (!p) return;
      state.mlLayers = p.map((x) => ({ ...x }));
      renderMLLayersEditor();
    });
  });

  $("btn-ml-add-layer").addEventListener("click", () => {
    if (state.mlLayers.length >= 6) {
      alert("Maximum 6 stacked layers.");
      return;
    }
    state.mlLayers.push({ type: "base64", key: "" });
    renderMLLayersEditor();
  });

  $("btn-ml-encrypt").addEventListener("click", async () => {
    const btn = $("btn-ml-encrypt");
    setLoading(btn, true, "Stacking Layers...");
    try {
      const payload = {
        plaintext: $("ml-plaintext").value,
        layers: state.mlLayers.map((l) => ({
          type: l.type,
          key: l.key === "" ? null : l.key,
          key_bits: l.key_bits || 6,
        })),
      };
      const res = await apiPost("/api/qnn/multilayer/encrypt", payload);
      $("ml-enc-output").classList.remove("hidden");
      $("ml-out-ct").textContent = res.final_ciphertext;
      $("ml-enc-trace").innerHTML = res.layers_applied
        .map(
          (t) => `
          <div class="attempt-item ok">
            Layer ${t.layer} [${escapeHtml(t.label)} · ${escapeHtml(t.key_display)}]: ${escapeHtml(t.output_preview)}${t.output_preview.length >= 120 ? "..." : ""}
          </div>
        `
        )
        .join("");
      if (res.outer_qnn_prediction) {
        renderQNNLiveProbs(res.outer_qnn_prediction);
      }
    } catch (err) {
      alert(`Multi-layer encrypt error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-ml-copy-ct").addEventListener("click", async (e) => {
    const txt = $("ml-out-ct").textContent.trim();
    if (!txt || txt === "—") return;
    await navigator.clipboard.writeText(txt);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  $("btn-ml-send-ct").addEventListener("click", () => {
    const txt = $("ml-out-ct").textContent.trim();
    if (!txt || txt === "—") return;
    $("qnn-paste-ct").value = txt;
    $("qnn-paste-ct").focus();
  });

  document.querySelectorAll("[data-qnn-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("qnn-paste-ct").value = QNN_MULTI_SAMPLES[btn.dataset.qnnSample] || "";
    });
  });

  $("btn-qnn-classify").addEventListener("click", async () => {
    const txt = $("qnn-paste-ct").value.trim();
    if (!txt) {
      alert("Paste any encrypted text or click a multi-layer sample first.");
      return;
    }
    const btn = $("btn-qnn-classify");
    setLoading(btn, true, "Running 6-Qubit QNN...");
    try {
      const res = await apiPost("/api/qnn/classify", { text_input: txt });
      $("qnn-peel-result").classList.remove("hidden");
      $("qnn-peel-verdict").className = "verdict-banner success";
      $("qnn-peel-verdict").textContent = `6-Qubit QNN Classification: ${res.predicted_label} (${(res.confidence * 100).toFixed(1)}% confidence, ${res.elapsed_ms} ms)`;
      $("qnn-keychain-box").classList.add("hidden");
      $("qnn-final-pt-box").classList.add("hidden");
      $("qnn-peel-timeline").innerHTML = "";
      renderQNNLiveProbs(res);
      if (res.circuit) setInspectorCircuit("qnn", res.circuit);
    } catch (err) {
      alert(`QNN classify error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-qnn-peel").addEventListener("click", async () => {
    const txt = $("qnn-paste-ct").value.trim();
    if (!txt) {
      alert("Paste any multi-layered ciphertext or click a sample button first.");
      return;
    }
    const btn = $("btn-qnn-peel");
    setLoading(btn, true, "Peeling Layers via QNN + Grover...");
    try {
      const res = await apiPost("/api/qnn/multilayer/crack", {
        ciphertext_input: txt,
        max_layers: Number($("qnn-max-layers").value),
        shots: Number($("qnn-shots").value),
      });
      renderOnionPeelResults(res);
    } catch (err) {
      alert(`Multi-layer peel error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-qnn-retrain").addEventListener("click", async () => {
    const btn = $("btn-qnn-retrain");
    setLoading(btn, true, "Training 6-Qubit QNN (Parameter-Shift)...");
    try {
      const res = await apiPost("/api/qnn/train", {
        samples_per_class: Number($("qnn-train-samples").value),
        max_iter: Number($("qnn-train-epochs").value),
      });
      state.qnnStatus = res;
      renderQNNStatus(res);
    } catch (err) {
      alert(`QNN retrain error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });
}

function renderMLLayersEditor() {
  const wrap = $("ml-layers-list");
  if (!wrap) return;
  const opts = [
    ["caesar", "Caesar Shift"],
    ["vigenere", "Vigenère Keyword"],
    ["xor_single", "Single-Byte XOR"],
    ["xor_repeating", "Repeating-Key XOR"],
    ["qspn", "Q-SPN 6-bit (CTR)"],
    ["base64", "Base64 Wrapper"],
    ["hex", "Hex Wrapper"],
  ];

  wrap.innerHTML = state.mlLayers
    .map((layer, idx) => {
      const noKey = layer.type === "base64" || layer.type === "hex";
      const ph =
        layer.type === "caesar"
          ? "Shift (1–25)"
          : layer.type === "vigenere"
            ? "Keyword (e.g. QUANTUM)"
            : layer.type === "xor_single"
              ? "Byte (e.g. 0x5A or 90)"
              : layer.type === "xor_repeating"
                ? "Multi-byte key (e.g. ICE)"
                : layer.type === "qspn"
                  ? "Key int (0–63)"
                  : "No key needed";
      return `
        <div class="ml-layer-row" data-layer-idx="${idx}">
          <span class="ml-layer-num">L${idx + 1}</span>
          <select class="ml-type-sel">
            ${opts.map(([v, lbl]) => `<option value="${v}" ${layer.type === v ? "selected" : ""}>${lbl}</option>`).join("")}
          </select>
          <input class="ml-key-inp" type="text" value="${escapeHtml(layer.key || "")}" placeholder="${ph}" ${noKey ? "disabled" : ""} />
          <button class="ml-remove-btn" type="button" title="Remove layer">&times;</button>
        </div>
      `;
    })
    .join("");

  wrap.querySelectorAll(".ml-layer-row").forEach((row) => {
    const idx = Number(row.dataset.layerIdx);
    row.querySelector(".ml-type-sel").addEventListener("change", (e) => {
      state.mlLayers[idx].type = e.target.value;
      if (e.target.value === "base64" || e.target.value === "hex") state.mlLayers[idx].key = "";
      renderMLLayersEditor();
    });
    row.querySelector(".ml-key-inp").addEventListener("input", (e) => {
      state.mlLayers[idx].key = e.target.value;
    });
    row.querySelector(".ml-remove-btn").addEventListener("click", () => {
      if (state.mlLayers.length <= 1) return;
      state.mlLayers.splice(idx, 1);
      renderMLLayersEditor();
    });
  });
}

function renderOnionPeelResults(res) {
  $("qnn-peel-result").classList.remove("hidden");
  const verdict = $("qnn-peel-verdict");

  if (res.infeasible && res.infeasible_report) {
    const rep = res.infeasible_report;
    verdict.className = "verdict-banner danger";
    verdict.textContent = `POST-QUANTUM CIPHER DETECTED (${rep.cipher_name}) — ${rep.reason}`;
    $("qnn-keychain-box").classList.add("hidden");
    $("qnn-final-pt-box").classList.add("hidden");
    $("qnn-peel-timeline").innerHTML = "";
    if (res.final_qnn) renderQNNLiveProbs(res.final_qnn);
    if (res.circuit) setInspectorCircuit("qnn", res.circuit);
    return;
  }

  if (res.success) {
    verdict.className = "verdict-banner success";
    verdict.textContent = `ONION FULLY PEELED! ${res.layers_peeled} nested layer(s) cracked via QNN + Grover (${res.total_grover_oracle_calls} total Grover calls, ${res.elapsed_ms} ms).`;
  } else if (res.already_plaintext) {
    verdict.className = "verdict-banner success";
    verdict.textContent = `QNN classified input directly as Plaintext (${(res.final_qnn.confidence * 100).toFixed(1)}%) — no encryption layers to peel.`;
  } else {
    verdict.className = "verdict-banner warn";
    verdict.textContent = `Peeled ${res.layers_peeled} layer(s) in ${res.elapsed_ms} ms — final output has readability score ${res.final_readability_score}.`;
  }

  if (res.key_chain && res.key_chain.length > 0) {
    $("qnn-keychain-box").classList.remove("hidden");
    $("qnn-keychain-pills").innerHTML = res.key_chain
      .map((k, i) => `${i > 0 ? '<span class="chain-arrow">&rarr;</span>' : ""}<span class="chain-pill">${escapeHtml(k)}</span>`)
      .join("");
  } else {
    $("qnn-keychain-box").classList.add("hidden");
  }

  if (res.final_plaintext) {
    $("qnn-final-pt-box").classList.remove("hidden");
    $("qnn-final-pt").textContent = res.final_plaintext;
  } else {
    $("qnn-final-pt-box").classList.add("hidden");
  }

  $("qnn-peel-timeline").innerHTML = (res.steps || [])
    .map(
      (st) => `
      <div class="onion-step">
        <div class="onion-step-head">
          <strong>Layer ${st.layer}: QNN detected ${escapeHtml(st.qnn_predicted_label)} (${(st.qnn_confidence * 100).toFixed(1)}%)</strong>
          <span class="onion-step-meta">${escapeHtml(st.key_recovered)}${st.grover_oracle_calls ? ` · ${st.grover_qubits}q · ${st.grover_oracle_calls} calls · ${(st.grover_probability * 100).toFixed(1)}%` : ""}</span>
        </div>
        <div class="muted" style="font-size:0.75rem;">${escapeHtml(st.action)} &rarr; Next QNN sees: <strong class="cyan-text">${escapeHtml(st.next_qnn_label)} (${(st.next_qnn_confidence * 100).toFixed(1)}%)</strong></div>
        <div class="onion-preview">${escapeHtml(st.output_preview)}${st.output_preview.length >= 140 ? "..." : ""}</div>
      </div>
    `
    )
    .join("");

  if (res.final_qnn) renderQNNLiveProbs(res.final_qnn);
  if (res.circuit) setInspectorCircuit("qnn", res.circuit);
}

async function loadQNNStatus() {
  try {
    const res = await fetch("/api/qnn/status").then((r) => r.json());
    state.qnnStatus = res;
    renderQNNStatus(res);
  } catch (err) {
    console.error("Failed to load QNN status:", err);
  }
}

function renderQNNStatus(data) {
  $("qnn-kpi-train-acc").textContent = `${(data.train_accuracy * 100).toFixed(1)}%`;
  $("qnn-kpi-val-acc").textContent = `${(data.val_accuracy * 100).toFixed(1)}%`;
  $("qnn-kpi-params").textContent = `${data.num_quantum_params} angles (${data.num_qubits}q)`;
  $("qnn-kpi-svdiff").textContent = Number(data.qiskit_statevector_max_diff).toExponential(1);

  renderQNNLossChart($("qnn-loss-chart"), data.loss_history || []);
  renderQNNConfusionMatrix($("qnn-cm-wrap"), data.classes || [], data.confusion_matrix || []);
  if (data.circuit) setInspectorCircuit("qnn", data.circuit);
}

function renderQNNLossChart(container, history) {
  if (!history || history.length === 0) return;
  const w = 540;
  const h = 220;
  const pad = { l: 44, r: 42, t: 24, b: 32 };
  const plotW = w - pad.l - pad.r;
  const plotH = h - pad.t - pad.b;
  const maxEp = Math.max(1, history[history.length - 1].epoch);
  const maxLoss = Math.max(2.0, ...history.map((d) => Math.max(d.train_loss, d.val_loss)));

  const xOf = (ep) => pad.l + (ep / maxEp) * plotW;
  const yLoss = (v) => pad.t + (1 - Math.min(1, v / maxLoss)) * plotH;
  const yAcc = (v) => pad.t + (1 - Math.min(1, Math.max(0, v))) * plotH;

  let grid = "";
  for (const frac of [0, 0.25, 0.5, 0.75, 1.0]) {
    const y = pad.t + (1 - frac) * plotH;
    grid += `
      <line x1="${pad.l}" y1="${y}" x2="${w - pad.r}" y2="${y}" stroke="#1e2d4a" stroke-dasharray="3 3" />
      <text x="${pad.l - 6}" y="${y + 4}" text-anchor="end" fill="#f43f5e" font-family="JetBrains Mono, monospace" font-size="9">${(maxLoss * frac).toFixed(1)}</text>
      <text x="${w - pad.r + 6}" y="${y + 4}" text-anchor="start" fill="#10b981" font-family="JetBrains Mono, monospace" font-size="9">${Math.round(frac * 100)}%</text>
    `;
  }

  const trLossPts = history.map((d) => `${xOf(d.epoch)},${yLoss(d.train_loss)}`).join(" ");
  const vaLossPts = history.map((d) => `${xOf(d.epoch)},${yLoss(d.val_loss)}`).join(" ");
  const vaAccPts = history.map((d) => `${xOf(d.epoch)},${yAcc(d.val_acc)}`).join(" ");

  container.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">
      ${grid}
      <polyline points="${trLossPts}" fill="none" stroke="#f43f5e" stroke-width="2" />
      <polyline points="${vaLossPts}" fill="none" stroke="#f59e0b" stroke-width="1.8" stroke-dasharray="4 3" />
      <polyline points="${vaAccPts}" fill="none" stroke="#10b981" stroke-width="2.4" />
      <text x="${w / 2}" y="${h - 6}" text-anchor="middle" fill="#64748b" font-size="10" font-family="JetBrains Mono, monospace">L-BFGS-B Parameter-Shift Epochs (0 → ${maxEp})</text>
      <g transform="translate(${pad.l + 6}, 12)">
        <line x1="0" y1="0" x2="14" y2="0" stroke="#f43f5e" stroke-width="2" />
        <text x="18" y="3" fill="#cbd5e1" font-size="9.5" font-family="JetBrains Mono, monospace">Train Loss</text>
        <line x1="92" y1="0" x2="106" y2="0" stroke="#f59e0b" stroke-width="2" stroke-dasharray="3 2" />
        <text x="110" y="3" fill="#cbd5e1" font-size="9.5" font-family="JetBrains Mono, monospace">Val Loss</text>
        <line x1="176" y1="0" x2="190" y2="0" stroke="#10b981" stroke-width="2.4" />
        <text x="194" y="3" fill="#cbd5e1" font-size="9.5" font-family="JetBrains Mono, monospace">Val Accuracy</text>
      </g>
    </svg>
  `;
}

function renderQNNConfusionMatrix(container, classes, cm) {
  if (!cm || cm.length === 0) return;
  const shortNames = {
    plaintext: "Plain",
    caesar: "Caes",
    vigenere: "Vig",
    xor_single: "XOR1",
    xor_repeating: "RepX",
    encoding: "Enc",
    qspn_block: "QSPN",
  };
  let html = `<table class="cm-table"><thead><tr><th>True \\ Pred</th>`;
  classes.forEach((c) => (html += `<th>${shortNames[c] || c}</th>`));
  html += `</tr></thead><tbody>`;

  cm.forEach((row, r) => {
    const rowSum = Math.max(1, row.reduce((a, b) => a + b, 0));
    html += `<tr><td class="cm-row-lbl">${shortNames[classes[r]] || classes[r]}</td>`;
    row.forEach((val, c) => {
      const ratio = val / rowSum;
      let bg = "transparent";
      let col = "#64748b";
      if (val > 0 && r === c) {
        bg = `rgba(16, 185, 129, ${(0.18 + 0.55 * ratio).toFixed(2)})`;
        col = "#ecfdf5";
      } else if (val > 0 && r !== c) {
        bg = `rgba(244, 63, 94, ${(0.22 + 0.5 * ratio).toFixed(2)})`;
        col = "#ffe4e6";
      }
      html += `<td style="background:${bg}; color:${col}; font-weight:${val > 0 ? 700 : 400};">${val}</td>`;
    });
    html += `</tr>`;
  });
  html += `</tbody></table>`;
  container.innerHTML = html;
}

function renderQNNLiveProbs(qnnOut) {
  $("qnn-live-probs-wrap").classList.remove("hidden");
  $("qnn-live-pred-lbl").textContent = `${qnnOut.predicted_label} (${(qnnOut.confidence * 100).toFixed(1)}%)`;
  $("qnn-live-probs").innerHTML = (qnnOut.class_probabilities || [])
    .map(
      (cp) => `
      <div class="prob-row">
        <span class="${cp.is_top ? "emerald-text" : "muted"}">${escapeHtml(cp.label)}</span>
        <div class="prob-track"><div class="prob-fill ${cp.is_top ? "top" : ""}" style="width:${(cp.probability * 100).toFixed(1)}%;"></div></div>
        <span class="${cp.is_top ? "emerald-text" : "muted"}">${(cp.probability * 100).toFixed(1)}%</span>
      </div>
    `
    )
    .join("");

  const feats = qnnOut.features || {};
  $("qnn-live-features").innerHTML = Object.entries(feats)
    .map(([k, v]) => `<span class="stat-pill">${escapeHtml(k)}: <strong>${Number(v).toFixed(2)}</strong></span>`)
    .join("");
}

/* ============================================================================
 * 9. MODULE 6 HANDLERS: REAL AES-256-GCM (EOE1.) GROVER WORDLIST / PIN CRACKER
 * ============================================================================ */

function initAESGCMModule() {
  const modeSel = $("aes-attack-mode");
  const customWrap = $("aes-custom-wordlist-wrap");

  const syncCustomWrap = () => {
    customWrap.classList.toggle("hidden", modeSel.value !== "custom_wordlist");
  };
  modeSel.addEventListener("change", syncCustomWrap);
  syncCustomWrap();

  const PRESETS = {
    word: { pass: "obsidian", iter: "10000", bits: "256" },
    pin4: { pass: "7391", iter: "10000", bits: "256" },
    pin3: { pass: "407", iter: "10000", bits: "256" },
    ext600k: { pass: "shadow", iter: "600000", bits: "256" },
    strong: { pass: "xK9#mP2!vQ8$zL4@rT7-Unbreakable", iter: "100000", bits: "256" },
  };

  document.querySelectorAll("[data-aes-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = PRESETS[btn.dataset.aesPreset];
      if (!p) return;
      $("aes-passphrase").value = p.pass;
      $("aes-iterations").value = p.iter;
      $("aes-key-bits").value = p.bits;
    });
  });

  $("btn-aes-encrypt").addEventListener("click", async () => {
    const btn = $("btn-aes-encrypt");
    setLoading(btn, true, "Encrypting AES-GCM...");
    try {
      const res = await apiPost("/api/aes-gcm/encrypt", {
        plaintext: $("aes-plaintext").value,
        passphrase: $("aes-passphrase").value,
        iterations: Number($("aes-iterations").value),
        key_bits: Number($("aes-key-bits").value),
      });
      $("aes-enc-output").classList.remove("hidden");
      $("aes-out-token").textContent = res.encrypted_token;
      $("aes-out-key").textContent = res.derived_key_hex;
      $("aes-out-meta").textContent = `${res.alg} · ${res.iterations.toLocaleString()} iters · ${res.ciphertext_bytes_len}B (${res.elapsed_ms} ms)`;
      $("aes-dec-token").value = res.encrypted_token;
      $("aes-dec-pass").value = $("aes-passphrase").value;
      $("aes-dec-result").classList.add("hidden");
    } catch (err) {
      alert(`AES-GCM encrypt error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-aes-copy-token").addEventListener("click", async (e) => {
    const txt = $("aes-out-token").textContent.trim();
    if (!txt || txt === "—") return;
    await navigator.clipboard.writeText(txt);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  $("btn-aes-send-token").addEventListener("click", () => {
    const txt = $("aes-out-token").textContent.trim();
    if (!txt || txt === "—") return;
    $("aes-crack-token").value = txt;
    // Smartly match search mode to the passphrase shape for instant demo ergonomics
    const pass = $("aes-passphrase").value.trim();
    if (/^\d{3}$/.test(pass)) modeSel.value = "pin3";
    else if (/^\d{4}$/.test(pass)) modeSel.value = "pin4";
    else if (Number($("aes-iterations").value) >= 600000) {
      modeSel.value = "custom_wordlist";
      $("aes-custom-wordlist").value = `alpha\nbravo\n${pass}\nobsidian\nquantum\nvortex\nhunter2\n7391`;
    } else {
      modeSel.value = "wordlist_256";
    }
    syncCustomWrap();
    inspectAESEnvelope(txt);
    $("aes-crack-token").focus();
  });

  $("btn-aes-decrypt").addEventListener("click", async () => {
    const tok = $("aes-dec-token").value.trim();
    const pass = $("aes-dec-pass").value;
    if (!tok || !pass) {
      alert("Paste an EOE1. token and enter a passphrase to verify.");
      return;
    }
    const out = $("aes-dec-result");
    try {
      const res = await apiPost("/api/aes-gcm/decrypt", {
        ciphertext_token: tok,
        passphrase: pass,
      });
      out.className = "inline-result ok";
      out.innerHTML = `<strong>128-bit GCM Tag Valid!</strong> Plaintext: <span class="mono">${escapeHtml(res.plaintext)}</span> <span class="muted">(${res.elapsed_ms} ms)</span>`;
    } catch (err) {
      out.className = "inline-result err";
      out.textContent = err.message;
    }
  });

  async function inspectAESEnvelope(tok) {
    const bar = $("aes-envelope-bar");
    if (!tok || !tok.trim().startsWith("EOE1.")) {
      bar.classList.add("hidden");
      return;
    }
    try {
      const meta = await apiPost("/api/aes-gcm/inspect", { ciphertext_token: tok.trim() });
      bar.classList.remove("hidden");
      bar.innerHTML = `
        <span class="chip cyan">${escapeHtml(meta.alg)}</span>
        <span class="chip violet">${escapeHtml(meta.kdf)}-${escapeHtml(meta.hash_label)} (${meta.iterations.toLocaleString()} iters)</span>
        <span class="chip">${meta.tag_bits}-bit GHASH Tag</span>
        <span class="chip">Salt ${meta.salt_hex.length / 2}B · IV ${meta.iv_hex.length / 2}B · CT ${meta.ct_bytes_len}B</span>
      `;
    } catch {
      bar.classList.add("hidden");
    }
  }

  $("btn-aes-inspect").addEventListener("click", () => {
    const tok = $("aes-crack-token").value.trim();
    if (!tok) {
      alert("Paste an EOE1. token first.");
      return;
    }
    inspectAESEnvelope(tok);
  });

  // Live demo token generators so samples are 100% genuine fresh EOE1. AES-256-GCM envelopes
  document.querySelectorAll("[data-aes-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const kind = btn.dataset.aesSample;
      setLoading(btn, true, "Generating...");
      try {
        let pass = "obsidian";
        let iters = 10000;
        let msg = "Authenticated AES-256-GCM cracked because weak passphrases collapse 2^256 down to 2^8!";
        if (kind === "pin4") {
          pass = "7391";
          iters = 10000;
          msg = "4-digit PIN 7391 collapses AES-256-GCM into a 14-qubit Grover search (100 iterations)!";
        } else if (kind === "ext600k") {
          pass = "shadow";
          iters = 600000;
          msg = "Real 600,000-iteration PBKDF2-SHA256 AES-256-GCM envelope decrypted via Grover custom wordlist!";
        }
        const res = await apiPost("/api/aes-gcm/encrypt", {
          plaintext: msg,
          passphrase: pass,
          iterations: iters,
          key_bits: 256,
        });
        $("aes-crack-token").value = res.encrypted_token;
        if (kind === "pin4") {
          modeSel.value = "pin4";
        } else if (kind === "ext600k") {
          modeSel.value = "custom_wordlist";
          $("aes-custom-wordlist").value = "alpha\nbravo\ncharlie\nshadow\nobsidian\nquantum\nvortex\nfalcon\ncipher\nmatrix\nphoenix\nnebula\n0000\n1234\n7391\n9999";
        } else {
          modeSel.value = "wordlist_256";
        }
        syncCustomWrap();
        await inspectAESEnvelope(res.encrypted_token);
      } catch (err) {
        alert(`Demo token error: ${err.message}`);
      } finally {
        setLoading(btn, false);
      }
    });
  });

  $("btn-aes-crack").addEventListener("click", async () => {
    const tok = $("aes-crack-token").value.trim();
    if (!tok) {
      alert("Paste an EOE1. AES-256-GCM token or click a live demo token button first.");
      return;
    }
    const btn = $("btn-aes-crack");
    const mode = modeSel.value;
    setLoading(btn, true, mode === "pin4" ? "Running 15-Qubit Grover over 10,000 PINs..." : "Running AES-GCM Grover Circuit...");
    try {
      const itersRaw = $("aes-grover-iters").value.trim();
      const res = await apiPost("/api/aes-gcm/grover-crack", {
        ciphertext_token: tok,
        attack_mode: mode,
        custom_wordlist: mode === "custom_wordlist" ? $("aes-custom-wordlist").value : null,
        shots: Number($("aes-shots").value),
        iterations: itersRaw === "" ? null : Number(itersRaw),
      });
      renderAESGCMCrackResults(res);
    } catch (err) {
      alert(`AES-GCM Grover crack error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });
}

function renderAESGCMCrackResults(res) {
  $("aes-crack-result").classList.remove("hidden");
  const verdict = $("aes-crack-verdict");

  if (res.envelope) {
    const bar = $("aes-envelope-bar");
    bar.classList.remove("hidden");
    bar.innerHTML = `
      <span class="chip cyan">${escapeHtml(res.envelope.alg)}</span>
      <span class="chip violet">${escapeHtml(res.envelope.kdf)}-${escapeHtml(res.envelope.hash_label)} (${res.envelope.iterations.toLocaleString()} iters)</span>
      <span class="chip">${res.envelope.tag_bits}-bit GHASH Tag</span>
      <span class="chip">Entropy Collapsed: -${res.entropy_collapse_bits} bits (2^${res.envelope.key_bits} &rarr; 2^${res.search_bits})</span>
    `;
  }

  if (res.success) {
    verdict.className = "verdict-banner success";
    verdict.textContent =
      `AUTHENTICATED ${res.envelope.alg} CRACKED! 128-bit GHASH tag oracle marked |${res.recovered_index_binary}⟩ in ${res.iterations_used} Grover iterations (${res.speedup_vs_classical_avg}× faster than classical average).`;
    $("aes-crack-pass-banner").classList.remove("hidden");
    $("aes-crack-pass").textContent = `"${res.recovered_passphrase}"  (Index #${res.recovered_index} · |${res.recovered_index_binary}⟩)`;
    $("aes-crack-derived-key").textContent = res.derived_key_hex;
    $("aes-crack-pt-banner").classList.remove("hidden");
    $("aes-crack-pt").textContent = res.decrypted_plaintext;
  } else {
    verdict.className = "verdict-banner danger";
    verdict.textContent =
      `PASSPHRASE NOT IN ${res.space_label.toUpperCase()} (${res.candidates_checked.toLocaleString()} candidates checked). Zero states marked (M = 0) — strong passphrases keep AES-256 post-quantum secure!`;
    $("aes-crack-pass-banner").classList.add("hidden");
    $("aes-crack-pt-banner").classList.add("hidden");
  }

  $("aes-kpi-space").textContent = `2^${res.search_bits} (${res.hilbert_space_size.toLocaleString()})`;
  $("aes-kpi-speedup").textContent = `${res.quantum_oracle_calls} vs ${res.classical_avg_queries.toLocaleString()} (${res.speedup_vs_classical_avg}×)`;
  $("aes-kpi-prob").textContent = `${(res.top_measured_probability * 100).toFixed(1)}%`;
  $("aes-kpi-time").textContent = `${res.num_qubits}q · ${res.elapsed_ms} ms`;

  if (res.amplitude_evolution && res.amplitude_evolution.length) {
    renderAmplitudeChart($("aes-amp-chart"), res.amplitude_evolution);
  }
  if (res.measurement_distribution && res.measurement_distribution.length) {
    renderBarChart($("aes-hist-chart"), res.measurement_distribution, {
      labelKey: "candidate",
      valueKey: "probability",
      highlightKey: "is_solution",
      subLabelKey: "index_binary",
      xTitle: "Quantum-Measured Candidate Passphrase / PIN",
    });
  }
  if (res.circuit) {
    setInspectorCircuit("aesgcm", res.circuit);
  }
}

/* ============================================================================
 * 10. MODULE 7 HANDLERS: PRODUCTION QUANTUM-SAFE AES-256-GCM VAULT
 * ============================================================================ */

function setVaultKeyMode(mode) {
  state.vaultMode = mode;
  const sw = $("vault-mode-switch");
  if (sw) {
    sw.querySelectorAll("[data-vault-mode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.vaultMode === mode);
    });
  }
  $("vault-panel-qrng").classList.toggle("hidden", mode !== "qrng_raw");
  $("vault-panel-bb84").classList.toggle("hidden", mode !== "bb84_qkd");
  $("vault-panel-pbkdf2").classList.toggle("hidden", mode !== "pbkdf2_passphrase");
  syncVaultFormatAndAad();
  refreshVaultAudit();
}

function syncVaultFormatAndAad() {
  const isEoe1 = state.vaultMode === "pbkdf2_passphrase" && $("vault-format").value === "eoe1";
  const aadEl = $("vault-aad");
  if (aadEl) {
    aadEl.disabled = isEoe1;
    aadEl.placeholder = isEoe1
      ? "AAD disabled in EOE1. format (switch to OBV1. to bind AAD)"
      : "e.g. sender=alice;context=obsidian-vault-2026";
  }
  if (isEoe1 && state.vaultPayload === "file") {
    setVaultPayloadMode("text");
  }
}

function setVaultPayloadMode(ptype) {
  state.vaultPayload = ptype;
  const sw = $("vault-payload-switch");
  if (sw) {
    sw.querySelectorAll("[data-vault-payload]").forEach((b) => {
      b.classList.toggle("active", b.dataset.vaultPayload === ptype);
    });
  }
  $("vault-text-wrap").classList.toggle("hidden", ptype !== "text");
  $("vault-file-wrap").classList.toggle("hidden", ptype !== "file");
  if (ptype === "file" && $("vault-format").value === "eoe1") {
    $("vault-format").value = "obv1";
    syncVaultFormatAndAad();
  }
}

function renderVaultSecurityAudit(audit) {
  if (!audit) return;
  const tierEl = $("vault-audit-tier");
  tierEl.textContent = audit.security_tier || "POST-QUANTUM SAFE";
  tierEl.className = "card-tag";
  if (audit.security_tier === "CRITICAL") tierEl.classList.add("danger");

  $("vault-audit-classical").textContent = `${Number(audit.classical_entropy_bits || 0).toFixed(1)} bits`;
  $("vault-audit-grover").textContent = `${Number(audit.grover_effective_bits || 0).toFixed(1)} bits`;
  $("vault-audit-calls").textContent = audit.grover_oracle_calls_estimate || "—";
  $("vault-audit-qubits").textContent = audit.logical_qubits_to_attack ? `${Number(audit.logical_qubits_to_attack).toLocaleString()} logical` : "—";
  $("vault-audit-summary").textContent = audit.summary || "";

  const warnWrap = $("vault-audit-warnings");
  const warns = audit.warnings || [];
  if (warns.length > 0) {
    warnWrap.classList.remove("hidden");
    warnWrap.innerHTML = warns.map((w) => `<div class="vault-warning-item">&#9888; ${escapeHtml(w)}</div>`).join("");
  } else {
    warnWrap.classList.add("hidden");
    warnWrap.innerHTML = "";
  }

  // Update inline passphrase strength meter when in PBKDF2 mode
  if (audit.key_mode === "pbkdf2_passphrase") {
    const bar = $("vault-pw-meter-bar");
    const pct = Math.min(100, Math.max(4, Math.round(((audit.grover_effective_bits || 0) / 128.0) * 100)));
    bar.style.width = `${audit.classical_entropy_bits > 0 ? pct : 0}%`;
    bar.className = "vault-meter-fill";
    const tier = audit.security_tier;
    if (tier === "CRITICAL") bar.classList.add("critical");
    else if (tier === "MODERATE") bar.classList.add("moderate");
    else if (tier === "STRONG") bar.classList.add("strong");
    else bar.classList.add("safe");

    $("vault-pw-meter-tier").textContent = `${tier} · ${audit.standard_compliance || ""}`;
    $("vault-pw-meter-bits").textContent = `${Number(audit.classical_entropy_bits || 0).toFixed(0)}b → ${Number(audit.grover_effective_bits || 0).toFixed(0)}b Grover`;
  }
}

let _vaultAuditTimer = null;
function refreshVaultAudit(immediate = false) {
  clearTimeout(_vaultAuditTimer);
  const run = async () => {
    try {
      const bb84Bits = ($("vault-bb84-bits").value || "").replace(/\s+/g, "");
      const res = await apiPost("/api/vault/audit", {
        key_mode: state.vaultMode,
        passphrase: state.vaultMode === "pbkdf2_passphrase" ? $("vault-passphrase").value : null,
        bb84_bits_len: state.vaultMode === "bb84_qkd" ? bb84Bits.length : null,
        iterations: Number($("vault-iterations").value || 600000),
      });
      renderVaultSecurityAudit(res);
    } catch {
      /* ignore transient audit errors */
    }
  };
  if (immediate) run();
  else _vaultAuditTimer = setTimeout(run, 180);
}

function syncDecryptCredentialFields(mode) {
  $("vault-dec-key-wrap").classList.toggle("hidden", mode !== "qrng_raw");
  $("vault-dec-bb84-wrap").classList.toggle("hidden", mode !== "bb84_qkd");
  $("vault-dec-pass-wrap").classList.toggle("hidden", mode !== "pbkdf2_passphrase");
}

function initVaultModule() {
  $("vault-mode-switch").querySelectorAll("[data-vault-mode]").forEach((btn) => {
    btn.addEventListener("click", () => setVaultKeyMode(btn.dataset.vaultMode));
  });

  $("vault-payload-switch").querySelectorAll("[data-vault-payload]").forEach((btn) => {
    btn.addEventListener("click", () => setVaultPayloadMode(btn.dataset.vaultPayload));
  });

  $("vault-format").addEventListener("change", syncVaultFormatAndAad);
  $("vault-passphrase").addEventListener("input", () => refreshVaultAudit(false));
  $("vault-iterations").addEventListener("change", () => refreshVaultAudit(true));
  $("vault-bb84-bits").addEventListener("input", () => refreshVaultAudit(false));

  // File selector for binary file encryption (<= 2 MB)
  $("vault-file-input").addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) {
      state.vaultFile = null;
      $("vault-file-info").textContent = "No file selected — supports .txt, .json, .pdf, .png, .zip, etc.";
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      alert("File exceeds the 2 MB interactive Vault limit.");
      e.target.value = "";
      state.vaultFile = null;
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result || "");
      const b64 = dataUrl.includes(",") ? dataUrl.split(",", 2)[1] : dataUrl;
      state.vaultFile = {
        b64,
        name: file.name,
        mime: file.type || "application/octet-stream",
        size: file.size,
      };
      $("vault-file-info").textContent = `Loaded: ${file.name} (${(file.size / 1024).toFixed(1)} KB · ${state.vaultFile.mime})`;
    };
    reader.readAsDataURL(file);
  });

  // Load .obv token file directly into Decryptor
  $("vault-dec-file-input").addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      $("vault-dec-token").value = String(reader.result || "").trim();
      inspectVaultToken($("vault-dec-token").value);
    };
    reader.readAsText(file);
    e.target.value = "";
  });

  // 1. Generate 256-Bit QRNG Key
  $("btn-vault-gen-qrng").addEventListener("click", async () => {
    const btn = $("btn-vault-gen-qrng");
    setLoading(btn, true, "Running 8-Qubit Hadamard QRNG...");
    try {
      const res = await apiPost("/api/vault/qrng-key", {});
      $("vault-qrng-key").value = res.key_hex;
      const pills = $("vault-qrng-audit-pills");
      pills.classList.remove("hidden");
      const ea = res.entropy_audit;
      pills.innerHTML = `
        <span class="chip emerald">256-Bit QRNG &oplus; CSPRNG</span>
        <span class="chip cyan">KFP: ${escapeHtml(res.key_fingerprint)}</span>
        <span class="chip">Ones: ${ea.ones_percent}% (${ea.ones_count}/256)</span>
        <span class="chip ${ea.nist_monobit_pass ? "emerald" : "rose"}">NIST Monobit p=${ea.monobit_p_value}</span>
        <span class="chip">Max Run: ${ea.longest_bit_run}b · ${res.elapsed_ms} ms</span>
      `;
      renderVaultSecurityAudit(res.security_audit);
      if (res.circuit) setInspectorCircuit("vault", res.circuit);
    } catch (err) {
      alert(`QRNG keygen error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-vault-copy-qrng").addEventListener("click", async (e) => {
    const k = $("vault-qrng-key").value.trim();
    if (!k) return;
    await navigator.clipboard.writeText(k);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  // 2. Live BB84 Quantum Exchange inside Vault
  $("btn-vault-gen-bb84").addEventListener("click", async () => {
    const btn = $("btn-vault-gen-bb84");
    setLoading(btn, true, "Simulating BB84 Photons...");
    try {
      const res = await apiPost("/api/vault/bb84-key", {
        num_qubits: Number($("vault-bb84-qubits").value),
        eve_present: $("vault-bb84-eve").checked,
        eve_intercept_rate: 1.0,
        qber_threshold: 0.11,
      });
      const st = $("vault-bb84-status");
      st.classList.remove("hidden");
      if (res.aborted) {
        state.vaultBB84BobBits = "";
        st.innerHTML = `
          <span class="chip rose">ABORTED — EVE DETECTED!</span>
          <span class="chip rose">QBER: ${res.qber_percent}% &gt; ${res.qber_threshold_percent}%</span>
          <span class="chip">Mismatches: ${res.final_key_mismatches} bits</span>
        `;
      } else {
        $("vault-bb84-bits").value = res.alice_key_bits;
        state.vaultBB84BobBits = res.bob_key_bits;
        st.innerHTML = `
          <span class="chip emerald">SECURE CHANNEL (QBER ${res.qber_percent}%)</span>
          <span class="chip cyan">${res.raw_bb84_bits} Sifted Bits &rarr; HKDF-256</span>
          <span class="chip">KFP: ${escapeHtml(res.key_fingerprint)}</span>
        `;
      }
      renderVaultSecurityAudit(res.security_audit);
      if (res.circuit) setInspectorCircuit("vault", res.circuit);
    } catch (err) {
      alert(`BB84 Vault error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  // 3. Quantum Passphrase Generators
  document.querySelectorAll("[data-vault-pw]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      setLoading(btn, true, "Generating...");
      try {
        const res = await apiPost("/api/vault/passphrase", { style: btn.dataset.vaultPw });
        $("vault-passphrase").value = res.passphrase;
        renderVaultSecurityAudit(res.security_audit);
        if (res.circuit) setInspectorCircuit("vault", res.circuit);
      } catch (err) {
        alert(`Passphrase error: ${err.message}`);
      } finally {
        setLoading(btn, false);
      }
    });
  });

  $("btn-vault-copy-pass").addEventListener("click", async (e) => {
    const p = $("vault-passphrase").value;
    if (!p) return;
    await navigator.clipboard.writeText(p);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  // 4. Encrypt Button
  $("btn-vault-encrypt").addEventListener("click", async () => {
    const btn = $("btn-vault-encrypt");
    if (state.vaultPayload === "file" && !state.vaultFile) {
      alert("Select a file to encrypt first, or switch back to UTF-8 Text mode.");
      return;
    }
    if (state.vaultMode === "pbkdf2_passphrase" && !$("vault-passphrase").value) {
      alert("Enter a passphrase or click a Quantum Passphrase generator button first.");
      return;
    }
    setLoading(btn, true, state.vaultMode === "pbkdf2_passphrase" ? "Deriving PBKDF2-SHA256 & Encrypting..." : "Encrypting AES-256-GCM...");
    try {
      const payload = {
        key_mode: state.vaultMode,
        payload_type: state.vaultPayload,
        plaintext: state.vaultPayload === "text" ? $("vault-plaintext").value : null,
        file_b64: state.vaultPayload === "file" ? state.vaultFile.b64 : null,
        filename: state.vaultPayload === "file" ? state.vaultFile.name : null,
        mime_type: state.vaultPayload === "file" ? state.vaultFile.mime : null,
        key_input: state.vaultMode === "qrng_raw" ? ($("vault-qrng-key").value.trim() || null) : null,
        passphrase: state.vaultMode === "pbkdf2_passphrase" ? $("vault-passphrase").value : null,
        iterations: Number($("vault-iterations").value || 600000),
        bb84_key_bits: state.vaultMode === "bb84_qkd" ? ($("vault-bb84-bits").value.trim() || null) : null,
        bb84_num_qubits: Number($("vault-bb84-qubits").value || 96),
        bb84_eve_present: $("vault-bb84-eve").checked,
        aad: $("vault-aad").disabled ? null : ($("vault-aad").value.trim() || null),
        output_format: state.vaultMode === "pbkdf2_passphrase" ? $("vault-format").value : "obv1",
      };
      const res = await apiPost("/api/vault/encrypt", payload);
      state.vaultLastEnc = res;

      $("vault-enc-output").classList.remove("hidden");
      const verdict = $("vault-enc-verdict");

      if (res.aborted) {
        verdict.className = "verdict-banner danger";
        verdict.textContent = res.abort_reason || "BB84 Eavesdropper detected — encryption aborted!";
        $("vault-enc-token-wrap").classList.add("hidden");
        $("vault-enc-meta-grid").classList.add("hidden");
        if (res.security_audit) renderVaultSecurityAudit(res.security_audit);
        if (res.circuit) setInspectorCircuit("vault", res.circuit);
        return;
      }

      verdict.className = "verdict-banner success";
      verdict.textContent = `SEALED WITH REAL OPENSSL ${res.alg}! ${res.format} envelope authenticated with 128-bit GHASH tag${res.aad_bound ? " + AAD" : ""} (${res.elapsed_ms} ms).`;
      $("vault-enc-token-wrap").classList.remove("hidden");
      $("vault-enc-meta-grid").classList.remove("hidden");

      // Sync auto-generated QRNG / BB84 keys back into inputs for easy copy & decrypt
      if (res.key_mode === "qrng_raw" && !$("vault-qrng-key").value.trim()) {
        $("vault-qrng-key").value = res.key_hex;
      }
      if (res.key_mode === "bb84_qkd" && res.bb84_telemetry) {
        if (!$("vault-bb84-bits").value.trim() && res.bb84_telemetry.alice_key_bits) {
          $("vault-bb84-bits").value = res.bb84_telemetry.alice_key_bits;
        }
        if (res.bb84_telemetry.bob_key_bits) {
          state.vaultBB84BobBits = res.bb84_telemetry.bob_key_bits;
        }
      }

      $("vault-out-token").textContent = res.encrypted_token;
      $("vault-out-key").textContent = res.key_hex;
      $("vault-out-kfp").textContent = res.key_fingerprint;
      $("vault-out-iv-tag").textContent = `IV ${res.iv_hex.slice(0, 16)}… · Tag ${res.tag_hex.slice(0, 16)}…`;
      $("vault-out-meta").textContent = `${res.kdf}${res.iterations ? ` (${res.iterations.toLocaleString()})` : ""} · ${res.ciphertext_bytes_len.toLocaleString()}B`;
      $("btn-vault-send-grover").classList.toggle("hidden", res.format !== "EOE1");

      if (res.security_audit) renderVaultSecurityAudit(res.security_audit);
      if (res.circuit) setInspectorCircuit("vault", res.circuit);
    } catch (err) {
      alert(`Vault encrypt error: ${err.message}`);
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-vault-copy-token").addEventListener("click", async (e) => {
    const txt = $("vault-out-token").textContent.trim();
    if (!txt || txt === "—") return;
    await navigator.clipboard.writeText(txt);
    const orig = e.target.textContent;
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = orig), 1200);
  });

  $("btn-vault-dl-token").addEventListener("click", () => {
    const txt = $("vault-out-token").textContent.trim();
    if (!txt || txt === "—") return;
    const baseName =
      state.vaultLastEnc && state.vaultLastEnc.filename
        ? `${state.vaultLastEnc.filename}.obv`
        : state.vaultLastEnc && state.vaultLastEnc.format === "EOE1"
          ? "obsidian_secret.eoe1.txt"
          : "obsidian_vault_secret.obv";
    const blob = new Blob([txt], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = baseName;
    a.click();
  });

  $("btn-vault-send-dec").addEventListener("click", () => {
    const enc = state.vaultLastEnc;
    if (!enc || !enc.encrypted_token) return;
    $("vault-dec-token").value = enc.encrypted_token;
    syncDecryptCredentialFields(enc.key_mode);
    if (enc.key_mode === "qrng_raw") {
      $("vault-dec-key").value = enc.key_hex || "";
    } else if (enc.key_mode === "bb84_qkd") {
      $("vault-dec-bb84-bits").value = state.vaultBB84BobBits || $("vault-bb84-bits").value.trim();
    } else {
      $("vault-dec-pass").value = $("vault-passphrase").value;
    }
    $("vault-dec-aad").value = enc.aad_bound ? $("vault-aad").value.trim() : "";
    $("vault-dec-output").classList.add("hidden");
    inspectVaultToken(enc.encrypted_token);
    $("vault-dec-token").focus();
  });

  $("btn-vault-send-grover").addEventListener("click", () => {
    const enc = state.vaultLastEnc;
    if (!enc || enc.format !== "EOE1") return;
    $("aes-crack-token").value = enc.encrypted_token;
    $("aes-attack-mode").value = "wordlist_256";
    switchTab("aesgcm");
    $("aes-crack-token").focus();
  });

  async function inspectVaultToken(tok) {
    const bar = $("vault-dec-envelope-bar");
    const clean = (tok || "").trim();
    if (!clean) {
      bar.classList.add("hidden");
      return;
    }
    try {
      const meta = await apiPost("/api/vault/inspect", { ciphertext_token: clean });
      bar.classList.remove("hidden");
      syncDecryptCredentialFields(meta.key_mode);
      bar.innerHTML = `
        <span class="chip emerald">${escapeHtml(meta.format)} · ${escapeHtml(meta.alg)}</span>
        <span class="chip cyan">${escapeHtml(meta.kdf)}${meta.iterations ? ` (${meta.iterations.toLocaleString()})` : ""}</span>
        <span class="chip">${meta.payload_type === "file" ? `File: ${escapeHtml(meta.filename)}` : "UTF-8 Text"} · ${meta.ciphertext_bytes_len.toLocaleString()}B</span>
        ${meta.aad_required ? '<span class="chip violet">AAD Required</span>' : ""}
        ${meta.key_fingerprint ? `<span class="chip">KFP: ${escapeHtml(meta.key_fingerprint)}</span>` : ""}
      `;
    } catch (err) {
      bar.classList.remove("hidden");
      bar.innerHTML = `<span class="chip rose">${escapeHtml(err.message)}</span>`;
    }
  }

  $("btn-vault-inspect").addEventListener("click", () => {
    inspectVaultToken($("vault-dec-token").value);
  });

  $("vault-dec-token").addEventListener("change", () => {
    const v = $("vault-dec-token").value.trim();
    if (v.startsWith("OBV1.") || v.startsWith("EOE1.")) {
      inspectVaultToken(v);
    }
  });

  // Simulate 1-bit ciphertext tamper so user can watch 128-bit GHASH reject it live
  $("btn-vault-tamper").addEventListener("click", async () => {
    const tok = $("vault-dec-token").value.trim();
    if (!tok) {
      alert("Paste or send an OBV1. / EOE1. token to the Decryptor first.");
      return;
    }
    try {
      const res = await apiPost("/api/vault/tamper", { ciphertext_token: tok });
      $("vault-dec-token").value = res.tampered_token;
      const bar = $("vault-dec-envelope-bar");
      bar.classList.remove("hidden");
      bar.innerHTML = `
        <span class="chip rose">TAMPERED! Byte[${res.flipped_byte_index}] flipped: ${res.original_byte_hex} &rarr; ${res.tampered_byte_hex} (1 bit)</span>
        <span class="chip">Click Decrypt now to verify 128-bit GHASH rejection!</span>
      `;
    } catch (err) {
      alert(`Tamper simulation error: ${err.message}`);
    }
  });

  // Authenticated Decrypt
  $("btn-vault-decrypt").addEventListener("click", async () => {
    const tok = $("vault-dec-token").value.trim();
    if (!tok) {
      alert("Paste an OBV1. or EOE1. encrypted token first.");
      return;
    }
    const btn = $("btn-vault-decrypt");
    setLoading(btn, true, "Verifying 128-Bit GHASH & Decrypting...");
    const outBox = $("vault-dec-output");
    const verdict = $("vault-dec-verdict");
    try {
      const res = await apiPost("/api/vault/decrypt", {
        ciphertext_token: tok,
        key_input: $("vault-dec-key").value.trim() || null,
        bb84_key_bits: $("vault-dec-bb84-bits").value.trim() || null,
        passphrase: $("vault-dec-pass").value || null,
        aad: $("vault-dec-aad").value.trim() || null,
      });
      outBox.classList.remove("hidden");
      verdict.className = "verdict-banner success";
      verdict.textContent = `128-BIT GHASH AUTHENTICATION TAG VERIFIED! Authentic ${res.format} ${res.alg} payload decrypted with zero tampering.`;

      if (res.payload_type === "file" && res.file_b64) {
        state.vaultLastDecFile = res;
        $("vault-dec-pt-box").classList.add("hidden");
        $("vault-dec-file-box").classList.remove("hidden");
        $("vault-dec-file-meta").textContent = `${res.filename} (${(res.file_size_bytes / 1024).toFixed(1)} KB · ${res.mime_type})`;
      } else {
        state.vaultLastDecFile = null;
        $("vault-dec-file-box").classList.add("hidden");
        $("vault-dec-pt-box").classList.remove("hidden");
        $("vault-dec-pt").textContent = res.plaintext || "";
      }

      $("vault-dec-kpis").classList.remove("hidden");
      $("vault-dec-kfp").textContent = res.key_fingerprint || "—";
      $("vault-dec-mode").textContent = `${res.format} · ${res.kdf}`;
      $("vault-dec-aad-status").textContent = res.aad_verified ? "128b Tag + AAD OK" : "128b Tag OK";
      $("vault-dec-time").textContent = `${res.elapsed_ms} ms`;
    } catch (err) {
      outBox.classList.remove("hidden");
      verdict.className = "verdict-banner danger";
      verdict.textContent = err.message;
      $("vault-dec-pt-box").classList.add("hidden");
      $("vault-dec-file-box").classList.add("hidden");
      $("vault-dec-kpis").classList.add("hidden");
    } finally {
      setLoading(btn, false);
    }
  });

  $("btn-vault-dl-decrypted-file").addEventListener("click", () => {
    const f = state.vaultLastDecFile;
    if (!f || !f.file_b64) return;
    const binStr = atob(f.file_b64);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
    const blob = new Blob([bytes], { type: f.mime_type || "application/octet-stream" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = f.filename || "decrypted_file.bin";
    a.click();
  });
}

/* ============================================================================
 * 11. TAB NAVIGATION & BOOTSTRAP
 * ============================================================================ */

function switchTab(target) {
  document.querySelectorAll(".nav-tab").forEach((t) => {
    const on = t.dataset.tab === target;
    t.classList.toggle("active", on);
    t.setAttribute("aria-selected", on ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${target}`);
  });
  if (target === "qotp" && !state.qotpStateRes) {
    runQOTPState();
  }
  if (target === "rsa" && !state.rsaKeys) {
    generateRSA();
  }
  if (target === "qnn" && !state.qnnStatus) {
    loadQNNStatus();
  }
}

function initTabs() {
  document.querySelectorAll(".nav-tab").forEach((tab) => {
    tab.addEventListener("click", () => switchTab(tab.dataset.tab));
  });
}

async function checkHealth() {
  const pill = $("engine-status");
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    pill.classList.add("ready");
    pill.innerHTML = `<span class="dot"></span><span>Qiskit ${data.qiskit_version} &middot; Aer ${data.qiskit_aer_version} &middot; v2.7 Vault</span>`;
  } catch {
    pill.innerHTML = `<span class="dot"></span><span>Backend Offline</span>`;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initCircuitInspectors();
  initTabs();
  initSymmetricModule();
  initBB84Module();
  initQOTPModule();
  initRSAModule();
  initQNNModule();
  initAESGCMModule();
  initVaultModule();
  checkHealth();
});
