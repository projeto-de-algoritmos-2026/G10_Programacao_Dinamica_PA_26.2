"use strict";

const PRESETS = {
  global_nop: {
    formatA: "text",
    contentA: "PUSH RBP\nMOV RBP, RSP\nMOV EAX, 10\nADD EAX, 5\nPOP RBP\nRET",
    formatB: "json",
    contentB: JSON.stringify(
      [
        "PUSH RBP",
        "MOV RBP, RSP",
        "MOV EAX, 10",
        "ADD EAX, 5",
        "NOP",
        "POP RBP",
        "RET",
      ],
      null,
      2
    ),
    algorithm: "needleman_wunsch",
    normalization: "operand_types",
    scoring: { match: 2, mismatch: -1, gap: -2 },
  },
  local_add: {
    formatA: "text",
    contentA: "PUSH RBP\nADD EAX, 5\nRET",
    formatB: "text",
    contentB: "NOP\nADD EBX, 9\nMOV ECX, 1",
    algorithm: "smith_waterman",
    normalization: "opcode",
    scoring: { match: 2, mismatch: -1, gap: -2 },
  },
  local_none: {
    formatA: "json",
    contentA: JSON.stringify(["NOP"], null, 2),
    formatB: "text",
    contentB: "RET",
    algorithm: "smith_waterman",
    normalization: "opcode",
    scoring: { match: 2, mismatch: -1, gap: -2 },
  },
  error_operand: {
    formatA: "text",
    contentA: "; origem\nCALL alvo",
    formatB: "json",
    contentB: JSON.stringify(["RET"], null, 2),
    algorithm: "needleman_wunsch",
    normalization: "operand_types",
    scoring: { match: 2, mismatch: -1, gap: -2 },
  },
};

const el = {
  form: document.getElementById("compare-form"),
  formatA: document.getElementById("format-a"),
  formatB: document.getElementById("format-b"),
  contentA: document.getElementById("content-a"),
  contentB: document.getElementById("content-b"),
  fileA: document.getElementById("file-a"),
  fileB: document.getElementById("file-b"),
  algorithm: document.getElementById("algorithm"),
  normalization: document.getElementById("normalization"),
  scoreMatch: document.getElementById("score-match"),
  scoreMismatch: document.getElementById("score-mismatch"),
  scoreGap: document.getElementById("score-gap"),
  btnCompare: document.getElementById("btn-compare"),
  errorBox: document.getElementById("error-box"),
  errorCode: document.getElementById("error-code"),
  errorMessage: document.getElementById("error-message"),
  errorMeta: document.getElementById("error-meta"),
  resultSection: document.getElementById("result-section"),
  resStatus: document.getElementById("res-status"),
  resParams: document.getElementById("res-params"),
  mScore: document.getElementById("m-score"),
  mIdentity: document.getElementById("m-identity"),
  mCovA: document.getElementById("m-cov-a"),
  mCovB: document.getElementById("m-cov-b"),
  mIntA: document.getElementById("m-int-a"),
  mIntB: document.getElementById("m-int-b"),
  mOps: document.getElementById("m-ops"),
  mStats: document.getElementById("m-stats"),
  columnsCount: document.getElementById("columns-count"),
  emptyAlignmentMsg: document.getElementById("empty-alignment-msg"),
  tableWrap: document.getElementById("table-wrap"),
  columnsTbody: document.getElementById("columns-tbody"),
  auditVersions: document.getElementById("audit-versions"),
  auditLenA: document.getElementById("audit-len-a"),
  auditLenB: document.getElementById("audit-len-b"),
  auditShaA: document.getElementById("audit-sha-a"),
  auditShaB: document.getElementById("audit-sha-b"),
  auditListA: document.getElementById("audit-list-a"),
  auditListB: document.getElementById("audit-list-b"),
  btnExportJson: document.getElementById("btn-export-json"),
  btnExportMd: document.getElementById("btn-export-md"),
};

let lastRequestPayload = null;

function formatPercent(value) {
  if (value === null || value === undefined) {
    return "Indisponível";
  }
  return `${(value * 100).toFixed(1).replace(".", ",")}%`;
}

function formatInterval(interval) {
  if (!interval) {
    return "Indisponível";
  }
  return `[${interval.start}, ${interval.end})`;
}

function formatSourcePosition(pos) {
  if (!pos) {
    return "—";
  }
  if (typeof pos.line === "number") {
    return `L${pos.line}`;
  }
  if (typeof pos.element_index === "number") {
    return `[${pos.element_index}]`;
  }
  return "—";
}

function showError(err) {
  el.resultSection.classList.add("hidden");
  el.errorBox.classList.remove("hidden");

  el.errorCode.textContent = err.code || "error";
  el.errorMessage.textContent = err.message || "Falha ao processar a comparação.";

  const metaParts = [];
  if (err.field) {
    metaParts.push(`campo: ${err.field}`);
  }
  if (err.source_position) {
    metaParts.push(`posição: ${formatSourcePosition(err.source_position)}`);
  }
  if (err.details && Object.keys(err.details).length > 0) {
    metaParts.push(`detalhes: ${JSON.stringify(err.details)}`);
  }
  el.errorMeta.textContent = metaParts.join(" · ");
}

function clearError() {
  el.errorBox.classList.add("hidden");
  el.errorCode.textContent = "";
  el.errorMessage.textContent = "";
  el.errorMeta.textContent = "";
}

function buildSidePayload(sideName, format, rawText) {
  if (format === "text") {
    return { format: "text", content: rawText };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw {
      code: "invalid_json",
      message: `O conteúdo JSON do Recorte ${sideName.toUpperCase()} não é um JSON válido.`,
      field: `${sideName}.content`,
      source_position: null,
      details: {},
    };
  }
  return { format: "json", content: parsed };
}

function parseIntField(inputEl, fieldName) {
  const num = Number(inputEl.value);
  if (!Number.isInteger(num)) {
    throw {
      code: "invalid_scoring",
      message: `O campo '${fieldName}' deve ser um número inteiro.`,
      field: fieldName,
      source_position: null,
      details: {},
    };
  }
  return num;
}

function renderAuditList(listEl, instructions, interval) {
  listEl.replaceChildren();
  for (const inst of instructions) {
    const li = document.createElement("li");
    const inRange =
      interval !== null &&
      inst.index >= interval.start &&
      inst.index < interval.end;
    if (inRange) {
      li.className = "in-interval";
    }
    li.textContent = `${formatSourcePosition(inst.source_position)}  ${inst.original}  →  ${inst.token}`;
    listEl.appendChild(li);
  }
}

function renderResult(data) {
  clearError();
  el.resultSection.classList.remove("hidden");

  const isAligned = data.status === "aligned";
  el.resStatus.textContent = isAligned ? "aligned" : "no_positive_alignment";
  el.resStatus.className = `badge ${isAligned ? "badge-ok" : "badge-warn"}`;

  const sc = data.scoring;
  el.resParams.textContent =
    `${data.algorithm} · ${data.normalization} · match=${sc.match}, mismatch=${sc.mismatch}, gap=${sc.gap}`;

  el.mScore.textContent = String(data.score);
  el.mIdentity.textContent = formatPercent(data.metrics.identity);
  el.mCovA.textContent = formatPercent(data.metrics.coverage_a);
  el.mCovB.textContent = formatPercent(data.metrics.coverage_b);
  el.mIntA.textContent = formatInterval(data.intervals.a);
  el.mIntB.textContent = formatInterval(data.intervals.b);
  el.mOps.textContent = `${data.metrics.matches} / ${data.metrics.substitutions} / ${data.metrics.gaps}`;
  el.mStats.textContent =
    `${data.algorithm_stats.cells_allocated} cél. · ${data.algorithm_stats.elapsed_ms.toFixed(2)} ms`;

  el.columnsCount.textContent = `${data.columns.length} coluna(s)`;

  const instA = data.inputs.a.instructions;
  const instB = data.inputs.b.instructions;

  el.columnsTbody.replaceChildren();
  if (data.columns.length === 0) {
    el.emptyAlignmentMsg.classList.remove("hidden");
    el.tableWrap.classList.add("hidden");
  } else {
    el.emptyAlignmentMsg.classList.add("hidden");
    el.tableWrap.classList.remove("hidden");

    data.columns.forEach((col, idx) => {
      const tr = document.createElement("tr");
      tr.className = `row-${col.operation}`;

      const recA = col.a_index !== null ? instA[col.a_index] : null;
      const recB = col.b_index !== null ? instB[col.b_index] : null;

      const tdIdx = document.createElement("td");
      tdIdx.className = "mono";
      tdIdx.textContent = String(idx + 1);

      const tdOp = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `op-pill op-${col.operation}`;
      pill.textContent = col.operation;
      tdOp.appendChild(pill);

      const tdPosA = document.createElement("td");
      tdPosA.className = "mono";
      tdPosA.textContent = recA ? formatSourcePosition(recA.source_position) : "—";

      const tdOrigA = document.createElement("td");
      tdOrigA.className = "mono";
      tdOrigA.textContent = recA ? recA.original : "—";

      const tdTokA = document.createElement("td");
      tdTokA.className = "mono";
      tdTokA.textContent = recA ? recA.token : "—";

      const tdPosB = document.createElement("td");
      tdPosB.className = "mono";
      tdPosB.textContent = recB ? formatSourcePosition(recB.source_position) : "—";

      const tdOrigB = document.createElement("td");
      tdOrigB.className = "mono";
      tdOrigB.textContent = recB ? recB.original : "—";

      const tdTokB = document.createElement("td");
      tdTokB.className = "mono";
      tdTokB.textContent = recB ? recB.token : "—";

      tr.append(tdIdx, tdOp, tdPosA, tdOrigA, tdTokA, tdPosB, tdOrigB, tdTokB);
      el.columnsTbody.appendChild(tr);
    });
  }

  el.auditVersions.textContent =
    `contrato v${data.contract_version} · algoritmo v${data.algorithm_version} · normalização v${data.normalization_version}`;
  el.auditLenA.textContent = String(data.inputs.a.length);
  el.auditLenB.textContent = String(data.inputs.b.length);
  el.auditShaA.textContent = data.inputs.a.sha256;
  el.auditShaB.textContent = data.inputs.b.sha256;

  renderAuditList(el.auditListA, instA, data.intervals.a);
  renderAuditList(el.auditListB, instB, data.intervals.b);
}

function applyPreset(name) {
  const preset = PRESETS[name];
  if (!preset) {
    return;
  }
  el.formatA.value = preset.formatA;
  el.contentA.value = preset.contentA;
  el.formatB.value = preset.formatB;
  el.contentB.value = preset.contentB;
  el.algorithm.value = preset.algorithm;
  el.normalization.value = preset.normalization;
  el.scoreMatch.value = String(preset.scoring.match);
  el.scoreMismatch.value = String(preset.scoring.mismatch);
  el.scoreGap.value = String(preset.scoring.gap);
  clearError();
}

function attachFileLoader(fileInput, formatSelect, textarea) {
  fileInput.addEventListener("change", async () => {
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      return;
    }
    const text = await file.text();
    textarea.value = text;
    if (file.name.toLowerCase().endsWith(".json")) {
      formatSelect.value = "json";
    } else {
      formatSelect.value = "text";
    }
    fileInput.value = "";
  });
}

async function handleSubmit(event) {
  event.preventDefault();
  clearError();

  let payload;
  try {
    payload = {
      a: buildSidePayload("a", el.formatA.value, el.contentA.value),
      b: buildSidePayload("b", el.formatB.value, el.contentB.value),
      algorithm: el.algorithm.value,
      normalization: el.normalization.value,
      scoring: {
        match: parseIntField(el.scoreMatch, "scoring.match"),
        mismatch: parseIntField(el.scoreMismatch, "scoring.mismatch"),
        gap: parseIntField(el.scoreGap, "scoring.gap"),
      },
    };
  } catch (clientErr) {
    showError(clientErr);
    return;
  }

  el.btnCompare.disabled = true;
  try {
    const response = await fetch("/align", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) {
      showError(body.error || { code: `http_${response.status}`, message: "Erro na requisição." });
      return;
    }
    lastRequestPayload = payload;
    renderResult(body);
  } catch {
    showError({
      code: "network_error",
      message: "Não foi possível conectar à API local em loopback.",
      field: null,
      source_position: null,
      details: {},
    });
  } finally {
    el.btnCompare.disabled = false;
  }
}

async function handleExportReport(format) {
  if (!lastRequestPayload) {
    return;
  }
  const url = format === "markdown" ? "/align/report?format=markdown" : "/align/report";
  el.btnExportJson.disabled = true;
  el.btnExportMd.disabled = true;
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(lastRequestPayload),
    });
    if (!response.ok) {
      const errBody = await response.json();
      showError(errBody.error || { code: `http_${response.status}`, message: "Falha ao exportar relatório." });
      return;
    }
    const content =
      format === "markdown"
        ? await response.text()
        : `${JSON.stringify(await response.json(), null, 2)}\n`;
    const mime =
      format === "markdown"
        ? "text/markdown;charset=utf-8"
        : "application/json;charset=utf-8";
    const ext = format === "markdown" ? "md" : "json";
    const filename = `threatalign-report-${lastRequestPayload.algorithm}-${lastRequestPayload.normalization}.${ext}`;

    const blob = new Blob([content], { type: mime });
    const blobUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = blobUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(blobUrl);
  } catch {
    showError({
      code: "network_error",
      message: "Não foi possível exportar o relatório pela API local.",
      field: null,
      source_position: null,
      details: {},
    });
  } finally {
    el.btnExportJson.disabled = false;
    el.btnExportMd.disabled = false;
  }
}

document.querySelectorAll("[data-preset]").forEach((btn) => {
  btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
});

el.btnExportJson.addEventListener("click", () => handleExportReport("json"));
el.btnExportMd.addEventListener("click", () => handleExportReport("markdown"));

attachFileLoader(el.fileA, el.formatA, el.contentA);
attachFileLoader(el.fileB, el.formatB, el.contentB);
el.form.addEventListener("submit", handleSubmit);

// Carrega o exemplo principal da TA-01 por padrão
applyPreset("global_nop");
