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

const BATCH_EXAMPLE = [
  { label: "base", format: "text", content: PRESETS.global_nop.contentA },
  { label: "com_nop", format: "json", content: JSON.parse(PRESETS.global_nop.contentB) },
  { label: "trecho_add", format: "text", content: PRESETS.local_add.contentA },
  { label: "outro", format: "text", content: PRESETS.local_add.contentB },
];

const el = {
  batchInput: document.getElementById("batch-input"),
  batchFiles: document.getElementById("batch-files"),
  btnBatchExample: document.getElementById("btn-batch-example"),
  btnBatchRun: document.getElementById("btn-batch-run"),
  batchNotice: document.getElementById("batch-notice"),
  batchTable: document.getElementById("batch-table"),
  batchClusters: document.getElementById("batch-clusters"),
  clusterThreshold: document.getElementById("cluster-threshold"),
  catalogOpen: document.getElementById("catalog-open"),
  catalogSelection: document.getElementById("catalog-selection"),
  catalogAdd: document.getElementById("catalog-add"),
  catalogNotice: document.getElementById("catalog-notice"),
  dialect: document.getElementById("dialect"),
  flowExample: document.getElementById("flow-example"),
  flowInput: document.getElementById("flow-input"),
  flowRun: document.getElementById("flow-run"),
  flowNotice: document.getElementById("flow-notice"),
  flowOutput: document.getElementById("flow-output"),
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
  auditElfA: document.getElementById("audit-elf-a"),
  auditElfB: document.getElementById("audit-elf-b"),
  exportControls: document.getElementById("export-controls"),
  btnExportJson: document.getElementById("btn-export-json"),
  btnExportMd: document.getElementById("btn-export-md"),
  visualLabPanel: document.getElementById("visual-lab-panel"),
  labBudgetBadge: document.getElementById("lab-budget-badge"),
  btnLabToggleAlg: document.getElementById("btn-lab-toggle-alg"),
  labNotice: document.getElementById("lab-notice"),
  labBody: document.getElementById("lab-body"),
  labModeSummary: document.getElementById("lab-mode-summary"),
  btnStepStart: document.getElementById("btn-step-start"),
  btnStepPrev: document.getElementById("btn-step-prev"),
  btnStepNext: document.getElementById("btn-step-next"),
  btnStepEnd: document.getElementById("btn-step-end"),
  btnStepAll: document.getElementById("btn-step-all"),
  labStepIndicator: document.getElementById("lab-step-indicator"),
  labStepDetail: document.getElementById("lab-step-detail"),
  labMatrixTable: document.getElementById("lab-matrix-table"),
  labStepsList: document.getElementById("lab-steps-list"),
  elfAlign: document.getElementById("elf-align"),
};

const elfSides = ["a", "b"].map((side) => ({
  file: document.getElementById(`elf-file-${side}`),
  inspect: document.getElementById(`elf-inspect-${side}`),
  section: document.getElementById(`elf-section-${side}`),
  functionSelect: document.getElementById(`elf-function-${side}`),
  functionStatus: document.getElementById(`elf-function-status-${side}`),
  status: document.getElementById(`elf-status-${side}`),
  base64: null,
  functions: [],
  functionsTruncated: false,
  sectionIndexes: new Map(),
}));

const DIRECTION_ARROWS = {
  diagonal: "↖",
  up: "↑",
  left: "←",
};

const DIRECTION_LABELS = {
  diagonal: "diagonal",
  up: "cima (lacuna em B)",
  left: "esquerda (lacuna em A)",
};

// Uma comparação por vez: respostas de pedidos antigos não podem sobrescrever a tela.
let comparisonPending = false;

const labState = {
  data: null,
  activeStepIndex: null, // null = caminho completo; 0..K-1 = passo selecionado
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

// Comparação simples e lote compartilham a trava de admissão da API.
function setPending(pending) {
  comparisonPending = pending;
  el.btnCompare.disabled = pending;
  el.btnLabToggleAlg.disabled = pending;
  el.btnBatchRun.disabled = pending;
  updateElfControls();
}

function updateElfControls() {
  for (const side of elfSides) {
    side.file.disabled = comparisonPending;
    side.inspect.disabled = comparisonPending || !side.file.files?.length;
    side.section.disabled = comparisonPending || side.base64 === null;
    side.functionSelect.disabled = comparisonPending || !side.functionSelect.options?.[1];
  }
  el.elfAlign.disabled = comparisonPending || elfSides.some((side) => !side.base64 || !side.section.value);
}

function resetElfSide(side) {
  side.base64 = null;
  side.functions = [];
  side.functionsTruncated = false;
  side.sectionIndexes.clear();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Selecione a seção";
  side.section.replaceChildren(placeholder);
  side.section.value = "";
  renderElfFunctions(side);
}

function renderElfFunctions(side) {
  const wholeSection = document.createElement("option");
  wholeSection.value = "";
  wholeSection.textContent = "Seção inteira";
  side.functionSelect.replaceChildren(wholeSection);
  side.functionSelect.value = "";
  side.functionStatus.textContent = "";
  if (!side.section.value) {
    return;
  }

  const index = side.sectionIndexes.get(side.section.value);
  const functions = side.functions.filter((region) => region.section_index === index);
  for (const region of functions) {
    const option = document.createElement("option");
    option.value = region.id;
    option.textContent = `${region.name} · ${region.virtual_address_start} · ${region.byte_count} bytes · ${region.boundary_source.kind}`;
    side.functionSelect.appendChild(option);
  }
  if (side.functionsTruncated) {
    side.functionStatus.textContent = "A inspeção atingiu o limite de símbolos listados. A seção inteira segue disponível.";
  } else if (functions.length === 0) {
    side.functionStatus.textContent = "Sem funções com fronteiras verificáveis nesta seção.";
  }
}

async function requestElf(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const body = await response.json();
  if (!response.ok) {
    throw body.error || { code: `http_${response.status}`, message: "Falha ao processar o ELF." };
  }
  return body;
}

async function inspectElfSide(side) {
  const file = side.file.files[0];
  if (comparisonPending || !file) {
    return;
  }
  resetElfSide(side);
  if (file.size > 1_048_576) {
    side.status.textContent = "O arquivo ultrapassa o limite de 1 MiB.";
    updateElfControls();
    return;
  }
  setPending(true);
  side.status.textContent = "Inspecionando arquivo…";
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (let i = 0; i < bytes.length; i += 8192) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
    }
    const base64 = btoa(binary);
    const info = await requestElf("/inspect/elf", { content_base64: base64 });
    const selectable = new Set(info.executable_sections);
    side.functions = info.functions;
    side.functionsTruncated = info.functions_truncated;
    for (const region of info.sections) {
      if (selectable.has(region.name)) {
        side.sectionIndexes.set(region.name, region.index);
        const option = document.createElement("option");
        option.value = region.name;
        option.textContent = `${region.name} · ${region.virtual_address} · ${region.byte_count} bytes`;
        side.section.appendChild(option);
      }
    }
    side.base64 = selectable.size ? base64 : null;
    side.status.textContent = selectable.size
      ? `${info.architecture} · SHA-256 do arquivo ${info.file_sha256}`
      : "O arquivo não contém seções executáveis selecionáveis.";
  } catch (error) {
    side.status.textContent = error.message || "Não foi possível inspecionar o ELF.";
  } finally {
    setPending(false);
  }
}

async function alignElf() {
  if (comparisonPending || el.elfAlign.disabled) {
    return;
  }
  clearError();
  setPending(true);
  try {
    const [a, b] = elfSides.map((side) => {
      const input = { content_base64: side.base64, section: side.section.value };
      if (side.functionSelect.value) {
        input.function_id = side.functionSelect.value;
      }
      return input;
    });
    const result = await requestElf("/align/elf", { a, b, ...readParameters() });
    lastRequestPayload = null;
    renderResult(result);
  } catch (error) {
    showError({ code: error.code || "network_error", message: error.message, field: error.field });
  } finally {
    setPending(false);
  }
}

function readParameters() {
  return {
    algorithm: el.algorithm.value,
    normalization: el.normalization.value,
    scoring: {
      match: parseIntField(el.scoreMatch, "scoring.match"),
      mismatch: parseIntField(el.scoreMismatch, "scoring.mismatch"),
      gap: parseIntField(el.scoreGap, "scoring.gap"),
    },
  };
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
    li.textContent = `${inst.address ?? formatSourcePosition(inst.source_position)}  ${inst.original}  →  ${inst.token}`;
    listEl.appendChild(li);
  }
}

function renderResult(data) {
  clearError();
  el.resultSection.classList.remove("hidden");
  const isElf = data.inputs.a.format === "elf";
  el.exportControls.classList.toggle("hidden", isElf);
  el.visualLabPanel.classList.toggle("hidden", isElf);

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
      tdPosA.textContent = recA ? recA.address ?? formatSourcePosition(recA.source_position) : "—";

      const tdOrigA = document.createElement("td");
      tdOrigA.className = "mono";
      tdOrigA.textContent = recA ? recA.original : "—";

      const tdTokA = document.createElement("td");
      tdTokA.className = "mono";
      tdTokA.textContent = recA ? recA.token : "—";

      const tdPosB = document.createElement("td");
      tdPosB.className = "mono";
      tdPosB.textContent = recB ? recB.address ?? formatSourcePosition(recB.source_position) : "—";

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
  for (const [target, input] of [[el.auditElfA, data.inputs.a], [el.auditElfB, data.inputs.b]]) {
    const p = input.provenance;
    target.classList.toggle("hidden", !p);
    target.textContent = "";
    if (p) {
      const label = `Seção ${p.section_name} (#${p.section_index})`;
      const region = p.function;
      const source = region?.boundary_source;
      const boundary = source ? ` · Função ${region.name} (${source.kind} #${source.table_index}, símbolo #${source.symbol_index})` : "";
      target.textContent = `${label}${boundary} · ${p.virtual_address_start}–${p.virtual_address_end} · ${p.byte_count} bytes · SHA-256 do arquivo ${p.file_sha256}`;
    }
  }

  renderAuditList(el.auditListA, instA, data.intervals.a);
  renderAuditList(el.auditListB, instB, data.intervals.b);
}

function applyPreset(name) {
  const preset = PRESETS[name];
  if (!preset) {
    return;
  }
  el.formatA.value = preset.formatA;
  el.dialect.value = "x86-64-intel";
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

function formatCell(cell) {
  if (!cell) {
    return "—";
  }
  return `(${cell.i}, ${cell.j})`;
}

function clearColumnHighlight() {
  el.columnsTbody.querySelectorAll("tr.row-highlighted").forEach((row) => {
    row.classList.remove("row-highlighted");
  });
}

function highlightColumnRow(columnIndex) {
  clearColumnHighlight();
  if (columnIndex === null || columnIndex === undefined) {
    return;
  }
  const rows = el.columnsTbody.querySelectorAll("tr");
  if (rows[columnIndex]) {
    rows[columnIndex].classList.add("row-highlighted");
  }
}

function showLabNotice(message, badgeText) {
  labState.data = null;
  labState.activeStepIndex = null;
  el.labBody.classList.add("hidden");
  el.labNotice.classList.remove("hidden");
  el.labNotice.textContent = message;
  el.labBudgetBadge.textContent = badgeText || "";
  clearColumnHighlight();
}

function renderLabStepState() {
  const traceData = labState.data;
  if (!traceData) {
    return;
  }
  const lab = traceData.visual_lab;
  const steps = lab.traceback_steps;
  const totalSteps = steps.length;
  const activeIdx = labState.activeStepIndex;

  // Atualiza destaque das células da matriz
  const cells = el.labMatrixTable.querySelectorAll("td[data-row]");
  cells.forEach((td) => {
    td.classList.remove("cell-active-from", "cell-active-to");
  });

  // Atualiza lista de passos
  const stepItems = el.labStepsList.querySelectorAll("li");
  stepItems.forEach((li, idx) => {
    li.classList.toggle("is-active", activeIdx === idx);
  });

  el.btnStepAll.classList.toggle("is-active", activeIdx === null);
  el.btnStepStart.disabled = totalSteps === 0 || activeIdx === 0;
  el.btnStepPrev.disabled = totalSteps === 0 || activeIdx === 0;
  el.btnStepNext.disabled = totalSteps === 0 || activeIdx === totalSteps - 1;
  el.btnStepEnd.disabled = totalSteps === 0 || activeIdx === totalSteps - 1;
  el.btnStepAll.disabled = totalSteps === 0;

  if (totalSteps === 0) {
    el.labStepIndicator.textContent = "0 passos";
    el.labStepDetail.textContent =
      traceData.status === "no_positive_alignment"
        ? "Smith–Waterman: escore máximo 0 — nenhum trecho local positivo encontrado; traceback não emite colunas."
        : "Sequências vazias — traceback inicia e termina em (0, 0) sem emitir colunas.";
    clearColumnHighlight();
    return;
  }

  if (activeIdx === null) {
    el.labStepIndicator.textContent = `Caminho completo (${totalSteps} passos)`;
    el.labStepDetail.textContent =
      `Início em ${formatCell(lab.start_cell)} → término em ${formatCell(lab.stop_cell)} · ` +
      `escore reconstruído = ${traceData.score}. Clique em um passo ou célula destacada para inspecionar a transição.`;
    clearColumnHighlight();
    return;
  }

  const step = steps[activeIdx];
  el.labStepIndicator.textContent = `Passo ${step.step} / ${totalSteps}`;
  const arrow = DIRECTION_ARROWS[step.direction] || "";
  const dirLabel = DIRECTION_LABELS[step.direction] || step.direction;
  const tokA = step.token_a !== null ? step.token_a : "—";
  const tokB = step.token_b !== null ? step.token_b : "—";
  const signDelta = step.delta >= 0 ? `+${step.delta}` : String(step.delta);
  el.labStepDetail.textContent =
    `Passo ${step.step}: ${formatCell(step.from_cell)} ${arrow} ${formatCell(step.to_cell)} ` +
    `[${dirLabel}] · operação=${step.operation} · A=${tokA} | B=${tokB} · ` +
    `escore: ${step.prev_score} (${signDelta}) = ${step.cell_score} · coluna #${step.column_index + 1}`;

  const fromTd = el.labMatrixTable.querySelector(
    `td[data-row="${step.from_cell.i}"][data-col="${step.from_cell.j}"]`
  );
  const toTd = el.labMatrixTable.querySelector(
    `td[data-row="${step.to_cell.i}"][data-col="${step.to_cell.j}"]`
  );
  if (fromTd) {
    fromTd.classList.add("cell-active-from");
  }
  if (toTd) {
    toTd.classList.add("cell-active-to");
  }
  highlightColumnRow(step.column_index);
}

function renderVisualLab(traceData) {
  labState.data = traceData;
  labState.activeStepIndex = null;

  const lab = traceData.visual_lab;
  const allocated = lab.rows * lab.cols;
  el.labBudgetBadge.textContent =
    `${allocated} / ${lab.limits.max_cells} cél. (máx. ${lab.limits.max_instructions_per_side}/lado)`;

  el.labNotice.classList.add("hidden");
  el.labBody.classList.remove("hidden");

  const isGlobal = traceData.algorithm === "needleman_wunsch";
  const borderDesc = isGlobal
    ? "Needleman–Wunsch (Global): bordas D[i,0]=i·g e D[0,j]=j·g, início em (n, m), parada em (0, 0)."
    : "Smith–Waterman (Local): bordas zeradas e piso em 0, início no primeiro máximo positivo, parada na primeira célula 0.";
  el.labModeSummary.textContent =
    `${borderDesc} Início: ${formatCell(lab.start_cell)} · Fim: ${formatCell(lab.stop_cell)} · Passos: ${lab.traceback_steps.length}.`;

  // Mapeia células no caminho e passo que sai de cada célula
  const pathSet = new Set(lab.path_cells.map((c) => `${c.i},${c.j}`));
  const stepByFrom = new Map();
  lab.traceback_steps.forEach((step, idx) => {
    stepByFrom.set(`${step.from_cell.i},${step.from_cell.j}`, { step, idx });
  });

  // Constrói a tabela da matriz via DOM seguro (textContent)
  el.labMatrixTable.replaceChildren();
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  const corner = document.createElement("th");
  corner.textContent = "i \\ j";
  headRow.appendChild(corner);
  lab.col_labels.forEach((label, j) => {
    const th = document.createElement("th");
    th.textContent = `${label} (${j})`;
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);
  el.labMatrixTable.appendChild(thead);

  const tbody = document.createElement("tbody");
  lab.matrix.forEach((rowValues, i) => {
    const tr = document.createElement("tr");
    const rowHead = document.createElement("th");
    rowHead.textContent = `${lab.row_labels[i]} (${i})`;
    tr.appendChild(rowHead);

    rowValues.forEach((val, j) => {
      const td = document.createElement("td");
      td.dataset.row = String(i);
      td.dataset.col = String(j);
      td.textContent = String(val);

      const key = `${i},${j}`;
      if (pathSet.has(key)) {
        td.classList.add("cell-path");
      }
      if (lab.start_cell && lab.start_cell.i === i && lab.start_cell.j === j) {
        td.classList.add("cell-start");
      }
      if (lab.stop_cell && lab.stop_cell.i === i && lab.stop_cell.j === j) {
        td.classList.add("cell-stop");
      }

      const stepInfo = stepByFrom.get(key);
      if (stepInfo) {
        const arrowSpan = document.createElement("span");
        arrowSpan.className = "cell-arrow";
        arrowSpan.textContent = DIRECTION_ARROWS[stepInfo.step.direction] || "";
        td.appendChild(arrowSpan);
        td.title = `Passo ${stepInfo.step.step}: ${stepInfo.step.direction} (${stepInfo.step.operation})`;
        td.addEventListener("click", () => {
          labState.activeStepIndex = stepInfo.idx;
          renderLabStepState();
        });
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  el.labMatrixTable.appendChild(tbody);

  // Lista ordenada dos passos do traceback
  el.labStepsList.replaceChildren();
  lab.traceback_steps.forEach((step, idx) => {
    const li = document.createElement("li");
    const arrow = DIRECTION_ARROWS[step.direction] || "";
    const tokA = step.token_a !== null ? step.token_a : "—";
    const tokB = step.token_b !== null ? step.token_b : "—";
    const signDelta = step.delta >= 0 ? `+${step.delta}` : String(step.delta);
    li.textContent =
      `${formatCell(step.from_cell)} ${arrow} ${formatCell(step.to_cell)} · ` +
      `${step.direction} · ${step.operation} (${tokA} | ${tokB}) · ` +
      `${step.prev_score} (${signDelta}) = ${step.cell_score} [col #${step.column_index + 1}]`;
    li.addEventListener("click", () => {
      labState.activeStepIndex = idx;
      renderLabStepState();
    });
    el.labStepsList.appendChild(li);
  });

  renderLabStepState();
}

async function fetchVisualLab(payload) {
  try {
    const response = await fetch("/align/trace", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) {
      const err = body.error || {};
      const badge =
        err.details && err.details.max_cells
          ? `Limite visual: ${err.details.max_cells} cél.`
          : "Indisponível";
      showLabNotice(
        err.message || "Não foi possível carregar o laboratório visual.",
        badge
      );
      return;
    }
    renderVisualLab(body);
  } catch {
    showLabNotice(
      "Não foi possível consultar /align/trace para o laboratório visual.",
      "Erro de rede"
    );
  }
}

async function handleSubmit(event) {
  event.preventDefault();
  if (comparisonPending) {
    return;
  }
  clearError();

  let payload;
  try {
    payload = {
      a: buildSidePayload("a", el.formatA.value, el.contentA.value),
      b: buildSidePayload("b", el.formatB.value, el.contentB.value),
      ...readParameters(),
    };
    if (el.dialect.value === "aarch64-gnu") {
      payload.a.dialect = payload.b.dialect = el.dialect.value;
    }
  } catch (clientErr) {
    showError(clientErr);
    return;
  }

  setPending(true);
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
    await fetchVisualLab(payload);
  } catch {
    showError({
      code: "network_error",
      message: "Não foi possível conectar à API local em loopback.",
      field: null,
      source_position: null,
      details: {},
    });
  } finally {
    setPending(false);
  }
}

function openPair(request, pair) {
  if (comparisonPending) {
    return;
  }
  for (const [side, index] of [["A", pair.a], ["B", pair.b]]) {
    const sequence = request.sequences[index];
    el[`format${side}`].value = sequence.format;
    el[`content${side}`].value =
      sequence.format === "text" ? sequence.content : JSON.stringify(sequence.content, null, 2);
  }
  // Parâmetros do lote exibido, mesmo que o formulário tenha mudado depois.
  el.dialect.value = request.sequences[pair.a].dialect || "x86-64-intel";
  el.algorithm.value = request.algorithm;
  el.normalization.value = request.normalization;
  el.scoreMatch.value = String(request.scoring.match);
  el.scoreMismatch.value = String(request.scoring.mismatch);
  el.scoreGap.value = String(request.scoring.gap);
  el.form.requestSubmit();
  el.form.scrollIntoView({ behavior: "smooth" });
}

function renderBatch(request, data) {
  const pairs = new Map(data.pairs.map((pair) => [`${pair.a},${pair.b}`, pair]));
  const headRow = document.createElement("tr");
  headRow.appendChild(document.createElement("th"));
  for (const sequence of data.sequences) {
    const th = document.createElement("th");
    th.textContent = sequence.label;
    headRow.appendChild(th);
  }
  const rows = data.sequences.map((sequence, i) => {
    const tr = document.createElement("tr");
    const head = document.createElement("th");
    head.textContent = `${sequence.label} (${sequence.length})`;
    tr.appendChild(head);
    data.matrix[i].forEach((similarity, j) => {
      const td = document.createElement("td");
      if (i === j) {
        td.textContent = "—";
      } else {
        const pair = pairs.get(`${Math.min(i, j)},${Math.max(i, j)}`);
        const button = document.createElement("button");
        button.type = "button";
        button.className = "batch-cell";
        button.textContent = formatPercent(similarity);
        button.title =
          `${data.sequences[pair.a].label} × ${data.sequences[pair.b].label}: ` +
          `escore ${pair.score}, identidade ${formatPercent(pair.identity)}, ` +
          `cobertura ${formatPercent(pair.coverage_a)} / ${formatPercent(pair.coverage_b)}`;
        // Escala sequencial de um só tom; o valor também aparece em texto.
        button.style.backgroundColor = `rgba(59, 130, 246, ${(similarity ?? 0) * 0.8})`;
        button.addEventListener("click", () => openPair(request, pair));
        td.appendChild(button);
      }
      tr.appendChild(td);
    });
    return tr;
  });
  el.batchTable.replaceChildren(headRow, ...rows);
  el.batchNotice.textContent =
    `${data.pairs.length} par(es) · ${data.total_cells} células · ` +
    `${data.algorithm} · ${data.normalization}`;
  if (data.clustering?.status === "clustered") {
    const heading = document.createElement("p");
    heading.textContent = `Ligação média · limiar ${data.clustering.threshold} · ${data.normalization}`;
    const groups = document.createElement("ol");
    for (const group of data.clustering.groups) {
      const item = document.createElement("li");
      item.textContent = group.join(", ");
      groups.appendChild(item);
    }
    el.batchClusters.replaceChildren(heading, groups);
  } else if (data.clustering?.status === "missing_similarity") {
    el.batchClusters.textContent = `Similaridade indisponível para ${data.clustering.pair.join(" × ")}.`;
  }
}

async function runBatch() {
  if (comparisonPending) {
    return;
  }
  el.batchTable.replaceChildren();
  el.batchClusters.replaceChildren();

  let request;
  try {
    let sequences;
    try {
      sequences = JSON.parse(el.batchInput.value);
    } catch {
      throw { message: "O lote deve ser um array JSON de objetos com label, format e content." };
    }
    request = { sequences, ...readParameters() };
    if (el.clusterThreshold.validity?.badInput || el.clusterThreshold.value !== "") {
      const threshold = Number(el.clusterThreshold.value);
      if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1 || el.clusterThreshold.validity?.badInput) {
        throw { message: "O limiar de distância deve estar entre 0 e 1." };
      }
      request.cluster_threshold = threshold;
    }
  } catch (clientErr) {
    el.batchNotice.textContent = clientErr.message;
    return;
  }

  setPending(true);
  el.batchNotice.textContent = "Comparando o lote…";
  try {
    const response = await fetch("/align/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
    });
    const body = await response.json();
    if (!response.ok) {
      const err = body.error || {};
      const where = err.field ? ` (campo: ${err.field})` : "";
      el.batchNotice.textContent = `${err.code || `http_${response.status}`}: ${err.message}${where}`;
      return;
    }
    renderBatch(request, body);
  } catch {
    el.batchNotice.textContent = "Não foi possível consultar /align/batch.";
  } finally {
    setPending(false);
  }
}

async function loadBatchFiles() {
  const files = Array.from(el.batchFiles.files || []);
  if (files.length === 0) {
    return;
  }
  try {
    const sequences = await Promise.all(
      files.map(async (file) => {
        const text = await file.text();
        const format = file.name.toLowerCase().endsWith(".json") ? "json" : "text";
        return {
          label: file.name,
          format,
          content: format === "json" ? JSON.parse(text) : text,
          ...(el.dialect.value === "aarch64-gnu" ? { dialect: el.dialect.value } : {}),
        };
      })
    );
    el.batchInput.value = JSON.stringify(sequences, null, 2);
    el.batchNotice.textContent = `${sequences.length} arquivo(s) carregado(s).`;
  } catch {
    el.batchNotice.textContent = "Um dos arquivos .json não contém JSON válido.";
  }
  el.batchFiles.value = "";
}

let catalogFixtures = [];

function announceCatalogFixture() {
  const fixture = catalogFixtures.find((item) => item.id === el.catalogSelection.value);
  if (fixture) {
    const origin = fixture.origin.c_source_path || fixture.origin.reference;
    el.catalogNotice.textContent = `${origin} · licença ${fixture.license} · ${fixture.instruction_count} instruções`;
  }
}

async function openCatalog() {
  el.catalogOpen.disabled = true;
  try {
    const response = await fetch("/catalog");
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.error.message);
    }
    catalogFixtures = body.fixtures;
    const options = catalogFixtures.map((fixture) => {
      const option = document.createElement("option");
      option.value = fixture.id;
      option.textContent = fixture.title;
      return option;
    });
    el.catalogSelection.replaceChildren(...options);
    el.catalogSelection.disabled = el.catalogAdd.disabled = options.length === 0;
    announceCatalogFixture();
  } catch (error) {
    el.catalogNotice.textContent = error.message;
  } finally {
    el.catalogOpen.disabled = false;
  }
}

async function addCatalogFixture() {
  const id = el.catalogSelection.value;
  if (!id) {
    return;
  }
  el.catalogAdd.disabled = true;
  try {
    const response = await fetch(`/catalog/${encodeURIComponent(id)}`);
    const fixture = await response.json();
    if (!response.ok) {
      throw new Error(fixture.error.message);
    }
    const sequences = el.batchInput.value.trim() ? JSON.parse(el.batchInput.value) : [];
    if (!Array.isArray(sequences) || sequences.length >= 8 || sequences.some((item) => item?.label === id)) {
      throw new Error("Use um lote de até oito recortes com rótulos únicos.");
    }
    sequences.push({ label: id, format: fixture.format, content: fixture.content, dialect: fixture.dialect });
    el.batchInput.value = JSON.stringify(sequences, null, 2);
    el.batchNotice.textContent = `Recorte ${id} adicionado ao lote.`;
  } catch (error) {
    el.batchNotice.textContent = error.message;
  } finally {
    el.catalogAdd.disabled = false;
  }
}

const FLOW_EDGE_NAMES = {
  branch: "desvio", fallthrough: "continuidade", external: "destino externo",
  indirect: "destino indireto", return: "retorno",
};

function renderFlow(graph) {
  const list = document.createElement("ol");
  const canvas = document.createElement("canvas");
  canvas.width = 380;
  canvas.height = graph.blocks.length * 70 + 20;
  canvas.className = "flow-graph";
  canvas.setAttribute("aria-hidden", "true");
  const context = canvas.getContext("2d");
  const positions = new Map(graph.blocks.map((block, index) => [block.start, 35 + index * 70]));
  if (context) {
    context.strokeStyle = "#64748b";
    context.fillStyle = "#64748b";
    for (const [index, edge] of graph.edges.entries()) {
      const targetY = positions.get(edge.target);
      if (targetY === undefined) {
        continue;
      }
      const sourceY = positions.get(edge.source) + 7;
      const lane = 280 + (index % 6) * 14;
      context.setLineDash(edge.kind === "fallthrough" ? [4, 4] : []);
      context.beginPath();
      context.moveTo(245, sourceY);
      context.lineTo(lane, sourceY);
      context.lineTo(lane, targetY - 7);
      context.lineTo(245, targetY - 7);
      context.stroke();
      context.beginPath();
      context.moveTo(245, targetY - 7);
      context.lineTo(253, targetY - 11);
      context.lineTo(253, targetY - 3);
      context.fill();
    }
  }
  for (const block of graph.blocks) {
    if (context) {
      const y = positions.get(block.start);
      context.fillStyle = "#1e3a5f";
      context.fillRect(20, y - 19, 225, 38);
      context.fillStyle = "#fff";
      context.font = "15px monospace";
      context.fillText(block.start, 32, y + 5);
    }
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = `${block.start} – ${block.end}`;
    const instructions = document.createElement("pre");
    instructions.textContent = block.instructions.map((entry) => `${entry.address}  ${entry.instruction}`).join("\n");
    const outgoing = document.createElement("p");
    outgoing.textContent = graph.edges.filter((edge) => edge.source === block.start)
      .map((edge) => [FLOW_EDGE_NAMES[edge.kind], edge.target].filter(Boolean).join(" → ")).join(" · ");
    item.append(title, instructions, outgoing);
    list.appendChild(item);
  }
  el.flowOutput.replaceChildren(canvas, list);
  el.flowNotice.textContent = `${graph.blocks.length} blocos · ${graph.edges.length} arestas`;
}

async function runFlow() {
  el.flowRun.disabled = true;
  el.flowOutput.replaceChildren();
  try {
    const payload = JSON.parse(el.flowInput.value);
    const response = await fetch("/inspect/control-flow", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.error.message);
    }
    renderFlow(body);
  } catch (error) {
    el.flowNotice.textContent = error.message;
  } finally {
    el.flowRun.disabled = false;
  }
}

async function handleExportReport(format) {
  const payload = lastRequestPayload;
  if (!payload) {
    return;
  }
  const url = format === "markdown" ? "/align/report?format=markdown" : "/align/report";
  el.btnExportJson.disabled = true;
  el.btnExportMd.disabled = true;
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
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
    const filename = `threatalign-report-${payload.algorithm}-${payload.normalization}.${ext}`;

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

el.btnStepStart.addEventListener("click", () => {
  if (labState.data && labState.data.visual_lab.traceback_steps.length > 0) {
    labState.activeStepIndex = 0;
    renderLabStepState();
  }
});

el.btnStepPrev.addEventListener("click", () => {
  if (!labState.data) {
    return;
  }
  const total = labState.data.visual_lab.traceback_steps.length;
  if (total === 0) {
    return;
  }
  if (labState.activeStepIndex === null) {
    labState.activeStepIndex = total - 1;
  } else if (labState.activeStepIndex > 0) {
    labState.activeStepIndex -= 1;
  }
  renderLabStepState();
});

el.btnStepNext.addEventListener("click", () => {
  if (!labState.data) {
    return;
  }
  const total = labState.data.visual_lab.traceback_steps.length;
  if (total === 0) {
    return;
  }
  if (labState.activeStepIndex === null) {
    labState.activeStepIndex = 0;
  } else if (labState.activeStepIndex < total - 1) {
    labState.activeStepIndex += 1;
  }
  renderLabStepState();
});

el.btnStepEnd.addEventListener("click", () => {
  if (labState.data && labState.data.visual_lab.traceback_steps.length > 0) {
    labState.activeStepIndex = labState.data.visual_lab.traceback_steps.length - 1;
    renderLabStepState();
  }
});

el.btnStepAll.addEventListener("click", () => {
  if (labState.data) {
    labState.activeStepIndex = null;
    renderLabStepState();
  }
});

el.btnLabToggleAlg.addEventListener("click", () => {
  if (comparisonPending) {
    return;
  }
  el.algorithm.value =
    el.algorithm.value === "needleman_wunsch"
      ? "smith_waterman"
      : "needleman_wunsch";
  el.form.requestSubmit();
});

el.btnExportJson.addEventListener("click", () => handleExportReport("json"));
el.btnExportMd.addEventListener("click", () => handleExportReport("markdown"));
for (const side of elfSides) {
  side.file.addEventListener("change", () => {
    resetElfSide(side);
    side.status.textContent = "";
    updateElfControls();
  });
  side.inspect.addEventListener("click", () => inspectElfSide(side));
  side.section.addEventListener("change", () => {
    renderElfFunctions(side);
    updateElfControls();
  });
}
el.elfAlign.addEventListener("click", alignElf);

attachFileLoader(el.fileA, el.formatA, el.contentA);
attachFileLoader(el.fileB, el.formatB, el.contentB);
el.form.addEventListener("submit", handleSubmit);
el.btnBatchRun.addEventListener("click", runBatch);
el.batchFiles.addEventListener("change", loadBatchFiles);
el.catalogOpen.addEventListener("click", openCatalog);
el.catalogSelection.addEventListener("change", announceCatalogFixture);
el.catalogAdd.addEventListener("click", addCatalogFixture);
el.flowRun.addEventListener("click", runFlow);
el.flowExample.addEventListener("click", async () => {
  try {
    const response = await fetch("/examples/flow.json");
    if (!response.ok) {
      throw new Error("Exemplo de fluxo indisponível.");
    }
    el.flowInput.value = JSON.stringify(await response.json(), null, 2);
    el.flowNotice.textContent = "";
  } catch (error) {
    el.flowNotice.textContent = error.message;
  }
});
el.btnBatchExample.addEventListener("click", () => {
  el.batchInput.value = JSON.stringify(BATCH_EXAMPLE, null, 2);
});

// Carrega o exemplo principal da TA-01 por padrão
applyPreset("global_nop");
