"use strict";
// DOM mínimo para executar o lote em frontend/app.js e abrir um par do mapa de calor.
const fs = require("fs");
const vm = require("vm");

const [, , appPath, bodiesPath] = process.argv;
const bodies = JSON.parse(fs.readFileSync(bodiesPath, "utf8"));

const created = [];
function makeElement(tag) {
  const listeners = {};
  const element = {
    tag,
    value: "",
    textContent: "",
    className: "",
    title: "",
    type: "",
    disabled: false,
    dataset: {},
    style: {},
    files: [],
    children: [],
    classList: { add: () => {}, remove: () => {}, toggle: () => {} },
    addEventListener: (type, fn) => {
      listeners[type] = fn;
    },
    appendChild: (child) => element.children.push(child),
    append: (...nodes) => element.children.push(...nodes),
    replaceChildren: (...nodes) => {
      element.children = nodes;
    },
    querySelector: () => null,
    querySelectorAll: () => [],
    scrollIntoView: () => {},
    requestSubmit: () => listeners.submit({ preventDefault: () => {} }),
    fire: (type) => listeners[type]({ preventDefault: () => {} }),
  };
  return element;
}

const elements = {};
const requests = [];
const context = vm.createContext({
  document: {
    getElementById: (id) => (elements[id] ||= makeElement(id)),
    createElement: (tag) => {
      const element = makeElement(tag);
      created.push(element);
      return element;
    },
    querySelectorAll: () => [],
  },
  fetch: async (url, options) => {
    requests.push({ url, body: JSON.parse(options.body) });
    return { ok: true, json: async () => bodies[url] };
  },
});
vm.runInContext(fs.readFileSync(appPath, "utf8"), context);

const settle = async () => {
  for (let i = 0; i < 20; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
};

async function main() {
  elements["batch-input"].value = JSON.stringify(bodies.sequences);
  elements.algorithm.value = "smith_waterman";
  elements.normalization.value = "opcode";
  elements["btn-batch-run"].fire("click");
  await settle();

  const cells = created.filter((e) => e.tag === "button");
  const labels = cells.map((e) => e.textContent);
  // Mudar o formulário depois do lote não pode alterar os parâmetros do par aberto.
  elements.algorithm.value = "needleman_wunsch";
  // Célula da metade inferior: o par deve abrir na ordem comparada (a < b).
  cells[1].fire("click");
  await settle();

  process.stdout.write(
    JSON.stringify({
      cells: labels,
      batch: requests[0],
      opened: requests.find((r) => r.url === "/align"),
    })
  );
}

main();
