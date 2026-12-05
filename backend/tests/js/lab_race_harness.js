"use strict";
// DOM mínimo para executar frontend/app.js no Node e controlar a ordem das respostas.
const fs = require("fs");
const vm = require("vm");

const [, , appPath, bodiesPath] = process.argv;
const bodies = JSON.parse(fs.readFileSync(bodiesPath, "utf8"));

function makeElement() {
  const listeners = {};
  const classes = new Set();
  return {
    value: "",
    textContent: "",
    className: "",
    title: "",
    disabled: false,
    dataset: {},
    classList: {
      add: (...names) => names.forEach((n) => classes.add(n)),
      remove: (...names) => names.forEach((n) => classes.delete(n)),
      toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)),
    },
    addEventListener: (type, fn) => {
      listeners[type] = fn;
    },
    appendChild: () => {},
    append: () => {},
    replaceChildren: () => {},
    querySelector: () => null,
    querySelectorAll: () => [],
    // requestSubmit() não respeita o botão desabilitado, como no navegador.
    requestSubmit: () => listeners.submit({ preventDefault: () => {} }),
    fire: (type) => listeners[type]({ preventDefault: () => {} }),
  };
}

const elements = {};
const pending = [];
const context = vm.createContext({
  document: {
    getElementById: (id) => (elements[id] ||= makeElement()),
    createElement: makeElement,
    querySelectorAll: () => [],
  },
  fetch: (url) =>
    new Promise((resolve) => {
      pending.push({ url, respond: (body) => resolve({ ok: true, json: async () => body }) });
    }),
});
vm.runInContext(fs.readFileSync(appPath, "utf8"), context);

const tick = () => new Promise((resolve) => setImmediate(resolve));
const byId = (id) => elements[id];

async function main() {
  byId("compare-form").requestSubmit();
  await tick();
  pending[0].respond(bodies.align);
  await tick();

  // /align já respondeu e /align/trace segue pendente.
  const toggleDisabledWhilePending = byId("btn-lab-toggle-alg").disabled;
  byId("btn-lab-toggle-alg").fire("click");
  byId("compare-form").requestSubmit();
  await tick();
  const requestsWhilePending = pending.map((p) => p.url);
  const algorithmWhilePending = byId("algorithm").value;

  pending[1].respond(bodies.trace);
  await tick();
  const toggleDisabledAfter = byId("btn-lab-toggle-alg").disabled;
  byId("btn-lab-toggle-alg").fire("click");
  await tick();

  process.stdout.write(
    JSON.stringify({
      toggleDisabledWhilePending,
      requestsWhilePending,
      algorithmWhilePending,
      toggleDisabledAfter,
      requestsAfter: pending.map((p) => p.url),
    })
  );
}

main();
