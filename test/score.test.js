import { test } from "node:test";
import assert from "node:assert/strict";
import { calcularScore, priorizar, validarCves, PESOS } from "../src/logic/score.js";

test("pesos somam 1.0", () => {
  assert.ok(Math.abs(PESOS.EPSS + PESOS.CVSS + PESOS.KEV - 1) < 1e-9);
});

test("score maximo = 1", () => {
  assert.equal(calcularScore({ epss: 1, cvss: 10, kev: true }), 1);
});

test("score minimo = 0", () => {
  assert.equal(calcularScore({ epss: 0, cvss: 0, kev: false }), 0);
});

test("indicadores ausentes (null) viram 0", () => {
  assert.equal(calcularScore({ epss: null, cvss: null, kev: false }), 0);
});

test("KEV+EPSS pesam mais que CVSS alto sozinho", () => {
  const a = calcularScore({ epss: 0.01, cvss: 9.8, kev: false });
  const b = calcularScore({ epss: 0.9, cvss: 5.0, kev: true });
  assert.ok(b > a);
});

test("priorizar ordena do maior para o menor", () => {
  const { resultados, prioridadeMaxima } = priorizar([
    { cve: "CVE-2020-0001", epss: 0.01, cvss: 3, kev: false },
    { cve: "CVE-2021-44228", epss: 0.97, cvss: 10, kev: true },
    { cve: "CVE-2020-0002", epss: 0.5, cvss: 7, kev: false },
  ]);
  assert.equal(prioridadeMaxima, "CVE-2021-44228");
  assert.deepEqual(resultados.map((r) => r.cve), [
    "CVE-2021-44228",
    "CVE-2020-0002",
    "CVE-2020-0001",
  ]);
});

test("validarCves normaliza, rejeita invalidos e remove duplicatas", () => {
  const { validos, invalidos } = validarCves([
    "CVE-2021-3129",
    "cve-2021-3129",
    "NAO-E-CVE",
    "CVE-21-1",
  ]);
  assert.deepEqual(validos, ["CVE-2021-3129"]);
  assert.deepEqual(invalidos, ["NAO-E-CVE", "CVE-21-1"]);
});
