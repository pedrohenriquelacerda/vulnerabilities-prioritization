import { validarCves } from "./src/logic/score.js";
import { processarCves } from "./src/priorizador.js";

const { validos, invalidos } = validarCves(process.argv.slice(2));

if (invalidos.length) {
  console.error(`CVEs invalidos: ${invalidos.join(", ")}`);
  process.exit(1);
}
if (validos.length < 2) {
  console.error("Uso: node cli.js CVE-AAAA-NNNN CVE-AAAA-NNNN [...]");
  process.exit(1);
}

const { resultados, prioridadeMaxima } = await processarCves(validos);

console.table(
  resultados.map((r, i) => ({
    "#": i + 1,
    CVE: r.cve,
    Score: r.score.toFixed(4),
    EPSS: Number.isFinite(r.epss) ? `${(r.epss * 100).toFixed(2)}%` : "-",
    CVSS: Number.isFinite(r.cvss) ? `${r.cvss}${r.severidade ? ` (${r.severidade})` : ""}` : "-",
    KEV: r.kev ? "SIM" : "nao",
  }))
);
console.log(`\n>> Corrigir primeiro: ${prioridadeMaxima}`);
