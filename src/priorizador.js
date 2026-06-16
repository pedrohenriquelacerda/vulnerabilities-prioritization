import { buscarCvss } from "./services/nvd.js";
import { buscarEpssLote } from "./services/epss.js";
import { carregarCatalogoKev } from "./services/kev.js";
import { priorizar } from "./logic/score.js";

export async function processarCves(cves) {
  const [epssMap, kevSet, cvssList] = await Promise.all([
    buscarEpssLote(cves),
    carregarCatalogoKev(),
    Promise.all(cves.map(buscarCvss)),
  ]);
  const itens = cves.map((cve, i) => ({
    cve,
    cvss: cvssList[i].cvss,
    severidade: cvssList[i].severidade,
    epss: epssMap.get(cve) ?? null,
    kev: kevSet.has(cve),
  }));
  return priorizar(itens);
}
