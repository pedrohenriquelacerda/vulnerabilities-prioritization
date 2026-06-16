export const PESOS = { EPSS: 0.45, CVSS: 0.25, KEV: 0.30 };

export function calcularScore({ epss, cvss, kev } = {}) {
  const e = Number.isFinite(epss) ? epss : 0;
  const c = Number.isFinite(cvss) ? cvss / 10 : 0;
  const k = kev ? 1 : 0;
  const score = PESOS.EPSS * e + PESOS.CVSS * c + PESOS.KEV * k;
  return Number(score.toFixed(4));
}

export function gerarJustificativa({ epss, cvss, kev, severidade }) {
  const kevTxt = kev
    ? "esta no catalogo KEV da CISA"
    : "nao consta no catalogo KEV";
  const epssTxt = Number.isFinite(epss)
    ? `EPSS de ${(epss * 100).toFixed(2)}%`
    : "EPSS indisponivel";
  const cvssTxt = Number.isFinite(cvss)
    ? `CVSS ${cvss}${severidade ? ` (${severidade})` : ""}`
    : "CVSS indisponivel";
  return `Decisao baseada em: ${kevTxt}; ${epssTxt}; ${cvssTxt}.`;
}

export function priorizar(itens) {
  const resultados = itens
    .map((item) => ({
      cve: item.cve,
      cvss: Number.isFinite(item.cvss) ? item.cvss : null,
      severidade: item.severidade ?? null,
      epss: Number.isFinite(item.epss) ? item.epss : null,
      kev: Boolean(item.kev),
      score: calcularScore(item),
      justificativa: gerarJustificativa(item),
    }))
    .sort((a, b) => b.score - a.score);
  return { resultados, prioridadeMaxima: resultados[0]?.cve ?? null };
}

const FORMATO_CVE = /^CVE-\d{4}-\d{4,}$/i;

export function validarCves(cves) {
  if (!Array.isArray(cves)) return { validos: [], invalidos: [], erro: "campo 'cves' deve ser um array" };
  const validos = [];
  const invalidos = [];
  for (const raw of cves) {
    const cve = String(raw).trim().toUpperCase();
    if (FORMATO_CVE.test(cve)) validos.push(cve);
    else invalidos.push(raw);
  }
  return { validos: [...new Set(validos)], invalidos, erro: null };
}
