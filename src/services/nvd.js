const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";

function extrairCvss(metrics = {}) {
  const m =
    metrics.cvssMetricV31?.[0] ||
    metrics.cvssMetricV30?.[0] ||
    metrics.cvssMetricV2?.[0];
  if (!m?.cvssData) return null;
  return {
    cvss: m.cvssData.baseScore,
    severidade: m.cvssData.baseSeverity ?? m.baseSeverity ?? null,
  };
}

export async function buscarCvss(cve) {
  const headers = { Accept: "application/json" };
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
  try {
    const resp = await fetch(`${NVD_URL}?cveId=${encodeURIComponent(cve)}`, { headers });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    return extrairCvss(data.vulnerabilities?.[0]?.cve?.metrics) ?? { cvss: null, severidade: null };
  } catch (err) {
    console.warn(`[NVD] ${cve}: ${err.message} — CVSS ausente.`);
    return { cvss: null, severidade: null };
  }
}
