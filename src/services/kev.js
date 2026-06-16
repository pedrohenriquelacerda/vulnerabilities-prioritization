const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

let cache = null;

export async function carregarCatalogoKev() {
  if (cache) return cache;
  try {
    const resp = await fetch(KEV_URL, { headers: { Accept: "application/json" } });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    cache = new Set((data.vulnerabilities ?? []).map((v) => String(v.cveID).toUpperCase()));
  } catch (err) {
    console.warn(`[KEV] ${err.message} — catalogo indisponivel, KEV=false.`);
    cache = new Set();
  }
  return cache;
}
