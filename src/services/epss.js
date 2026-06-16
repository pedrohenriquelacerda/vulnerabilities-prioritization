const EPSS_URL = "https://api.first.org/data/v1/epss";

export async function buscarEpssLote(cves) {
  const mapa = new Map();
  if (!cves.length) return mapa;
  try {
    const resp = await fetch(`${EPSS_URL}?cve=${encodeURIComponent(cves.join(","))}`, {
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    for (const item of data.data ?? []) {
      const epss = Number.parseFloat(item.epss);
      if (Number.isFinite(epss)) mapa.set(String(item.cve).toUpperCase(), epss);
    }
  } catch (err) {
    console.warn(`[EPSS] ${err.message} — EPSS ausente para todos.`);
  }
  return mapa;
}
