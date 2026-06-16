import { Router } from "express";
import { validarCves } from "../logic/score.js";
import { processarCves } from "../priorizador.js";

const router = Router();

router.get("/health", (_req, res) => res.json({ status: "ok" }));

router.post("/priorizar", async (req, res) => {
  const { validos, invalidos, erro } = validarCves(req.body?.cves);
  if (erro) return res.status(400).json({ erro });
  if (invalidos.length)
    return res.status(400).json({ erro: "Formato invalido. Use CVE-AAAA-NNNN.", invalidos });
  if (validos.length < 2)
    return res.status(400).json({ erro: "Informe no minimo 2 CVEs validos." });
  try {
    const { resultados, prioridadeMaxima } = await processarCves(validos);
    res.json({ prioridadeMaxima, total: resultados.length, resultados });
  } catch (err) {
    console.error("[/priorizar]", err);
    res.status(500).json({ erro: "Falha ao processar." });
  }
});

export default router;
