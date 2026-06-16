import express from "express";
import rotas from "./routes/priorizar.js";

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(rotas);
app.use((_req, res) => res.status(404).json({ erro: "Rota nao encontrada." }));

app.listen(PORT, () => console.log(`Priorizador de CVEs em http://localhost:${PORT}`));

export default app;
