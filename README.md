# Priorizador de Vulnerabilidades (CVEs)

API Node.js + Express que decide **quais CVEs corrigir primeiro**. Recebe 2+ CVEs
e devolve a ordem de prioridade com os valores usados na decisão (CVSS, EPSS, KEV),
o score e uma justificativa.

## Fontes

- **CVSS** — NVD/NIST (`baseScore`, preferindo V3.1 > V3.0 > V2)
- **EPSS** — FIRST.org (probabilidade de exploração; todos os CVEs em 1 requisição)
- **KEV** — CISA (catálogo de exploração confirmada; baixado 1x e cacheado)

## Requisitos

Node.js >= 18 (usa `fetch` nativo, sem axios).

## Uso

```bash
npm install
npm start          # http://localhost:3000
npm test           # testes da logica de score
```

Env opcionais: `PORT` (padrão 3000), `NVD_API_KEY` (aumenta rate limit da NVD).

## Endpoints

```bash
# GET /health
curl http://localhost:3000/health
# -> { "status": "ok" }

# POST /priorizar  (minimo 2 CVEs no formato CVE-AAAA-NNNN)
curl -X POST http://localhost:3000/priorizar \
  -H "Content-Type: application/json" \
  -d '{ "cves": ["CVE-2021-44228","CVE-2021-41773","CVE-2023-44487"] }'
```

Resposta: `{ prioridadeMaxima, total, resultados[] }`, já ordenada do maior score
(mais urgente) para o menor. Cada item: `cve, cvss, severidade, epss, kev, score,
justificativa`. CVE inválido ou menos de 2 válidos → `400`.

## CLI

```bash
node cli.js CVE-2021-3129 CVE-2022-21587 CVE-2024-6387
```

Mesma lógica, saída em tabela no terminal.

## Score (0 a 1)

```
score = 0.45*EPSS + 0.25*(CVSS/10) + 0.30*KEV
```

EPSS já é 0..1; CVSS normalizado por 10; KEV = 1 se está no catálogo, senão 0.
Pesos configuráveis em `PESOS` (`src/logic/score.js`), somam 1. **Exploração real
(EPSS+KEV = 0.75) pesa mais que severidade teórica (CVSS = 0.25):** um CVE crítico
que ninguém explora perde para um CVE médio já usado em ataques.

API falha → indicador tratado como ausente (=0), requisição segue, aviso no log.

## Como a priorização é feita

A ideia central: nem todo CVE grave é urgente. Uma falha "crítica" que ninguém
explora pode esperar; uma falha média já usada em ataques precisa ser corrigida
agora. Por isso o sistema cruza três sinais que respondem a perguntas diferentes:
o **CVSS** diz o quão grave é o estrago, o **EPSS** estima a probabilidade de
exploração nos próximos 30 dias, e o **KEV** confirma se a falha já está sendo
explorada no mundo real.

Cada sinal é normalizado para a escala 0..1 e combinado pela fórmula acima. Os
pesos são deliberados: exploração real (EPSS 0.45 + KEV 0.30 = **0.75**) vale três
vezes mais que a severidade teórica (CVSS = **0.25**) — ou seja, "está sendo
atacado" pesa mais que "é grave". O resultado é ordenado do maior score (mais
urgente) para o menor, e cada CVE recebe uma justificativa citando os valores
usados, tornando a decisão auditável.

Na prática: quando vários CVEs estão no KEV e com EPSS alto, eles se agrupam no
topo e o CVSS vira o desempate. Ex.: Log4Shell (CVE-2021-44228) atinge score 1.0
(CVSS 10 + EPSS ~100% + KEV); já um CVE com EPSS ~100% e KEV mas CVSS 7.5 fica
abaixo, pois a severidade menor puxa o score para baixo.

## Estrutura

```
src/
  server.js            entrada Express
  routes/priorizar.js  POST /priorizar, GET /health
  services/            nvd.js, epss.js, kev.js (coleta)
  logic/score.js       logica pura (sem rede, testavel)
  priorizador.js       orquestra coleta + score
cli.js                 CLI
test/score.test.js     testes
```
