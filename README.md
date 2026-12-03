# 🛡️ SecOps Assistido por IA (Custo Zero) — Equipe Mãos na Tech

Pipeline local de **Monitoramento, Detecção Híbrida de Anomalias e Explicação via IA Local** construído para a atividade oficial **Mãos na Tech (Solução 03)**, Integrado com **Orca + Linear + GitHub via MCP & Antigravity**.

---

## 📌 1. Problema Resolvido & Arquitetura em 4 Camadas

Equipes de operações e segurança (SecOps) enfrentam fadiga de alertas em grandes volumes de logs de auditoria em nuvem (como **AWS CloudTrail**), além do alto custo de SIEMs comerciais e APIs externas de LLMs.

Este projeto resolve o problema **100% localmente e a custo zero**:
1. **Origem (`data/logs_simulados.jsonl`):** Gera telemetria sintética realista estilo AWS CloudTrail com média ($\mu$) e desvio padrão ($\sigma$) calibrados tanto para o tráfego comercial legítimo quanto para 6 cenários reais de ataque (volumétricos e furtivos).
2. **Detecção Híbrida (`secops_core`):**
   - **LGMS (`secops_core/lgms.py`):** Valida, normaliza e extrai matriz de 16 features numéricas, cíclicas e comportamentais.
   - **Estatística (`Z-Score`):** Identifica picos volumétricos e anomalias de transferência/latência ($|Z| > 3.0$).
   - **Machine Learning (`Isolation Forest`):** Detecta anomalias multivariadas furtivas (combinação de horário atípico, IP externo, ausência de MFA e raridade da operação).
   - **Regras Determinísticas (`CloudTrail Rules`):** Avalia 6 regras críticas (`RULE_IAM_PRIVILEGE_ESCALATION`, `RULE_TRAIL_TAMPERING`, `RULE_ROOT_ACTIVITY`, `RULE_BRUTE_FORCE_CONSOLE`, `RULE_UNAUTHORIZED_API_BURST`, `RULE_SENSITIVE_S3_PUBLIC_ACCESS`).
   - **Explicação em Linguagem Simples (`Ollama + Jinja2`):** Traduz alertas técnicos em 4 seções claras em português (*O que aconteceu*, *Por que foi considerado anômalo*, *Risco Potencial* e *Ação Recomendada*), com **Fallback Inteligente Jinja2** caso o Ollama local esteja desligado.
3. **Persistência (`SQLite` — `data/secops.db`):** Armazenamento transacional idempotente (`UPSERT`) com índices de alta performance (`< 100ms`).
4. **API & Dashboard (`FastAPI` + `Streamlit`):** Exposição REST documentada via OpenAPI/Swagger e painel interativo com KPIs executivos, séries temporais e investigação de alertas.

```mermaid
flowchart LR
    A["1. Origem\ndata/logs_simulados.jsonl\n(Gerador Realista)"] --> B["2. Detecção (secops_core)\n• Modelagem LGMS\n• Estatística (Z-Score)\n• ML (Isolation Forest)\n• Regras CloudTrail\n• IA Local (Ollama + Jinja2)"]
    B --> C[("3. Persistência\nBanco SQLite\n(data/secops.db)")]
    C --> D["4. API & Dashboard\n• Backend FastAPI\n• Painel Streamlit"]
```

---

## 📸 Evidências

**Visão executiva** — KPIs, série temporal de eventos normais x anômalos e status do motor de IA:

![Painel Streamlit — visão executiva](docs/img/painel-executivo.png)

**Investigação de alertas** — scores dos três detectores, regra CloudTrail violada e explicação em português simples:

![Painel Streamlit — investigação de alertas](docs/img/painel-investigacao.png)

**API REST documentada** (Swagger em `/docs`):

![FastAPI — Swagger](docs/img/swagger.png)

Na base de demonstração (1.500 eventos, 90 ataques injetados em 6 cenários), o pipeline sinaliza os 90 ataques e nenhum evento normal. A suíte tem 24 testes automatizados cobrindo as 4 camadas.

---

## 🚀 2. Guia Rápido de Execução Local em Menos de 5 Minutos (Custo Zero)

### Passo 1: Instalar dependências
```powershell
python -m pip install -r requirements.txt
```

### Passo 2: Gerar os logs sintéticos e rodar o pipeline híbrido (com explicações IA)
```powershell
python -m secops_core.generator --count 1500 --anomaly-rate 0.06 --seed 42
python -m secops_core.pipeline --explain
```

### Passo 3: Subir a API REST FastAPI (Opcional — o Streamlit também possui modo de serviço local integrado)
```powershell
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
```
* Documentação interativa Swagger UI: `http://localhost:8000/docs`

### Passo 4: Abrir o Painel Interativo Streamlit
```powershell
python -m streamlit run dashboard/app.py
```

### Passo 5 (Opcional): Ativar explicações com IA local via Ollama
Sem o Ollama o projeto funciona normalmente usando o **Fallback Inteligente Jinja2**. Para explicações geradas por LLM local:
```powershell
# 1. Instale o Ollama (https://ollama.com/download) e baixe um modelo leve
ollama pull llama3.2
# 2. Com o Ollama rodando (porta 11434), regenere as explicações
python -m secops_core.pipeline --explain --max-explanations 20
```
* Modelo e endereço configuráveis via `OLLAMA_MODEL` / `OLLAMA_BASE_URL` (veja [`.env.example`](.env.example)).
* Explicações já salvas são reaproveitadas; use o botão **"Regenerar Explicação com IA"** no painel para refazer um alerta específico.

### Passo 6: Executar a Suíte de Testes Automatizados (`pytest`)
```powershell
python -m pytest -v
```

---

## 👤 3. Meu Papel: Gestão do Squad e Arquitetura da Solução

Atuei como **Scrum Master e arquiteta do projeto**: desenhei a solução, escrevi as tasks e conduzi o squad de 4 integrantes, que implementou a solução a partir delas. Este repositório é a minha solução de referência, que valida a arquitetura de ponta a ponta.

| Frente | O que entreguei |
| :--- | :--- |
| **Arquitetura** | Desenho das 4 camadas (origem, detecção, persistência, API e painel), a detecção híbrida com três detectores e fusão de severidade, a IA local com fallback e a escolha da stack de custo zero. |
| **Tasks e backlog** | 16 tarefas de desenvolvimento no Linear (MAO-6 a MAO-24), cada uma com contexto, escopo e critérios de aceite, também usadas como roteiro para a IA no Orca ([`PLANEJAMENTO_SCRUM_MAOS_NA_TECH.md`](PLANEJAMENTO_SCRUM_MAOS_NA_TECH.md)). |
| **Gestão do squad** | 4 sprints semanais, plannings e dailies, acompanhamento individual do cronograma, relatórios de bugs e suporte de ferramentas (Git, Orca e IA). O squad entregou 4 soluções completas. |
| **Solução de referência e qualidade** | Implementação completa deste repositório e revisão pelos critérios de aceite: 10 problemas encontrados e corrigidos, cada um com teste de regressão (24 testes no total). |

---

## ✅ 4. Checklist Oficial MãosNaTech (Antes de Publicar a Solução)

- [x] **1. O problema que a solução resolve está claro e documentado?** Sim — detecção híbrida e explicação acessível de anomalias de segurança em logs de infraestrutura sem custos de nuvem ou de APIs pagas.
- [x] **2. As permissões seguem o princípio do menor privilégio?** Sim — execução 100% local restrita ao diretório do projeto, banco SQLite local sem exposição externa e regras que auditam violações de privilégio (`RULE_IAM_PRIVILEGE_ESCALATION`, `RULE_ROOT_ACTIVITY`).
- [x] **3. O custo estimado é zero (Free Tier / Local)?** Sim — R$ 0,00 / US$ 0,00 (Python + SQLite + Scikit-Learn + Ollama/Jinja2 + FastAPI + Streamlit locais).
- [x] **4. A contribuição de cada papel da equipe está registrada?** Sim — o meu papel de gestão e arquitetura está na Seção 3; os papéis do squad e o backlog estão em [`PLANEJAMENTO_SCRUM_MAOS_NA_TECH.md`](PLANEJAMENTO_SCRUM_MAOS_NA_TECH.md).
- [x] **5. Qualquer pessoa consegue reproduzir o projeto seguindo o README?** Sim — guia passo a passo validado em menos de 5 minutos com testes automatizados (`python -m pytest -v`).

---

## 📂 Materiais Adicionais do Repositório
* 📋 **[PLANEJAMENTO_SCRUM_MAOS_NA_TECH.md](PLANEJAMENTO_SCRUM_MAOS_NA_TECH.md)**: Planejamento Scrum de 4 semanas, cerimônias e especificação completa das 16 tasks (`SEC-01` a `SEC-16`, no Linear como `MAO-6` a `MAO-24`).
