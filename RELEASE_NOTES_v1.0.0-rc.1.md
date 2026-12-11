# CYBER//ATLAS `v1.0.0-rc.1` (Pre-Release Candidate)

**CYBER//ATLAS** is an AI-powered network security intelligence and attack-path analysis platform built for authorized security assessments, cyber-forensic research, and isolated laboratory validation.

> **Pre-Release & Usage Notice**: `v1.0.0-rc.1` is an early release candidate with **no built-in API authentication/RBAC**. Always deploy behind an authenticating TLS reverse proxy outside local workstation testing, and only scan networks you are explicitly authorized to assess. Original project contributions are licensed under **Apache-2.0** ([LICENSE](LICENSE)).

---

## Major Features Included

1. **Authorized Network Reconnaissance (`Phase 2`)**
   - Strict IPv4/IPv6 CIDR allowlist enforcement (`SCAN_ALLOWED_CIDRS`), bounded host counts (`<= 256`), hostname rejection, and zero-shell Nmap invocation (`-sT -sV --version-light -T3 --top-ports 100 -n --reason --host-timeout 2m --max-retries 2 -oX -`).
   - Hardened XML ingestion via `defusedxml` with canonical UUID validation and atomic JSON persistence.

2. **Curated Vulnerability Intelligence & Exposure Rules (`Phase 3`)**
   - Verified CPE 2.3 fingerprint mapping (unresolved software stays explicitly `unresolved` rather than guessed).
   - Resilient, locally cached clients for **NIST NVD 2.0**, **CISA KEV**, and **FIRST EPSS** alongside 9 deterministic exposure observations (`MISC-001`..`MISC-009`).

3. **Persistent Asynchronous LangGraph Reasoning & Grounding (`Phase 4 & Reliability Hardening`)**
   - Five specialized security agents (`Reconnaissance`, `Vulnerability`, `AttackPath`, `Risk`, `Report`) orchestrated in LangGraph over local **Ollama**.
   - Non-blocking `HTTP 202 Accepted` background job execution, single-active-job per-scan duplicate protection (`409 Conflict`), live per-stage updates, and restart recovery (`interrupted`).
   - Deterministic post-generation grounding (`EvidenceGroundingValidator`) overriding miscounted metrics, rejecting fabricated IPs/unobserved ports/unsupported CVEs, preserving immutable `verified_statistics` and `factual_summary`, and downgrading unproven cross-host edges to `hypothetical` (`confidence="low"`).

4. **NetworkX Attack-Path Engine & Neo4j 5 Knowledge Graph (`Phase 5`)**
   - Directed multigraph construction distinguishing structural asset edges (`HOSTS`, `EXPOSES`) from epistemic analytical edges (`observed`, `evidence_supported`, `inferred`, `requires_validation`, `hypothetical`).
   - Bounded simple-path traversal, multi-dimensional path prioritization (separating CVSS, EPSS, KEV, evidence confidence, and relationship confidence), and transactional scan-scoped Neo4j Bolt synchronization (`sync_graph`).

5. **CYBER//ATLAS Frontend & Deployment Packaging (`Phase 6 & 8`)**
   - Eight integrated React 19 + TypeScript + Cytoscape.js workspaces (`01 / Overview` through `08 / Scan Archive`), interactive node/edge inspector, responsive mobile navigation, and print-to-PDF dossiers.
   - Production-style Compose stack (`docker-compose.prod.yml`) with unprivileged backend (`--workers 1`), Nginx security headers, and isolated two-host validation lab (`docker-compose.lab.yml`, `127.0.0.10/31`).

---

## Technology Stack

- **Backend**: Python 3.12+ (tested locally on Python `3.14.3`), FastAPI `0.166.0`, Uvicorn `0.56.0`, Pydantic `2.14.4`, `pydantic-settings`, HTTPX, `defusedxml`
- **AI / Workflows**: LangGraph `1.3.1`, LangChain `1.5.3`, `langchain-ollama`, Ollama (`qwen2.5:1.5b` / `qwen2.5:7b`)
- **Graph / Database**: NetworkX `3.7`, Neo4j 5 (`neo4j` Python driver `6.4.1`)
- **Frontend**: React `19.0.0`, TypeScript `5.7.3`, Vite `6.1.0`, TanStack Query, Zustand, Cytoscape.js `3.30.4`, Vitest `3.0.7`

---

## Installation Requirements

- Python `3.12+`, Node.js `20+`, **Nmap** (`7.80+`), **Docker Desktop / Docker Engine** (for Neo4j 5), and local **Ollama** (`http://localhost:11434`) for live AI reasoning.
- Configure local `.env` and `backend/.env` from `.env.example` and `backend/.env.example` before starting services.

---

## Pre-Release Verification Results (`v1.0.0-rc.1`)

Verified offline on release candidate preparation:
- **Backend Automated Tests (`pytest`)**: `106 passed` in `5.84s` (covering reconnaissance validation/parsing, CPE/NVD/KEV/EPSS correlation, grounding validation, async job recovery, NetworkX traversal, and parameterized Neo4j sync mocks).
- **Frontend TypeScript Check (`tsc --noEmit`)**: `0` errors.
- **Frontend Unit & Page Tests (`vitest run`)**: `2` test files passed, `9` tests passed.
- **Frontend Production Build (`vite build`)**: Succeeded cleanly (`dist/` bundle generated).
- **Docker Compose Configuration**: `docker-compose.yml`, `docker-compose.prod.yml`, and `docker-compose.lab.yml` validated cleanly (`config -q` exit code `0`).

---

## Known Limitations & Security Warnings

1. **No Built-In Authentication / RBAC**: Deploy exclusively on trusted localhost workstations or behind an authenticating TLS reverse proxy (SSO/VPN). Never expose ports `8000` or `7474`/`7687` publicly.
2. **Evidence & Epistemic Scope**: NVD matches indicate potential applicability (`potentially_affected`), not confirmed vulnerabilities; attack-path hypotheses require authorized manual validation.
3. **Single-Worker Async Lock**: Multi-replica horizontal backend scaling requires external distributed job locking beyond `--workers 1`.

---

## License

Original CYBER//ATLAS code and documentation contributions are licensed under the **Apache License 2.0** (`Apache-2.0`); see [LICENSE](LICENSE). Third-party software libraries, container images, Nmap, Ollama, and external intelligence feeds retain their own respective licenses.
