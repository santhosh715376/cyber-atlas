# Changelog

All notable changes to **CYBER//ATLAS** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release identifiers adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0-rc.1] — Release Candidate

### Infrastructure
- Initialized FastAPI backend architecture (`backend/app/main.py`) with modular routers, CORS origin filtering, structured exception handlers returning sanitized HTTP error envelopes, and lifespan hook integration.
- Implemented centralized Pydantic v2 configuration management (`backend/app/config.py`) using `SecretStr` validation for sensitive credentials (`NEO4J_PASSWORD`, `NVD_API_KEY`).
- Added health liveness (`GET /health`), root metadata (`GET /`), and live dependency readiness probes (`GET /health/ready`) inspecting Neo4j Bolt connectivity and Ollama HTTP/model availability.

### Network Reconnaissance
- Implemented `TargetValidator` enforcing strict IPv4/IPv6 single-host and bounded CIDR parsing (`<= 256` addresses), hostname rejection, CLI flag injection prevention, and explicit `SCAN_ALLOWED_CIDRS` containment (`127.0.0.1/32,::1/128` by default).
- Implemented `NmapScanner` using zero-shell `subprocess.run(..., shell=False)` execution with conservative TCP service detection flags (`-sT -sV --version-light -T3 --top-ports 100 -n --reason --host-timeout 2m --max-retries 2 -oX -`), enforced timeouts, and threadpool non-blocking FastAPI integration.
- Built `NmapXMLParser` powered by `defusedxml.ElementTree` with XML byte-size bounds, `HostExtractor`, `ServiceAnalyzer`, deterministic `DataNormalizer`, and atomic UUID-validated JSON storage (`datasets/scans/{scan_id}.json`).
- Exposed reconnaissance endpoints: `POST /api/scans`, `GET /api/scans`, and `GET /api/scans/{scan_id}`.

### Vulnerability Intelligence
- Implemented curated `CPEMapper` mapping Nmap service fingerprints into verified CPE 2.3 candidates without blind vendor/product guessing, flagging unrecognized services as `unresolved`.
- Built resilient asynchronous API clients with local TTL caching (`datasets/cache/vulnerability/`), retries, and rate-limit compliance for **NIST NVD API 2.0** (`NVDClient`), **CISA KEV** (`CISAKEVClient`), and **FIRST EPSS** (`EPSSClient`).
- Implemented `VulnerabilityCorrelator`, rule-based `MisconfigurationAnalyzer` (9 network exposure checks `MISC-001`..`MISC-009`), multi-factor `RiskAnalyzer`, and atomic analysis persistence (`datasets/analyses/{scan_id}.json`).
- Exposed vulnerability endpoints: `POST /api/analysis/{scan_id}`, `GET /api/analysis`, `GET /api/analysis/{scan_id}`, and filterable `GET /api/analysis/{scan_id}/findings`.

### LangGraph AI Reasoning
- Integrated **Ollama** (`ChatOllama`) via `langchain-ollama` with configurable temperature, request timeouts, structured schema validation, and explicit service-unavailable error handling.
- Built five specialized reasoning agents (`ReconnaissanceAgent`, `VulnerabilityAgent`, `AttackPathAgent`, `RiskAgent`, `ReportAgent`) wrapped in prompt-injection-resistant `<UNTRUSTED_SCAN_DATA>` framing.
- Orchestrated execution in a typed LangGraph `StateGraph` (`SecurityWorkflow`) running parallel reconnaissance/vulnerability analysis before attack-path synthesis, risk assessment, and report generation.
- Exposed reasoning endpoints: `POST /api/reasoning/{scan_id}`, `GET /api/reasoning`, `GET /api/reasoning/{scan_id}`, `GET /api/reasoning/{scan_id}/attack-paths`, and `GET /api/reasoning/{scan_id}/report`.

### NetworkX Graph Engine
- Built `NetworkX` `MultiDiGraph` engine (`AttackGraphBuilder`, `NetworkXEngine`) modeling typed entities (`Host`, `Service`, `Vulnerability`, `Misconfiguration`, `AttackPath`, `Evidence`) with deterministic IDs.
- Implemented `GraphValidator`, `AttackPathAnalyzer` (bounded simple-path traversal and cycle avoidance), and `RiskWeightedPathAnalyzer` separating CVSS severity, EPSS probability, CISA KEV status, evidence confidence, and relationship confidence.
- Added atomic graph export (`datasets/graphs/{scan_id}.json`) and traversal projections distinguishing structural edges (`HOSTS`, `EXPOSES`) from epistemic security relationships (`observed`, `evidence_supported`, `inferred`, `requires_validation`, `hypothetical`).

### Neo4j Persistence
- Integrated official async Neo4j 5 Bolt driver (`Neo4jClient`) without APOC dependencies.
- Implemented strict label/relationship allowlist validation (`_ALLOWED_NODE_LABELS`, `_ALLOWED_REL_TYPES`) and fully parameterized Cypher queries in `Neo4jGraphRepository`.
- Added transactional scan-scoped graph synchronization (`sync_graph`) removing stale entities scoped strictly to `$scan_id` while preserving unrelated scans cleanly.
- Exposed graph APIs: `GET /api/graph/health`, `POST /api/graph/{scan_id}/build`, `GET /api/graph/{scan_id}`, `/summary`, `/hosts`, `/paths`, `/paths/{path_id}`, and `/nodes/{node_id}`.

### CYBER//ATLAS Frontend
- Built an interactive React 19 + TypeScript + Vite workstation styled with the **CYBER//ATLAS** cyber-forensics / digital-cartography visual system (`Carbon #171816`, `Warm Ivory #F1EEE6`, `Signal Vermilion #F0523A`, `Electric Ultramarine #4257D6`, `Acid Lime #C8ED69`; `Space Grotesk`, `DM Sans`, `IBM Plex Mono`).
- Delivered eight dedicated workspaces: `01 / Overview`, `02 / Discovery`, `03 / Vulnerabilities`, `04 / AI Intelligence`, `05 / Attack Paths`, `06 / Risk Analysis`, `07 / Reports`, and `08 / Scan Archive`.
- Implemented full-viewport Cytoscape.js graph cartography with layout switching, node/edge inspection drawers, epistemic edge styling (`observed`, `inferred`, `hypothetical`), search/filter pills, path highlighting, and responsive mobile drawer navigation.

### Reliability Hardening
- Enforced deterministic evidence grounding (`EvidenceGroundingValidator`) overriding hallucinated LLM counts (`total_hosts`, `hosts_up`, `total_open_ports`, `total_vulnerabilities`, `known_exploited_count`, `total_misconfigurations`, `unresolved_products_count`) from Phase 2 & Phase 3 ground truth.
- Rejected fabricated IP addresses, unobserved ports, unsupported CVE citations, and unanchored evidence references while preserving `llm_narrative_warnings`.
- Separated immutable telemetry (`verified_statistics`, `factual_summary`) from LLM prose inside `SecurityReport` and downgraded unverified cross-host lateral paths to `hypothetical` (`reachability_status="unknown"`, `"low"` confidence).

### Asynchronous Reasoning
- Implemented persistent non-blocking background job execution (`ReasoningJobManager`, `ReasoningJobStorage`) returning HTTP `202 Accepted` with unique `job_id`, `status_url`, and `result_url`.
- Enforced single-active-job per-scan concurrency locks (`409 Conflict` on duplicate active submissions), configurable asyncio worker semaphores, live LangGraph node streaming (`queued` -> `running` -> `completed` / `partial` / `failed`), and startup crash recovery marking interrupted runs as `interrupted`.
- Added asynchronous job endpoints (`POST /api/reasoning/{scan_id}/jobs`, `GET /api/reasoning/jobs`, `GET /api/reasoning/jobs/{job_id}`, `GET /api/reasoning/jobs/{job_id}/result`) and live polling progress in the React `04 / AI Intelligence` page.

### Deployment Configuration
- Added production-style multi-service Compose stack (`docker-compose.prod.yml`), hardened unprivileged backend container (`backend/Dockerfile` running `--workers 1`), multi-stage Nginx frontend build (`frontend/Dockerfile` + security headers in `frontend/nginx.conf`), and loopback-bound multi-host validation lab (`docker-compose.lab.yml` on `127.0.0.10/31`).
- Added sanitized `.env.example` templates at repository root and `backend/.env.example`, repository security documentation (`docs/SECURITY_REVIEW.md`, `SECURITY.md`), and isolated lab procedures (`docs/LAB_VALIDATION.md`).

### Security Limitations & Licensing
- **No built-in authentication / RBAC**: API routes rely on deployment behind an authenticating reverse proxy (TLS + SSO/VPN) outside local trusted workstations.
- **Single-worker job semaphore**: Background job coordination operates in-process with atomic disk persistence and requires `--workers 1`.
- **No active exploitation or exploit verification**: NVD CPE matches represent potential applicability (`potentially_affected`), and AI attack paths remain investigative hypotheses requiring authorized manual validation.
- **Apache License 2.0 (`Apache-2.0`)**: Original CYBER//ATLAS contributions are distributed under [LICENSE](LICENSE), while third-party dependencies and feeds retain their respective licenses.
