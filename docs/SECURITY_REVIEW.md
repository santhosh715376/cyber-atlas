# CYBER//ATLAS Security Review & Threat Boundaries

This document summarizes the security audit of the CYBER//ATLAS platform across backend, frontend, database, AI reasoning, and deployment boundaries.

## 1. Secrets & Configuration Hygiene
- **Settings Validation**: All credentials (`NEO4J_PASSWORD`, optional `NVD_API_KEY`) use Pydantic `SecretStr` in `backend/app/config.py`. Non-empty validation prevents accidental blank passwords at startup.
- **Git Exclusion**: `.gitignore` and `.dockerignore` exclude `.env`, `.env.*`, `backend/.env`, `datasets/*/*.json`, `datasets/cache/`, and `datasets/reasoning_jobs/`. Only `.env.example` templates are tracked.
- **Log Redaction**: Exceptions in `Neo4jClient`, `ScanRoutes`, `VulnerabilityRoutes`, and `ReasoningRoutes` log exception class names rather than raw secret strings or credentials.

## 2. API Input Validation & Path Traversal Defense
- **Target Allowlist Enforcement**: `TargetValidator` (`backend/app/scanner/target_validator.py`) accepts only strict IPv4/IPv6 addresses or bounded CIDRs (`<= 256` addresses), blocks hostnames, rejects `0.0.0.0/0` / `::/0`, rejects leading `-` CLI options, rejects whitespace/zone IDs, and verifies complete containment inside `SCAN_ALLOWED_CIDRS` (`127.0.0.1/32,::1/128` by default).
- **UUID Scan & Job Validation**: `ScanStorage.validate_scan_id()` enforces canonical UUID syntax on `scan_id` and `job_id` across scans, analyses, reasoning, reasoning jobs, and graphs, combined with `.resolve()` parent-directory containment verification to prevent path traversal (`../`, `..\\`).
- **Atomic File Writes**: `atomic_write_text()` writes UTF-8 content to a temp file, flushes with `os.fsync()`, and swaps via `os.replace()` to eliminate truncated artifacts on crash.

## 3. Subprocess, XML, and Database Injection Controls
- **Zero-Shell Nmap Execution**: `NmapScanner.scan()` invokes `subprocess.run(command, shell=False, ...)` with an argument list (`-sT -sV --version-light -T3 --top-ports 100 -n --reason --host-timeout 2m --max-retries 2 -oX - <validated_target>`). Arbitrary NSE scripts, aggressive timing, brute-force flags, or user-supplied CLI arguments are unreachable from API inputs.
- **XML External Entity (XXE) Mitigation**: `NmapXMLParser` uses `defusedxml.ElementTree` and enforces `MAX_XML_SIZE_MB` before parsing.
- **Cypher Parameterization**: `Neo4jGraphRepository` validates all node labels (`_ALLOWED_NODE_LABELS`) and relationship types (`_ALLOWED_REL_TYPES`) against enum allowlists and passes all values strictly via parameterized Cypher (`$rows`, `$scan_id`, `$current_node_ids`, `$current_rel_ids`). Public routes expose zero raw Cypher execution endpoints.

## 4. Network & Browser Security Controls
- **CORS & HTTP Methods**: FastAPI CORS middleware restricts origins to configured `CORS_ORIGINS` (default `["http://localhost:5173"]` in dev / `["http://localhost:8080"]` in prod Compose) and permits only `GET`, `POST`, and `OPTIONS`.
- **Nginx Production Proxy**: `frontend/nginx.conf` sets `server_tokens off`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, and `Referrer-Policy: same-origin`, while `docker-compose.prod.yml` binds Neo4j inside the bridge network instead of `0.0.0.0:7687`/`7474` and binds Nginx to `127.0.0.1:8080`.
- **Error Disclosure**: Global exception handlers in `backend/app/main.py` strip raw internal stack traces from `500` HTTP payloads.

## 5. AI Prompt Injection & Epistemic Controls
- **Untrusted Input Wrapping**: Nmap banners and Phase 3 metadata are wrapped inside `<UNTRUSTED_SCAN_DATA>...</UNTRUSTED_SCAN_DATA>` delimiters across agent prompts.
- **Deterministic Reconciliation**: `EvidenceGroundingValidator` reconciles numerical summaries directly from Phase 2 & Phase 3 ground truth, blocks fabricated IPs/unobserved ports/unsupported CVEs, enforces `hypothetical` + `"low"` confidence on unsupported relationships or unverified cross-host hops, and separates deterministic telemetry (`verified_statistics`, `factual_summary`) from LLM prose in `SecurityReport`.

## 6. Documented Security Limitations
1. **No Built-in Authentication / RBAC**: API routes currently have no JWT/OAuth/API-key middleware. Deploy behind an authenticating reverse proxy (TLS + SSO/VPN) and never expose ports `8000` or `7474` directly on untrusted networks.
2. **Host-Vantage Nmap**: Scanning in production Compose requires either an explicit network/vantage Nmap sidecar or running FastAPI on the authorized scanner host; Docker bridge containers do not bundle elevated `NET_RAW`/`NET_ADMIN` Nmap capabilities intentionally.
3. **Single-Worker Job Lock**: `ReasoningJobManager` coordinates concurrency per backend instance via `asyncio.Semaphore` and atomic files under `--workers 1`; multi-replica deployments would require distributed locking.
4. **Upstream Intelligence Feeds**: External NVD/CISA KEV/FIRST EPSS lookups require outbound HTTPS unless served from local TTL cache (`datasets/cache/vulnerability/`).
