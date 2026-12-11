# Contributing to CYBER//ATLAS

Thank you for your interest in **CYBER//ATLAS**. This guide outlines development setup, repository hygiene, testing standards, and contribution guidelines.

---

## Development Prerequisites

- **Python**: `3.12+` (virtual environment inside `backend/venv/` or `.venv/`)
- **Node.js**: `20+` (`24` in CI) with `npm`
- **Nmap**: `7.80+` (optional for offline unit tests; required for live scan execution)
- **Docker Desktop / Docker Engine + Compose v2**: Required for local **Neo4j 5** and optional isolated loopback lab containers (`127.0.0.10/31`)
- **Ollama**: Required only for live LLM reasoning runs (`qwen2.5:7b` or `qwen2.5:1.5b`)

---

## Project Setup

1. **Create environment templates locally (never commit `.env` files)**:
   ```powershell
   Copy-Item .env.example .env
   Copy-Item backend\.env.example backend\.env
   ```
   Set a strong development password in `NEO4J_PASSWORD` and keep `SCAN_ALLOWED_CIDRS` scoped strictly to localhost or explicitly authorized lab ranges.

2. **Install backend dependencies**:
   ```powershell
   cd backend
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   pip install -r requirements-dev.txt
   ```

3. **Install frontend dependencies**:
   ```powershell
   cd ..\frontend
   npm ci
   ```

4. **Start local Neo4j (for database integration / UI workflows)**:
   ```powershell
   docker compose --env-file backend\.env up -d
   ```

---

## Branch & Commit Conventions

- **Default branch**: `main`
- **Branch naming**:
  - `feat/<short-scope>` — new functionality
  - `fix/<short-scope>` — bug fixes
  - `docs/<short-scope>` — documentation updates
  - `ci/<short-scope>` — CI/CD, Docker, or tooling changes
  - `security/<short-scope>` — security hardening improvements
- **Commit style**: Follow [Conventional Commits](https://www.conventionalcommits.org/):
  - `feat(scanner): support IPv6 interface metadata parsing`
  - `fix(graph): prevent duplicate attack-path edge emission`
  - `docs(readme): clarify authorization allowlist defaults`
  - `ci(github): add offline backend pytest and frontend build checks`

---

## Testing Requirements

All pull requests targeting `main` must pass offline verification without requiring live Ollama, live Neo4j, or public vulnerability API network access:

### Backend (`pytest`)
```powershell
backend\venv\Scripts\python.exe -m pytest backend\tests -v
```

### Frontend (`tsc`, `vitest`, `vite build`)
```powershell
npm --prefix frontend run typecheck
npm --prefix frontend test
npm --prefix frontend run build
```

### Docker Compose Configuration Check (when touching Compose/Dockerfiles)
```powershell
docker compose -f docker-compose.prod.yml --env-file .env.example config -q
```

---

## Code Quality & Safety Expectations

1. **Epistemic Integrity**:
   - Never classify an NVD CPE match as a confirmed vulnerability (`assessment_status` stays `potentially_affected`).
   - Never treat AI-generated attack paths as confirmed exploitation routes without direct evidence.
   - Maintain deterministic source-of-truth counts in `EvidenceGroundingValidator`; never allow LLM prose to alter verified reconnaissance/vulnerability counts.
2. **Security Hygiene**:
   - Validate all API inputs with strict Pydantic v2 schemas.
   - Enforce `SCAN_ALLOWED_CIDRS` containment and zero-shell subprocess invocation (`shell=False`) for Nmap.
   - Parameterize every Neo4j Cypher query and validate dynamic labels/relationships against allowlists.
   - Preserve `.resolve()` path containment and canonical UUID validation for artifact filenames.
3. **Zero Secret or Scan Artifact Leakage**:
   - Never commit `.env`, `backend/.env`, `frontend/.env.local`, API tokens, database credentials, or real scan/analysis/reasoning/graph JSON outputs under `datasets/`.
   - Keep `datasets/*/.gitkeep` files intact so runtime directories remain ready out of the box.

---

## Pull Request Guidelines

1. Keep PRs focused and scoped cleanly to one logical concern.
2. Add or update automated tests covering new behaviors, edge cases, or bug fixes.
3. Update `README.md`, `CHANGELOG.md`, or `docs/` when changing APIs, settings, or deployment behavior.
4. Confirm `git status --short` contains no `.env` files, personal local filesystem paths, credentials, or JSON scan datasets before submitting.

---

## License

Original contributions submitted to **CYBER//ATLAS** are licensed under the **Apache License, Version 2.0** (`Apache-2.0`); see [LICENSE](LICENSE). Third-party dependencies retain their own respective licenses.
