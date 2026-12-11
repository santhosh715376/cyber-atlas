# CYBER//ATLAS GitHub Release Checklist (`v1.0.0-rc.1`)

Use this checklist before creating the remote repository, pushing tags, or publishing the GitHub Release publicly.

## 1. Security & Repository Hygiene Gate
- [x] `.gitignore` excludes `.env`, `.env.*`, `backend/.env`, `frontend/.env.local`, `venv/`, `node_modules/`, `dist/`, `__pycache__/`, `*.tsbuildinfo`, `*.log`, `*.sqlite`, `*.db`, `datasets/cache/`, and runtime `datasets/*/*.json` files while keeping `.env.example` and `.gitkeep`.
- [x] Run repository exclusion, secret-pattern, and relative-link audit across all tracked candidate files (`0` violations found; run standalone `gitleaks` once installed if desired).
- [x] Verify no personal system paths (`C:\Users\...`), credentials, API tokens, real `.env` files, or private network scan outputs appear in tracked files or screenshots (`docs/assets/`).

## 2. Licensing & Governance
- [x] Applied official **Apache License 2.0** ([LICENSE](../LICENSE), SPDX: `Apache-2.0`) covering original CYBER//ATLAS contributions; third-party dependencies retain their respective licenses.
- [ ] Configure repository visibility (**Private** vs. **Public**) intentionally in GitHub settings before pushing.
- [ ] Enable **GitHub Private Vulnerability Reporting** (`Settings -> Code security -> Private vulnerability reporting`) to match [SECURITY.md](../SECURITY.md).
- [ ] Configure branch protection rules on `main` requiring CI workflow checks (`Backend Tests`, `Frontend Build & Tests`, `Docker Compose Config Validation`) to pass on pull requests.

## 3. Documentation & Metadata Verification
- [x] `README.md` covers architecture, setup, API overview, AI grounding disclaimer, screenshot gallery (`docs/assets/ui_*.png`), and absence of built-in authentication.
- [x] `CHANGELOG.md` and `RELEASE_NOTES_v1.0.0-rc.1.md` align on `v1.0.0-rc.1`.
- [x] `CONTRIBUTING.md`, `SECURITY.md`, and `CITATION.cff` prepared consistently without fabricated contacts, SLAs, or contributor claims.
- [x] Configure GitHub repository metadata upon creation:
  - **Repository**: `santhosh715376/cyber-atlas`
  - **Topics**: `cybersecurity`, `penetration-testing`, `attack-path-analysis`, `network-security`, `artificial-intelligence`, `llm`, `langgraph`, `neo4j`, `networkx`, `nmap`, `react`, `fastapi`, `vulnerability-management`

## 4. Automated Verification Gate
- [x] Backend unit & integration tests pass cleanly offline (`backend\venv\Scripts\python.exe -m pytest` — 106 passed).
- [x] Frontend typecheck passes (`npm --prefix frontend run typecheck` — 0 errors).
- [x] Frontend Vitest suite passes (`npm --prefix frontend test` — 9 passed).
- [x] Frontend production bundle builds cleanly (`npm --prefix frontend run build` — succeeded).
- [x] Production Docker Compose config validates (`docker compose -f docker-compose.prod.yml --env-file .env.example config -q` — exit code 0).

## 5. Git & Pre-Release Publication Steps (Manual Maintainer Confirmation)
1. Confirm GitHub remote creation & visibility (`private` or `public`).
2. Push `main` branch and annotated tag `v1.0.0-rc.1` (`git push -u origin main && git push origin v1.0.0-rc.1`).
3. Verify `.github/workflows/ci.yml` and `.github/workflows/release.yml` pass cleanly on GitHub Actions.
4. Confirm GitHub marks `v1.0.0-rc.1` as a **Pre-release** without attaching datasets or credentials.
