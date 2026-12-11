# CYBER//ATLAS Isolated Multi-Host Laboratory Validation

## Scope & Safety Boundaries
- **Purpose**: Validate multi-host reconnaissance, heterogeneous service fingerprinting, vulnerability intelligence correlation (NVD/KEV/EPSS + exposure rules), graph modeling, and cross-host reachability epistemic controls without active exploitation or credential brute-forcing.
- **Target Network Boundary**: `127.0.0.10/31` (explicitly bound loopback host aliases — zero external exposure on `0.0.0.0`).
- **Authorized Lab Hosts**:
  1. `127.0.0.10` (`cyberatlas-lab-http`, `nginx:alpine`) — exposes TCP `80` (`http`)
  2. `127.0.0.11` (`cyberatlas-lab-mysql`, `mysql:8.0`) — exposes TCP `3306` (`mysql`)

## Reproducible Startup
1. Configure explicit allowlist permission in `backend/.env` (development/lab only):
   ```env
   SCAN_ALLOWED_CIDRS=127.0.0.1/32,127.0.0.10/31,::1/128
   ```
2. Launch the isolated lab stack:
   ```powershell
   docker compose -f docker-compose.lab.yml up -d
   ```
3. Run a non-intrusive Phase 2 scan targeting `127.0.0.10/31` (through `POST /api/scans` or UI `02 / Discovery`).
4. Run Phase 3 vulnerability analysis (`POST /api/analysis/{scan_id}`), Phase 4 async reasoning (`POST /api/reasoning/{scan_id}/jobs`), and Phase 5 graph synchronization (`POST /api/graph/{scan_id}/build`).
5. Inspect graph semantics:
   - Structural edges (`HOSTS`, `EXPOSES`) and rule observations (`HAS_MISCONFIGURATION`) remain grounded in scan/analysis records.
   - Any cross-host relationship proposed without direct inter-host network telemetry is marked `hypothetical`, with `reachability_status="unknown"` and `"low"` relationship confidence.
6. Tear down the lab containers after testing:
   ```powershell
   docker compose -f docker-compose.lab.yml down -v
   ```
