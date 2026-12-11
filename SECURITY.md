# Security Policy

## Scope & Supported Versions

**CYBER//ATLAS** is currently distributed as release candidate **`v1.0.0-rc.1`** (pre-release) for authorized security research, laboratory validation, and internal security workflows.

| Version | Status |
| --- | --- |
| `1.0.0-rc.1` | Pre-release (active development) |
| `< 1.0.0-rc.1` | Unsupported |

---

## Important Deployment & Usage Warnings

- **No Built-In Authentication / RBAC**: CYBER//ATLAS does not enforce user authentication, session tokens, or role-based access control out of the box. Outside localhost development (`127.0.0.1`), always deploy behind an authenticating TLS reverse proxy (such as Nginx/SSO/VPN) and never expose ports `8000` (FastAPI) or `7474` / `7687` (Neo4j) directly to untrusted networks.
- **Authorized Scope Only**: Only scan IP addresses and CIDR blocks you own or have explicit written authorization to test. Keep `SCAN_ALLOWED_CIDRS` strictly bounded (`127.0.0.1/32,::1/128` by default).
- **Review [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)** for full details on current controls (`TargetValidator`, `shell=False` Nmap invocation, `defusedxml`, parameterized Cypher, prompt-injection delimiters, deterministic grounding) and known limitations.

---

## Responsible Vulnerability Disclosure

Please do **not** open public GitHub issues, pull requests, or discussions for suspected security vulnerabilities in CYBER//ATLAS.

### How to Report a Security Issue

- Use GitHub's **Private Vulnerability Reporting** feature on the repository's **Security** tab (**"Report a vulnerability"**), when enabled by the repository maintainer.
- If private vulnerability reporting is not yet enabled on the repository, open a minimal issue asking the maintainer how to establish a private communication channel **without** posting exploit payloads, proof-of-concept details, or sensitive data publicly.

### What to Exclude From Reports

Never attach or paste any of the following into public or private issue threads unless strictly sanitized:
- Real `.env`, `backend/.env`, `frontend/.env.local`, database passwords, or `NVD_API_KEY` values
- Unredacted scan outputs (`datasets/scans/*.json`), analysis outputs (`datasets/analyses/*.json`), reasoning artifacts, or graph dumps from real networks
- Internal IP addresses, hostnames, credentials, tokens, or local user filesystem paths

### What to Include

- Affected component, file path, or API endpoint
- Reproduction steps using synthetic or loopback (`127.0.0.1`) inputs
- Impact assessment and suggested remediation, if known

*Note: Because CYBER//ATLAS `v1.0.0-rc.1` is an early pre-release project, vulnerabilities are reviewed on a best-effort basis without guaranteed SLAs.*
