# TraceIT

Traceable distribution of confidential visuals (watermarking, fingerprinting, steganography).
Stack: Java 25, Jakarta EE 11, WildFly 42, PostgreSQL 18 (planned), React PWA (planned).

Team: Ben Hmida Nour, Chabchoub Taha Nour, Chtourou Wajd.
Repository: https://github.com/TahaNour/application-security-project

## 1. What TraceIT is

Communication agencies send unpublished visuals to external partners (journalists, printers, distributors). Three risks follow: a leak before the embargo with no way to know who caused it, a third party claiming authorship, and confidential commercial information travelling through uncontrolled channels.

TraceIT combines the three information-hiding services in one controlled distribution flow:

- **Watermarking**: an invisible mark, identical on every copy of a visual, proves ownership and dates the registration.
- **Fingerprinting**: every copy carries a code specific to its recipient, so a leak can be traced back, even when several recipients collude.
- **Steganography**: a recipient's copy can carry an encrypted hidden message that only that recipient can read.

The server side is designed as a **middleware**: a Jakarta EE REST layer between the web client (PWA/SPA) and the security services (hiding engines, cryptography, audit log). It is not a classic business backend.

The full specification is in `docs/`: `cahier_des_charges.pdf` (scope, flows, algorithms), `recueil_des_besoins.pdf` (threats, abuse cases, security requirements SEC-xx) and `cahier_conceptuel.pdf` (threat model, risk assessment, secure architecture).

## 2. Current status

This table is the honest state of the repository, not the target.

| Area | Status |
|---|---|
| Multi-module Maven build on Java 25 | Working |
| HTTPS with TLS 1.3 only, HSTS, `nosniff`, HTTP to HTTPS redirect | Working (local environment) |
| CI: build, unit tests, secret scan, on Ubuntu 26.04 LTS | Working |
| Automated deployment to a clean machine with smoke tests (`deploy-staging` job) | Implemented |
| Production deployment (SSH, release switch, automatic rollback) | Job written, inactive: no server configured yet |
| REST API: `/api/v1/health`, architecture tests enforcing "deny by default" | Working |
| Audit contracts and log sanitizer (CR/LF neutralisation) | Working, with a temporary logging implementation |
| Hash-chained, append-only audit log in PostgreSQL | Planned |
| Authentication (Argon2id, TOTP), per-object authorisation | Planned |
| Encryption at rest, Elytron credential store | Planned |
| Watermark engine (DCT 8x8 + QIM), signatures, robustness benchmark | Planned |
| Frontend (React PWA) | Planned |

## 3. Architecture

```mermaid
flowchart LR
    U["Browser (Windows)"] -->|"HTTPS, TLS 1.3"| W
    subgraph W["WildFly 42 (Undertow)"]
        D["default-host (www): static SPA"]
        A["admin-host (admin): static"]
        P["api-host (api): api-1.0.war"]
    end
    P --> L["libraries: traceit-crypto, traceit-hiding, traceit-audit"]
    P -.-> DB[("PostgreSQL 18.7")]
    P -.-> CS["Elytron credential store"]
```

Solid arrows exist today, dashed arrows are planned.

Undertow picks the virtual host from the `Host` header, so one server and one certificate serve three sites: `www.traceit.local` (the SPA), `admin.traceit.local` and `api.traceit.local` (the REST API under `/api/v1`).

### Modules

| Module | Purpose | Owner |
|---|---|---|
| `traceit-api` (war) | REST entry point, packaged as `api-1.0.war` with the module jars inside | B |
| `traceit-crypto` (jar) | Contracts `CryptoService`, `SigningService`, `KeyService` and a temporary `DevKeyService` | B (A for `KeyService`, C for `SigningService`) |
| `traceit-hiding` (jar) | Contract `WatermarkEngine` (watermark insertion and extraction) | C |
| `traceit-bench` (jar) | Future robustness benchmark of the watermark | C |
| `traceit-audit` (jar) | `AuditEvent`, `AuditService`, `LogSanitizer`, temporary logging implementation | A |

The interfaces are frozen contracts between the three members: each one codes against the others' interfaces, with temporary implementations until the real ones land.

### Repository layout

```
.github/            ci.yml (CI/CD workflow), dependabot.yml
deploy/             deploy.sh, release.sh, rollback.sh, smoke-test.sh, tls-dev.cli, tls-prod.cli,
                    *-dev.properties, *-prod.properties, ci/provision-wildfly.sh,
                    course-base/ (the course scripts, unmodified), CHANGES.md, README.md (work log)
docs/               specification PDFs, CD.md, TOOLS-VERSIONS.md
traceit-*/          Maven modules
ATTRIBUTION.md      use of AI tools and the checks made by the team
```

## 4. Security choices

| Choice | Requirement | Status |
|---|---|---|
| TLS 1.3 only, with the TLS 1.3 cipher suites named explicitly | SEC-CONF-01 | Done |
| HSTS and `X-Content-Type-Options: nosniff` (course scripts) | SEC-CONF-01, SEC-CONF-02 | Done; CSP, `Referrer-Policy` and removal of the `Server` header are planned (`deploy/CHANGES.md`) |
| Deny by default on every REST resource, enforced by architecture tests | SEC-AUTZ-01 | Done |
| WildFly management console bound to 127.0.0.1, named administrator account | SEC-DEPL-04 | Done |
| Secret scanning on every commit (local hook) and on the whole history (CI) | SEC-DEPL-01 | Done |
| No secret in the repository (`.gitignore` excludes `.p12`, `.pem`, `.key`, `.env`) | SEC-CRYP-02 | Done |
| Log injection neutralised (CR/LF and control characters replaced) | SEC-AUDT-02 | Done in `LogSanitizer` |
| Audit service fails closed while only the temporary implementation exists | SEC-NREP-02 | Done (`verifyChain` refuses to answer) |
| Dependencies and GitHub Actions kept up to date (Dependabot), versions tracked | SEC-DEPL-02 | Partly: the vulnerability scan with SBOM is planned |
| Pinned runner OS (`ubuntu-26.04`), versions printed in every run | supply chain, TS-16 | Done; pinning actions by commit SHA is planned |
| Argon2id passwords, TOTP, per-object access control (anti-IDOR) | SEC-AUTH, SEC-AUTZ | Planned |
| AES-256-GCM at rest, keys in the Elytron credential store | SEC-CRYP | Planned |
| Hash-chained append-only audit log, signed checkpoints | SEC-NREP, SEC-AUDT | Planned |
| Ed25519 signed ownership certificates | SEC-MARK, SEC-NREP | Planned |

## 5. Prerequisites

Developed and tested on Windows 11 with WSL2 and Ubuntu 26.04 LTS. Versions are tracked, with the date of the last check, in `docs/TOOLS-VERSIONS.md`.

| Tool | Version used |
|---|---|
| Ubuntu (WSL2) | 26.04.1 LTS |
| JDK | Eclipse Temurin 25.0.5.1 (LTS) |
| Maven | 3.10.2 |
| WildFly | 42.0.0.Final |
| gitleaks | 8.30.1 |
| mkcert | 1.4.4 (on Windows and in Ubuntu) |
| Git, GitHub CLI | recent |
| PostgreSQL | 18.7, planned, not needed yet |

## 6. Build and test

```bash
git clone https://github.com/TahaNour/application-security-project.git
cd application-security-project
mvn -B verify
```

Expected: `BUILD SUCCESS` for the parent and the five modules, and `traceit-api/target/api-1.0.war`. The unit tests cover the audit module and the architecture rules of the API.

## 7. Run locally over HTTPS

Done once per machine. Replace `<WINDOWS_USER>` with your Windows user name.

**1. Local certificate authority (Windows, PowerShell)**

```powershell
winget install FiloSottile.mkcert
mkcert -install
```

Add this line to `C:\Windows\System32\drivers\etc\hosts` (Notepad as administrator):

```
127.0.0.1 traceit.local www.traceit.local api.traceit.local admin.traceit.local
```

**2. Certificate (Ubuntu)**

```bash
sudo apt install -y mkcert
echo 'export CAROOT="/mnt/c/Users/<WINDOWS_USER>/AppData/Local/mkcert"' >> ~/.bashrc
source ~/.bashrc
cd /tmp
mkcert -pkcs12 -p12-file traceit.p12 traceit.local "*.traceit.local"
cp traceit.p12 "$JBOSS_HOME/standalone/configuration/" && chmod 600 "$JBOSS_HOME/standalone/configuration/traceit.p12"
rm traceit.p12
```

The `.p12` file is never committed. `JBOSS_HOME` points to the WildFly 42.0.0.Final directory.

**3. Start WildFly on ports 80 and 443** (the course scripts apply HSTS and the redirect only on those ports)

```bash
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80
$JBOSS_HOME/bin/standalone.sh -Djboss.http.port=80 -Djboss.https.port=443
```

The `sysctl` setting is lost when WSL restarts.

**4. TLS 1.3 configuration, once on a fresh server** (in a second terminal)

```bash
$JBOSS_HOME/bin/jboss-cli.sh --connect --file=deploy/tls-dev.cli
```

## 8. Deploy

```bash
mvn -B verify
./deploy/deploy.sh dev
```

`deploy.sh` applies the three course scripts in the required order, skips those already applied (two of them cannot run twice), waits for the server after each reload, then deploys `api-1.0.war`. It is safe to re-run after every build.

Check the result:

```bash
SMOKE_RESOLVE_IP=127.0.0.1 bash deploy/smoke-test.sh traceit.local "$CAROOT/rootCA.pem"
curl -sI --cacert "$CAROOT/rootCA.pem" --resolve www.traceit.local:443:127.0.0.1 https://www.traceit.local
curl -s  --cacert "$CAROOT/rootCA.pem" --resolve api.traceit.local:443:127.0.0.1 https://api.traceit.local/api/v1/health
```

The smoke test checks the HTTP to HTTPS redirect, the `200` on `www`, the HSTS and `nosniff` headers, that TLS 1.2 is refused, and that `/api/v1/health` answers `up`. The last command should print `{"status":"up"}`.

## 9. CI/CD

One workflow, `.github/workflows/ci.yml`, with one visible graph:

```
build ----+
          +--> deploy-staging --> deploy-production (only when a server is configured)
gitleaks -+
```

| Job | What it does |
|---|---|
| `build` | `mvn -B verify` on Ubuntu 26.04, prints the OS and tool versions, keeps the WAR as an artifact |
| `gitleaks` | scans the whole Git history for secrets |
| `deploy-staging` | on a clean machine: installs WildFly, creates a local CA and certificate, applies the course scripts, deploys the WAR with `deploy.sh dev`, then runs the smoke test; needs no secret, so it also runs on pull requests |
| `deploy-production` | uploads a release over SSH, switches to it, deploys, smoke-tests the public site and rolls back automatically on failure; skipped until the repository variable `PROD_HOST` is set |

`main` is protected: a pull request is required and the `build` and `gitleaks` checks must pass. The details of the pipeline, the production setup and the demonstration steps are in `docs/CD.md`.

## 10. Known limits

- No authentication, database, real audit chain, encryption at rest or watermark engine yet (see section 2).
- The production deployment job has not run against a real server: it needs a server, a domain and a certificate from a public authority.
- The WildFly course scripts are used unmodified. `deploy/CHANGES.md` lists eight planned hardenings, among them the CORS wildcard combined with credentials, the missing CSP, and the exposed `Server` header.
- `DevKeyService` keeps keys in memory and `LoggingAuditService` is not tamper-evident: both are temporary and will be replaced by the credential store and the hash-chained audit log.
- The development certificate comes from a local authority and the key store password is mkcert's public default: development only.
- `frontend/` is empty; the SPA is not built by the pipeline yet.

## 11. Documentation and attribution

| Document | Content |
|---|---|
| `deploy/README.md` | Work log of the DevSecOps part: every step, the problems met and their fixes |
| `deploy/CHANGES.md` | Differences between the course scripts and ours, and the planned hardening |
| `docs/CD.md` | Pipeline, production setup, demonstration |
| `docs/TOOLS-VERSIONS.md` | Tool versions with the date of the last check |
| `ATTRIBUTION.md` | AI tools used, scope, and the checks the team performed |

AI tools were used on part of this project. The scope and the verifications done by the team are recorded in `ATTRIBUTION.md`.