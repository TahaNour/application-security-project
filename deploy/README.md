# TraceIT – Part A (DevSecOps, WildFly, CI/CD)

Work log of member **A**: what was done in sprint 0 (tooling updates) and in steps **A1** (Maven skeleton), **A2** (CI pipeline), **A3** (WildFly over HTTPS) and **A4** (course scripts and deployment), how to reproduce it, how to check it, and the concepts to be able to explain.

> Repository name: `application-security-project` (with a hyphen; the URL in the first roadmap PDF is wrong).
> Suggested location in the repository: `deploy/README.md`, so that the root `README.md` stays free for the project front page.

## Table of contents

1. [Environment](#1-environment)
2. [Sprint 0 – Tooling updates](#2-sprint-0--tooling-updates)
3. [A1 – Multi-module Maven skeleton](#3-a1--multi-module-maven-skeleton)
4. [A2 – CI pipeline (GitHub Actions)](#4-a2--ci-pipeline-github-actions)
5. [A3 – WildFly over HTTPS (TLS 1.3)](#5-a3--wildfly-over-https-tls-13)
6. [A4 – Course CLI scripts and deployment](#6-a4--course-cli-scripts-and-deployment)
7. [Security requirements covered](#7-security-requirements-covered)
8. [Concepts to be able to explain](#8-concepts-to-be-able-to-explain)
9. [Problems encountered and fixes](#9-problems-encountered-and-fixes)
10. [Remaining work](#10-remaining-work)

---

## 1. Environment

| Tool | Version | Note |
|---|---|---|
| Windows 11 + WSL2 | Ubuntu 26.04.1 LTS | All development happens inside Ubuntu |
| JDK | Temurin 25.0.5.1+2 (LTS, via SDKMAN) | `sdk install java 25.0.5.1+2-tem` |
| Maven | 3.10.2 (via SDKMAN) | |
| WildFly | 42.0.0.Final | Jakarta EE 11, `JBOSS_HOME=$HOME/wildfly-42.0.0.Final` |
| gitleaks | 8.30.1 | Binary in `/usr/local/bin` |
| mkcert | 1.4.4 | Installed on Windows and Ubuntu, one shared local certificate authority |
| VS Code | WSL extension | `code .` from Ubuntu |

Rules: the repository lives in `~/application-security-project` (never under `/mnt/c`), one branch per task, one pull request per task, merge only when the CI is green, no secret in Git.

Environment check:

```bash
lsb_release -a
java -version      # Temurin 25.0.5.1
mvn -v             # Java version: 25.0.5.1
echo $JBOSS_HOME
gitleaks version   # 8.30.1
```

The versions are tracked, with the date of the last check, in `docs/TOOLS-VERSIONS.md`.

---

## 2. Sprint 0 – Tooling updates

### Goal

The professor asked for Ubuntu with the latest security patches and for every tool in its latest **stable** and secure version.

### What was done

1. **Ubuntu**: `sudo apt update && sudo apt full-upgrade -y`, then upgrade of the WSL distribution to Ubuntu 26.04.1 LTS. A backup of the old distribution was made first with `wsl --export` into a folder the user can write to (writing to the root of `C:\` is refused with `E_ACCESSDENIED`).
2. **JDK**: the first Java 25 build (`25+36`, September 2025) was replaced by Temurin `25.0.5.1+2` (LTS, build of 2026-11-17).

   ```bash
   sdk update
   sdk list java | grep -i tem          # find the 25.0.5.1+2-tem identifier
   sdk install java 25.0.5.1+2-tem
   sdk default java 25.0.5.1+2-tem
   java -version                        # 25.0.5.1
   ```

   Java 26 and 27 appear in the list but are short-support feature releases, not LTS. The project targets Java 25 LTS (`maven.compiler.release=25`) and WildFly 42 recommends Java 25.
3. **Tracking file** `docs/TOOLS-VERSIONS.md`: tool, installed version, release channel, check command, source, and the rules below.
4. **Dependabot** `.github/dependabot.yml`: weekly update pull requests for Maven and GitHub Actions (npm and Docker will be added when those folders have content).

### Rules written in `TOOLS-VERSIONS.md`

- Stable only: no `alpha`, `beta`, `rc`, `M1`, `SNAPSHOT`, `preview`, `nightly` (PostgreSQL 19 is a release candidate, so PostgreSQL 18.7 is the target).
- Latest security update of the line in use (Java 25.x, PostgreSQL 18.x, WildFly 42.x).
- LTS whenever one exists (Ubuntu 26.04 LTS, Java 25 LTS).

### Still open from sprint 0

- Pin the GitHub Actions in `ci.yml` by commit SHA (threat TS-16).
- Add the OWASP Dependency-Check job (fails on CVSS ≥ 7) and a CycloneDX SBOM (SEC-DEPL-02).

---

## 3. A1 – Multi-module Maven skeleton

### Goal

Give the project a common structure so that three people can each work in their own module without stepping on each other.

### Structure

```
application-security-project/
├─ pom.xml                 (parent POM, packaging pom)
├─ traceit-crypto/         (jar)  owner: B
├─ traceit-hiding/         (jar)  owner: C
├─ traceit-bench/          (jar)  owner: C
├─ traceit-api/            (war)  owner: B
├─ frontend/               (React + Vite, later)
├─ deploy/                 (CLI scripts, .properties, deploy.sh)
├─ docs/                   (TOOLS-VERSIONS.md, ...)
├─ .github/workflows/ci.yml
├─ .gitignore
└─ .gitattributes
```

### Parent POM content

- `<modules>`: the four modules.
- `maven.compiler.release = 25`.
- `dependencyManagement`: Jakarta EE 11 API (`jakarta.jakartaee-api:11.0.0`, scope `provided`), JUnit 5 (BOM) and ArchUnit (scope `test`). Child modules declare these dependencies **without a version**.
- `pluginManagement`: versions of the compiler, surefire, jar and war plugins.

### Dependencies between modules

- `traceit-bench` depends on `traceit-hiding`.
- `traceit-api` depends on `traceit-crypto` and `traceit-hiding`, on the Jakarta API (`provided`) and on ArchUnit (`test`).
- The WAR is named `api-${project.version}` → `traceit-api/target/api-1.0.war`. The `name-version.war` pattern is what the professor's `add-api.cli` script expects.

### Frozen interfaces (contract between A, B and C)

| Interface | Module | Owner |
|---|---|---|
| `CryptoService` (`encrypt`, `decrypt`, objectId as AAD) | `traceit-crypto` | B |
| `SigningService` (`sign`, `verify`, Ed25519) | `traceit-crypto` | C |
| `WatermarkEngine` (`embed`, `extract`, `Optional.empty()` = "undetermined") | `traceit-hiding` | C |

They do not change without warning the whole team. B codes against them with a dummy implementation while C writes the real one.

### Protection files

- `.gitignore`: excludes `target/`, `*.p12`, `*.jks`, `*.pem`, `*.key`, `.env`, `node_modules/`, `dist/`. A certificate or secret cannot be committed by accident.
- `.gitattributes`: forces `eol=lf` for `*.sh`, `*.cli`, `*.properties`. Without it, a script saved on Windows (CRLF line endings) fails on Linux and in the CI.

### Check

```bash
mvn -B verify
ls traceit-api/target/*.war      # api-1.0.war
```

Expected: `BUILD SUCCESS` for the 5 projects (parent + 4 modules).

> The plugin and ArchUnit version numbers could not be verified when the skeleton was written. If a version is not found, or if ArchUnit rejects Java 25 bytecode, fix it in the parent POM (owner: A) and warn B.

---

## 4. A2 – CI pipeline (GitHub Actions)

### Goal

On every `push` and every `pull request`, a neutral machine checks that the project compiles, that the tests pass and that no secret was committed.

### File `.github/workflows/ci.yml`

```yaml
name: CI
on: [push, pull_request]
permissions: { contents: read }
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with: { distribution: temurin, java-version: '25', cache: maven }
      - run: mvn -B verify
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: gitleaks/gitleaks-action@v2
        env: { GITHUB_TOKEN: "${{ secrets.GITHUB_TOKEN }}" }
```

### The two jobs

| Job | Role |
|---|---|
| `build` | Fetches the code, installs Temurin 25 with the Maven cache, runs `mvn -B verify` (compiles all modules and runs the tests, including B's future architecture test) |
| `gitleaks` | Fetches the whole history (`fetch-depth: 0`) and scans every commit for secrets |

### Local gitleaks hook (each member must install it)

```bash
printf '#!/bin/sh\ngitleaks git --pre-commit --staged --redact -v\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

The hook is not versioned (`.git/hooks/` stays local), so the CI is the safety net.

### Protecting `main`

GitHub → Settings → Branches (or Rulesets) → rule on `main`:

- Require a pull request before merging
- Require status checks to pass: `build` and `gitleaks`

The checks only appear in the list after they have run once.

### Success test (fake secret)

On a throw-away branch that is never merged:

```bash
git checkout -b test/fake-secret
echo 'API_KEY="<random 32-character string>"' > secret-test.txt
gitleaks dir secret-test.txt
git add secret-test.txt
git commit --no-verify -m "test: fake secret"
git push -u origin test/fake-secret     # the gitleaks job must be red
```

Use a random high-entropy string typed directly in the terminal; never write a realistic fake secret in a file that is committed to a real branch, including this README. Cleanup: delete the local and remote branch.

---

## 5. A3 – WildFly over HTTPS (TLS 1.3)

### Goal

Serve WildFly over HTTPS with TLS 1.3 only, on `*.traceit.local` names, with a development certificate that the Windows browser accepts without a warning.

### Step 1 – Named administrator account

```bash
$JBOSS_HOME/bin/add-user.sh
```

Type `a` (Management User), a **named** user (not `admin`), a strong password. The console http://127.0.0.1:9990 only listens on 127.0.0.1.

### Step 2 – mkcert on Windows (PowerShell)

```powershell
winget install FiloSottile.mkcert
mkcert -install
mkcert -CAROOT
```

`mkcert -install` creates a local certificate authority and adds it to the Windows trust store. Restart the browser afterwards.

### Step 3 – mkcert on Ubuntu with the same authority

```bash
sudo apt install -y mkcert
echo 'export CAROOT="/mnt/c/Users/<WINDOWS_USER>/AppData/Local/mkcert"' >> ~/.bashrc
source ~/.bashrc
ls "$CAROOT"        # rootCA.pem and rootCA-key.pem
```

`<WINDOWS_USER>` may differ from the Ubuntu user name (`ls /mnt/c/Users` to find it). Do not run `mkcert -install` inside Ubuntu.

### Step 4 – Generate the certificate

```bash
cd /tmp
mkcert -pkcs12 -p12-file traceit.p12 traceit.local "*.traceit.local"
cp traceit.p12 $JBOSS_HOME/standalone/configuration/
chmod 600 $JBOSS_HOME/standalone/configuration/traceit.p12
rm traceit.p12
```

mkcert's default password is `changeit` (development only). The `.p12` file and `rootCA-key.pem` are **never** committed.

### Step 5 – Windows hosts file

Notepad **as administrator**, file `C:\Windows\System32\drivers\etc\hosts`, add:

```
127.0.0.1 traceit.local www.traceit.local api.traceit.local admin.traceit.local
```

The **Windows** file is the one that counts, because the Windows browser resolves the names. Check: `ping www.traceit.local` must report `127.0.0.1`.

### Step 6 – TLS 1.3 configuration in WildFly

Script `deploy/tls-dev.cli` (WildFly must already be running; use it on a fresh server only, because it creates resources):

```
/subsystem=elytron/key-store=httpsKS:add(path=traceit.p12,relative-to=jboss.server.config.dir,credential-reference={clear-text=changeit},type=PKCS12)
/subsystem=elytron/key-manager=httpsKM:add(key-store=httpsKS,credential-reference={clear-text=changeit})
/subsystem=elytron/server-ssl-context=httpsSSC:add(key-manager=httpsKM,protocols=[TLSv1.3],cipher-suite-names=TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256)
/subsystem=undertow/server=default-server/https-listener=https:write-attribute(name=ssl-context,value=httpsSSC)
reload
```

```bash
$JBOSS_HOME/bin/jboss-cli.sh --connect --file=deploy/tls-dev.cli
```

Two notes:

- The first roadmap PDF contains two typos in these commands (`relativeto` instead of `relative-to`, `cleartext` instead of `clear-text`); the version above is corrected.
- **Explicit TLS 1.3 cipher suites.** With only `protocols=[TLSv1.3]` and the default `cipher-suite-filter`, the HTTPS handshake was dropped silently on our WSL setup (`SSL_ERROR_SYSCALL`, `unexpected eof`, `Cipher is (NONE)`). Naming the three standard TLS 1.3 suites in `cipher-suite-names` fixed it. The root cause was not investigated further, so keep these names unless a test proves them unnecessary.

### Step 7 – Checks

```bash
# SSL context applied?
$JBOSS_HOME/bin/jboss-cli.sh --connect --command="/subsystem=undertow/server=default-server/https-listener=https:read-attribute(name=ssl-context)"
# expected: httpsSSC

# Allowed protocols?
$JBOSS_HOME/bin/jboss-cli.sh --connect --command="/subsystem=elytron/server-ssl-context=httpsSSC:read-attribute(name=protocols)"
# expected: ["TLSv1.3"]

# TLS 1.3 handshake from Ubuntu (use port 443 once WildFly runs on 80/443, see A4)
curl -sI --cacert "$CAROOT/rootCA.pem" --resolve www.traceit.local:443:127.0.0.1 https://www.traceit.local | head -12

# Negotiated cipher (must not be "(NONE)")
openssl s_client -connect 127.0.0.1:443 -tls1_3 -servername www.traceit.local -CAfile "$CAROOT/rootCA.pem" </dev/null 2>&1 | grep -E "Protocol|Cipher is|Verification"

# TLS 1.2 must be refused (code 000 = refused, the expected result)
curl -sk --tls-max 1.2 --resolve www.traceit.local:443:127.0.0.1 https://www.traceit.local -o /dev/null -w "%{http_code}\n"
```

In the Windows browser, `https://www.traceit.local` must show a padlock without warning. From PowerShell, `curl.exe -I https://www.traceit.local` fails with `CRYPT_E_NO_REVOCATION_CHECK` (see section 9); use `curl.exe -I --ssl-no-revoke https://www.traceit.local` for the local test.

---

## 6. A4 – Course CLI scripts and deployment

### Goal

Deploy the WAR into WildFly with the professor's scripts, over HTTPS, with HSTS, `nosniff` and the HTTP-to-HTTPS redirect, using a single reproducible command.

### Files added in `deploy/`

| File | Purpose |
|---|---|
| `course-base/default-host.cli`, `add-host.cli`, `add-api.cli` | The professor's scripts, stored **unmodified** |
| `course-base/README.md` | Provenance of those scripts and the "do not edit" rule |
| `default-host-dev.properties` | Values for `default-host.cli` (main site, `www`) |
| `add-host-admin-dev.properties` | Values for `add-host.cli` (extra static host, `admin`) |
| `add-api-dev.properties` | Values for `add-api.cli` (API host) |
| `deploy.sh` | Applies the three scripts in order, then deploys the WAR |
| `tls-dev.cli` | TLS 1.3 configuration (from A3) |
| `CHANGES.md` | Differences between the course scripts and ours (none applied yet) and planned hardening |

### Step 1 – Read and understand the course scripts

| Script | What it does | Properties it needs |
|---|---|---|
| `default-host.cli` | Configures the default virtual host (`www`): serves the SPA folder, sets the host aliases, and creates the **shared response filters**: HSTS (port 443 only), HTTP→HTTPS redirect (port 80 only), SPA fallback (a 404 returns `index.html`), `Cache-Control: private,no-cache`, `X-Content-Type-Options: nosniff` and six CORS headers (sent only when the `Origin` matches our domain). Ends with a `reload`. | `default.path`, `default.aliases`, `default.domains` |
| `add-host.cli` | Adds an extra static virtual host named `<host.key>-host` (here `admin-host`) with its own content handler and SPA fallback, and reuses the shared filters. | `host.key`, `host.path`, `host.aliases`, `host.domains` |
| `add-api.cli` | Adds the virtual host `<api.name>-host` (here `api-host`) whose default web module is `<api.name>-<api.version>.war`, with a `combined` access log, and reuses the shared filters. It checks first whether the host exists, so it is **idempotent**. | `api.name`, `api.version`, `api.aliases`, `api.context`, `api.domains` |

The order matters: `add-host.cli` and `add-api.cli` reference filters (`hsts-header`, `http-to-https`, CORS filters, ...) that only `default-host.cli` creates.

### Step 2 – Keep the originals untouched in `deploy/course-base/`

The professor's mail asks to separate the provided base from our adaptations. The three scripts are copied unchanged into `deploy/course-base/`, with a `README.md` stating their origin. An adapted copy, if ever needed, goes in `deploy/` under the same name and every difference is listed in `deploy/CHANGES.md`; `deploy.sh` uses the copy in `deploy/` first and falls back to `course-base/`.

### Step 3 – One `.properties` file per script and per environment

The scripts read their values from system properties (`${default.path}`, `${host.key}`, `${api.name}`, ...), passed with `jboss-cli.sh --properties=<file>`. One file per environment (`-dev`, later `-prod`) means the same scripts serve every environment.

`default-host-dev.properties`:

```properties
default.path=@PROJECT_ROOT@/frontend/dist
default.aliases=www.traceit.local
default.domains=traceit.local
```

`add-host-admin-dev.properties`:

```properties
host.key=admin
host.path=@PROJECT_ROOT@/frontend/dist
host.aliases=admin.traceit.local
host.domains=traceit.local
```

`add-api-dev.properties`:

```properties
api.name=api
api.version=1.0
api.aliases=api.traceit.local
api.context=traceit
api.domains=traceit.local
```

Design choices and constraints:

- **`@PROJECT_ROOT@` placeholder.** Each team member has a different home directory, so the files cannot contain `/home/wajd/...`. `deploy.sh` copies each file to a temporary location, replaces `@PROJECT_ROOT@` with the real repository path, and passes the copy to the CLI.
- **One alias per property.** The scripts pass the value to `:resolve-expression(expression=${default.aliases})`; a comma inside the parentheses is read as a parameter separator and fails with `'traceit.local' is not a valid parameter name`.
- **Naming rules imposed by the scripts.** `host.key=admin` creates `admin-host`. `api.name=api` creates `api-host` and expects the deployment `api-1.0.war` (`<api.name>-<api.version>.war`), which is exactly what `traceit-api` produces.
- **`api.context`** is only a prefix for the access-log file name.
- No secret in these files.
- Production files (`-prod`) will be written once the real domain and paths are known.

### Step 4 – `deploy.sh`

Usage: `./deploy/deploy.sh dev` (WildFly running, `JBOSS_HOME` set, `mvn -B verify` already run).

What it does, in order:

1. Checks the argument (`dev` or `prod`), `JBOSS_HOME` and `jboss-cli.sh`; uses `set -euo pipefail` so any error stops the script.
2. Computes the repository path and the WAR path `traceit-api/target/api-1.0.war`. In `prod`, it connects to a remote controller (`WILDFLY_CONTROLLER`, through an SSH tunnel) instead of `localhost:9990`.
3. Waits until WildFly reports `server-state = running`.
4. Applies `default-host.cli`, **unless** the filter `hsts-header` already exists, then waits for the server again because the script ends with a `reload`.
5. Applies `add-host.cli`, **unless** the host `<host.key>-host` already exists.
6. Applies `add-api.cli` (idempotent by itself).
7. Reloads if the server is in `reload-required` state.
8. Deploys the WAR with `deploy --force`.

Why the skips: `default-host.cli` and `add-host.cli` fail when run twice (the `add` of an existing resource makes the whole batch roll back). Skipping them makes `deploy.sh` safe to re-run after each rebuild of the WAR.

### Step 5 – Run WildFly on ports 80 and 443

The professor's HSTS and redirect filters only apply on ports 443 and 80 (`equals(%p,443)`, `equals(%p,80)`). With the default ports 8080/8443 they would do nothing.

```bash
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80
$JBOSS_HOME/bin/standalone.sh -Djboss.http.port=80 -Djboss.https.port=443
```

Check that no Windows service already uses ports 80 or 443. The `sysctl` setting is lost when WSL restarts and must be repeated.

### Step 6 – Create the placeholder site folder

`add-host.cli` fails with `WFLYUT0095: the path [...] doesn't exist on file system` if the content folder does not exist. `frontend/dist` is a build output, listed in `.gitignore`, so a fresh clone does not have it:

```bash
mkdir -p frontend/dist
echo '<h1>TraceIT</h1>' > frontend/dist/index.html
```

### Step 7 – Run and verify

```bash
mvn -B verify
chmod +x deploy/deploy.sh
./deploy/deploy.sh dev
```

Expected: one `>>` line per script, then `>> deploying api-1.0.war` and `OK: dev deployment finished`.

```bash
# Deployment status
$JBOSS_HOME/bin/jboss-cli.sh --connect --command="deployment-info"
# expected: api-1.0.war  ENABLED  STATUS OK

# HTTP: redirect to HTTPS (no HSTS on port 80, by design)
curl -I --resolve www.traceit.local:80:127.0.0.1 http://www.traceit.local
# expected: 302 with Location: https://www.traceit.local/ and X-Content-Type-Options: nosniff

# HTTPS: security headers
curl -sI --cacert "$CAROOT/rootCA.pem" --resolve www.traceit.local:443:127.0.0.1 https://www.traceit.local | head -12
# expected: HTTP/2 200, strict-transport-security, x-content-type-options: nosniff, cache-control
```

Result obtained: `HTTP/2 200` with `strict-transport-security: max-age=63072000; includeSubDomains; preload`, `x-content-type-options: nosniff` and `cache-control: private,no-cache`; `api-1.0.war` deployed with status `OK`; `admin-host`, `api-host` and `default-host` all started. TLS 1.3 with `TLS_AES_256_GCM_SHA384` was negotiated and TLS 1.2 was refused. The API host answers 404 until the first endpoint exists.

Also check the API and admin hosts:

```bash
for h in api admin; do
  curl -sI --cacert "$CAROOT/rootCA.pem" --resolve $h.traceit.local:443:127.0.0.1 https://$h.traceit.local/ | head -5
done
```

### Step 8 – Document the differences: `deploy/CHANGES.md`

No course script has been modified yet. `CHANGES.md` records eight observations about the provided scripts, planned as hardening for later:

1. `Access-Control-Allow-Origin: *` is sent together with `Access-Control-Allow-Credentials: true`, a combination browsers refuse for credentialed requests.
2. No `Content-Security-Policy`, `Referrer-Policy` or `Permissions-Policy` header (SEC-CONF-02).
3. `Server` and `X-Powered-By` headers are not removed (SEC-CONF-02, TS-22).
4. `Cache-Control: private,no-cache` on every response, while sensitive API responses need `no-store` (the API sets it itself).
5. The dot in the CORS domain regular expression is not escaped.
6. HSTS lasts two years with `preload`; Chrome remembers it for `traceit.local` (`chrome://net-internals/#hsts` removes it).
7. HSTS and the redirect only work on ports 443 and 80.
8. `default-host.cli` and `add-host.cli` are not idempotent (handled by `deploy.sh`).

### Step 9 – Commit and pull request

```bash
git add deploy/ docs/ .github/
git status          # only expected files
git commit -m "feat(deploy): course CLI scripts, dev properties, deploy.sh and TLS 1.3 dev config"
git push -u origin $(git branch --show-current)
gh pr create --fill --base main
gh pr checks --watch
```

### For B

`add-api.cli` creates a virtual host named **`api-host`** (`<api.name>-host`). In `traceit-api`, `src/main/webapp/WEB-INF/jboss-web.xml` must contain:

```xml
<virtual-host>api-host</virtual-host>
<context-root>/</context-root>
```

The first roadmap and the first version of the second one said `apihost`, which is wrong.

### Definition of done for A4

- `curl -I https://www.traceit.local` returns `Strict-Transport-Security` and `X-Content-Type-Options: nosniff`.
- `./deploy/deploy.sh dev` works from a clean state and can be re-run.
- It must also work on B's or C's machine (still to be confirmed).

---

## 7. Security requirements covered

| Requirement | Where |
|---|---|
| SEC-DEPL-01 (gitleaks in pre-commit and in CI) | A2 |
| SEC-DEPL-02 (dependency scanning, SBOM) | Dependabot (sprint 0); Dependency-Check job still open |
| SEC-DEPL-03 (static analysis) | A2, partial (Semgrep to come) |
| SEC-DEPL-04 (hardened WildFly: console on 127.0.0.1, named account) | A3; deployment scanner still to be disabled (section 10) |
| SEC-CONF-01 (TLS 1.3 only, HSTS) | A3 (TLS 1.3), A4 (HSTS on port 443, redirect on port 80) |
| SEC-CONF-02 (security headers) | A4 partial: `nosniff` and HSTS; CSP, `Referrer-Policy`, `Permissions-Policy` and removal of `Server`/`X-Powered-By` planned in `CHANGES.md` |
| SEC-CRYP-02 (no secret in the repository) | A1 (`.gitignore`), A2, A3, A4 (no secret in `.properties`) |
| Threat TS-40 (exposed administration console) | A3 |
| Threat TS-16 (supply chain) | Dependabot done; pinning Actions by SHA still open |
| Professor's mail: separate course base from adaptations | A4 (`course-base/`, `CHANGES.md`) |
| Professor's mail: latest stable, patched tools | Sprint 0 (`TOOLS-VERSIONS.md`) |

---

## 8. Concepts to be able to explain

### 8.1 Workflow, job, step

- **Workflow**: a YAML file in `.github/workflows/` describing an automation triggered by an event (`on: [push, pull_request]`).
- **Job**: a group of steps executed on a clean, independent machine (`ubuntu-latest`). Two jobs run in parallel and share neither files nor installed tools.
- **Step**: an action (`uses:`) or a command (`run:`) inside a job, executed in order.

`checkout` is not a job: it is the first step of each of the two jobs, because every job starts on an empty machine.

### 8.2 Why two separate jobs (`build` and `gitleaks`)

Parallelism (faster CI), clear diagnosis (you know whether the code or a secret is the problem), different settings (`gitleaks` needs the whole history, `build` needs Java and the Maven cache), and the ability to require each check separately on `main`.

### 8.3 Why a parent POM

Without a parent, each module would have its own Java, JUnit and plugin versions, and they would drift apart with three people. The parent centralises these values (change once, every module follows), builds everything in the right order with one `mvn -B verify`, and `dependencyManagement` fixes versions without conflicts.

### 8.4 `provided` versus a normal scope

| Scope | Compilation | Runtime | Packaged in the WAR |
|---|---|---|---|
| `compile` (default) | yes | yes | yes |
| `provided` | yes | no, supplied by the server | no |
| `test` | tests only | no | no |

Jakarta EE is `provided` because WildFly already contains the implementation. Packaging it as well would create two copies of the same classes (class-loading conflicts, heavier WAR, unpredictable behaviour). A library WildFly does not have (for example Bouncy Castle for Argon2id) will be `compile`.

### 8.5 What gitleaks does

A secret scanner: it scans files and the **Git history** (regular expressions + entropy) for passwords, API keys, tokens and private keys. A secret deleted in a recent commit stays readable in the history and on GitHub, hence `fetch-depth: 0` to scan every commit.

### 8.6 Why gitleaks in two places (local hook and CI)

This is **defence in depth**.

- **Local hook**: acts before the commit, so the secret never enters the history. Limit: not versioned, so it can be forgotten or bypassed with `--no-verify`.
- **CI**: acts after the push, on the server, on a machine nobody can disable from their workstation. It catches a missing or bypassed hook. But the secret is then already on GitHub (it must be revoked and regenerated).

### 8.7 Why protecting `main` makes the CI binding

Without protection the CI is informative: red or green, but it prevents nothing. With "Require status checks" and "Require a pull request", the merge button is blocked until `build` and `gitleaks` are green, and nobody can push directly to `main`. Code that does not compile, fails the tests (including the architecture test) or contains a secret cannot enter `main`.

### 8.8 The four Elytron objects

| Object | Role |
|---|---|
| **key-store** (`httpsKS`) | The vault: loads the `traceit.p12` file (certificate + private key) |
| **key-manager** (`httpsKM`) | Fetches the key and the certificate to present during the TLS handshake |
| **server-ssl-context** (`httpsSSC`) | Groups the connection rules: key manager + allowed protocol (TLS 1.3 only) + cipher suites |
| **https-listener** (Undertow) | The HTTPS port itself; `write-attribute ssl-context` tells it to use `httpsSSC` |

In short: the file holds the secrets, the key manager serves them, the context sets the rules, the listener applies them on the port.

### 8.9 Why `changeit` is only acceptable in development

It is the default password, known to everybody. It protects the `.p12` that holds the private key: anyone who reads the file can open it. In development the certificate is only valid on the local machine, so the risk is nil. In production a strong password stored in the **Elytron credential store** is required, not in clear text (SEC-CRYP-02).

### 8.10 Why the 9990 console stays on 127.0.0.1

The console can deploy any application and reconfigure everything: with a weak password an attacker can deploy a malicious WAR and take over the server (threat TS-40). Listening only on `127.0.0.1` makes it unreachable from outside; in production it is reached through an SSH tunnel. This is least privilege and attack-surface reduction (SEC-DEPL-04).

### 8.11 Why mkcert rather than a plain self-signed certificate

A self-signed certificate is unknown to browsers: a warning at every visit, and users get used to ignoring it. mkcert creates a **local certificate authority**, installs it in the Windows trust store, then signs certificates with it. The browser checks the chain and shows a padlock without warning, with the same behaviour as production (useful to test HSTS, `Secure` cookies and the service worker, which require real trusted HTTPS). With a CA shared between Windows and WSL (`CAROOT` variable), certificates generated in Ubuntu are also trusted by the Windows browser. `rootCA-key.pem` stays secret.

### 8.12 Why TLS 1.3

It removes obsolete algorithms (MD5, SHA-1, RC4, 3DES, AES-CBC), enforces forward secrecy for every suite, drops vulnerable features (export ciphers, RSA key transport) and speeds up the handshake. A TLS 1.2-only client is refused: this is intended (SEC-CONF-01).

### 8.13 Why a single WildFly at a time, and what `reload` does

WildFly occupies its ports (80/443 or 8080/8443, and 9990). A second `standalone.sh` fails with `Address already in use`. `jboss-cli.sh --connect` connects to the running server (port 9990) and sends it orders; `reload` reloads the configuration without restarting the process. Before closing VS Code, stop WildFly cleanly (`Ctrl+C` or `jboss-cli.sh --connect --command=shutdown`), because closing the terminal does not always kill the Java process.

### 8.14 Why the Windows hosts file

The `*.traceit.local` names do not exist on the Internet. The hosts file is a local address book consulted before DNS: `127.0.0.1 www.traceit.local` points the name at the local machine. The browser runs on Windows, so the Windows file counts (not Ubuntu's `/etc/hosts`).

### 8.15 Virtual hosts in Undertow

One WildFly serves several sites. An Undertow *host* is selected from the `Host` header of the request, matched against the host's **aliases**: `www.traceit.local` goes to `default-host` (the PWA), `admin.traceit.local` to `admin-host` and `api.traceit.local` to `api-host` (the WAR). One server, one certificate (`*.traceit.local`), three sites.

### 8.16 HSTS versus the HTTP→HTTPS redirect

- **Redirect (port 80)**: answers a plain-HTTP request with a 302 to the HTTPS address. It protects only after the first, unprotected request.
- **HSTS (header on port 443)**: tells the browser to use HTTPS for this domain (and its subdomains) for the given duration, so later requests never go out over HTTP at all.

Both are needed: the redirect for first visits, HSTS for every visit after. HSTS must never be sent over HTTP, which is why the filter only matches port 443. Drawback in development: the browser remembers HSTS for `traceit.local` for two years.

### 8.17 Why one `.properties` file per environment

The CLI scripts are generic (they only contain variables); the differences between development and production (paths, domain names, aliases) live in the property files. The same scripts are therefore applied unchanged in every environment, and the property files contain no secret.

### 8.18 Idempotence and why `deploy.sh` skips scripts

An operation is idempotent when running it twice gives the same result as running it once. `add-api.cli` is (it tests whether the host exists). `default-host.cli` and `add-host.cli` are not: adding an existing resource fails and rolls the batch back. `deploy.sh` checks for the resource first, so the script can be re-run after every build.

### 8.19 Why the professor's scripts are kept separate

The mail asks to distinguish the provided base from our adaptations, to keep `ATTRIBUTION.md` up to date and to justify every choice at the oral defence. `deploy/course-base/` (untouched originals) plus `deploy/CHANGES.md` (every difference, with reason and requirement) make it possible to show exactly what is ours.

### 8.20 Why ports 80 and 443

The professor's filters test the port (`equals(%p,443)` for HSTS, `equals(%p,80)` for the redirect). On the default ports 8080/8443 the filters would silently not apply. Linux forbids unprivileged users to bind ports below 1024 unless `net.ipv4.ip_unprivileged_port_start` is lowered.

### 8.21 SPA fallback

A single-page application handles its routes in the browser. If the user reloads `/some/route`, the server finds no such file and answers 404. The `error-page` filter turns that 404 into `index.html`, so the application loads and its router displays the right page.

### 8.22 CORS in the course scripts

CORS headers tell a browser that a page from one origin may call another origin. The scripts only send them when the request `Origin` matches the domain regular expression. Known weakness: the wildcard `*` combined with `Allow-Credentials: true` is refused by browsers (see `CHANGES.md`).

---

## 9. Problems encountered and fixes

| Symptom | Cause | Fix |
|---|---|---|
| `libjli.so: cannot open shared object file` | Incomplete SDKMAN JDK or shell not reloaded | `source ~/.sdkman/bin/sdkman-init.sh`; reinstall if needed |
| `404` on the WildFly `wget` | `XX` left as a placeholder | Use the real version (`42.0.0.Final`) |
| `Repository not found` on clone | Typo in the PDF's URL | Use `application-security-project` (with a hyphen) |
| `Author identity unknown` | Git identity not set | `git config --global user.name` and `user.email` |
| `wsl --export` fails with `E_ACCESSDENIED` | Writing to the root of `C:\` is not allowed | Export into `C:\Users\<user>\Backups\` |
| `Address already in use` (8080, 8443, 9990) | A WildFly is already running | Stop the old instance, then restart |
| `ERR_CONNECTION_CLOSED` / `SSL_ERROR_SYSCALL` / `Cipher is (NONE)` | TLS 1.3-only context with the default `cipher-suite-filter`, handshake dropped silently | Set `cipher-suite-names` to the three TLS 1.3 suites (`deploy/tls-dev.cli`), then reload |
| `curl --tls-max 1.2` returns `000` | Expected: TLS 1.2 is refused | Nothing to fix |
| `openssl s_client`: `Verification error: self-signed certificate in certificate chain` | `s_client` does not know the mkcert CA | Add `-CAfile "$CAROOT/rootCA.pem"` |
| `curl.exe` on Windows: `CRYPT_E_NO_REVOCATION_CHECK` | Windows Schannel tries a revocation check; mkcert certificates have no CRL/OCSP address | Local tests only: `curl.exe --ssl-no-revoke`; browsers are not affected |
| `'traceit.local' is not a valid parameter name` in `default-host.cli` | Two aliases separated by a comma in `default.aliases` | Use a single alias |
| `WFLYUT0095: the path [...] doesn't exist on file system` in `add-host.cli` | `frontend/dist` does not exist (build output, not versioned) | `mkdir -p frontend/dist` and add an `index.html` |
| `default-host.cli` re-run fails, filter already exists | The script is not idempotent | `deploy.sh` skips it when `hsts-header` exists |

---

## 10. Remaining work

Next steps from the second roadmap (`Roadmap d'exécution v2`):

1. **Finish A4**:
   - disable the deployment scanner: `/subsystem=deployment-scanner/scanner=default:write-attribute(name=scan-enabled,value=false)`;
   - confirm that `deploy.sh dev` works on B's or C's machine;
   - optionally create the placeholder `frontend/dist/index.html` automatically in `deploy.sh dev`;
   - write the `-prod` property files once the production domain is known.
2. **Sprint 0 leftovers**: pin the GitHub Actions by commit SHA, add the Dependency-Check job and the SBOM, create `CODEOWNERS`, add the new checks to the protection of `main`.
3. **Sprint 1 – start**: push the frozen contracts `AuditService`, `AuditEvent` and `KeyService` with dummy implementations, so that B and C can code against them.
4. **Sprint 1**: `traceit-audit` module (hash-chained, append-only audit log with a database trigger), log hygiene (`LogSanitizer`, JSON formatter), Elytron credential store.
5. **Sprint 2**: PostgreSQL 18.7, Flyway, three database roles, CI integration job.
6. **Sprint 3**: root README, hardened Docker Compose, Semgrep, Trivy, ZAP.
7. Keep `docs/TOOLS-VERSIONS.md` and `ATTRIBUTION.md` up to date at every sprint.