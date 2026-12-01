# TraceIT – Continuous delivery (CD)

How a change travels from a commit to a running application, how to configure it and how to demonstrate it.
Workflow file: `.github/workflows/ci.yml` (workflow name `CI-CD`).

## 1. The pipeline

```
build ----+
          +--> deploy-staging --> deploy-production   (only when a server is configured)
gitleaks -+
```

| Job | Runs on | What it does |
|---|---|---|
| `build` | every push and pull request | `mvn -B verify` (compile and unit tests), uploads `api-1.0.war` as an artifact, prints the OS, Java and Maven versions |
| `gitleaks` | every push and pull request | scans the whole history for secrets |
| `deploy-staging` | every push and pull request, after the two jobs above | **CD on a clean machine**: installs WildFly 42, a local certificate authority (mkcert) and a TLS certificate, starts WildFly on ports 80/443, applies the course scripts and deploys the WAR with `deploy/deploy.sh dev`, then runs `deploy/smoke-test.sh` |
| `deploy-production` | a push to `main` only, and only if the repository variable `PROD_HOST` is set | uploads a release to the server over SSH, switches to it (`deploy/release.sh`), runs `deploy/deploy.sh prod` there, smoke-tests the public site, rolls back automatically if anything fails |

Why a staging job that needs no server: it proves on a machine that has never seen the project that the whole chain works (scripts, certificate, TLS 1.3, virtual hosts, WAR). It needs no secret, so it can safely run on pull requests, and it is also the proof that the README commands work on a clean Ubuntu 26.04.

## 2. Files

| File | Role |
|---|---|
| `deploy/ci/provision-wildfly.sh` | prepares a clean Ubuntu machine for `deploy.sh dev` (used by `deploy-staging`) |
| `deploy/deploy.sh` | applies the course scripts then deploys the WAR (`dev` or `prod`); safe to re-run |
| `deploy/smoke-test.sh` | post-deployment checks: HTTP to HTTPS redirect, 200 on `www`, HSTS, `nosniff`, TLS 1.2 refused, `/api/v1/health` returns `up` |
| `deploy/release.sh` | on the server: remembers the live release, swaps the `current` symlink, runs `deploy.sh prod` |
| `deploy/rollback.sh` | on the server: switches back to the previous release and redeploys its WAR |
| `deploy/*-prod.properties` | values for the course scripts in production (`@PROD_DOMAIN@` is replaced from `PROD_DOMAIN`) |
| `deploy/tls-prod.cli` | one-time TLS 1.3 configuration with the real certificate (run by hand) |

## 3. One-time GitHub configuration (production job)

Until `PROD_HOST` exists, `deploy-production` is skipped and the pipeline stays green.

Settings, Secrets and variables, Actions, tab **Variables** (repository variables, not environment variables, because the job condition cannot see environment variables):

| Variable | Example |
|---|---|
| `PROD_HOST` | `203.0.113.10` or the server name |
| `PROD_USER` | `traceit` (a normal user, not root) |
| `PROD_DOMAIN` | `traceit.duckdns.org` |
| `PROD_SSH_KNOWN_HOSTS` | the line printed by `ssh-keyscan -t ed25519 <host>`, **verified by hand** against the server's real fingerprint |
| `PROD_JBOSS_HOME` | optional, default `/opt/wildfly` |

Settings, Environments, `production`, **Secrets**: `PROD_SSH_KEY` = the private key of a dedicated deploy key (its public key goes in the server user's `authorized_keys`). Do not add a required reviewer: it would block the professor's test.

Optional hardening of the staging job: pin the SHA-256 of the WildFly archive. Compute it once (`sha256sum wildfly-42.0.0.Final.zip`) and put it in the `WILDFLY_SHA256` value of the provisioning step in `ci.yml`.

## 4. One-time server runbook (production)

Not automated, to do once, then the pipeline takes over. Commands to be tested on the real server.

1. Ubuntu 26.04 LTS with all updates; firewall open on 22, 80 and 443 only; SSH by key only.
2. A non-root user `traceit`; directories `/opt/traceit/releases` and `/opt/traceit/secrets` (mode 700) owned by it.
3. Latest Temurin 25.x in `/opt/java` and WildFly 42.0.0.Final in `/opt/wildfly` (verify the checksums of both downloads).
4. WildFly as a service running as `traceit`, public interface open, management interface left on 127.0.0.1:

   ```
   [Unit]
   Description=WildFly (TraceIT)
   After=network.target

   [Service]
   User=traceit
   Environment=JAVA_HOME=/opt/java
   Environment=JBOSS_HOME=/opt/wildfly
   ExecStart=/opt/wildfly/bin/standalone.sh -b 0.0.0.0 -Djboss.http.port=80 -Djboss.https.port=443
   AmbientCapabilities=CAP_NET_BIND_SERVICE
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```

5. The DuckDNS domain pointing at the server's IP (the update token is a secret: never in Git).
6. A certificate from a public authority for the exact host names (`www`, `api`, `admin` under the domain). DuckDNS holds one TXT record at a time, so avoid a wildcard certificate; whether DuckDNS resolves sub-subdomains (`api.<name>.duckdns.org`) must be tested first, otherwise use one DuckDNS name per host and adapt the alias lines of the `-prod.properties` files.
7. Build the `.p12` from the certificate files, write `/opt/traceit/secrets/tls-prod.properties` (mode 600), and run `deploy/tls-prod.cli` once as shown in its header. Interim: the password is then stored in clear text in `standalone.xml` until the credential store (task A-S1.4) replaces it.
8. Certificate renewal needs a hook that rebuilds the `.p12` and reloads WildFly.

## 5. Demonstration for the professor

1. Open a pull request with a visible change. Show `build`, `gitleaks` and `deploy-staging` running; open the staging log to show WildFly installed on a clean Ubuntu 26.04, the course scripts applied and the smoke test lines `PASS`.
2. Merge the pull request. Show the same pipeline on `main`, then `deploy-production` (when a server is configured): upload, activation, smoke test.
3. Open the public URL and show the padlock and the headers (`curl -I https://www.<domain>`).
4. Show a rollback: introduce a failing change on a branch, merge, show the smoke test failing and the automatic rollback, or run `rollback.sh` by hand.

## 6. Security notes

- No secret in the repository; the only secret of the pipeline is the deploy key, stored as an environment secret.
- The WildFly management console is never exposed: on the server, `deploy.sh prod` talks to `localhost:9990`.
- The SSH host key is pinned (`StrictHostKeyChecking yes`) and the deploy key is dedicated to this task.
- Production deploys only from a merged pull request on `main` (the branch is protected), and two deployments never run at the same time (`concurrency`).
- Staging uses no secret, so a pull request from a fork cannot reach any.
- Planned: pin the actions by commit SHA, add the vulnerability scans (Dependency-Check, Trivy) as gates before `deploy-*`.

## 7. Limits and unverified points

- The whole CD chain was written without being run: expect small fixes on the first runs of `deploy-staging` (package names on the runner image, the WildFly download, the TLS handshake, the `/health` path of the API).
- `deploy-production` has never been run against a real server.
- The frontend is not built by the pipeline yet (`frontend/` is empty); the production job uploads `frontend/dist` only if it exists.
- The course scripts are used unmodified; the planned hardening is listed in `deploy/CHANGES.md`.
