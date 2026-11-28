# tools versions

Last verification : 28/11/2026 

| Tool | Installed Version  | Channel | Command | Source |
|---|---|---|---|---|
| Ubuntu (WSL) | 26.04.1 LTS | LTS (`apt full-upgrade`) | `lsb_release -a` | ubuntu.com |
| JDK Temurin | 25.0.5.1+2 (build du 2026-11-17) | LTS | `java -version` | adoptium.net |
| Maven | 3.10.2 | stable | `mvn -v` | maven.apache.org |
| WildFly | 42.0.0.Final | Final  | `ls -d $JBOSS_HOME` | wildfly.org |
| gitleaks | 8.30.1 | stable | `gitleaks version` | github.com/gitleaks/gitleaks/releases |
| mkcert | 1.4.4 | stable | `mkcert -version` | github.com/FiloSottile/mkcert/releases |
| PostgreSQL | to be installed : 18.7 | stable | `psql --version` | postgresql.org |

## Rules

1. **Stable versions**.
2. **Last security updates** (Java 25.x, PostgreSQL 18.x, WildFly 42.x).
3. **LTS if it exists** (Ubuntu 26.04 LTS, Java 25 LTS).
4. This table is updated every sprint and in every Dependabot alert.
5. Maven dependencies, npm, Docker and GitHub Actions are tracked by Dependabot (`.github/dependabot.yml`).