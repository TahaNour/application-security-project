# Versions des outils (contrôle de sécurité)

Dernière vérification : 28/11/2026 

| Outil | Version installée | Canal | Commande de contrôle | Source |
|---|---|---|---|---|
| Ubuntu (WSL) | 26.04.1 LTS | LTS, correctifs appliqués (`apt full-upgrade`) | `lsb_release -a` | ubuntu.com |
| JDK Temurin | 25.0.5.1+2 (build du 2026-11-17) | LTS | `java -version` | adoptium.net |
| Maven | 3.10.2 | stable | `mvn -v` | maven.apache.org |
| WildFly | 42.0.0.Final | Final (jamais Beta ni Preview) | `ls -d $JBOSS_HOME` | wildfly.org |
| gitleaks | 8.30.1 | stable | `gitleaks version` | github.com/gitleaks/gitleaks/releases |
| mkcert | 1.4.4 | stable | `mkcert -version` | github.com/FiloSottile/mkcert/releases |
| PostgreSQL | à installer : 18.7 | stable (la 19 n'est pas retenue : candidate de version) | `psql --version` | postgresql.org |

## Règles

1. **Stable uniquement** : aucune version `alpha`, `beta`, `rc`, `M1`, `SNAPSHOT`, `preview`, `nightly`.
2. **Dernière mise à jour de sécurité de la ligne utilisée** (Java 25.x, PostgreSQL 18.x, WildFly 42.x).
3. **LTS quand elle existe** (Ubuntu 26.04 LTS, Java 25 LTS).
4. Ce tableau est mis à jour à chaque sprint et à chaque alerte Dependabot ; la date en tête est modifiée à chaque contrôle.
5. Les dépendances Maven, npm, Docker et GitHub Actions sont suivies par Dependabot (`.github/dependabot.yml`).