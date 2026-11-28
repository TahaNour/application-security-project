# course-base: scripts provided by the course

The three WildFly CLI scripts in this folder were provided by the professor
and are kept here **unmodified**, so that our own adaptations can be told apart
from the provided base (requirement of the professor's mail).

| File | Purpose |
|---|---|
| `default-host.cli` | Configures the default virtual host (www): HSTS and HTTP to HTTPS redirect (on ports 443 and 80), SPA fallback, `Cache-Control`, `nosniff`, CORS filters. Ends with a `reload`. |
| `add-host.cli` | Adds an extra static virtual host (for example `admin`) that reuses the filters created above. |
| `add-api.cli` | Adds the virtual host of the API WAR, with an access log, and reuses the filters created above. Idempotent. |

- Received from the professor on: (fill in the date)
- Do not edit these files. A modified copy goes in `deploy/` (same file name)
  and every difference is listed in `deploy/CHANGES.md`; `deploy.sh` uses the
  copy in `deploy/` first.