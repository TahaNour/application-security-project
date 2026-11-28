# CHANGES: adaptations of the course scripts

The professor's scripts are stored unmodified in `deploy/course-base/`.
Every adapted copy placed in `deploy/` must be listed here: file, changed
line(s), reason, and the related requirement.

## Applied changes

None yet. `deploy.sh` currently runs the scripts from `deploy/course-base/`
unchanged; only the `.properties` files are ours.

## Hardening planned (observations on the provided scripts)

| # | Observation | Planned adaptation | Requirement |
|---|---|---|---|
| 1 | `Access-Control-Allow-Origin: *` is sent together with `Access-Control-Allow-Credentials: true`. Browsers refuse credentialed cross-origin requests with a wildcard origin. | Reflect the validated request origin instead of `*` (to validate on WildFly 42 before applying). | SEC-CONF-02 |
| 2 | No `Content-Security-Policy`, `Referrer-Policy` or `Permissions-Policy` header. | Add three response-header filters and reference them in each host. | SEC-CONF-02 |
| 3 | `Server` and `X-Powered-By` headers are not removed. | Remove them in the Undertow configuration. | SEC-CONF-02, TS-22 |
| 4 | `Cache-Control: private,no-cache` is set on every response, but sensitive API responses need `no-store`. | The API sets `Cache-Control: no-store` itself (response filter in `traceit-api`). | professor's requirement |
| 5 | In the CORS regular expression the dot of `traceit.local` is not escaped, so it matches any character. | Escape the dot in the domain properties or in the script. | SEC-CONF-02 |
| 6 | HSTS uses `max-age=63072000; includeSubDomains; preload` (2 years). On a development domain, browsers will force HTTPS for `traceit.local` for that long. | Keep for production; for development, remember that Chrome stores it (`chrome://net-internals/#hsts` to delete the entry). | SEC-CONF-01 |
| 7 | The HSTS header and the HTTP to HTTPS redirect only apply on ports 443 and 80 (`equals(%p,443)`, `equals(%p,80)`). | Run WildFly on 80/443 (`-Djboss.http.port=80 -Djboss.https.port=443`) or document a copy of the scripts agreed with the professor. | SEC-CONF-01 |
| 8 | `default-host.cli` and `add-host.cli` fail when run twice. | `deploy.sh` skips them when their resources already exist. | robustness |