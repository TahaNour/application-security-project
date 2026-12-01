#!/usr/bin/env bash
# deploy.sh dev|prod
#
# 1. Applies the course WildFly CLI scripts, in the required order:
#      default-host.cli  -> creates the shared filters (HSTS, redirect, CORS, ...)
#      add-host.cli      -> adds the "admin" static virtual host
#      add-api.cli       -> adds the "api" virtual host bound to api-1.0.war
# 2. Deploys traceit-api/target/api-1.0.war.
#
# dev : developer machine or CI runner (WildFly on ports 80/443).
# prod: run ON the server, from a release directory (see release.sh), so that the
#       management console stays on 127.0.0.1. Requires PROD_DOMAIN.
#
# Requirements: WildFly is running, JBOSS_HOME is set, the WAR was built.
set -euo pipefail

ENV="${1:-}"
case "$ENV" in
  dev|prod) ;;
  *) echo "usage: $0 dev|prod" >&2; exit 1 ;;
esac

: "${JBOSS_HOME:?JBOSS_HOME is not set}"
if [ "$ENV" = "prod" ]; then
  : "${PROD_DOMAIN:?PROD_DOMAIN is not set (for example traceit.duckdns.org)}"
fi
CLI="$JBOSS_HOME/bin/jboss-cli.sh"
[ -x "$CLI" ] || { echo "jboss-cli.sh not found in $JBOSS_HOME/bin" >&2; exit 1; }

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$DIR")"
# The file name must match api.name-api.version.war in add-api-<env>.properties.
WAR="$ROOT/traceit-api/target/api-1.0.war"

# Dev only: the SPA build output (frontend/dist) is not versioned, so create a
# placeholder page when it is missing. The CLI scripts fail if the path does not exist.
if [ "$ENV" = "dev" ] && [ ! -f "$ROOT/frontend/dist/index.html" ]; then
  mkdir -p "$ROOT/frontend/dist"
  echo '<h1>TraceIT</h1>' > "$ROOT/frontend/dist/index.html"
fi

# Default: local connection to the management interface (localhost:9990).
# WILDFLY_CONTROLLER can override it, for example remote+https://localhost:9993 through an SSH tunnel.
CONN=(--connect)
if [ -n "${WILDFLY_CONTROLLER:-}" ]; then
  CONN=(--connect "--controller=$WILDFLY_CONTROLLER")
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cli() { "$CLI" "${CONN[@]}" "$@"; }

# Succeeds if the given management resource exists.
exists() { cli "--command=$1:read-resource" >/dev/null 2>&1; }

# Waits until the server reports the "running" state (needed after a reload).
wait_until_running() {
  local i
  for i in $(seq 1 60); do
    if cli "--command=:read-attribute(name=server-state)" 2>/dev/null \
        | grep -q '"result" => "running"'; then
      return 0
    fi
    sleep 2
  done
  echo "WildFly is not in the 'running' state after 120 s" >&2
  exit 1
}

# render_props <prefix>
# Copies deploy/<prefix>-<env>.properties to a temporary file, replacing
# @PROJECT_ROOT@ with the repository (or release) path and @PROD_DOMAIN@ with
# the production domain. Prints the path of the temporary file.
render_props() {
  local src="$DIR/$1-$ENV.properties" dst="$TMP/$1-$ENV.properties"
  [ -f "$src" ] || { echo "properties file not found: $src" >&2; exit 1; }
  sed -e "s|@PROJECT_ROOT@|$ROOT|g" -e "s|@PROD_DOMAIN@|${PROD_DOMAIN:-}|g" "$src" > "$dst"
  echo "$dst"
}

# run_cli <script.cli> <properties prefix>
# An adapted script in deploy/ wins; otherwise the unmodified course script
# from deploy/course-base/ is used.
run_cli() {
  local script="$DIR/$1" props
  [ -f "$script" ] || script="$DIR/course-base/$1"
  [ -f "$script" ] || { echo "CLI script not found: $1" >&2; exit 1; }
  props="$(render_props "$2")"
  echo ">> $1 ($ENV)"
  cli "--file=$script" "--properties=$props"
}

wait_until_running

# default-host.cli and add-host.cli are NOT idempotent: running them twice
# fails. They are skipped when their result already exists.
if exists "/subsystem=undertow/configuration=filter/response-header=hsts-header"; then
  echo ">> default-host.cli already applied, skipping"
else
  run_cli default-host.cli default-host
  wait_until_running   # the script ends with a reload
fi

HOST_KEY="$(sed -n 's/^host\.key=//p' "$DIR/add-host-admin-$ENV.properties")"
if [ -n "$HOST_KEY" ] && exists "/subsystem=undertow/server=default-server/host=${HOST_KEY}-host"; then
  echo ">> add-host.cli already applied (${HOST_KEY}-host exists), skipping"
else
  run_cli add-host.cli add-host-admin
fi

# add-api.cli checks by itself whether the host already exists.
run_cli add-api.cli add-api

if cli "--command=:read-attribute(name=server-state)" | grep -q 'reload-required'; then
  echo ">> reload required, reloading"
  cli "--command=reload"
  wait_until_running
fi

[ -f "$WAR" ] || { echo "WAR not found: $WAR (run mvn -B verify first)" >&2; exit 1; }
echo ">> deploying $(basename "$WAR")"
cli "--command=deploy --force $WAR"
echo "OK: $ENV deployment finished"
