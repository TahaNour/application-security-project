#!/usr/bin/env bash
# rollback.sh
#
# Runs ON the production server. Switches back to the release that was live
# before the last deployment (recorded by release.sh in /opt/traceit/previous)
# and redeploys its WAR.
#
# Requires JBOSS_HOME and PROD_DOMAIN in the environment.
set -euo pipefail

BASE="${TRACEIT_BASE:-/opt/traceit}"
: "${JBOSS_HOME:?JBOSS_HOME is not set}"
: "${PROD_DOMAIN:?PROD_DOMAIN is not set}"

if [ ! -s "$BASE/previous" ]; then
  echo "no previous release recorded: nothing to roll back to"
  exit 0
fi

TARGET="$(cat "$BASE/previous")"
if [ ! -d "$TARGET" ]; then
  echo "previous release $TARGET no longer exists" >&2
  exit 1
fi

echo ">> rolling back to $TARGET"
ln -sfn "$TARGET" "$BASE/current.new"
mv -T "$BASE/current.new" "$BASE/current"
bash "$TARGET/deploy/deploy.sh" prod
echo "OK: rolled back to $TARGET"
