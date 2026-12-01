#!/usr/bin/env bash
# release.sh
#
# Runs ON the production server, from inside an uploaded release directory
# (/opt/traceit/releases/<commit>/deploy/release.sh). It:
#   1. remembers which release was live (for the rollback),
#   2. switches /opt/traceit/current to the new release (atomic symlink swap),
#   3. runs deploy.sh prod from the new release.
#
# Layout on the server:
#   /opt/traceit/releases/<commit>/   one directory per deployed commit
#   /opt/traceit/current              symlink to the live release
#   /opt/traceit/previous             path of the release that was live before the last switch
#
# Requires JBOSS_HOME and PROD_DOMAIN in the environment.
set -euo pipefail

BASE="${TRACEIT_BASE:-/opt/traceit}"
REL="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${JBOSS_HOME:?JBOSS_HOME is not set}"
: "${PROD_DOMAIN:?PROD_DOMAIN is not set}"

case "$REL" in
  "$BASE"/releases/*) ;;
  *) echo "release.sh must run from $BASE/releases/<id>/deploy (found $REL)" >&2; exit 1 ;;
esac

if [ -L "$BASE/current" ]; then
  readlink -f "$BASE/current" > "$BASE/previous"
else
  : > "$BASE/previous"
fi

ln -sfn "$REL" "$BASE/current.new"
mv -T "$BASE/current.new" "$BASE/current"
echo ">> release $REL is now current"

bash "$REL/deploy/deploy.sh" prod
