#!/usr/bin/env bash
# provision-wildfly.sh
#
# Prepares a CLEAN Ubuntu machine (for example a CI runner) so that
# `deploy/deploy.sh dev` can run on it:
#   - installs WildFly and mkcert,
#   - creates a local certificate authority and a TLS certificate (mkcert),
#   - maps the *.traceit.local names to 127.0.0.1,
#   - starts WildFly on ports 80 and 443,
#   - applies the TLS 1.3 configuration (deploy/tls-dev.cli).
#
# Used by the deploy-staging job. Needs sudo (passwordless on CI runners).
# When run in GitHub Actions it exports JBOSS_HOME and CAROOT to the next steps.
set -euo pipefail

WILDFLY_VERSION="${WILDFLY_VERSION:-42.0.0.Final}"
# Optional integrity check of the downloaded archive (supply chain, threat TS-16).
WILDFLY_SHA256="${WILDFLY_SHA256:-}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$HOME/traceit-ci"
CACHE="$HOME/wildfly-cache"
JBOSS_HOME="$WORK/wildfly-$WILDFLY_VERSION"
CAROOT="$WORK/mkcert"
export JBOSS_HOME CAROOT

mkdir -p "$WORK" "$CACHE" "$CAROOT"

wait_until_running() {
  local i
  for i in $(seq 1 90); do
    if "$JBOSS_HOME/bin/jboss-cli.sh" --connect "--command=:read-attribute(name=server-state)" 2>/dev/null \
        | grep -q '"result" => "running"'; then
      return 0
    fi
    sleep 2
  done
  echo "WildFly did not reach the running state" >&2
  tail -n 60 "$WORK/wildfly.out" >&2 || true
  return 1
}

echo ">> installing packages"
sudo apt-get update -qq
sudo apt-get install -y -qq mkcert libnss3-tools unzip curl

echo ">> downloading WildFly $WILDFLY_VERSION"
ZIP="$CACHE/wildfly-$WILDFLY_VERSION.zip"
if [ ! -s "$ZIP" ]; then
  curl -fsSL -o "$ZIP" \
    "https://github.com/wildfly/wildfly/releases/download/$WILDFLY_VERSION/wildfly-$WILDFLY_VERSION.zip"
fi
ACTUAL="$(sha256sum "$ZIP" | cut -d' ' -f1)"
echo "   sha256 of the archive: $ACTUAL"
if [ -n "$WILDFLY_SHA256" ] && [ "$ACTUAL" != "$WILDFLY_SHA256" ]; then
  echo "checksum mismatch for $ZIP" >&2
  exit 1
fi
if [ -z "$WILDFLY_SHA256" ]; then
  echo "   WARNING: WILDFLY_SHA256 is not set, the archive is not verified"
fi
unzip -q -o "$ZIP" -d "$WORK"

echo ">> creating the local CA and the TLS certificate"
mkcert -install
( cd "$WORK" && mkcert -pkcs12 -p12-file traceit.p12 traceit.local "*.traceit.local" )
install -m 600 "$WORK/traceit.p12" "$JBOSS_HOME/standalone/configuration/traceit.p12"
rm -f "$WORK/traceit.p12"

echo ">> mapping the names and opening ports 80 and 443 to a normal user"
echo "127.0.0.1 traceit.local www.traceit.local api.traceit.local admin.traceit.local" \
  | sudo tee -a /etc/hosts >/dev/null
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80 >/dev/null

echo ">> starting WildFly on ports 80 and 443"
setsid nohup "$JBOSS_HOME/bin/standalone.sh" -Djboss.http.port=80 -Djboss.https.port=443 \
  > "$WORK/wildfly.out" 2>&1 < /dev/null &
wait_until_running

echo ">> applying the TLS 1.3 configuration"
"$JBOSS_HOME/bin/jboss-cli.sh" --connect "--file=$ROOT/deploy/tls-dev.cli"
wait_until_running

if [ -n "${GITHUB_ENV:-}" ]; then
  { echo "JBOSS_HOME=$JBOSS_HOME"; echo "CAROOT=$CAROOT"; } >> "$GITHUB_ENV"
fi
echo "OK: WildFly is running with TLS 1.3 (JBOSS_HOME=$JBOSS_HOME)"
