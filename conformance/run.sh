#!/usr/bin/env bash
# The OpenID Foundation relying-party plans against Clavia\Sdk\Application, compared with the baseline:
#
#   conformance/run.sh     # exits 1 when an outcome differs from conformance/baseline.json
#   conformance/down.sh    # afterwards: stop the suite and forget its data
#
# The suite is the OP (its RP plans issue tokens good and bad, and check what the relying party does with them);
# the relying party is the example application of examples/app, which conformance/Harness.php starts and drives as
# a browser would. Steps: the suite built at the release conformance/README.md names, a certificate for the two names
# (suite.clavia.test, rp.clavia.test), the suite, its TLS front and a Redis started (conformance/compose.yaml), the
# harness run. Needs Docker, OpenSSL, Git, PHP 8.4 with ext-redis and the dev dependencies (composer install), and
# Maven with Java 17 (or Docker builds the suite with them). Nothing in /etc/hosts: the application and the harness
# reach both names on 127.0.0.1. What a run leaves is in conformance/.work/report.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/.." && pwd)"
work="${here}/.work"
version="${CLAVIA_CONFORMANCE_VERSION:-5.1.36}"
export CLAVIA_CONFORMANCE_PORT="${CLAVIA_CONFORMANCE_PORT:-19443}"
export CLAVIA_CONFORMANCE_RP_PORT="${CLAVIA_CONFORMANCE_RP_PORT:-19444}"
export CLAVIA_CONFORMANCE_APP_PORT="${CLAVIA_CONFORMANCE_APP_PORT:-19480}"
export CLAVIA_CONFORMANCE_REDIS_PORT="${CLAVIA_CONFORMANCE_REDIS_PORT:-19379}"
suite="https://suite.clavia.test"

mkdir -p "${work}/report" "${work}/certs"

# 1. The suite, built once at its release; the jar is kept between runs.
if [[ ! -f "${work}/suite/target/fapi-test-suite.jar" ]]; then
  rm -rf "${work}/suite"
  git clone --quiet --depth 1 --branch "release-v${version}" \
    https://gitlab.com/openid/conformance-suite.git "${work}/suite"
  if command -v mvn >/dev/null; then
    (cd "${work}/suite" && mvn -B -q -DskipTests clean package)
  else
    mkdir -p "${HOME}/.m2"
    docker run --rm -v "${work}/suite:/suite" -v "${HOME}/.m2:/root/.m2" -w /suite \
      maven:3.9-eclipse-temurin-17 mvn -B -q -DskipTests clean package
  fi
fi

# 2. A certificate for the suite's name and the relying party's, made for this run and trusted by the application
# and the harness alone. The suite trusts any certificate when it calls the relying party back.
if [[ ! -f "${work}/certs/clavia.test.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=clavia.test" \
    -addext "subjectAltName=DNS:suite.clavia.test,DNS:rp.clavia.test" \
    -keyout "${work}/certs/clavia.test-key.pem" -out "${work}/certs/clavia.test.pem" 2>/dev/null
  # Caddy runs as root in its image; the key only needs to be readable there.
  chmod 644 "${work}/certs/clavia.test-key.pem"
fi
# The suite, and the relying party's TLS front: what a web server terminating TLS is to the application.
cat >"${work}/Caddyfile" <<CADDY
${suite} {
	tls /certs/clavia.test.pem /certs/clavia.test-key.pem
	reverse_proxy oidf-server:8080
}

https://rp.clavia.test:${CLAVIA_CONFORMANCE_RP_PORT} {
	tls /certs/clavia.test.pem /certs/clavia.test-key.pem
	# A connection to this machine that fails to open is tried again, as a load balancer would.
	reverse_proxy host.docker.internal:${CLAVIA_CONFORMANCE_APP_PORT} {
		lb_try_duration 10s
		lb_try_interval 250ms
	}
}
CADDY

# 3. The suite.
docker compose -f "${here}/compose.yaml" up -d
# A front already running from an earlier run reads this run's Caddyfile.
docker compose -f "${here}/compose.yaml" exec -T oidf-front caddy reload --config /etc/caddy/Caddyfile >/dev/null 2>&1 || true
echo "Waiting for the suite at ${suite}..."
available() {
  curl --silent --fail --connect-to "suite.clavia.test:443:127.0.0.1:${CLAVIA_CONFORMANCE_PORT}" \
    --cacert "${work}/certs/clavia.test.pem" --output /dev/null "${suite}/api/runner/available"
}
for _ in $(seq 1 120); do
  available && break
  sleep 2
done
available || {
  echo "The suite did not answer at ${suite}." >&2
  docker compose -f "${here}/compose.yaml" logs --tail 50 oidf-server >&2
  exit 1
}

# 4. The harness, starting the example application and driving it through every plan.
[[ -f "${root}/vendor/autoload.php" ]] || (cd "${root}" && composer install --no-interaction --no-progress)
CLAVIA_CONFORMANCE_CA="${work}/certs/clavia.test.pem" \
  php "${here}/run.php" --baseline "${here}/baseline.json" --out "${work}/report" "$@"
