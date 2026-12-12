#!/usr/bin/env bash
# Sentinel Watch test environment.
# Usage: docker/setup.sh <name> <image> <port>
#   e.g. docker/setup.sh wp72 wordpress:latest 8072
#        docker/setup.sh wp65 wordpress:6.5-php8.1-apache 8065
# Creates (or recreates) a clean WordPress site with the plugin mounted read-only.
set -euo pipefail

NAME="$1"
IMAGE="$2"
PORT="$3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN="$ROOT/sentinel-watch"
NET=sntw-net
DB=sntw-db
DBPASS=sntw-root-pass

docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null

if ! docker ps --format '{{.Names}}' | grep -qx "$DB"; then
	docker rm -f "$DB" >/dev/null 2>&1 || true
	docker run -d --name "$DB" --network "$NET" -e MARIADB_ROOT_PASSWORD="$DBPASS" mariadb:11 >/dev/null
	for i in $(seq 1 60); do
		docker exec "$DB" mariadb -uroot -p"$DBPASS" -e 'SELECT 1' >/dev/null 2>&1 && break
		sleep 1
	done
fi
docker exec "$DB" mariadb -uroot -p"$DBPASS" -e "DROP DATABASE IF EXISTS \`$NAME\`; CREATE DATABASE \`$NAME\`;"

CT="sntw-$NAME"
docker rm -f "$CT" >/dev/null 2>&1 || true
# SNTW_NO_MOUNT=1: no plugin mount (used to test installing the built ZIP).
MOUNT=(-v "$PLUGIN:/var/www/html/wp-content/plugins/sentinel-watch:ro")
[ "${SNTW_NO_MOUNT:-0}" = "1" ] && MOUNT=()
docker run -d --name "$CT" --network "$NET" -p "$PORT:$PORT" \
	${MOUNT[@]+"${MOUNT[@]}"} \
	"$IMAGE" >/dev/null

# Serve the site on the same port inside the container, so loopback requests to the site URL work.
for i in $(seq 1 60); do
	# The entrypoint copies WordPress first and starts Apache last.
	docker exec "$CT" bash -c 'test -f /var/www/html/wp-includes/version.php && pgrep -x apache2 >/dev/null' && break
	sleep 1
done
docker exec "$CT" bash -c "grep -q 'Listen $PORT' /etc/apache2/ports.conf || echo 'Listen $PORT' >> /etc/apache2/ports.conf; sed -i 's/<VirtualHost \*:80>/<VirtualHost *:80 *:$PORT>/' /etc/apache2/sites-available/000-default.conf; apache2ctl -k graceful" >/dev/null 2>&1
docker cp "$ROOT/docker/cache/wp-cli.phar" "$CT:/usr/local/bin/wp"
# Sandbox egress: proxy + CA, loaded from outside the WordPress folder so the scan does not see it.
if [ "${SNTW_NO_PROXY:-0}" != "1" ]; then
	docker cp "$ROOT/docker/sntw-test-env.php" "$CT:/usr/local/etc/php/sntw-test-env.php"
	docker exec "$CT" bash -c "cat /var/www/html/wp-includes/certificates/ca-bundle.crt > /usr/local/etc/php/sntw-ca.pem"
	docker cp "$HOME/.ccr/agent-proxy-ca.crt" "$CT:/tmp/agent-ca.crt"
	docker exec "$CT" bash -c "cat /tmp/agent-ca.crt >> /usr/local/etc/php/sntw-ca.pem; echo 'auto_prepend_file=/usr/local/etc/php/sntw-test-env.php' > /usr/local/etc/php/conf.d/zz-sntw-test.ini; apache2ctl -k graceful"
fi
docker exec "$CT" chmod +x /usr/local/bin/wp
# The image ships wp-config-docker.php; remove it so the scan sees a normal installation.
docker exec "$CT" rm -f /var/www/html/wp-config-docker.php /var/www/html/wp-config.php

WP="docker exec -u www-data -e HOME=/tmp $CT wp --path=/var/www/html"
$WP config create --dbname="$NAME" --dbuser=root --dbpass="$DBPASS" --dbhost="$DB" --skip-check --quiet
$WP config set WP_DEBUG true --raw --quiet
$WP config set WP_DEBUG_LOG "'/tmp/wp-debug.log'" --raw --quiet
$WP config set WP_DEBUG_DISPLAY false --raw --quiet
$WP core install --url="http://localhost:$PORT" --title="Sentinel test $NAME" --admin_user=admin --admin_password=admin-pass-123 --admin_email=admin@example.test --skip-email --quiet
echo "$CT ready on http://localhost:$PORT ($($WP core version), PHP $(docker exec $CT php -r 'echo PHP_VERSION;'))"
