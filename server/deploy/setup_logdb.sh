#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# setup_logdb.sh - prepare the ClickHouse LOG-DB for TunnelLB (run once, as root).
#
# Creates database dip_tunnellb and a user `tunnellb` that may only create,
# alter, insert into and read tables in that database; writes the user's
# password to /etc/tunnellb/logdb.password (0640 root:tunnellb) and adds the
# log_db section to /etc/tunnellb/server.yaml if it is missing.
#
# The ClickHouse admin password is taken from CH_ADMIN_PASSWORD or prompted
# for; it is used only for these statements and never stored.
#
#   sudo ./setup_logdb.sh [--url http://127.0.0.1:8123] [--admin default] [--db dip_tunnellb] [--user tunnellb]
set -euo pipefail

URL=http://127.0.0.1:8123
ADMIN=default
DB=dip_tunnellb
USER_NAME=tunnellb
ETC=/etc/tunnellb
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="$2"; shift 2 ;;
    --admin) ADMIN="$2"; shift 2 ;;
    --db) DB="$2"; shift 2 ;;
    --user) USER_NAME="$2"; shift 2 ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
done
[[ "${DB}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ && "${USER_NAME}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "[ERROR] bad db/user name"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root"; exit 1; }

if [ -z "${CH_ADMIN_PASSWORD+x}" ]; then
  read -r -s -p "ClickHouse password for ${ADMIN} (empty if none): " CH_ADMIN_PASSWORD; echo
fi

ch() { # run one statement as the admin
  curl -sS --fail-with-body -H "X-ClickHouse-User: ${ADMIN}" -H "X-ClickHouse-Key: ${CH_ADMIN_PASSWORD}" \
    --data-binary "$1" "${URL}/" >/dev/null
}

ch "SELECT 1" || { echo "[ERROR] cannot reach ClickHouse at ${URL} as ${ADMIN}"; exit 1; }

PW_FILE="${ETC}/logdb.password"
install -d -m 0750 -o root -g tunnellb "${ETC}" 2>/dev/null || install -d -m 0750 "${ETC}"
if [ -s "${PW_FILE}" ]; then
  PW="$(cat "${PW_FILE}")"
  echo "[INFO] keeping the existing password in ${PW_FILE}"
else
  PW="$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 32)"
  umask 027
  printf '%s\n' "${PW}" > "${PW_FILE}"
  chgrp tunnellb "${PW_FILE}" 2>/dev/null || true
  chmod 0640 "${PW_FILE}"
fi

ch "CREATE DATABASE IF NOT EXISTS ${DB}"
ch "CREATE USER IF NOT EXISTS ${USER_NAME} IDENTIFIED WITH sha256_password BY '${PW}'"
ch "ALTER USER ${USER_NAME} IDENTIFIED WITH sha256_password BY '${PW}'"
ch "GRANT SELECT, INSERT, CREATE TABLE, CREATE DATABASE, ALTER MODIFY TTL ON ${DB}.* TO ${USER_NAME}"
unset CH_ADMIN_PASSWORD

if [ -f "${ETC}/server.yaml" ] && ! grep -q '^log_db:' "${ETC}/server.yaml"; then
  cat >> "${ETC}/server.yaml" <<EOF

# ClickHouse LOG-DB: transactions, audit trail, server health.
log_db:
  url: ${URL}
  database: ${DB}
  user: ${USER_NAME}
  password_file: ${PW_FILE}
  transactions_days: 90
  audit_days: 365
  health_days: 30
EOF
  echo "[INFO] added log_db to ${ETC}/server.yaml"
elif [ -f "${ETC}/server.yaml" ]; then
  # log_db exists (the shipped template has it with url ""): point it at this ClickHouse.
  sed -i '/^log_db:/,/^[^ #]/{
    s|^\(  url:\) *""|\1 '"${URL}"'|
    s|^\(  database:\).*|\1 '"${DB}"'|
    s|^\(  user:\).*|\1 '"${USER_NAME}"'|
    s|^\(  password_file:\).*|\1 '"${PW_FILE}"'|
  }' "${ETC}/server.yaml"
  echo "[INFO] log_db in ${ETC}/server.yaml: $(sed -n '/^log_db:/,/^[^ #]/s/^  url: *//p' "${ETC}/server.yaml")"
fi

# Check the new account works.
curl -sS --fail-with-body -H "X-ClickHouse-User: ${USER_NAME}" -H "X-ClickHouse-Key: ${PW}" \
  --data-binary "SELECT currentUser()" "${URL}/" | grep -qx "${USER_NAME}" && echo "[OK] ClickHouse user ${USER_NAME} ready on ${DB}"
echo "     restart: systemctl restart tunnellb-server"
