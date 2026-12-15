#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# install_clickhouse.sh - install a small, localhost-only ClickHouse for the TunnelLB
# LOG-DB on a single host and connect tunnellb-server to it (run as root on the server).
# Admin password: /root/.clickhouse-admin-password. Leaves the host's other services alone.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v clickhouse-server >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq apt-transport-https ca-certificates curl gnupg >/dev/null
  curl -fsSL https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key | gpg --dearmor --yes -o /usr/share/keyrings/clickhouse-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg arch=amd64] https://packages.clickhouse.com/deb stable main" > /etc/apt/sources.list.d/clickhouse.list
  apt-get update -qq
  apt-get install -y -qq clickhouse-server clickhouse-client >/dev/null
fi

# Admin password for the default user (kept for root only).
ADMIN_PW_FILE=/root/.clickhouse-admin-password
if [ ! -s "$ADMIN_PW_FILE" ]; then
  (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 32 > "$ADMIN_PW_FILE")
fi
HASH=$(tr -d '\n' < "$ADMIN_PW_FILE" | sha256sum | cut -d' ' -f1)
rm -f /etc/clickhouse-server/users.d/default-password.xml
cat > /etc/clickhouse-server/users.d/10-dip-default.xml <<XML
<clickhouse>
  <users>
    <default>
      <password remove="1"/>
      <password_sha256_hex>${HASH}</password_sha256_hex>
      <networks replace="replace"><ip>127.0.0.1</ip><ip>::1</ip></networks>
      <access_management>1</access_management>
    </default>
  </users>
  <profiles><default><max_memory_usage>1000000000</max_memory_usage></default></profiles>
</clickhouse>
XML
cat > /etc/clickhouse-server/config.d/10-dip-small.xml <<'XML'
<clickhouse>
  <listen_host replace="replace">127.0.0.1</listen_host>
  <mysql_port remove="1"/>
  <postgresql_port remove="1"/>
  <interserver_http_port remove="1"/>
  <max_server_memory_usage_to_ram_ratio>0.3</max_server_memory_usage_to_ram_ratio>
  <mark_cache_size>268435456</mark_cache_size>
  <max_concurrent_queries>50</max_concurrent_queries>
  <logger><level>warning</level><size>100M</size><count>3</count></logger>
  <trace_log remove="1"/>
  <metric_log remove="1"/>
  <asynchronous_metric_log remove="1"/>
  <query_thread_log remove="1"/>
  <query_views_log remove="1"/>
  <part_log remove="1"/>
  <text_log remove="1"/>
  <processors_profile_log remove="1"/>
  <opentelemetry_span_log remove="1"/>
  <latency_log remove="1"/>
  <query_metric_log remove="1"/>
  <error_log remove="1"/>
  <query_log replace="replace">
    <database>system</database><table>query_log</table>
    <engine>ENGINE = MergeTree PARTITION BY event_date ORDER BY event_time TTL event_date + INTERVAL 7 DAY</engine>
    <flush_interval_milliseconds>7500</flush_interval_milliseconds>
  </query_log>
</clickhouse>
XML
systemctl enable clickhouse-server >/dev/null 2>&1
systemctl restart clickhouse-server
for i in $(seq 60); do curl -s 127.0.0.1:8123/ping >/dev/null && break; sleep 1; done
curl -s 127.0.0.1:8123/ping

# TunnelLB: own TCP-route range clear of ClickHouse's 9000, then the log-db.
sed -i 's/^\(  tcp_port_min:\).*/\1 9010/' /etc/tunnellb/server.yaml
LOGDB="$(dirname "$(readlink -f "$0")")/setup_logdb.sh"
[ -f "$LOGDB" ] || LOGDB=/usr/local/bin/dip/tunnellb/setup_logdb.sh
CH_ADMIN_PASSWORD="$(cat "$ADMIN_PW_FILE")" bash "$LOGDB" --url http://127.0.0.1:8123
systemctl restart tunnellb-server
sleep 4
journalctl -u tunnellb-server -n 40 --no-pager -o cat | grep -oE '"msg":"(log-db[^"]*|audit trail moved[^"]*|log_db[^"]*)"[^}]*' | tail -3 || true
echo "--- listening:"; ss -lntp | grep -E "clickhouse" | awk '{print $4}' | sort -u | tr '\n' ' '; echo
echo "--- memory:"; ps -o rss=,cmd= -C clickhouse-server | awk '{printf "clickhouse rss %.0f MB\n",$1/1024}'; free -h | sed -n 2p
