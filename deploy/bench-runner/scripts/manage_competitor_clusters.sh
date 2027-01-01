#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
NET="hwbench-net"

ensure_net() {
  if ! podman network exists "$NET"; then
    podman network create "$NET" >/dev/null
  fi
}

stop_rethinkdb() {
  podman rm -f hwbench-rdb1 hwbench-rdb2 hwbench-rdb3 >/dev/null 2>&1 || true
}

stop_galera() {
  podman rm -f hwbench-galera1 hwbench-galera2 hwbench-galera3 >/dev/null 2>&1 || true
}

start_rethinkdb() {
  stop_rethinkdb
  ensure_net
  echo "[rethinkdb] Starting 3-node RethinkDB 2.4 cluster on ports 28015, 28016, 28017..."

  podman run -d --name hwbench-rdb1 --network "$NET" \
    -p 28015:28015 \
    docker.io/library/rethinkdb:2.4 \
    rethinkdb --bind all --server-name rdb1 --cache-size 512 >/dev/null

  sleep 1

  podman run -d --name hwbench-rdb2 --network "$NET" \
    -p 28016:28015 \
    docker.io/library/rethinkdb:2.4 \
    rethinkdb --bind all --server-name rdb2 --cache-size 512 --join hwbench-rdb1:29015 >/dev/null

  podman run -d --name hwbench-rdb3 --network "$NET" \
    -p 28017:28015 \
    docker.io/library/rethinkdb:2.4 \
    rethinkdb --bind all --server-name rdb3 --cache-size 512 --join hwbench-rdb1:29015 >/dev/null

  for port in 28015 28016 28017; do
    for _ in $(seq 1 30); do
      if nc -z 127.0.0.1 "$port" >/dev/null 2>&1; then
        break
      fi
      sleep 0.5
    done
    nc -z 127.0.0.1 "$port"
  done
  sleep 2
  echo "[rethinkdb] All 3 RethinkDB 2.4 nodes listening on 127.0.0.1:28015..28017"
}

start_galera() {
  stop_galera
  ensure_net
  echo "[galera] Bootstrapping 3-node MariaDB 12.1.2 Galera synchronous multi-master cluster on ports 23306..23308..."

  COMMON_FLAGS=(
    --wsrep-on=ON
    --wsrep-provider=/usr/lib/galera/libgalera_smm.so
    --wsrep-cluster-name=hwbench_galera
    --wsrep-sst-method=rsync
    --binlog-format=ROW
    --default-storage-engine=InnoDB
    --innodb-autoinc-lock-mode=2
    --innodb-flush-log-at-trx-commit=1
    --sync-binlog=1
    --innodb-buffer-pool-size=384M
    --max-connections=256
  )

  podman run -d --name hwbench-galera1 --network "$NET" \
    -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 \
    -e MARIADB_ROOT_HOST=% \
    -e MARIADB_DATABASE=benchdb \
    -p 23306:3306 \
    docker.io/library/mariadb:12.1.2 \
    "${COMMON_FLAGS[@]}" \
    --wsrep-cluster-address=gcomm:// \
    --wsrep-node-name=galera1 \
    --wsrep-node-address=hwbench-galera1 >/dev/null

  echo "[galera] Waiting for primary node hwbench-galera1 to complete initialization..."
  for _ in $(seq 1 60); do
    if podman exec hwbench-galera1 mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_ready';" 2>/dev/null | grep -q "ON"; then
      break
    fi
    sleep 1
  done
  podman exec hwbench-galera1 mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_ready';" | grep -q "ON"

  for idx in 2 3; do
    port=$((23305 + idx))
    name="hwbench-galera${idx}"
    podman run -d --name "$name" --network "$NET" \
      -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 \
      -e MARIADB_ROOT_HOST=% \
      -p "${port}:3306" \
      docker.io/library/mariadb:12.1.2 \
      "${COMMON_FLAGS[@]}" \
      --wsrep-cluster-address=gcomm://hwbench-galera1,hwbench-galera2,hwbench-galera3 \
      --wsrep-node-name="galera${idx}" \
      --wsrep-node-address="$name" >/dev/null

    echo "[galera] Waiting for ${name} to complete SST and reach Synced..."
    for _ in $(seq 1 60); do
      st=$(podman exec "$name" mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_local_state_comment';" 2>/dev/null | awk '{print $2}' || echo "")
      if [[ "$st" == "Synced" ]]; then
        break
      fi
      sleep 1
    done
    podman exec "$name" mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_local_state_comment';" | grep -q "Synced"
  done

  echo "[galera] Verifying wsrep_cluster_size=3 and Synced state across all 3 Galera nodes..."
  for _ in $(seq 1 30); do
    sz=$(podman exec hwbench-galera1 mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_cluster_size';" 2>/dev/null | awk '{print $2}' || echo "0")
    s1=$(podman exec hwbench-galera1 mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_local_state_comment';" 2>/dev/null | awk '{print $2}' || echo "")
    s2=$(podman exec hwbench-galera2 mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_local_state_comment';" 2>/dev/null | awk '{print $2}' || echo "")
    s3=$(podman exec hwbench-galera3 mariadb -uroot -Nse "SHOW STATUS LIKE 'wsrep_local_state_comment';" 2>/dev/null | awk '{print $2}' || echo "")
    if [[ "$sz" == "3" && "$s1" == "Synced" && "$s2" == "Synced" && "$s3" == "Synced" ]]; then
      break
    fi
    sleep 1
  done

  for idx in 1 2 3; do
    echo "  galera${idx}: $(podman exec hwbench-galera${idx} mariadb -uroot -Nse "SHOW STATUS WHERE Variable_name IN ('wsrep_cluster_size','wsrep_local_state_comment','wsrep_ready');" | tr '\n' ' ')"
  done
}

case "${1:-}" in
  start-rethinkdb) start_rethinkdb ;;
  stop-rethinkdb) stop_rethinkdb ;;
  start-galera) start_galera ;;
  stop-galera) stop_galera ;;
  cleanup) stop_rethinkdb; stop_galera ;;
  *)
    echo "Usage: $0 {start-rethinkdb|stop-rethinkdb|start-galera|stop-galera|cleanup}"
    exit 1
    ;;
esac
