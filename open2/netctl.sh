#!/bin/bash
# netctl.sh - automation for Open Ended Lab 2 (Docker network virtualization)
# Usage: ./netctl.sh up|status|inventory|test|capture|perf|watch [n]|
#                    add-tenant NAME|del-tenant NAME|api-create NAME SUBNET|api-delete NAME|down
cd "$(dirname "$0")" || exit 1
mkdir -p results generated

# ---------- helpers ----------
PASS=0; FAILN=0
check() {   # check "<description>" allow|deny <host|container> "<command>"
  local desc="$1" mode="$2" where="$3" cmd="$4" rc actual expected verdict
  if [ "$where" = host ]; then bash -c "$cmd" >/dev/null 2>&1; rc=$?
  else docker exec "$where" sh -c "$cmd" >/dev/null 2>&1; rc=$?; fi
  if [ $rc -eq 0 ]; then actual=reachable; else actual=blocked; fi
  if [ "$mode" = allow ]; then expected=reachable; else expected=blocked; fi
  if [ "$actual" = "$expected" ]; then verdict=PASS; PASS=$((PASS+1)); else verdict=FAIL; FAILN=$((FAILN+1)); fi
  printf "[%s] expected=%-9s actual=%-9s %s\n" "$verdict" "$expected" "$actual" "$desc"
}
http()  { echo "wget -q -T 3 -O /dev/null http://$1"; }
redis() { echo "echo PING | nc -w 2 $1 6379 | grep -q PONG"; }
icmp()  { echo "ping -c 1 -W 2 $1"; }

# ---------- commands ----------
up() {
  docker compose up -d --build && sleep 3 && status
}

status() {
  echo "== Containers =="
  docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' | sort
  echo; echo "== IP address of every container, per network =="
  for c in $(docker ps --format '{{.Names}}' | sort); do
    docker inspect -f '{{.Name}}{{range $k,$v := .NetworkSettings.Networks}}   {{$k}}={{$v.IPAddress}}{{end}}' "$c" | sed 's#^/##'
  done
  echo; echo "== Routing tables =="
  for c in a-web a-app a-db monitor; do echo "-- $c"; docker exec "$c" ip route; done
}

inventory() { python3 api_inventory.py list | tee results/inventory.txt; }

run_tests() {
  PASS=0; FAILN=0
  echo "=== Connectivity (permitted paths) ==="
  check "host -> A web (published port 8081)"            allow host      "curl -fs http://localhost:8081/health"
  check "host -> B web (published port 8082)"            allow host      "curl -fs http://localhost:8082/health"
  check "A: web -> app (DNS name a-app:8080)"            allow a-web     "$(http a-app:8080/health)"
  check "A: app -> db  (DNS name a-db:6379)"             allow a-app     "$(redis a-db)"
  check "B: web -> app (DNS name b-app:8080)"            allow b-web     "$(http b-app:8080/health)"
  check "B: app -> db  (DNS name b-db:6379)"             allow b-app     "$(redis b-db)"
  check "monitor -> A web (10.77.1.10)"                  allow monitor   "$(http 10.77.1.10/health)"
  check "monitor -> B web (10.77.3.10)"                  allow monitor   "$(http 10.77.3.10/health)"
  check "end-to-end A: host -> web -> app -> db"         allow host      "curl -fs http://localhost:8081/ | grep -q '\"tenant\": \"A\"'"
  check "end-to-end B: host -> web -> app -> db"         allow host      "curl -fs http://localhost:8082/ | grep -q '\"tenant\": \"B\"'"
  echo; echo "=== Isolation (paths that must be blocked) ==="
  check "A web -> B web (cross-tenant, HTTP)"            deny  a-web     "$(http 10.77.3.10/health)"
  check "B web -> A web (cross-tenant, HTTP)"            deny  b-web     "$(http 10.77.1.10/health)"
  check "A app -> B app (cross-tenant, ICMP)"            deny  a-app     "$(icmp 10.77.3.20)"
  check "A app -> B db  (cross-tenant, Redis)"           deny  a-app     "$(redis 10.77.4.20)"
  check "B app -> A db  (cross-tenant, Redis)"           deny  b-app     "$(redis 10.77.2.20)"
  check "A web -> A db  (tier skipping, Redis)"          deny  a-web     "$(redis 10.77.2.20)"
  check "B web -> B db  (tier skipping, Redis)"          deny  b-web     "$(redis 10.77.4.20)"
  check "monitor -> A db (monitor sees web tiers only)"  deny  monitor   "$(redis 10.77.2.20)"
  check "monitor -> B db (monitor sees web tiers only)"  deny  monitor   "$(redis 10.77.4.20)"
  check "A db -> Internet (internal network)"            deny  a-db      "$(icmp 1.1.1.1)"
  check "B db -> Internet (internal network)"            deny  b-db      "$(icmp 1.1.1.1)"
  echo; echo "RESULT: $PASS passed, $FAILN failed"
}
test_all() { run_tests | tee results/test_results.txt; [ "$FAILN" -eq 0 ]; }

capture() {
  echo "Capturing on monitor while it talks to both webs and pings A's database (blocked)..."
  docker exec -d monitor sh -c "tcpdump -n -i any -c 60 'icmp or tcp port 80' > /tmp/cap.txt 2>&1"
  sleep 2
  docker exec monitor sh -c "curl -s -o /dev/null http://10.77.1.10/health; curl -s -o /dev/null http://10.77.3.10/health; ping -c 3 -W 1 10.77.2.20; true" >/dev/null 2>&1
  sleep 2; docker exec monitor pkill tcpdump; sleep 1
  docker exec monitor cat /tmp/cap.txt | tee results/capture.txt
}

perf() {
  {
  echo "== RTT inside tenant A: a-app -> a-db (20 pings) =="
  docker exec a-app ping -c 20 -q a-db | tail -n 2
  echo; echo "== RTT monitor -> A web / B web (20 pings each) =="
  docker exec monitor ping -c 20 -q 10.77.1.10 | tail -n 2
  docker exec monitor ping -c 20 -q 10.77.3.10 | tail -n 2
  echo; echo "== HTTP latency through web -> app -> db (100 requests each) =="
  for t in "A 10.77.1.10" "B 10.77.3.10"; do set -- $t
    docker exec monitor sh -c "for i in \$(seq 100); do curl -s -o /dev/null -w '%{time_total}\n' http://$2/; done" |
      awk -v t="$1" '{s+=$1; if($1>m)m=$1} END{printf "Tenant %s: avg %.2f ms, max %.2f ms (%d requests)\n", t, s/NR*1000, m*1000, NR}'
  done
  echo; echo "== TCP throughput on bridge a_front (iperf3, 5 s) =="
  docker exec -d monitor iperf3 -s -1; sleep 1
  docker run --rm --network a_front tenant-tools:1.0 iperf3 -c 10.77.1.50 -t 5 | tail -n 5
  echo; echo "== Container resource usage =="
  docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}'
  } | tee results/perf.txt
}

watch_up() {   # availability probe: ./netctl.sh watch [rounds]
  local n="${1:-10}" a b
  echo "time,tenantA_http,tenantB_http" > results/availability.csv
  printf "%-9s %-12s %-12s\n" TIME "TENANT-A" "TENANT-B"
  for _ in $(seq "$n"); do
    a=$(curl -s -o /dev/null -w '%{http_code}' -m 2 http://localhost:8081/); b=$(curl -s -o /dev/null -w '%{http_code}' -m 2 http://localhost:8082/)
    printf "%-9s %-12s %-12s\n" "$(date +%T)" "$a" "$b"; echo "$(date +%T),$a,$b" >> results/availability.csv
    sleep 2
  done
}

add_tenant() {
  local n="$1" last base port back
  [ -z "$n" ] && { echo "usage: $0 add-tenant NAME"; exit 1; }
  docker network inspect "${n}_front" >/dev/null 2>&1 && { echo "tenant $n already exists"; exit 1; }
  last=$(docker network ls -q --filter label=lab | xargs -r docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' | cut -d. -f3 | sort -n | tail -1)
  base=$((last+1)); back=$((base+1)); port=$((8080 + (base+1)/2))
  echo ">> Provisioning tenant '$n': front 10.77.$base.0/24, back 10.77.$back.0/24 (internal), web on host port $port"
  docker network create --subnet 10.77.$base.0/24 --label lab=open2-dyn "${n}_front" >/dev/null
  docker network create --internal --subnet 10.77.$back.0/24 --label lab=open2-dyn "${n}_back" >/dev/null
  docker run -d --name "${n}-db" --label lab=open2-dyn --network "${n}_back" --ip 10.77.$back.20 \
      redis:7-alpine redis-server --protected-mode no --save "" >/dev/null
  docker run -d --name "${n}-app" --label lab=open2-dyn --network "${n}_front" --ip 10.77.$base.20 \
      -e TENANT="${n^^}" -e DB_HOST="${n}-db" tenant-tools:1.0 >/dev/null
  docker network connect --ip 10.77.$back.10 "${n}_back" "${n}-app"
  sed "s/a-app/${n}-app/; s/X-Tenant A/X-Tenant ${n^^}/; s/web-a ok/web-${n} ok/" web/a.conf > "generated/${n}.conf"
  docker run -d --name "${n}-web" --label lab=open2-dyn --network "${n}_front" --ip 10.77.$base.10 \
      -p $port:80 -v "$PWD/generated/${n}.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine >/dev/null
  sleep 3
  echo ">> Verifying the new tenant"
  PASS=0; FAILN=0
  check "host -> $n web end-to-end (port $port)"        allow host      "curl -fs http://localhost:$port/ | grep -q '\"tenant\": \"${n^^}\"'"
  check "$n: app -> db"                                 allow "${n}-app" "$(redis ${n}-db)"
  check "$n web -> A web (new tenant is isolated)"      deny  "${n}-web" "$(http 10.77.1.10/health)"
  check "$n app -> A db"                                deny  "${n}-app" "$(redis 10.77.2.20)"
  check "A web -> $n web"                               deny  a-web     "$(http 10.77.$base.10/health)"
  check "B app -> $n db"                                deny  b-app     "$(redis 10.77.$back.20)"
  echo "RESULT: $PASS passed, $FAILN failed"
}

del_tenant() {
  local n="$1"; [ -z "$n" ] && { echo "usage: $0 del-tenant NAME"; exit 1; }
  docker rm -f "${n}-web" "${n}-app" "${n}-db" >/dev/null 2>&1
  docker network rm "${n}_front" "${n}_back" >/dev/null 2>&1
  rm -f "generated/${n}.conf"; echo "tenant $n removed"
}

down() {
  docker ps -aq --filter label=lab=open2-dyn | xargs -r docker rm -f >/dev/null
  docker compose down
  docker network ls -q --filter label=lab=open2-dyn | xargs -r docker network rm >/dev/null 2>&1
  rm -f generated/*.conf; echo "environment removed"
}

case "$1" in
  up) up ;;                    status) status ;;            inventory) inventory ;;
  test) test_all ;;            capture) capture ;;          perf) perf ;;
  watch) watch_up "$2" ;;      add-tenant) add_tenant "$2" ;;  del-tenant) del_tenant "$2" ;;
  api-create) python3 api_inventory.py create-net "$2" "$3" ;;
  api-delete) python3 api_inventory.py delete-net "$2" ;;
  down) down ;;
  *) sed -n '2,3p' "$0" ;;
esac
