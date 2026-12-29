# Open Ended Lab 2 - Docker-based network virtualization (two isolated tenants)

Each tenant has three tiers: web (nginx) -> app (python) -> db (redis).
Segmentation: `<t>_front` (web + app) and `<t>_back` (app + db, `internal`, no route out).
A shared `monitor` container sits on both front networks only.

## Files
| File | Purpose |
|---|---|
| docker-compose.yml | declarative network design: 4 networks, 7 containers, static IPs |
| tools/Dockerfile, tools/app.py | tools image (curl, tcpdump, iperf3) and the tenant app tier |
| web/a.conf, web/b.conf | nginx reverse-proxy config per tenant |
| netctl.sh | automation: up, status, inventory, test, capture, perf, watch, add-tenant, del-tenant, api-create/api-delete, down |
| api_inventory.py | Docker Engine API client (list / create / delete networks over the UNIX socket) |
| results/ | evidence files written by the commands |

## Run order (from /workspaces/sdn-lab/open2)
```bash
chmod +x netctl.sh api_inventory.py
docker version | head -3; docker compose version      # O2-1
./netctl.sh up                                        # O2-2  build + start
./netctl.sh status                                    # O2-3  IP per container per network, routes
./netctl.sh inventory                                 # O2-4  same info through the Docker Engine API
./netctl.sh test                                      # O2-5  connectivity + isolation matrix (21 checks)
curl -s localhost:8081/; curl -s localhost:8081/; curl -s localhost:8082/     # O2-6  A counts 1,2 ; B counts 1
./netctl.sh capture                                   # O2-7  tcpdump: HTTP answered, ICMP to a-db unanswered
./netctl.sh add-tenant c                              # O2-8  new tenant provisioned + isolation proven
./netctl.sh api-create demo_net 10.77.90.0/24         # O2-9  network created through the API
./netctl.sh api-delete demo_net
./netctl.sh del-tenant c
./netctl.sh perf                                      # O2-10 RTT, HTTP latency, iperf3, docker stats
./netctl.sh watch 12                                  # O2-11 run this, and in a 2nd terminal: docker stop b-app
                                                      #        (B turns 502, A stays 200) then: docker start b-app
./netctl.sh down                                      # optional cleanup
```
