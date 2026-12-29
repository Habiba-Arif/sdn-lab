#!/usr/bin/env python3
"""Docker Engine API client (talks to /var/run/docker.sock, standard library only).

  python3 api_inventory.py list                       # networks, subnets, attached containers
  python3 api_inventory.py create-net NAME SUBNET [--internal]
  python3 api_inventory.py delete-net NAME
"""
import http.client, json, os, socket, sys, urllib.parse

SOCK = os.getenv("DOCKER_SOCK", "/var/run/docker.sock")


class UnixConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost")

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(SOCK)
        self.sock = s


def api(method, path, body=None):
    conn = UnixConn()
    headers, data = {}, None
    if body is not None:
        data, headers = json.dumps(body), {"Content-Type": "application/json"}
    conn.request(method, path, data, headers)
    resp = conn.getresponse()
    raw = resp.read().decode()
    try:
        return resp.status, json.loads(raw) if raw else None
    except ValueError:
        return resp.status, raw


def list_networks():
    flt = urllib.parse.quote(json.dumps({"label": ["lab"]}))
    _, nets = api("GET", "/networks?filters=" + flt)
    _, boxes = api("GET", "/containers/json")
    report = {"running_containers": len(boxes), "networks": []}
    print("Running containers: %d\n" % len(boxes))
    print("%-10s %-16s %-9s %s" % ("NETWORK", "SUBNET", "INTERNAL", "CONTAINERS (name=ip)"))
    for n in sorted(nets, key=lambda x: x["Name"]):
        _, d = api("GET", "/networks/" + n["Id"])
        subnet = ",".join(c["Subnet"] for c in (d["IPAM"]["Config"] or []))
        members = {v["Name"]: v["IPv4Address"].split("/")[0] for v in (d.get("Containers") or {}).values()}
        print("%-10s %-16s %-9s %s" % (d["Name"], subnet, d["Internal"],
                                       "  ".join("%s=%s" % kv for kv in sorted(members.items())) or "-"))
        report["networks"].append({"name": d["Name"], "subnet": subnet,
                                   "internal": d["Internal"], "containers": members})
    os.makedirs("results", exist_ok=True)
    with open("results/inventory.json", "w") as f:
        json.dump(report, f, indent=2)
    print("\nSaved results/inventory.json")


def create_net(name, subnet, internal):
    body = {"Name": name, "Driver": "bridge", "Internal": internal,
            "Labels": {"lab": "open2-dyn"},
            "IPAM": {"Config": [{"Subnet": subnet}]}}
    code, out = api("POST", "/networks/create", body)
    print("POST /networks/create ->", code, out)
    return code == 201


def delete_net(name):
    code, out = api("DELETE", "/networks/" + name)
    print("DELETE /networks/%s -> %s %s" % (name, code, out or ""))
    return code == 204


if __name__ == "__main__":
    a = sys.argv[1:]
    try:
        if not a or a[0] == "list":
            list_networks()
        elif a[0] == "create-net" and len(a) >= 3:
            sys.exit(0 if create_net(a[1], a[2], "--internal" in a) else 1)
        elif a[0] == "delete-net" and len(a) >= 2:
            sys.exit(0 if delete_net(a[1]) else 1)
        else:
            print(__doc__)
    except PermissionError:
        sys.exit("Permission denied on %s - try: sudo python3 api_inventory.py ..." % SOCK)
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit("Docker daemon not reachable at %s" % SOCK)
