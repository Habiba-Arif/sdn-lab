"""Controlled port-scan simulation (run inside a Mininet host only).
Usage: python3 scan_sim.py <target_ip> <first_port> <last_port>"""
import socket
import sys
import time

host, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
open_ports = []
t0 = time.time()
for port in range(lo, hi + 1):
    s = socket.socket()
    s.settimeout(0.2)
    try:
        if s.connect_ex((host, port)) == 0:
            open_ports.append(port)
    except Exception:
        pass
    finally:
        s.close()
print('scanned %d ports of %s in %.1f s, open: %s'
      % (hi - lo + 1, host, time.time() - t0, open_ports or 'none'))
