"""Phase 6: onboarding branch B6 (service rollout time).
B1-B5 are in production; B6 is cabled but isolated ("legacy edge") until
it is added to branches.json.  Each round: isolate B6, then add it and
measure how long until B6 traffic flows, and whether production traffic
(h4 -> h2) loses packets while B6 is being added.

Run while Ryu runs bank_branches_b6.py:  sudo python3 phase6_b6.py
Results are saved to results/phase6_b6.txt
"""
import datetime
import json
import os
import re
import time

from mininet.log import setLogLevel

import branch_rules_b6  # noqa: F401  (adds B6 to the shared rules)
from branch_rules import expect_icmp
from bank_topo_p6 import build, disable_offload

HERE = os.path.dirname(os.path.abspath(__file__))
BRANCH_FILE = os.path.join(HERE, 'branches.json')
OUT = os.path.join(HERE, 'results', 'phase6_b6.txt')
PROD = ['B1', 'B2', 'B3', 'B4', 'B5']
FULL = PROD + ['B6']
ROUNDS = 3
PROBES = [('h15', 'h2'), ('h2', 'h15'), ('h15', 'h4'), ('h16', 'h10'),
          ('h16', 'h2'), ('h15', 'h1'), ('h4', 'h2')]


def set_enabled(enabled):
    with open(BRANCH_FILE, 'w') as f:
        json.dump({'enabled': enabled}, f)


def received(out):
    m = re.search(r'(\d+) received', out)
    return int(m.group(1)) if m else 0


def ping_ok(net, a, b, count=2):
    return received(net.get(a).cmd(
        'ping -c %d -W 1 %s' % (count, net.get(b).IP()))) > 0


def first_reply(path):
    try:
        for line in open(path):
            m = re.match(r'\[(\d+\.\d+)\] \d+ bytes from', line)
            if m:
                return float(m.group(1))
    except IOError:
        pass
    return None


def loss(path):
    try:
        m = re.search(r'(\d+) packets transmitted, (\d+) received',
                      open(path).read())
        return (int(m.group(1)), int(m.group(1)) - int(m.group(2)))
    except (IOError, AttributeError):
        return (0, -1)


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    set_enabled(PROD)
    net = build()
    net.start()
    L = ['Phase 6 B6 onboarding test  %s' % datetime.datetime.now(), '']
    try:
        disable_offload(net)
        net.waitConnected()
        time.sleep(10)
        times = []
        L.append('%-6s %-22s %-18s %s' % ('round', 'B6 isolated before?',
                                          'onboarding time',
                                          'production loss (h4->h2)'))
        for n in range(1, ROUNDS + 1):
            set_enabled(PROD)
            time.sleep(6)
            isolated = not ping_ok(net, 'h15', 'h2')
            net.get('h4').cmd('ping -c 120 -i 0.05 -W 1 %s > /tmp/p6_prod.txt'
                              ' 2>&1 &' % net.get('h2').IP())
            net.get('h15').cmd('ping -D -c 100 -i 0.1 -W 1 %s > '
                               '/tmp/p6_b6.txt 2>&1 &' % net.get('h2').IP())
            time.sleep(1)
            t0 = time.time()
            set_enabled(FULL)
            time.sleep(13)
            first = first_reply('/tmp/p6_b6.txt')
            if first is None:
                tt = 'no reply'
            elif first < t0:
                tt = 'B6 was not isolated'
            else:
                times.append(first - t0)
                tt = '%.2f s' % (first - t0)
            sent, lost = loss('/tmp/p6_prod.txt')
            L.append('%-6d %-22s %-18s %d/%d lost' % (
                n, 'yes' if isolated else 'NO', tt, lost, sent))
            print(L[-1])

        set_enabled(FULL)
        time.sleep(4)
        L += ['', 'Connectivity after onboarding B6 (ICMP)',
              '%-5s %-5s %-9s %-9s %s' % ('src', 'dst', 'expected',
                                          'actual', 'result')]
        ok_n = 0
        for a, b in PROBES:
            exp = expect_icmp(net.get(a).IP(), net.get(b).IP(), FULL)
            got = ping_ok(net, a, b)
            ok_n += exp == got
            L.append('%-5s %-5s %-9s %-9s %s' % (
                a, b, 'allow' if exp else 'block',
                'allow' if got else 'block',
                'PASS' if exp == got else 'FAIL'))
            print(L[-1])
        L.append('Probes: %d/%d PASS' % (ok_n, len(PROBES)))
        if times:
            L += ['', 'Onboarding time over %d rounds: min %.2f s, '
                  'avg %.2f s, max %.2f s' % (len(times), min(times),
                                             sum(times) / len(times),
                                             max(times)),
                  'Operator actions: 1 configuration change '
                  '(add "B6" to branches.json); 0 devices logged into']
        txt = '\n'.join(L)
        print('\n' + txt)
        with open(OUT, 'w') as f:
            f.write(txt + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        for h in net.hosts:
            h.cmd('pkill ping')
        set_enabled([])
        net.stop()
