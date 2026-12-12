"""Phase 4 test: ECMP load sharing, link failure, switch failure.
Run while Ryu runs bank_ecmp.py:  sudo python3 phase4_test.py
Results are saved to results/phase4.txt
"""
import datetime
import json
import os
import re
import subprocess
import time

from mininet.log import setLogLevel

import fabric
from bank_topo_p4 import build, disable_offload
from policy_rules import verdict

HERE = os.path.dirname(os.path.abspath(__file__))
MODE_FILE = os.path.join(HERE, 'ecmp.json')
OUT = os.path.join(HERE, 'results', 'phase4.txt')
PING_INTERVAL = 0.02
PING_COUNT = 300


def set_mode(mode):
    with open(MODE_FILE, 'w') as f:
        json.dump({'mode': mode}, f)
    time.sleep(3)


def counters(sw):
    """{port: (rx_bytes, tx_bytes)} from ovs-ofctl dump-ports."""
    out = subprocess.check_output(
        ['ovs-ofctl', '-O', 'OpenFlow13', 'dump-ports', sw]).decode()
    pat = re.compile(r'port\s+(?:"([^"]+)"|(\S+?)):\s+rx pkts=(\d+), '
                     r'bytes=(\d+)[^\n]*\n\s+tx pkts=(\d+), bytes=(\d+)')
    res = {}
    for m in pat.finditer(out):
        key = m.group(1) or m.group(2)
        d = re.search(r'(\d+)$', key)
        if d:
            res[int(d.group(1))] = (int(m.group(4)), int(m.group(6)))
    return res


def received(out):
    m = re.search(r'(\d+) received', out)
    return int(m.group(1)) if m else 0


def ping_ok(net, a, b, count=3):
    out = net.get(a).cmd('ping -c %d -W 1 %s' % (count, net.get(b).IP()))
    return received(out) > 0


def parallel_iperf(net, srcs, dst, secs=10, par=4):
    d = net.get(dst)
    d.cmd('pkill -f "iperf -s"')
    d.cmd('iperf -s > /dev/null 2>&1 &')
    time.sleep(1)
    for i, s in enumerate(srcs):
        net.get(s).cmd('iperf -c %s -t %d -P %d -f m > /tmp/p4_iperf_%d.txt'
                       ' 2>&1 &' % (d.IP(), secs, par, i))
    time.sleep(secs + 5)
    total = 0.0
    for i in range(len(srcs)):
        try:
            txt = open('/tmp/p4_iperf_%d.txt' % i).read()
        except IOError:
            continue
        m = re.findall(r'\[SUM\].*?([\d.]+) Mbits/sec', txt)
        if m:
            total += float(m[-1])
    d.cmd('pkill -f "iperf -s"')
    return total


def throughput_test(net, mode):
    set_mode(mode)
    for s in ('h1', 'h4', 'h7'):
        ping_ok(net, s, 'h2', 2)
    before = counters('s3')
    total = parallel_iperf(net, ['h1', 'h4', 'h7'], 'h2')
    after = counters('s3')
    d = [after[p][0] - before[p][0] for p in (1, 2)]   # rx from spine A, B
    tot = float(sum(d)) or 1.0
    return total, d, [100.0 * x / tot for x in d]


def busiest_uplink(net, src, dst):
    sw = 's%d' % fabric.HOST_LEAF[src]
    before = counters(sw)
    net.get(src).cmd('ping -c 20 -i 0.05 -W 1 %s' % net.get(dst).IP())
    after = counters(sw)
    delta = dict((fabric.SPINES[p - 1], after[p][1] - before[p][1])
                 for p in (1, 2))
    return max(delta, key=delta.get)


def stream(net, pairs, action):
    """Run ping streams, call action() 2 s in, return [(sent, lost)]."""
    for i, (a, b) in enumerate(pairs):
        net.get(a).cmd('ping -c %d -i %s -W 1 %s > /tmp/p4_ping_%d.txt '
                       '2>&1 &' % (PING_COUNT, PING_INTERVAL,
                                   net.get(b).IP(), i))
    time.sleep(2)
    action()
    time.sleep(PING_COUNT * PING_INTERVAL + 4)
    res = []
    for i in range(len(pairs)):
        try:
            txt = open('/tmp/p4_ping_%d.txt' % i).read()
        except IOError:
            txt = ''
        m = re.search(r'(\d+) packets transmitted, (\d+) received', txt)
        res.append((int(m.group(1)), int(m.group(1)) - int(m.group(2)))
                   if m else (0, -1))
    return res


def link_failure(net, mode):
    set_mode(mode)
    ping_ok(net, 'h1', 'h2', 2)
    victim = busiest_uplink(net, 'h1', 'h2')
    sp = 's%d' % victim
    res = stream(net, [('h1', 'h2')],
                 lambda: net.configLinkStatus('s2', sp, 'down'))
    net.configLinkStatus('s2', sp, 'up')
    time.sleep(4)
    return victim, res[0], ping_ok(net, 'h1', 'h2')


def switch_failure(net):
    set_mode('ecmp')
    pairs = [('h1', 'h2'), ('h4', 'h2'), ('h7', 'h2')]
    for a, b in pairs:
        ping_ok(net, a, b, 2)

    def cut():
        for leaf in fabric.LEAVES:
            net.configLinkStatus('s%d' % leaf, 's1', 'down')
    res = stream(net, pairs, cut)
    for leaf in fabric.LEAVES:
        net.configLinkStatus('s%d' % leaf, 's1', 'up')
    time.sleep(4)
    return pairs, res, all(ping_ok(net, a, b, 2) for a, b in pairs)


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    set_mode('ecmp')
    net = build()
    net.start()
    try:
        disable_offload(net)
        net.waitConnected()
        time.sleep(8)
        L = ['Phase 4 ECMP / failure test  %s' % datetime.datetime.now(), '']

        hosts = sorted(fabric.HOST_IP, key=lambda h: int(h[1:]))
        allowed = [(a, b) for a in hosts for b in hosts if a != b and
                   verdict(fabric.HOST_IP[a], fabric.HOST_IP[b]) == 'allow']
        ok = sum(1 for a, b in allowed if ping_ok(net, a, b))
        L.append('1. Reachability: %d/%d policy-allowed pairs reachable'
                 % (ok, len(allowed)))
        for a, b in (('h5', 'h2'), ('h8', 'h3')):
            blocked = not ping_ok(net, a, b, 2)
            L.append('   %s -> %s (must be blocked): %s'
                     % (a, b, 'blocked, PASS' if blocked else 'REACHED, FAIL'))
        print('\n'.join(L))

        L += ['', '2. Throughput and link utilization '
                  '(h1,h4,h7 -> h2, 3 x 4 parallel TCP flows, 10 s)']
        for mode in ('single', 'ecmp'):
            total, d, share = throughput_test(net, mode)
            L.append('   mode=%-6s aggregate %.1f Mbits/sec | s3 uplink '
                     'share: spine s1 %.0f%%, spine s6 %.0f%% '
                     '(bytes %d / %d)' % (mode, total, share[0], share[1],
                                          d[0], d[1]))
            print(L[-1])

        L += ['', '3. Link failure (stream: 300 pings, one every 20 ms; '
                  'busiest h1 uplink is cut 2 s in)']
        for mode in ('single', 'ecmp'):
            victim, (sent, lost), ok2 = link_failure(net, mode)
            L.append('   mode=%-6s cut s2<->s%d: %d/%d pings lost, '
                     'estimated outage %.0f ms, reachable after restore: %s'
                     % (mode, victim, lost, sent,
                        lost * PING_INTERVAL * 1000, ok2))
            print(L[-1])

        L += ['', '4. Switch failure (spine s1: all 4 of its links cut 2 s '
                  'in; ECMP mode)']
        pairs, res, ok3 = switch_failure(net)
        for (a, b), (sent, lost) in zip(pairs, res):
            L.append('   %s -> %s: %d/%d pings lost, estimated outage '
                     '%.0f ms' % (a, b, lost, sent,
                                  lost * PING_INTERVAL * 1000))
        L.append('   all paths reachable after restore: %s' % ok3)

        result = '\n'.join(L)
        print('\n' + result)
        with open(OUT, 'w') as f:
            f.write(result + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        for h in net.hosts:
            h.cmd('pkill -f "iperf -s"')
            h.cmd('pkill ping')
        set_mode('ecmp')
        net.stop()
