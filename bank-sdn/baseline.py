"""Phase 0 baseline: ping latency + iperf throughput for site pairs.
Run while Ryu is running:  sudo python3 baseline.py
Results are saved to results/baseline.txt
"""
import datetime
import os
import re

from mininet.log import setLogLevel

from bank_topo import HOSTS, build

PAIRS = [('h1', 'h2'), ('h1', 'h4'), ('h1', 'h7'),
         ('h2', 'h4'), ('h4', 'h7'),
         ('h5', 'h2'), ('h6', 'h3'), ('h8', 'h2')]

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'results', 'baseline.txt')


def ping_stats(out):
    loss = re.search(r'(\d+)% packet loss', out)
    rtt = re.search(r'= [\d.]+/([\d.]+)/', out)
    return (loss.group(1) + '%' if loss else 'n/a',
            rtt.group(1) + ' ms' if rtt else 'n/a')


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    net = build()
    net.start()
    lines = ['Phase 0 baseline  %s' % datetime.datetime.now(), '']

    print('*** Warm-up (lets the learning switches learn MACs)')
    drop = net.pingAll()
    lines.append('pingall dropped: %s%%' % drop)
    lines.append('')
    lines.append('%-10s %-10s %-8s %-12s %s' %
                 ('src', 'dst', 'loss', 'avg RTT', 'iperf TCP'))

    for a, b in PAIRS:
        src, dst = net.get(a), net.get(b)
        out = src.cmd('ping -c 5 %s' % dst.IP())
        loss, rtt = ping_stats(out)
        try:
            bw = net.iperf((src, dst), seconds=5)[-1]
        except Exception as e:
            bw = 'error: %s' % e
        lines.append('%-10s %-10s %-8s %-12s %s' % (a, b, loss, rtt, bw))

    result = '\n'.join(lines)
    print('\n' + result)
    with open(OUT, 'w') as f:
        f.write(result + '\n')
    print('\nSaved to %s' % OUT)
    net.stop()
