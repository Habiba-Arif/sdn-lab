"""Phase 1 test: Data Center paths under bank_controller.py.
Run while Ryu runs bank_controller.py:  sudo python3 phase1_test.py
Results are saved to results/phase1.txt
"""
import datetime
import os

from mininet.log import setLogLevel

from bank_topo import build, disable_offload
from baseline import iperf_mbps, ping_stats

PAIRS = [('h2', 'h1'), ('h2', 'h4'), ('h2', 'h7'),
         ('h3', 'h6'), ('h5', 'h2'), ('h8', 'h2')]

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'results', 'phase1.txt')

if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    net = build()
    net.start()
    try:
        disable_offload(net)
        lines = ['Phase 1 (bank_controller.py)  %s' % datetime.datetime.now(),
                 '']
        drop = net.pingAll()
        lines.append('pingall dropped: %s%%' % drop)
        lines.append('')
        lines.append('%-10s %-10s %-8s %-12s %s' %
                     ('src', 'dst', 'loss', 'avg RTT', 'iperf TCP'))
        for a, b in PAIRS:
            src, dst = net.get(a), net.get(b)
            print('*** Testing %s -> %s' % (a, b))
            loss, rtt = ping_stats(src.cmd('ping -c 5 %s' % dst.IP()))
            bw = iperf_mbps(src, dst)
            lines.append('%-10s %-10s %-8s %-12s %s' % (a, b, loss, rtt, bw))
        result = '\n'.join(lines)
        print('\n' + result)
        with open(OUT, 'w') as f:
            f.write(result + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        net.stop()
