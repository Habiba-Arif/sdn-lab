"""Phase 2 test: segmentation + remittance policy matrix.
Run while Ryu runs bank_policy.py:  sudo python3 phase2_test.py
Results are saved to results/phase2.txt
"""
import datetime
import os
import re
import time

from mininet.log import setLogLevel

from bank_topo import HOSTS, build, disable_offload
from policy_rules import seg_of, verdict

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'results', 'phase2.txt')

SERVERS = [('h2', 8000), ('h3', 443), ('h3', 8080)]
TCP_TESTS = [  # (src, dst, port, expected_success, description)
    ('h6', 'h3', 443, True,  'Remittance terminal -> gateway :443'),
    ('h6', 'h3', 8080, False, 'Remittance terminal -> gateway :8080'),
    ('h1', 'h2', 8000, True,  'Staff -> Payment'),
    ('h4', 'h2', 8000, True,  'ATM -> Payment'),
    ('h5', 'h2', 8000, False, 'Guest -> Payment'),
    ('h8', 'h3', 443, False,  'Guest -> Remittance gateway :443'),
]


def received(out):
    m = re.search(r'(\d+) received', out)
    return int(m.group(1)) if m else 0


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    net = build()
    net.start()
    try:
        disable_offload(net)
        net.waitConnected()
        time.sleep(3)
        lines = ['Phase 2 policy test  %s' % datetime.datetime.now(), '',
                 'ICMP matrix (ordered pairs)',
                 '%-4s %-4s %-11s %-11s %-9s %-8s %s' %
                 ('src', 'dst', 'src seg', 'dst seg', 'expected',
                  'actual', 'result')]
        icmp_pass = icmp_total = 0
        for a in HOSTS:
            for b in HOSTS:
                if a == b:
                    continue
                src, dst = net.get(a), net.get(b)
                exp_ok = verdict(src.IP(), dst.IP()) == 'allow'
                got_ok = received(
                    src.cmd('ping -c 2 -W 1 %s' % dst.IP())) > 0
                res = 'PASS' if exp_ok == got_ok else 'FAIL'
                icmp_total += 1
                icmp_pass += res == 'PASS'
                lines.append('%-4s %-4s %-11s %-11s %-9s %-8s %s' % (
                    a, b, seg_of(src.IP()), seg_of(dst.IP()),
                    'allow' if exp_ok else 'block',
                    'allow' if got_ok else 'block', res))
                print(lines[-1])

        lines += ['', 'TCP tests']
        for h, port in SERVERS:
            net.get(h).cmd('python3 -m http.server %d > /dev/null 2>&1 &'
                           % port)
        time.sleep(2)
        tcp_pass = 0
        for a, b, port, exp_ok, desc in TCP_TESTS:
            out = net.get(a).cmd(
                'curl -s -o /dev/null -w "%%{http_code}" '
                '--connect-timeout 3 http://%s:%d/'
                % (net.get(b).IP(), port))
            got_ok = out.strip().endswith('200')
            res = 'PASS' if exp_ok == got_ok else 'FAIL'
            tcp_pass += res == 'PASS'
            lines.append('%-40s expected %-6s actual %-6s %s' % (
                desc, 'allow' if exp_ok else 'block',
                'allow' if got_ok else 'block', res))
            print(lines[-1])

        lines += ['', 'ICMP: %d/%d PASS' % (icmp_pass, icmp_total),
                  'TCP:  %d/%d PASS' % (tcp_pass, len(TCP_TESTS))]
        result = '\n'.join(lines)
        print('\n' + result)
        with open(OUT, 'w') as f:
            f.write(result + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        for h in net.hosts:
            h.cmd('pkill -f "http.server"')
        net.stop()
