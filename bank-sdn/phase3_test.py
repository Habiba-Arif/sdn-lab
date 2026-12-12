"""Phase 3 test: staged branch onboarding (B1 pilot, B2, B3-B5, rollback).
Run while Ryu runs bank_branches.py:  sudo python3 phase3_test.py
Results are saved to results/phase3.txt
"""
import datetime
import json
import os
import re
import time

from mininet.log import setLogLevel

from bank_topo_p3 import build, disable_offload
from branch_rules import expect_icmp, expect_tcp443

HERE = os.path.dirname(os.path.abspath(__file__))
BRANCH_FILE = os.path.join(HERE, 'branches.json')
OUT = os.path.join(HERE, 'results', 'phase3.txt')
BLIP_FILE = '/tmp/p3_blip.txt'

PROBES = [('h1', 'h2'),                                   # HQ staff -> DC payment
          ('h4', 'h2'), ('h7', 'h2'), ('h9', 'h2'),       # branch ATM -> payment
          ('h11', 'h2'), ('h13', 'h2'),
          ('h4', 'h7'), ('h4', 'h9'), ('h7', 'h11'),      # ATM <-> ATM across branches
          ('h9', 'h13'),
          ('h5', 'h2')]                                   # Guest -> Payment (always blocked)

ALL = ['B1', 'B2', 'B3', 'B4', 'B5']
STAGES = [  # (label, onboarded branches, background-ping pair or None)
    ('A: no branch onboarded (legacy edge)', [], None),
    ('B: pilot B1', ['B1'], None),
    ('C: add B2', ['B1', 'B2'], ('h4', 'h2')),
    ('D: add B3-B5 (group)', ALL, ('h4', 'h2')),
    ('E: rollback B1', ['B2', 'B3', 'B4', 'B5'], ('h7', 'h2')),
]


def ip(net, name):
    return net.get(name).IP()


def received(out):
    m = re.search(r'(\d+) received', out)
    return int(m.group(1)) if m else 0


def ping_ok(net, a, b, count=2):
    out = net.get(a).cmd('ping -c %d -W 1 %s' % (count, ip(net, b)))
    return received(out) > 0


def set_enabled(enabled):
    with open(BRANCH_FILE, 'w') as f:
        json.dump({'enabled': enabled}, f)


def apply_stage(net, prev, cur):
    """Write branches.json and time how long until connectivity flips."""
    flip = None
    for a, b in PROBES:
        if (expect_icmp(ip(net, a), ip(net, b), prev)
                != expect_icmp(ip(net, a), ip(net, b), cur)):
            flip = (a, b)
            break
    t0 = time.time()
    set_enabled(cur)
    secs = None
    if flip:
        want = expect_icmp(ip(net, flip[0]), ip(net, flip[1]), cur)
        while time.time() - t0 < 25:
            if ping_ok(net, flip[0], flip[1], 1) == want:
                secs = time.time() - t0
                break
            time.sleep(0.2)
    time.sleep(3)          # let the remaining rules settle
    return flip, secs


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    set_enabled([])
    net = build()
    net.start()
    try:
        disable_offload(net)
        net.waitConnected()
        time.sleep(5)
        net.get('h3').cmd('python3 -m http.server 443 > /dev/null 2>&1 &')
        time.sleep(2)

        lines = ['Phase 3 branch onboarding test  %s' % datetime.datetime.now()]
        cutovers, blips = [], []
        total_pass = total = 0
        prev = []
        for idx, (label, enabled, blip_pair) in enumerate(STAGES):
            lines += ['', '== Stage %s   (onboarded: %s)'
                      % (label, ', '.join(enabled) or 'none')]
            if idx == 0:
                time.sleep(3)
            else:
                t_start = time.time()
                if blip_pair:
                    net.get(blip_pair[0]).cmd(
                        'ping -c 50 -i 0.1 -W 1 %s > %s 2>&1 &'
                        % (ip(net, blip_pair[1]), BLIP_FILE))
                flip, secs = apply_stage(net, prev, enabled)
                if flip:
                    cutovers.append('%-34s %s -> %s  %s' % (
                        label, flip[0], flip[1],
                        ('%.1f s' % secs) if secs is not None else 'timeout'))
                if blip_pair:
                    time.sleep(max(0, 8 - (time.time() - t_start)))
                    try:
                        with open(BLIP_FILE) as f:
                            m = re.search(r'(\d+)% packet loss', f.read())
                        loss = m.group(1) + '%' if m else 'n/a'
                    except IOError:
                        loss = 'n/a'
                    blips.append('%-34s %s -> %s  loss during cutover: %s' % (
                        label, blip_pair[0], blip_pair[1], loss))
            prev = enabled

            lines.append('%-5s %-5s %-9s %-9s %s' %
                         ('src', 'dst', 'expected', 'actual', 'result'))
            stage_pass = 0
            for a, b in PROBES:
                exp = expect_icmp(ip(net, a), ip(net, b), enabled)
                got = ping_ok(net, a, b)
                res = 'PASS' if exp == got else 'FAIL'
                stage_pass += res == 'PASS'
                lines.append('%-5s %-5s %-9s %-9s %s' % (
                    a, b, 'allow' if exp else 'block',
                    'allow' if got else 'block', res))
                print(lines[-1])
            exp = expect_tcp443(ip(net, 'h6'), ip(net, 'h3'), enabled)
            out = net.get('h6').cmd(
                'curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 '
                'http://' + ip(net, 'h3') + ':443/')
            got = out.strip().endswith('200')
            res = 'PASS' if exp == got else 'FAIL'
            stage_pass += res == 'PASS'
            lines.append('%-5s %-5s %-9s %-9s %s   (TCP 443, remittance)' % (
                'h6', 'h3', 'allow' if exp else 'block',
                'allow' if got else 'block', res))
            print(lines[-1])
            lines.append('Stage result: %d/%d PASS' %
                         (stage_pass, len(PROBES) + 1))
            total_pass += stage_pass
            total += len(PROBES) + 1

        lines += ['', 'Cutover time (file edit -> connectivity changes)']
        lines += cutovers
        lines += ['', 'Background ping on an onboarded branch during cutover']
        lines += blips
        lines += ['', 'TOTAL: %d/%d PASS' % (total_pass, total)]
        result = '\n'.join(lines)
        print('\n' + result)
        with open(OUT, 'w') as f:
            f.write(result + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        for h in net.hosts:
            h.cmd('pkill -f "http.server"')
        set_enabled([])
        net.stop()
