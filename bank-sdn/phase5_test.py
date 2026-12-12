"""Phase 5 test: ACLs, anti-spoofing, remittance protection, scan and
flood quarantine, audit log.  Run while Ryu runs bank_security.py:
    sudo python3 phase5_test.py        (takes about 8-10 minutes)
Results are saved to results/phase5.txt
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
SEC = os.path.join(HERE, 'security.json')
MODE = os.path.join(HERE, 'ecmp.json')
AUDIT = os.path.join(HERE, 'audit.log')
SCAN = os.path.join(HERE, 'scan_sim.py')
OUT = os.path.join(HERE, 'results', 'phase5.txt')
LINES = []
IP = fabric.HOST_IP


def log(s):
    LINES.append(s)
    print(s)


def wjson(path, obj, wait=3):
    with open(path, 'w') as f:
        f.write(json.dumps(obj))
    time.sleep(wait)


def audit_size():
    return os.path.getsize(AUDIT) if os.path.exists(AUDIT) else 0


def audit_since(off):
    if not os.path.exists(AUDIT):
        return ''
    with open(AUDIT) as f:
        f.seek(off)
        return f.read()


def received(out):
    m = re.search(r'(\d+) received', out)
    return int(m.group(1)) if m else 0


def ping_ok(net, a, b, count=2, extra=''):
    return received(net.get(a).cmd('ping -c %d -W 1 %s %s'
                                   % (count, extra, net.get(b).IP()))) > 0


def flows(sw, table):
    return subprocess.check_output(
        ['ovs-ofctl', '-O', 'OpenFlow13', 'dump-flows', sw,
         'table=%d' % table]).decode()


def has_quarantine(leaf, ip):
    return any('priority=200' in l and 'nw_src=%s' % ip in l
               for l in flows('s%d' % leaf, 1).splitlines())


def wait_lift(leaf, ip, limit=100):
    t = time.time()
    while time.time() - t < limit:
        if not has_quarantine(leaf, ip):
            return time.time() - t
        time.sleep(2)
    return None


def spoof_drops():
    total = 0
    for l in flows('s4', 0).splitlines():
        if 'priority=125' in l:
            m = re.search(r'n_packets=(\d+)', l)
            total += int(m.group(1)) if m else 0
    return total


def mbps(txt):
    m = re.findall(r'([\d.]+) Mbits/sec', txt)
    return float(m[-1]) if m else 0.0


def check(name, ok, detail=''):
    log('   %-48s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))
    return ok


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    wjson(MODE, {'mode': 'ecmp'}, 1)
    wjson(SEC, {'guest_limit_kbps': 10000}, 1)
    off = audit_size()
    net = build()
    net.start()
    res = []
    try:
        disable_offload(net)
        net.waitConnected()
        time.sleep(8)
        log('Phase 5 security test  %s' % datetime.datetime.now())

        log('')
        log('1. Segmentation and port-level ACLs (secured pipeline)')
        hosts = sorted(IP, key=lambda h: int(h[1:]))
        allowed = [(a, b) for a in hosts for b in hosts if a != b and
                   verdict(IP[a], IP[b]) == 'allow']
        n_ok = sum(1 for a, b in allowed if ping_ok(net, a, b))
        res.append(check('policy-allowed pairs reachable',
                         n_ok == len(allowed),
                         '(%d/%d)' % (n_ok, len(allowed))))
        res.append(check('Guest h5 -> Payment h2 blocked',
                         not ping_ok(net, 'h5', 'h2')))
        h3 = net.get('h3')
        h3.cmd('python3 -m http.server 443 > /dev/null 2>&1 &')
        h3.cmd('python3 -m http.server 8080 > /dev/null 2>&1 &')
        time.sleep(2)

        def curl(port):
            out = net.get('h6').cmd(
                'curl -s -o /dev/null -w "%%{http_code}" --connect-timeout 3'
                ' http://%s:%d/' % (h3.IP(), port))
            return out.strip().endswith('200')
        res.append(check('remittance terminal -> gateway :443 allowed',
                         curl(443)))
        res.append(check('remittance terminal -> gateway :8080 blocked',
                         not curl(8080)))
        h3.cmd('pkill -f http.server')

        log('')
        log('2. Anti-spoofing')
        h5 = net.get('h5')
        res.append(check('legitimate h5 -> h8 works',
                         ping_ok(net, 'h5', 'h8')))
        before = spoof_drops()
        h5.cmd('ip addr add 10.11.30.99/8 dev h5-eth0')
        a = not ping_ok(net, 'h5', 'h8', 2, '-I 10.11.30.99')
        h5.cmd('ip addr del 10.11.30.99/8 dev h5-eth0')
        h5.cmd('ip addr add 10.1.20.11/8 dev h5-eth0')
        b = not ping_ok(net, 'h5', 'h2', 2, '-I 10.1.20.11')
        h5.cmd('ip addr del 10.1.20.11/8 dev h5-eth0')
        time.sleep(3)
        after = spoof_drops()
        res.append(check('unbound source IP from h5 dropped', a))
        res.append(check('h5 impersonating Staff h1 (-> Payment) dropped', b))
        res.append(check('spoof drop counters on s4 (priority 125)',
                         after > before, '(%d -> %d packets)'
                         % (before, after)))

        log('')
        log('3. Remittance protection (Guest flood vs remittance TCP, '
            'single-path mode)')
        wjson(MODE, {'mode': 'single'})
        net.get('h3').cmd('iperf -s -p 443 > /dev/null 2>&1 &')
        net.get('h8').cmd('iperf -s -u -p 5002 > /dev/null 2>&1 &')
        time.sleep(1)

        def remit():
            return mbps(net.get('h6').cmd(
                'timeout 25 iperf -c %s -p 443 -t 8 -f m'
                % net.get('h3').IP()))

        def with_flood():
            net.get('h5').cmd('timeout 20 iperf -c %s -u -p 5002 -b 60M '
                              '-t 14 -f m > /dev/null 2>&1 &'
                              % net.get('h8').IP())
            time.sleep(3)
            v = remit()
            time.sleep(6)
            return v
        alone = remit()
        wjson(SEC, {'guest_limit_kbps': 0})
        unlimited = with_flood()
        wjson(SEC, {'guest_limit_kbps': 10000})
        limited = with_flood()
        log('   remittance TCP alone                      %6.1f Mbits/sec'
            % alone)
        log('   with Guest 60 Mbps flood, no limit        %6.1f Mbits/sec'
            % unlimited)
        log('   with Guest 60 Mbps flood, 10 Mbps limit   %6.1f Mbits/sec'
            % limited)
        res.append(check('Guest limit protects remittance throughput',
                         limited > unlimited))
        try:
            log('   meter stats on s4:')
            ms = subprocess.check_output(
                ['ovs-ofctl', '-O', 'OpenFlow13', 'meter-stats', 's4']
            ).decode()
            for l in ms.strip().splitlines():
                log('     ' + l)
        except Exception as e:
            log('   (meter-stats unavailable: %s)' % e)
        for hn in ('h3', 'h8'):
            net.get(hn).cmd('pkill -f "iperf -s"')
        wjson(MODE, {'mode': 'ecmp'}, 2)

        log('')
        log('4. Flood detection and quarantine (attacker h8, 30 Mbps of '
            '64-byte UDP)')
        net.get('h5').cmd('iperf -s -u -p 5003 > /dev/null 2>&1 &')
        time.sleep(1)
        off2 = audit_size()
        net.get('h8').cmd('timeout 15 iperf -c %s -u -p 5003 -b 30M -l 64 '
                          '-t 6 > /dev/null 2>&1' % IP['h5'])
        time.sleep(3)
        txt = audit_since(off2)
        res.append(check('FLOOD_DETECTED logged for h8',
                         'FLOOD_DETECTED' in txt and IP['h8'] in txt))
        q = has_quarantine(5, IP['h8'])
        res.append(check('h8 quarantined (drop rule on s5)', q))
        if q:
            t = wait_lift(5, IP['h8'])
            res.append(check('quarantine lifted automatically', t is not None,
                             '(about %.0f s later)' % (t or 0)))
        net.get('h5').cmd('pkill -f "iperf -s"')

        log('')
        log('5. Port-scan detection and quarantine (attacker h5 scans '
            'h8, ports 1-100)')
        off3 = audit_size()
        log('   ' + net.get('h5').cmd('python3 %s %s 1 100'
                                      % (SCAN, IP['h8'])).strip())
        time.sleep(2)
        txt = audit_since(off3)
        res.append(check('SCAN_DETECTED logged for h5',
                         'SCAN_DETECTED' in txt and IP['h5'] in txt))
        q = has_quarantine(4, IP['h5'])
        res.append(check('h5 quarantined (drop rule on s4)', q))
        res.append(check('h5 -> h8 blocked while quarantined',
                         not ping_ok(net, 'h5', 'h8')))
        if q:
            t = wait_lift(4, IP['h5'])
            res.append(check('quarantine lifted automatically', t is not None,
                             '(about %.0f s later)' % (t or 0)))
            time.sleep(2)
            res.append(check('h5 -> h8 works again after the lift',
                             ping_ok(net, 'h5', 'h8')))

        log('')
        log('6. Audit log entries written during this test')
        new = audit_since(off).strip().splitlines()
        for l in new[:60]:
            log('   ' + l)
        if len(new) > 60:
            log('   ... (%d more lines in audit.log)' % (len(new) - 60))

        log('')
        log('TOTAL: %d/%d checks PASS' % (sum(res), len(res)))
        with open(OUT, 'w') as f:
            f.write('\n'.join(LINES) + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        for h in net.hosts:
            h.cmd('pkill -f "iperf -s"')
            h.cmd('pkill -f http.server')
        with open(SEC, 'w') as f:
            f.write('{"guest_limit_kbps": 10000}')
        with open(MODE, 'w') as f:
            f.write('{"mode": "ecmp"}')
        net.stop()
