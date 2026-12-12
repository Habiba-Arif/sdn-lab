"""Phase 6 evidence: packet captures (tshark = terminal Wireshark) proving
segmentation, remittance and anti-spoofing behaviour on the final system.

  sudo python3 phase6_evidence.py            (Ryu running bank_security.py)
  sudo python3 phase6_evidence.py rollback   (Ryu running bank_ecmp.py)

Each experiment captures the request packets at the source host's switch
port and at the destination host's switch port.  If the policy blocks the
traffic, packets are seen at the source port and NOT at the destination.
Results: results/phase6_isolation.txt and results/p6_*.pcap
"""
import datetime
import os
import signal
import subprocess
import sys
import time

from mininet.log import setLogLevel

import fabric
from bank_topo_p4 import build, disable_offload

ROLLBACK = len(sys.argv) > 1 and sys.argv[1] == 'rollback'
HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, 'results')
PREFIX = 'p6r' if ROLLBACK else 'p6'
OUT = os.path.join(RES, 'phase6_rollback.txt' if ROLLBACK
                   else 'phase6_isolation.txt')

# id, src, dst, kind, tcp port, must packets reach the destination?, label
EXPERIMENTS = [
    ('A1', 'h5', 'h2', 'icmp', None, False, 'Guest -> Payment (ping)'),
    ('A2', 'h1', 'h2', 'icmp', None, True,
     'Staff -> Payment (ping, control)'),
    ('A3', 'h5', 'h2', 'spoof', None, False,
     'Guest h5 forging Staff h1 source IP (ping)'),
    ('B1', 'h5', 'h2', 'tcp', 8000, False, 'Guest -> Payment (TCP 8000)'),
    ('B2', 'h4', 'h2', 'tcp', 8000, True,
     'ATM -> Payment (TCP 8000, control)'),
    ('C1', 'h6', 'h3', 'tcp', 443, True,
     'Remittance terminal -> gateway :443'),
    ('C2', 'h6', 'h3', 'tcp', 8080, False,
     'Remittance terminal -> gateway :8080'),
]
if ROLLBACK:
    EXPERIMENTS = [('R1', 'h5', 'h2', 'spoof', None, True,
                    'Guest h5 forging Staff h1 (anti-spoofing rolled back)')]
ONLY = [a for a in sys.argv[1:] if a != 'rollback']
if ONLY:
    EXPERIMENTS = [e for e in EXPERIMENTS if e[0] in ONLY]
    OUT = os.path.join(RES, 'phase6_rerun_%s.txt' % '_'.join(ONLY))
SPOOF_IP = fabric.HOST_IP['h1']


def switch_intf(net, host):
    h = net.get(host)
    s = net.get('s%d' % fabric.HOST_LEAF[host])
    link = net.linksBetween(h, s)[0]
    return link.intf2.name if link.intf1.node == h else link.intf1.name


def start_capture(iface, bpf, path):
    return subprocess.Popen(
        ['tshark', '-i', iface, '-f', bpf, '-w', path, '-q'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_capture(p, path):
    p.send_signal(signal.SIGINT)
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
    if os.path.exists(path):
        os.chmod(path, 0o644)


def tshark_read(path, dfilter=None):
    if not os.path.exists(path):
        return []
    cmd = ['tshark', '-r', path]
    if dfilter:
        cmd += ['-Y', dfilter]
    out = subprocess.run(cmd, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL).stdout.decode()
    return [l for l in out.splitlines() if l.strip()]


def traffic(net, kind, src, dst, port):
    s, d = net.get(src), net.get(dst)
    if kind == 'icmp':
        s.cmd('ping -c 3 -W 1 %s' % d.IP())
    elif kind == 'spoof':
        s.cmd('ip addr add %s/8 dev %s-eth0' % (SPOOF_IP, src))
        s.cmd('ping -c 3 -W 1 -I %s %s' % (SPOOF_IP, d.IP()))
        s.cmd('ip addr del %s/8 dev %s-eth0' % (SPOOF_IP, src))
    else:
        s.cmd('curl -s -o /dev/null --connect-timeout 3 http://%s:%d/'
              % (d.IP(), port))


def filters(kind, port):
    if kind == 'icmp':
        return 'icmp', 'icmp.type == 8'
    if kind == 'spoof':
        return 'icmp', 'icmp.type == 8 && ip.src == %s' % SPOOF_IP
    return ('tcp port %d' % port,
            'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == %d'
            % port)


if __name__ == '__main__':
    setLogLevel('info')
    os.makedirs(RES, exist_ok=True)
    net = build()
    net.start()
    L = ['Phase 6 %s  %s' % ('rollback test' if ROLLBACK else
                              'isolation evidence',
                              datetime.datetime.now()), '']
    results = []
    try:
        disable_offload(net)
        net.waitConnected()
        time.sleep(8)
        net.get('h2').cmd('python3 -m http.server 8000 > /dev/null 2>&1 &')
        net.get('h3').cmd('python3 -m http.server 443 > /dev/null 2>&1 &')
        net.get('h3').cmd('python3 -m http.server 8080 > /dev/null 2>&1 &')
        time.sleep(2)
        for eid, src, dst, kind, port, expect, label in EXPERIMENTS:
            in_if, out_if = switch_intf(net, src), switch_intf(net, dst)
            p_in = os.path.join(RES, '%s_%s_source_%s.pcap'
                                % (PREFIX, eid, in_if))
            p_out = os.path.join(RES, '%s_%s_dest_%s.pcap'
                                 % (PREFIX, eid, out_if))
            bpf, dfilter = filters(kind, port)
            c1 = start_capture(in_if, bpf, p_in)
            c2 = start_capture(out_if, bpf, p_out)
            time.sleep(2)
            traffic(net, kind, src, dst, port)
            time.sleep(1)
            stop_capture(c1, p_in)
            stop_capture(c2, p_out)
            n_in = len(tshark_read(p_in, dfilter))
            n_out = len(tshark_read(p_out, dfilter))
            ok = n_in > 0 and (n_out > 0) == expect
            results.append(ok)
            L.append('%s  %-52s' % (eid, label))
            L.append('    request packets at source port %-8s : %d'
                     % (in_if, n_in))
            L.append('    request packets at dest port   %-8s : %d'
                     % (out_if, n_out))
            L.append('    expected: %-9s -> %s' % (
                'reach dest' if expect else 'blocked',
                'PASS' if ok else 'FAIL (check capture / controller)'))
            L.append('    decoded (source port):')
            for l in tshark_read(p_in, dfilter)[:3]:
                L.append('      ' + l.strip())
            L.append('    decoded (dest port):')
            dec = tshark_read(p_out, dfilter)[:3]
            for l in dec or ['(no packets)']:
                L.append('      ' + l.strip())
            L.append('')
            print('\n'.join(L[-11:]))
        L.append('TOTAL: %d/%d PASS' % (sum(results), len(results)))
        txt = '\n'.join(L)
        print('\n' + txt)
        with open(OUT, 'w') as f:
            f.write(txt + '\n')
        print('\nSaved to %s' % OUT)
    finally:
        for h in net.hosts:
            h.cmd('pkill -f http.server')
        net.stop()
