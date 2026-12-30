#!/usr/bin/env python3
"""CCP 1 - SDN campus topology (mirrors the Packet Tracer legacy design).

  sudo python3 campus_topo.py          -> start the network and open the Mininet CLI
  sudo python3 campus_topo.py --test   -> run the full automatic test suite

Switches: s1 = SW-CORE, s2 = SW1, s3 = SW2.  Hosts and IPs are the same as the legacy lab.
Switch flows are installed only by the Ryu controller (campus_ryu.py).
"""
import json
import os
import subprocess
import sys
import time

from mininet.cli import CLI
from mininet.link import Link
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, 'results')
API = 'http://127.0.0.1:8080/policy'
CFG = json.load(open(os.path.join(HERE, 'campus_config.json')))
HOSTS = CFG['hosts']
ORDER = ['cs1', 'cs2', 'ee1', 'ee2', 'ad1', 'ad2']


def build():
    net = Mininet(controller=None, switch=OVSSwitch, link=Link, autoSetMacs=False, build=False)
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
    sw = {}
    for sid in (1, 2, 3):
        sw[sid] = net.addSwitch('s%d' % sid, dpid='%016x' % sid, protocols='OpenFlow13',
                                datapath='user', failMode='secure')
    for name in ORDER:
        h = HOSTS[name]
        gw = CFG['departments'][h['dept']]['gateway']
        host = net.addHost(name, ip=h['ip'] + '/24', mac=h['mac'], defaultRoute='via ' + gw)
        net.addLink(host, sw[h['switch']], port2=h['port'])
    for link in CFG['switch_links']:
        net.addLink(sw[link['a']], sw[link['b']], port1=link['a_port'], port2=link['b_port'])
    net.build()
    net.start()
    for name in ORDER:                      # userspace OVS needs checksum offload off for TCP
        net.get(name).cmd('ethtool -K %s-eth0 tx off rx off' % name)
    return net


def api(method, path=''):
    out = subprocess.run(['curl', '-s', '-X', method, API + path], capture_output=True, text=True)
    return out.stdout.strip()


def ping_ok(net, src, dst, wait=1):
    out = net.get(src).cmd('ping -c1 -W%d %s' % (wait, HOSTS[dst]['ip']))
    return ' 0% packet loss' in out


def warm_up(net):
    for _ in range(3):
        if all(ping_ok(net, a, b) for a in ORDER for b in ORDER if a != b):
            return True
        time.sleep(1)
    return False


def wait_controller(net):
    for _ in range(30):
        if api('GET').startswith('{') and '"switches": [1, 2, 3]' in api('GET'):
            return True
        time.sleep(1)
    return False


def matrix(net):
    rows = []
    for a in ORDER:
        rows.append((a, ['-' if a == b else ('OK' if ping_ok(net, a, b) else 'XX') for b in ORDER]))
    lines = ['       ' + ' '.join('%-4s' % b for b in ORDER)]
    lines += ['%-6s %s' % (a, ' '.join('%-4s' % c for c in r)) for a, r in rows]
    return '\n'.join(lines), rows


def count_arp_flood(net):
    """ARP broadcasts that reach any host while cs1 resolves cs2, ee2 and ad2 (cold ARP caches)."""
    for n in ORDER:
        h = net.get(n)
        h.cmd('ip neigh flush all')
        h.cmd('rm -f /tmp/arp_%s.pcap; tcpdump -n -Q in -i %s-eth0 -w /tmp/arp_%s.pcap arp >/dev/null 2>&1 &' % (n, n, n))
    time.sleep(1)
    net.get('cs1').cmd('ping -c1 -W1 %s; ping -c1 -W1 %s; ping -c1 -W1 %s' %
                       (HOSTS['cs2']['ip'], HOSTS['ee2']['ip'], HOSTS['ad2']['ip']))
    time.sleep(1)
    total, per = 0, {}
    for n in ORDER:
        h = net.get(n)
        h.cmd('pkill tcpdump')
        time.sleep(0.2)
        reqs = int(h.cmd("tcpdump -nn -r /tmp/arp_%s.pcap 2>/dev/null | grep -c 'who-has'" % n).strip() or 0)
        per[n] = reqs
        if n != 'cs1':                      # cs1 sees its own outgoing requests
            total += reqs
    return total, per


def run_tests(net):
    os.makedirs(RES, exist_ok=True)
    log = open(os.path.join(RES, 'sdn_test_results.txt'), 'w')
    passed = []

    def say(s=''):
        print(s)
        log.write(s + '\n')
        log.flush()

    def check(name, cond):
        passed.append(bool(cond))
        say('%s  %s' % ('PASS' if cond else 'FAIL', name))

    say('=== S1  Controller connected: %s' % api('GET'))
    check('controller reports switches 1,2,3', '"switches": [1, 2, 3]' in api('GET'))
    warm_up(net)

    say('\n=== S2  Connectivity matrix (all departments, authorised policy)')
    text, rows = matrix(net)
    say(text)
    check('all 30 host pairs reachable', all(c in ('OK', '-') for _, r in rows for c in r))

    say('\n=== S3  Broadcast scope: ARP requests that reached hosts (cold caches)')
    flood, per = count_arp_flood(net)
    say('ARP who-has seen per host (cs1 = its own requests): %s' % per)
    say('Total ARP broadcast frames delivered to hosts: %d (legacy: 17 visible events for one ARP)' % flood)
    check('no ARP broadcast reached any host', flood == 0)

    say('\n=== S4  Round-trip time, ping -c 20')
    warm_up(net)
    for a, b in (('cs1', 'cs2'), ('cs1', 'ee1')):
        say('--- %s -> %s' % (a, b))
        out = net.get(a).cmd('ping -c 20 %s' % HOSTS[b]['ip'])
        say('\n'.join(out.strip().splitlines()[-2:]))
        ttl = [l for l in out.splitlines() if 'ttl=' in l]
        say('TTL of replies: %s' % (ttl[-1].split('ttl=')[1].split()[0] if ttl else 'n/a'))

    say('\n=== S5  Policy change: BLOCK department EE from the controller (1 command, 0 switch logins)')
    t0 = time.time()
    resp = api('PUT', '/block/EE')
    t_curl = time.time() - t0
    say('PUT /policy/block/EE -> %s' % resp)
    fail_t = None
    while time.time() - t0 < 10:
        if not ping_ok(net, 'ee1', 'cs1'):
            fail_t = time.time() - t0
            break
    say('Controller call returned after %.3f s; first failed ee1->cs1 ping after %s s' %
        (t_curl, '%.3f' % fail_t if fail_t is not None else 'never'))
    check('ee1 -> cs1 blocked', not ping_ok(net, 'ee1', 'cs1'))
    check('cs1 -> ee2 blocked (both directions)', not ping_ok(net, 'cs1', 'ee2'))
    check('ee1 -> ee2 still works (same department)', ping_ok(net, 'ee1', 'ee2'))
    check('cs1 -> ad1 unaffected', ping_ok(net, 'cs1', 'ad1'))
    check('cs1 -> cs2 unaffected', ping_ok(net, 'cs1', 'cs2'))
    t1 = time.time()
    resp = api('DELETE', '/block/EE')
    t_curl = time.time() - t1
    ok_t = None
    while time.time() - t1 < 15:
        if ping_ok(net, 'ee1', 'cs1'):
            ok_t = time.time() - t1
            break
    say('RESTORE: DELETE returned after %.3f s; first successful ee1->cs1 ping after %s s' %
        (t_curl, '%.3f' % ok_t if ok_t is not None else 'never'))
    check('ee1 -> cs1 restored', ok_t is not None)

    say('\n=== S6  Isolate department EE completely (same effect as legacy Method B)')
    t0 = time.time()
    api('PUT', '/isolate/EE')
    say('PUT /policy/isolate/EE returned after %.3f s' % (time.time() - t0))
    check('ee1 -> ee2 blocked while isolated', not ping_ok(net, 'ee1', 'ee2'))
    check('ee2 -> ad1 blocked while isolated', not ping_ok(net, 'ee2', 'ad1'))
    check('cs1 -> cs2 unaffected', ping_ok(net, 'cs1', 'cs2'))
    t1 = time.time()
    api('DELETE', '/isolate/EE')
    ok_t = None
    while time.time() - t1 < 15:
        if ping_ok(net, 'ee1', 'ee2'):
            ok_t = time.time() - t1
            break
    say('RESTORE: ee1 -> ee2 first success after %s s' % ('%.3f' % ok_t if ok_t is not None else 'never'))
    check('EE restored after isolate', ok_t is not None)

    say('\n=== S7  Policy independence: block ADMIN, restore, state is clean')
    api('PUT', '/block/ADMIN')
    check('cs1 -> ad2 blocked', not ping_ok(net, 'cs1', 'ad2'))
    check('cs1 -> ee1 still works', ping_ok(net, 'cs1', 'ee1'))
    api('DELETE', '/block/ADMIN')
    t1 = time.time()
    ok_t = None
    while time.time() - t1 < 5:
        if ping_ok(net, 'cs1', 'ad2'):
            ok_t = time.time() - t1
            break
    say('RESTORE: cs1 -> ad2 first success after %s s' % ('%.3f' % ok_t if ok_t is not None else 'never'))
    check('cs1 -> ad2 restored', ok_t is not None)
    say('final policy state: %s' % api('GET'))

    say('\n=== S8  Flow counts installed by the controller (read only)')
    for s in ('s1', 's2', 's3'):
        out = subprocess.run(['ovs-ofctl', '-O', 'OpenFlow13', 'dump-flows', s], capture_output=True, text=True).stdout
        n = len([l for l in out.splitlines() if 'cookie' in l])
        say('%s: %d flow entries' % (s, n))

    say('\nRESULT: %d passed, %d failed' % (sum(passed), len(passed) - sum(passed)))
    log.close()
    return all(passed)


if __name__ == '__main__':
    setLogLevel('info')
    net = build()
    try:
        if '--test' in sys.argv:
            print('waiting for the controller ...')
            if not wait_controller(net):
                print('controller not reachable: start ryu-manager first')
                sys.exit(2)
            ok = run_tests(net)
            sys.exit(0 if ok else 1)
        else:
            print('Hosts: cs1 cs2 ee1 ee2 ad1 ad2   (try: pingall, cs1 ping -c3 ee1)')
            CLI(net)
    finally:
        net.stop()
