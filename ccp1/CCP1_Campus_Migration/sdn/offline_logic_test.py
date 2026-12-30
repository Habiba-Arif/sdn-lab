import sys, types, logging, importlib
from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser as parser
from ryu.lib.packet import packet, ethernet, arp, ipv4, icmp, vlan, ether_types

# --- stubs for the parts of Ryu that need eventlet (event loop, REST server) ---
def mod(name, **attrs):
    m = types.ModuleType(name); m.__dict__.update(attrs); sys.modules[name] = m; return m
class RyuApp:
    def __init__(self, *a, **k): self.logger = logging.getLogger('app')
mod('ryu.base.app_manager', RyuApp=RyuApp); import ryu; ryu.base = mod('ryu.base', app_manager=sys.modules['ryu.base.app_manager'])
class EvSF: pass
class EvPI: pass
ofp_event = mod('ryu.controller.ofp_event', EventOFPSwitchFeatures=EvSF, EventOFPPacketIn=EvPI)
mod('ryu.controller.handler', CONFIG_DISPATCHER=1, MAIN_DISPATCHER=2, set_ev_cls=lambda *a, **k: (lambda f: f))
mod('ryu.controller', ofp_event=ofp_event)
class ControllerBase:
    def __init__(self, req, link, data, **cfg): pass
class WSGIApplication:
    def register(self, cls, data): self.cls, self.data = cls, data
mod('ryu.app.wsgi', ControllerBase=ControllerBase, WSGIApplication=WSGIApplication, route=lambda *a, **k: (lambda f: f))
mod('ryu.app', wsgi=sys.modules['ryu.app.wsgi'])
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import campus_ryu as C

class DP:
    def __init__(self, i): self.id = i; self.ofproto = ofproto_v1_3; self.ofproto_parser = parser; self.sent = []
    def set_xid(self, m): m.set_xid(len(self.sent) + 1)
    def send_msg(self, m): m.serialize(); self.sent.append(m)
    def take(self): s, self.sent = self.sent, []; return s
class Obj: pass

wsgi = WSGIApplication()
app = C.CampusSDN(wsgi=wsgi)
dps = {i: DP(i) for i in (1, 2, 3)}
for i, dp in dps.items():
    ev = Obj(); ev.msg = Obj(); ev.msg.datapath = dp; app.features_handler(ev)

def fm(dp):  return [m for m in dp.take() if isinstance(m, parser.OFPFlowMod)]
def kind(msgs): return ([m for m in msgs if isinstance(m, parser.OFPFlowMod)], [m for m in msgs if isinstance(m, parser.OFPPacketOut)])
def fields(m): return dict(m.match.items())
def acts(m): return [type(a).__name__.replace('OFPAction', '') + (str(sorted(a.key if hasattr(a,'key') else [])) if False else '') for ins in m.instructions for a in getattr(ins, 'actions', [])]
def eth(src, dst, et, vid=None):
    p = packet.Packet()
    if vid:
        p.add_protocol(ethernet.ethernet(dst=dst, src=src, ethertype=0x8100)); p.add_protocol(vlan.vlan(vid=vid, ethertype=et))
    else: p.add_protocol(ethernet.ethernet(dst=dst, src=src, ethertype=et))
    return p
def arp_req(src_mac, src_ip, dst_ip, vid=None):
    p = eth(src_mac, 'ff:ff:ff:ff:ff:ff', 0x0806, vid); p.add_protocol(arp.arp(opcode=1, src_mac=src_mac, src_ip=src_ip, dst_mac='00:00:00:00:00:00', dst_ip=dst_ip)); p.serialize(); return p.data
def icmp_echo(src_mac, dst_mac, src_ip, dst_ip, vid=None, ttl=64):
    p = eth(src_mac, dst_mac, 0x0800, vid)
    p.add_protocol(ipv4.ipv4(src=src_ip, dst=dst_ip, proto=1, ttl=ttl))
    p.add_protocol(icmp.icmp(type_=8, code=0, csum=0, data=icmp.echo(id_=1, seq=1, data=b'x' * 32))); p.serialize(); return p.data
def pin(dp, port, data):
    ev = Obj(); ev.msg = Obj(); ev.msg.datapath = dp; ev.msg.match = {'in_port': port}; ev.msg.data = data
    app.packet_in_handler(ev); return kind(dp.take())
ok = True
def check(name, cond):
    global ok; ok &= bool(cond); print(('PASS ' if cond else 'FAIL ') + name)

H = app.hosts; GW = app.gw_mac
# 1 pipeline
dps[2].sent.clear()
ev = Obj(); ev.msg = Obj(); ev.msg.datapath = dps[2]; app.features_handler(ev)
msgs = dps[2].take(); flows = [m for m in msgs if isinstance(m, parser.OFPFlowMod)]
t0 = [m for m in flows if m.table_id == 0 and m.command == 0]
check('s2 table0: 3 access + 3 trunk-vlan flows', len(t0) == 6)
check('table1 and table2 misses present', any(m.table_id == 1 and m.priority == 0 for m in flows) and any(m.table_id == 2 and m.priority == 0 for m in flows))
# 2 ARP proxy for same-VLAN host, no flood
f, o = pin(dps[2], 1, arp_req(H['cs1']['mac'], H['cs1']['ip'], H['cs2']['ip']))
rep = packet.Packet(o[0].data).get_protocol(arp.arp)
check('ARP for cs2 answered by controller (1 packet-out, no flood)', len(o) == 1 and rep.opcode == 2 and rep.src_mac == H['cs2']['mac'] and o[0].actions[0].port == 1)
# 3 gateway ARP
f, o = pin(dps[2], 1, arp_req(H['cs1']['mac'], H['cs1']['ip'], '192.168.10.1'))
check('ARP for gateway answered with gateway MAC', packet.Packet(o[0].data).get_protocol(arp.arp).src_mac == GW)
# 3b ARP for unknown IP floods only inside VLAN 10 (cs2 is on other switch -> trunk only)
f, o = pin(dps[2], 1, arp_req(H['cs1']['mac'], H['cs1']['ip'], '192.168.10.99'))
check('unknown ARP floods VLAN10 only (trunk port 4, tagged)', [x.actions[-1].port for x in o] == [4] and type(o[0].actions[0]).__name__ == 'OFPActionPushVlan')
# 4 same-VLAN unicast across switches
f, o = pin(dps[2], 1, icmp_echo(H['cs1']['mac'], H['cs2']['mac'], H['cs1']['ip'], H['cs2']['ip']))
check('L2 flow cs1->cs2: match vlan10+dst mac, output trunk 4', fields(f[0])['vlan_vid'] == 0x1000 | 10 and fields(f[0])['eth_dst'] == H['cs2']['mac'] and f[0].instructions[0].actions[-1].port == 4 and len(f[0].instructions[0].actions) == 1)
check('first packet sent tagged on trunk', [type(a).__name__ for a in o[0].actions] == ['OFPActionPushVlan', 'OFPActionSetField', 'OFPActionOutput'])
# 5 routed across switches
f, o = pin(dps[2], 1, icmp_echo(H['cs1']['mac'], GW, H['cs1']['ip'], H['ee2']['ip']))
names = [type(a).__name__ for a in f[0].instructions[0].actions]
check('routed flow cs1->ee2: dec ttl, MAC rewrite, retag 20, out 4', names == ['OFPActionDecNwTtl', 'OFPActionSetField', 'OFPActionSetField', 'OFPActionSetField', 'OFPActionOutput'] and f[0].priority == 20 and fields(f[0])['ipv4_dst'] == H['ee2']['ip'])
pk = packet.Packet(o[0].data); e = pk.get_protocol(ethernet.ethernet); ip = pk.get_protocol(ipv4.ipv4)
check('routed first packet: src=gateway, dst=ee2, ttl 63', e.src == GW and e.dst == H['ee2']['mac'] and ip.ttl == 63)
# 6 routed on same switch -> pop vlan
f, o = pin(dps[2], 1, icmp_echo(H['cs1']['mac'], GW, H['cs1']['ip'], H['ee1']['ip']))
check('routed flow cs1->ee1 (same switch): pop vlan + output 2', [type(a).__name__ for a in f[0].instructions[0].actions][-2:] == ['OFPActionPopVlan', 'OFPActionOutput'] and f[0].instructions[0].actions[-1].port == 2)
# 7 frame arriving tagged on a trunk is delivered to an access port without tag
f, o = pin(dps[2], 4, icmp_echo(H['ee2']['mac'], H['ee1']['mac'], H['ee2']['ip'], H['ee1']['ip'], vid=20))
check('tagged frame from trunk -> pop vlan, access port 2', f[0].instructions[0].actions[0].__class__.__name__ == 'OFPActionPopVlan' and f[0].instructions[0].actions[-1].port == 2 and [type(a).__name__ for a in o[0].actions] == ['OFPActionOutput'])
# 8 policy
for dp in dps.values(): dp.take()
app.set_policy('block', 'EE', True)
b = [m for dp in dps.values() for m in fm(dp)]
check('block EE: 2 drop flows per switch in table 1 (prio 200, no instructions)', len(b) == 6 and all(m.table_id == 1 and m.priority == 200 and not m.instructions for m in b))
app.set_policy('block', 'EE', False)
d = [m for dp in dps.values() for m in fm(dp)]
check('restore EE: delete by cookie on every switch', len(d) == 3 and all(m.command == ofproto_v1_3.OFPFC_DELETE and m.cookie == (0xB000 | 20) for m in d))
app.set_policy('isolate', 'EE', True)
b = [m for dp in dps.values() for m in fm(dp)]
check('isolate EE: 3 drop flows per switch incl. whole VLAN 20', len(b) == 9 and sum(1 for m in b if m.priority == 300 and fields(m).get('vlan_vid') == 0x1000 | 20) == 3)
app.set_policy('isolate', 'EE', False)
check('unknown department rejected', app.set_policy('block', 'XX', True) is False)
for dp in dps.values(): dp.take()
# 9 unauthorised pair and TTL expiry are dropped
app.allowed.discard(('CS', 'ADMIN')); app.allowed.discard(('ADMIN', 'CS'))
f, o = pin(dps[2], 1, icmp_echo(H['cs1']['mac'], GW, H['cs1']['ip'], H['ad1']['ip']))
check('unauthorised CS->ADMIN not routed', not f and not o)
f, o = pin(dps[2], 1, icmp_echo(H['cs1']['mac'], GW, H['cs1']['ip'], H['ee1']['ip'], ttl=1))
check('ttl=1 packet dropped', not f and not o)
# 10 next-hop table
check('next hops: s1->cs1 port1, s1->ee2 port2, s3->ad1 port4', (app.next_port(1, 'cs1'), app.next_port(1, 'ee2'), app.next_port(3, 'ad1')) == (1, 2, 4))
# 11 REST handler
api = C.PolicyAPI(None, None, {'app': app}); r = Obj(); r.method = 'PUT'
resp = api.change(r, 'block', 'ee'); check('REST PUT block ee -> 200 + state', resp.status_code == 200 and b'EE' in resp.body)
r.method = 'DELETE'; resp = api.change(r, 'block', 'ee'); check('REST DELETE restores', b'"blocked": []' in resp.body)
print('ALL PASSED' if ok else 'SOME FAILED'); sys.exit(0 if ok else 1)
