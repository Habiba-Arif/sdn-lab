"""CCP 1 - VLAN-aware campus controller (Ryu, OpenFlow 1.3).

Every flow is installed by this application; nothing is typed with ovs-ofctl.

Pipeline
  table 0  ingress : untagged frames on an access port get the department VLAN;
                     tagged frames are accepted only on trunks, for known VLANs
  table 1  policy  : department block / isolate rules (added and removed by REST)
  table 2  forward : per-(VLAN, MAC) forwarding and inter-VLAN routing;
                     the table-miss sends the packet to the controller

REST API (port 8080)
  GET    /policy
  PUT    /policy/block/<DEPT>      DELETE  /policy/block/<DEPT>     inter-department traffic
  PUT    /policy/isolate/<DEPT>    DELETE  /policy/isolate/<DEPT>   whole department
"""
import json
import os
from collections import deque

from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import arp, ether_types, ethernet, ipv4, packet, vlan
from ryu.ofproto import ofproto_v1_3
from webob import Response

T_INGRESS, T_POLICY, T_FORWARD = 0, 1, 2
IDLE_TIMEOUT = 300
COOKIE_BLOCK, COOKIE_ISOLATE = 0xB000, 0xC000
ALL_COOKIES = 0xFFFFFFFFFFFFFFFF


class CampusSDN(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(CampusSDN, self).__init__(*args, **kwargs)
        default = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'campus_config.json')
        with open(os.environ.get('CAMPUS_CONFIG', default)) as f:
            cfg = json.load(f)
        self.gw_mac = cfg['gateway_mac']
        self.depts = cfg['departments']
        self.vlan_dept = dict((d['vlan'], n) for n, d in self.depts.items())
        self.allowed = set()
        for a, b in cfg['allowed_pairs']:
            self.allowed.add((a, b))
            self.allowed.add((b, a))
        self.hosts = {}
        for name, h in cfg['hosts'].items():
            h = dict(h)
            h['name'] = name
            h['vlan'] = self.depts[h['dept']]['vlan']
            self.hosts[name] = h
        self.ip_host = dict((h['ip'], h) for h in self.hosts.values())
        self.mac_host = dict((h['mac'], h) for h in self.hosts.values())
        self.vlans = sorted(d['vlan'] for d in self.depts.values())
        self.access = {}   # (dpid, port) -> vlan
        self.trunks = {}   # dpid -> set of trunk ports
        self.adj = {}      # dpid -> {port: neighbour dpid}
        for h in self.hosts.values():
            self.access[(h['switch'], h['port'])] = h['vlan']
        for link in cfg['switch_links']:
            for s, p, n in ((link['a'], link['a_port'], link['b']),
                            (link['b'], link['b_port'], link['a'])):
                self.trunks.setdefault(s, set()).add(p)
                self.adj.setdefault(s, {})[p] = n
        self.dps = {}
        self.mac_table = {}
        self.blocked = set()
        self.isolated = set()
        kwargs['wsgi'].register(PolicyAPI, {'app': self})

    # ------------------------------------------------------------ helpers
    def add_flow(self, dp, table, priority, match, actions=None, goto=None,
                 idle=0, cookie=0):
        p = dp.ofproto_parser
        ofp = dp.ofproto
        inst = []
        if actions:
            inst.append(p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions))
        if goto is not None:
            inst.append(p.OFPInstructionGotoTable(goto))
        dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=table, priority=priority,
                                 match=match, instructions=inst,
                                 idle_timeout=idle, cookie=cookie))

    def present(self, vid):
        return ofproto_v1_3.OFPVID_PRESENT | vid

    def out_actions(self, dp, port, vid):
        """Deliver an UNTAGGED frame of VLAN vid out of port."""
        p = dp.ofproto_parser
        if port in self.trunks.get(dp.id, ()):
            return [p.OFPActionPushVlan(ether_types.ETH_TYPE_8021Q),
                    p.OFPActionSetField(vlan_vid=self.present(vid)),
                    p.OFPActionOutput(port)]
        return [p.OFPActionOutput(port)]

    def flood_ports(self, dpid, vid, in_port):
        ports = [port for (s, port), v in self.access.items() if s == dpid and v == vid]
        ports += list(self.trunks.get(dpid, ()))
        return sorted(set(ports) - set([in_port]))

    def send_raw(self, dp, actions, data):
        p = dp.ofproto_parser
        ofp = dp.ofproto
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                                   in_port=ofp.OFPP_CONTROLLER,
                                   actions=actions, data=data))

    def untagged(self, pkt, eth_src=None, eth_dst=None):
        """Serialise the packet without its VLAN header (optionally rewriting MACs)."""
        eth = pkt.get_protocol(ethernet.ethernet)
        tag = pkt.get_protocol(vlan.vlan)
        out = packet.Packet()
        out.add_protocol(ethernet.ethernet(
            dst=eth_dst or eth.dst, src=eth_src or eth.src,
            ethertype=tag.ethertype if tag else eth.ethertype))
        for proto in pkt.protocols:
            if isinstance(proto, (ethernet.ethernet, vlan.vlan)):
                continue
            out.add_protocol(proto)
        out.serialize()
        return out.data

    def next_port(self, dpid, hostname):
        """Output port on switch dpid that leads towards the host."""
        h = self.hosts[hostname]
        target = h['switch']
        if dpid == target:
            return h['port']
        prev = {dpid: None}
        queue = deque([dpid])
        while queue:
            s = queue.popleft()
            for port, nb in self.adj.get(s, {}).items():
                if nb not in prev:
                    prev[nb] = (s, port)
                    queue.append(nb)
        if target not in prev:
            return None
        node = target
        while prev[node][0] != dpid:
            node = prev[node][0]
        return prev[node][1]

    # ------------------------------------------------------------ pipeline
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features_handler(self, ev):
        dp = ev.msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        self.dps[dp.id] = dp
        self.mac_table[dp.id] = {}
        dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=ofp.OFPTT_ALL,
                                 command=ofp.OFPFC_DELETE, out_port=ofp.OFPP_ANY,
                                 out_group=ofp.OFPG_ANY, match=p.OFPMatch()))
        # table 0: VLAN classification
        for (s, port), vid in self.access.items():
            if s != dp.id:
                continue
            self.add_flow(dp, T_INGRESS, 10,
                          p.OFPMatch(in_port=port, vlan_vid=ofp.OFPVID_NONE),
                          actions=[p.OFPActionPushVlan(ether_types.ETH_TYPE_8021Q),
                                   p.OFPActionSetField(vlan_vid=self.present(vid))],
                          goto=T_POLICY)
        for port in self.trunks.get(dp.id, ()):
            for vid in self.vlans:
                self.add_flow(dp, T_INGRESS, 10,
                              p.OFPMatch(in_port=port, vlan_vid=self.present(vid)),
                              goto=T_POLICY)
        # table 1: policy, default is to continue; table 2: miss goes to the controller
        self.add_flow(dp, T_POLICY, 0, p.OFPMatch(), goto=T_FORWARD)
        self.add_flow(dp, T_FORWARD, 0, p.OFPMatch(),
                      actions=[p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        for dept in sorted(self.blocked):
            self.policy_flows(dp, dept, 'block', True)
        for dept in sorted(self.isolated):
            self.policy_flows(dp, dept, 'isolate', True)
        self.logger.info('switch %s configured', dp.id)

    # ------------------------------------------------------------ policy
    def policy_flows(self, dp, dept, mode, install):
        p = dp.ofproto_parser
        ofp = dp.ofproto
        d = self.depts[dept]
        net = (d['subnet'], d['mask'])
        base = COOKIE_BLOCK if mode == 'block' else COOKIE_ISOLATE
        cookie = base | d['vlan']
        if not install:
            dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=T_POLICY, cookie=cookie,
                                     cookie_mask=ALL_COOKIES, command=ofp.OFPFC_DELETE,
                                     out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                                     match=p.OFPMatch()))
            return
        prio = 200 if mode == 'block' else 210
        for field in ('ipv4_src', 'ipv4_dst'):
            match = p.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, eth_dst=self.gw_mac,
                               **{field: net})
            self.add_flow(dp, T_POLICY, prio, match, cookie=cookie)        # drop
        if mode == 'isolate':
            self.add_flow(dp, T_POLICY, 300,
                          p.OFPMatch(vlan_vid=self.present(d['vlan'])), cookie=cookie)

    def set_policy(self, mode, dept, on):
        if dept not in self.depts:
            return False
        target = self.blocked if mode == 'block' else self.isolated
        if on:
            target.add(dept)
        else:
            target.discard(dept)
        for dp in self.dps.values():
            self.policy_flows(dp, dept, mode, on)
        self.logger.info('policy %s %s -> %s', mode, dept, 'ON' if on else 'OFF')
        return True

    def policy_state(self):
        return {'blocked': sorted(self.blocked), 'isolated': sorted(self.isolated),
                'switches': sorted(self.dps)}

    # ------------------------------------------------------------ packet-in
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        tag = pkt.get_protocol(vlan.vlan)
        vid = tag.vid if tag else self.access.get((dp.id, in_port))
        if eth is None or vid is None:
            return
        etype = tag.ethertype if tag else eth.ethertype
        if etype in (ether_types.ETH_TYPE_LLDP, ether_types.ETH_TYPE_IPV6):
            return
        if eth.src != self.gw_mac:
            self.mac_table[dp.id][(vid, eth.src)] = in_port       # MAC learning
        a = pkt.get_protocol(arp.arp)
        if a:
            return self.handle_arp(dp, in_port, vid, pkt, eth, a)
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip and eth.dst == self.gw_mac:
            return self.handle_routed(dp, in_port, vid, pkt, eth, ip)
        self.l2_forward(dp, in_port, vid, pkt, eth)

    def flood(self, dp, in_port, vid, raw):
        for port in self.flood_ports(dp.id, vid, in_port):
            self.send_raw(dp, self.out_actions(dp, port, vid), raw)

    def handle_arp(self, dp, in_port, vid, pkt, eth, a):
        if a.opcode == arp.ARP_REQUEST:
            dept = self.vlan_dept.get(vid)
            answer = None
            if dept and a.dst_ip == self.depts[dept]['gateway']:
                answer = self.gw_mac                          # controller is the gateway
            else:
                host = self.ip_host.get(a.dst_ip)
                if host and host['vlan'] == vid:
                    answer = host['mac']                      # ARP proxy: no broadcast
            if answer:
                reply = packet.Packet()
                reply.add_protocol(ethernet.ethernet(dst=eth.src, src=answer,
                                                     ethertype=ether_types.ETH_TYPE_ARP))
                reply.add_protocol(arp.arp(opcode=arp.ARP_REPLY, src_mac=answer,
                                           src_ip=a.dst_ip, dst_mac=a.src_mac,
                                           dst_ip=a.src_ip))
                reply.serialize()
                self.send_raw(dp, self.out_actions(dp, in_port, vid), reply.data)
                return
            self.flood(dp, in_port, vid, self.untagged(pkt))
        else:
            self.l2_forward(dp, in_port, vid, pkt, eth)

    def l2_forward(self, dp, in_port, vid, pkt, eth):
        raw = self.untagged(pkt)
        if int(eth.dst.split(':')[0], 16) & 1:                 # broadcast / multicast
            return self.flood(dp, in_port, vid, raw)
        port = self.mac_table[dp.id].get((vid, eth.dst))
        if port is None:
            host = self.mac_host.get(eth.dst)
            if host and host['vlan'] == vid:
                port = self.next_port(dp.id, host['name'])
        if port is None:
            return self.flood(dp, in_port, vid, raw)
        if port == in_port:
            return
        p = dp.ofproto_parser
        out = [p.OFPActionOutput(port)]
        if port not in self.trunks.get(dp.id, ()):
            out = [p.OFPActionPopVlan()] + out
        self.add_flow(dp, T_FORWARD, 10,
                      p.OFPMatch(vlan_vid=self.present(vid), eth_dst=eth.dst),
                      actions=out, idle=IDLE_TIMEOUT)
        self.send_raw(dp, self.out_actions(dp, port, vid), raw)

    def handle_routed(self, dp, in_port, vid, pkt, eth, ip):
        src_dept = self.vlan_dept.get(vid)
        dst = self.ip_host.get(ip.dst)
        if not src_dept or not dst or ip.ttl <= 1:
            return
        if dst['dept'] == src_dept or (src_dept, dst['dept']) not in self.allowed:
            return                                              # same subnet or not authorised
        port = self.next_port(dp.id, dst['name'])
        if port is None:
            return
        p = dp.ofproto_parser
        actions = [p.OFPActionDecNwTtl(),
                   p.OFPActionSetField(eth_src=self.gw_mac),
                   p.OFPActionSetField(eth_dst=dst['mac'])]
        if port in self.trunks.get(dp.id, ()):
            actions += [p.OFPActionSetField(vlan_vid=self.present(dst['vlan']))]
        else:
            actions += [p.OFPActionPopVlan()]
        actions += [p.OFPActionOutput(port)]
        match = p.OFPMatch(vlan_vid=self.present(vid), eth_type=ether_types.ETH_TYPE_IP,
                           eth_dst=self.gw_mac, ipv4_dst=ip.dst)
        self.add_flow(dp, T_FORWARD, 20, match, actions=actions, idle=IDLE_TIMEOUT)
        ip.ttl -= 1
        ip.csum = 0                                             # recomputed on serialise
        raw = self.untagged(pkt, eth_src=self.gw_mac, eth_dst=dst['mac'])
        self.send_raw(dp, self.out_actions(dp, port, dst['vlan']), raw)


class PolicyAPI(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(PolicyAPI, self).__init__(req, link, data, **config)
        self.app = data['app']

    def _json(self, obj, status=200):
        return Response(status=status, content_type='application/json',
                        body=(json.dumps(obj) + '\n').encode('utf-8'))

    @route('policy_state', '/policy', methods=['GET'])
    def state(self, req, **kwargs):
        return self._json(self.app.policy_state())

    @route('policy_change', '/policy/{mode}/{dept}', methods=['PUT', 'DELETE'],
           requirements={'mode': 'block|isolate'})
    def change(self, req, mode, dept, **kwargs):
        if not self.app.set_policy(mode, dept.upper(), req.method == 'PUT'):
            return self._json({'error': 'unknown department'}, 404)
        return self._json(self.app.policy_state())
