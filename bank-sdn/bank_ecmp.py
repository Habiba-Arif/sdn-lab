"""Bank SDN controller (Phase 4): proactive leaf-spine forwarding with ECMP.

 - table 0 (leaves): Phase 2 segmentation / remittance policy
 - table 1: forwarding. Leaves send remote traffic to a SELECT group
   (one bucket per usable spine); spines forward by destination MAC.
 - ARP is answered by the controller (no flooding, so no loops).
 - Port-status events remove dead spines from the groups (failover).
 - ecmp.json {"mode": "ecmp" | "single"} is re-read every second.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER,
                                    set_ev_cls)
from ryu.lib import hub
from ryu.lib.packet import arp, ether_types, ethernet, packet
from ryu.ofproto import ofproto_v1_3

import fabric
from policy_rules import KNOWN_HOSTS, is_gateway, verdict

MODE_FILE = os.path.join(HERE, 'ecmp.json')
ACL_TABLE = 0
FWD_TABLE = 1
DROP_PRIORITY = 100
ALLOW_PRIORITY = 110
NAMES = {1: 'spine A', 6: 'spine B', 2: 'HQ', 3: 'DC', 4: 'B1', 5: 'B2'}


class BankEcmp(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(BankEcmp, self).__init__(*args, **kwargs)
        self.dps = {}
        self.groups = set()      # (dpid, group_id) already installed
        self.reports = set()     # (leaf, spine, end) link-down reports
        self.mode = 'ecmp'
        self.mode = self._read_mode()
        self.ip2mac = dict((fabric.HOST_IP[h], fabric.host_mac(h))
                           for h in fabric.HOST_IP)
        hub.spawn(self._watch_mode)

    # ---------- helpers ----------
    def _read_mode(self):
        try:
            with open(MODE_FILE) as f:
                return json.load(f).get('mode', 'ecmp')
        except Exception as e:
            self.logger.warning('Could not read ecmp.json: %s', e)
            return self.mode

    def _flow(self, dp, table, prio, match, actions=None, goto=None):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = []
        if actions is not None:
            inst.append(parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS, actions))
        if goto is not None:
            inst.append(parser.OFPInstructionGotoTable(goto))
        dp.send_msg(parser.OFPFlowMod(datapath=dp, table_id=table,
                                      priority=prio, match=match,
                                      instructions=inst))

    def _group(self, dp, gid, ports):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        cmd = (ofp.OFPGC_MODIFY if (dp.id, gid) in self.groups
               else ofp.OFPGC_ADD)
        buckets = [parser.OFPBucket(
            weight=1, watch_port=p, watch_group=ofp.OFPG_ANY,
            actions=[parser.OFPActionOutput(p)]) for p in ports]
        dp.send_msg(parser.OFPGroupMod(dp, cmd, ofp.OFPGT_SELECT, gid,
                                       buckets))
        self.groups.add((dp.id, gid))

    def _down(self, leaf, spine):
        return any(r[0] == leaf and r[1] == spine for r in self.reports)

    def _ports_for(self, leaf, dst):
        usable = [s for s in fabric.SPINES
                  if not self._down(leaf, s) and not self._down(dst, s)]
        if self.mode == 'single':
            usable = usable[:1]
        return [fabric.uplink_port(s) for s in usable]

    def _program_groups(self, dp):
        for dst in fabric.LEAVES:
            if dst != dp.id:
                self._group(dp, dst, self._ports_for(dp.id, dst))

    def _reprogram_all(self):
        for dp in list(self.dps.values()):
            if dp.id in fabric.LEAVES:
                self._program_groups(dp)

    def _acl(self, dp):
        parser = dp.ofproto_parser
        n = 0
        for a in KNOWN_HOSTS:
            for b in KNOWN_HOSTS:
                if a == b:
                    continue
                v = verdict(a, b)
                if v == 'allow':
                    continue
                base = dict(eth_type=0x0800, ipv4_src=a, ipv4_dst=b)
                self._flow(dp, ACL_TABLE, DROP_PRIORITY,
                           parser.OFPMatch(**base))
                n += 1
                if v == 'tcp443':
                    port = ({'tcp_dst': 443} if is_gateway(b)
                            else {'tcp_src': 443})
                    self._flow(dp, ACL_TABLE, ALLOW_PRIORITY,
                               parser.OFPMatch(**dict(base, ip_proto=6,
                                                      **port)),
                               goto=FWD_TABLE)
        return n

    # ---------- switch connects ----------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_connected(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        self.dps[dp.id] = dp
        self.groups = set(g for g in self.groups if g[0] != dp.id)

        # clean slate: the switch may still hold state from an old run
        dp.send_msg(parser.OFPFlowMod(
            datapath=dp, table_id=ofp.OFPTT_ALL, command=ofp.OFPFC_DELETE,
            out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
            match=parser.OFPMatch()))
        dp.send_msg(parser.OFPGroupMod(dp, ofp.OFPGC_DELETE,
                                       ofp.OFPGT_ALL, ofp.OFPG_ALL))

        # table 0 miss -> table 1
        self._flow(dp, ACL_TABLE, 0, parser.OFPMatch(), goto=FWD_TABLE)

        if dp.id in fabric.SPINES:
            for h in fabric.HOST_LEAF:
                out = fabric.spine_port(fabric.HOST_LEAF[h])
                self._flow(dp, FWD_TABLE, 20,
                           parser.OFPMatch(eth_dst=fabric.host_mac(h)),
                           actions=[parser.OFPActionOutput(out)])
            self.logger.info('SWITCH: dpid=%s (%s) connected, %d host routes',
                             dp.id, NAMES.get(dp.id), len(fabric.HOST_LEAF))
        else:
            n = self._acl(dp)
            self._flow(dp, FWD_TABLE, 10,
                       parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP),
                       actions=[parser.OFPActionOutput(
                           ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
            self._program_groups(dp)
            for h in fabric.HOST_LEAF:
                dst_leaf = fabric.HOST_LEAF[h]
                if dst_leaf == dp.id:
                    acts = [parser.OFPActionOutput(fabric.host_port(h))]
                else:
                    acts = [parser.OFPActionGroup(dst_leaf)]
                self._flow(dp, FWD_TABLE, 20,
                           parser.OFPMatch(eth_dst=fabric.host_mac(h)),
                           actions=acts)
            self.logger.info(
                'SWITCH: dpid=%s (%s) connected, %d ACL drop rules, '
                'mode=%s', dp.id, NAMES.get(dp.id), n, self.mode)
        dp.send_msg(parser.OFPPortDescStatsRequest(dp, 0))

    # ---------- proxy ARP ----------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        parser = dp.ofproto_parser
        ofp = dp.ofproto
        pkt = packet.Packet(msg.data)
        a = pkt.get_protocol(arp.arp)
        if a is None or a.opcode != arp.ARP_REQUEST:
            return
        mac = self.ip2mac.get(a.dst_ip)
        if mac is None:
            return
        e = ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP,
                              dst=a.src_mac, src=mac)
        r = arp.arp(opcode=arp.ARP_REPLY, src_mac=mac, src_ip=a.dst_ip,
                    dst_mac=a.src_mac, dst_ip=a.src_ip)
        p = packet.Packet()
        p.add_protocol(e)
        p.add_protocol(r)
        p.serialize()
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER,
            actions=[parser.OFPActionOutput(msg.match['in_port'])],
            data=p.data))

    # ---------- link state ----------
    def _update_port(self, dp, port_no, is_down):
        if dp.id in fabric.LEAVES and port_no in (1, 2):
            key = (dp.id, fabric.SPINES[port_no - 1], 'leaf')
        elif dp.id in fabric.SPINES and 1 <= port_no <= len(fabric.LEAVES):
            key = (fabric.LEAVES[port_no - 1], dp.id, 'spine')
        else:
            return
        if (key in self.reports) == is_down:
            return
        if is_down:
            self.reports.add(key)
        else:
            self.reports.discard(key)
        self.logger.info('LINK: leaf s%s <-> spine s%s %s (reported by %s)',
                         key[0], key[1], 'DOWN' if is_down else 'UP', key[2])
        self._reprogram_all()
        self.logger.info('FAILOVER: groups recomputed (mode=%s)', self.mode)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        p = ev.msg.desc
        down = bool(p.state & ofp.OFPPS_LINK_DOWN) or \
            bool(p.config & ofp.OFPPC_PORT_DOWN)
        self._update_port(dp, p.port_no, down)

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        for p in ev.msg.body:
            down = bool(p.state & ofp.OFPPS_LINK_DOWN) or \
                bool(p.config & ofp.OFPPC_PORT_DOWN)
            self._update_port(dp, p.port_no, down)

    # ---------- ECMP on/off ----------
    def _watch_mode(self):
        while True:
            hub.sleep(1)
            new = self._read_mode()
            if new != self.mode:
                self.logger.info('MODE: %s -> %s', self.mode, new)
                self.mode = new
                self._reprogram_all()
