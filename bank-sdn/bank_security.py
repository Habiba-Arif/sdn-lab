"""Bank SDN controller (Phase 5): security layer on the Phase 4 fabric.

Leaf pipeline:
  table 0  anti-spoofing (host port may only send its own MAC/IP/ARP)
  table 1  quarantine drops, Guest rate-limit meter, Guest scan sensor
  table 2  segmentation / remittance ACL (Phase 2)
  table 3  forwarding with ECMP (Phase 4)
Detection (scan, flood) covers the untrusted Guest segment.
"""
import json
import os
import sys
import time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER,
                                    set_ev_cls)
from ryu.lib import hub
from ryu.lib.packet import ipv4, packet, tcp

import bank_ecmp

# shift the Phase 4 pipeline (bank_ecmp reads these globals at call time)
bank_ecmp.ACL_TABLE = 2
bank_ecmp.FWD_TABLE = 3

import fabric
from bank_ecmp import BankEcmp
from policy_rules import seg_of

SECURITY_FILE = os.path.join(HERE, 'security.json')
AUDIT_FILE = os.path.join(HERE, 'audit.log')

SERVICE_PORTS = [80, 443, 5001, 8000, 8080]   # Guest services (not sensed)
GUEST_METER = 1
Q_TABLE, Q_PRIORITY = 1, 200
QUARANTINE_SECS = 60
SCAN_PORTS = 15          # distinct TCP ports ...
SCAN_WINDOW = 10         # ... within this many seconds
FLOOD_PPS = 8000         # packets/s from one Guest host port
POLL_SECS = 2

AUDIT_KINDS = {(0, 125): 'SPOOF_BLOCKED',
               (1, Q_PRIORITY): 'QUARANTINE_DROP',
               (2, 100): 'ACL_BLOCKED'}


class BankSecurity(BankEcmp):
    def __init__(self, *args, **kwargs):
        super(BankSecurity, self).__init__(*args, **kwargs)
        self.limit_kbps = 10000
        self.limit_kbps = self._read_limit()
        self.quarantined = {}
        self.lifted = set()
        self.syns = defaultdict(list)
        self.prev_rx = {}
        self.last_pkts = {}
        self.guest_port = {}
        for h, ip in fabric.HOST_IP.items():
            if seg_of(ip) == 'Guest':
                self.guest_port[(fabric.HOST_LEAF[h],
                                 fabric.host_port(h))] = ip
        hub.spawn(self._poll)
        hub.spawn(self._watch_security)

    # ---------- audit log ----------
    def audit(self, event, detail):
        line = '%s | %-17s | %s' % (time.strftime('%Y-%m-%d %H:%M:%S'),
                                    event, detail)
        self.logger.info('AUDIT: %s', line)
        try:
            with open(AUDIT_FILE, 'a') as f:
                f.write(line + '\n')
        except IOError as e:
            self.logger.warning('audit write failed: %s', e)

    # ---------- meter (Guest rate limit) ----------
    def _read_limit(self):
        try:
            with open(SECURITY_FILE) as f:
                return int(json.load(f).get('guest_limit_kbps', 10000))
        except Exception as e:
            self.logger.warning('Could not read security.json: %s', e)
            return self.limit_kbps

    def _rate(self):
        return self.limit_kbps if self.limit_kbps > 0 else 1000000

    def _meter(self, dp, command):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        rate = self._rate()
        band = parser.OFPMeterBandDrop(rate=rate,
                                       burst_size=max(rate // 10, 100))
        dp.send_msg(parser.OFPMeterMod(
            datapath=dp, command=command, flags=ofp.OFPMF_KBPS,
            meter_id=GUEST_METER, bands=[band]))

    def _flow_meter(self, dp, prio, match, copy=False):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionMeter(GUEST_METER)]
        if copy:
            inst.append(parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, 128)]))
        inst.append(parser.OFPInstructionGotoTable(bank_ecmp.ACL_TABLE))
        dp.send_msg(parser.OFPFlowMod(datapath=dp, table_id=Q_TABLE,
                                      priority=prio, match=match,
                                      instructions=inst))

    # ---------- switch connects ----------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def zz_security_switch_connected(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        # pass-through for tables 0 and 1 (on spines too)
        self._flow(dp, 0, 0, parser.OFPMatch(), goto=1)
        self._flow(dp, 1, 0, parser.OFPMatch(), goto=bank_ecmp.ACL_TABLE)
        if dp.id not in fabric.LEAVES:
            return

        dp.send_msg(parser.OFPMeterMod(
            datapath=dp, command=ofp.OFPMC_DELETE, flags=ofp.OFPMF_KBPS,
            meter_id=ofp.OFPM_ALL, bands=[]))
        self._meter(dp, ofp.OFPMC_ADD)

        bound = 0
        for h, leaf in fabric.HOST_LEAF.items():
            if leaf != dp.id:
                continue
            port, mac, ip = (fabric.host_port(h), fabric.host_mac(h),
                             fabric.HOST_IP[h])
            # anti-spoofing: only the bound identity may leave this port
            self._flow(dp, 0, 130, parser.OFPMatch(
                in_port=port, eth_type=0x0800, eth_src=mac, ipv4_src=ip),
                goto=1)
            self._flow(dp, 0, 130, parser.OFPMatch(
                in_port=port, eth_type=0x0806, eth_src=mac, arp_spa=ip),
                goto=1)
            self._flow(dp, 0, 125,
                       parser.OFPMatch(in_port=port, eth_type=0x0800))
            self._flow(dp, 0, 125,
                       parser.OFPMatch(in_port=port, eth_type=0x0806))
            bound += 1
            if seg_of(ip) != 'Guest':
                continue
            # Guest: meter everything, sense TCP to non-service ports
            base = dict(in_port=port, eth_type=0x0800)
            for p in SERVICE_PORTS:
                for fld in ('tcp_dst', 'tcp_src'):
                    self._flow_meter(dp, 98, parser.OFPMatch(
                        ip_proto=6, **dict(base, **{fld: p})))
            self._flow_meter(dp, 95, parser.OFPMatch(ip_proto=6, **base),
                             copy=True)
            self._flow_meter(dp, 90, parser.OFPMatch(**base))
        self.logger.info('SECURITY: dpid=%s (%s) %d hosts bound, guest '
                         'limit %s kbps', dp.id, bank_ecmp.NAMES.get(dp.id),
                         bound, self.limit_kbps)

    # ---------- scan detection (SYN copies from the Guest sensor) ----------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def zz_security_packet_in(self, ev):
        pkt = packet.Packet(ev.msg.data)
        ip4 = pkt.get_protocol(ipv4.ipv4)
        t = pkt.get_protocol(tcp.tcp)
        if ip4 is None or t is None:
            return
        if not (t.bits & 0x02) or (t.bits & 0x10):      # SYN without ACK
            return
        now = time.time()
        recent = [e for e in self.syns[ip4.src] if now - e[0] <= SCAN_WINDOW]
        recent.append((now, t.dst_port))
        self.syns[ip4.src] = recent
        ports = set(p for _, p in recent)
        if len(ports) >= SCAN_PORTS:
            self._quarantine(ip4.src, 'SCAN_DETECTED',
                             '%d distinct TCP ports in %d s'
                             % (len(ports), SCAN_WINDOW))

    # ---------- quarantine ----------
    def _quarantine(self, ip, event, detail):
        now = time.time()
        if self.quarantined.get(ip, 0) > now:
            return
        self.quarantined[ip] = now + QUARANTINE_SECS
        self.lifted.discard(ip)
        self.syns.pop(ip, None)
        for dp in list(self.dps.values()):
            if dp.id not in fabric.LEAVES:
                continue
            ofp, parser = dp.ofproto, dp.ofproto_parser
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, table_id=Q_TABLE, priority=Q_PRIORITY,
                match=parser.OFPMatch(eth_type=0x0800, ipv4_src=ip),
                instructions=[], hard_timeout=QUARANTINE_SECS,
                flags=ofp.OFPFF_SEND_FLOW_REM))
        self.audit(event, 'src=%s %s' % (ip, detail))
        self.audit('QUARANTINE', 'src=%s dropped on all leaf switches for '
                   '%d s' % (ip, QUARANTINE_SECS))

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def zz_security_flow_removed(self, ev):
        msg = ev.msg
        if msg.table_id != Q_TABLE or msg.priority != Q_PRIORITY:
            return
        ip = dict(msg.match.items()).get('ipv4_src')
        if ip in self.lifted:
            return
        self.lifted.add(ip)
        self.audit('QUARANTINE_LIFTED', 'src=%s (timeout expired)' % ip)

    # ---------- periodic monitoring ----------
    def _poll(self):
        while True:
            hub.sleep(POLL_SECS)
            for dp in list(self.dps.values()):
                if dp.id not in fabric.LEAVES:
                    continue
                ofp, parser = dp.ofproto, dp.ofproto_parser
                try:
                    dp.send_msg(parser.OFPPortStatsRequest(
                        dp, 0, ofp.OFPP_ANY))
                    dp.send_msg(parser.OFPFlowStatsRequest(
                        dp, 0, ofp.OFPTT_ALL, ofp.OFPP_ANY, ofp.OFPG_ANY,
                        0, 0, parser.OFPMatch()))
                except Exception as e:
                    self.logger.warning('poll failed: %s', e)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def zz_security_port_stats(self, ev):
        dp = ev.msg.datapath
        now = time.time()
        for st in ev.msg.body:
            key = (dp.id, st.port_no)
            ip = self.guest_port.get(key)
            if ip is None:
                continue
            prev = self.prev_rx.get(key)
            self.prev_rx[key] = (now, st.rx_packets)
            if prev is None or now - prev[0] < 0.5:
                continue
            pps = (st.rx_packets - prev[1]) / (now - prev[0])
            if pps >= FLOOD_PPS:
                self._quarantine(ip, 'FLOOD_DETECTED',
                                 '%.0f packets/s on s%d port %d'
                                 % (pps, dp.id, st.port_no))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def zz_security_flow_stats(self, ev):
        dp = ev.msg.datapath
        for st in ev.msg.body:
            kind = AUDIT_KINDS.get((st.table_id, st.priority))
            if kind is None or st.instructions:
                continue
            f = dict(st.match.items())
            key = (dp.id, st.table_id, st.priority, repr(sorted(f.items())))
            last = self.last_pkts.get(key, 0)
            self.last_pkts[key] = st.packet_count
            if st.packet_count <= last:
                continue
            if kind == 'ACL_BLOCKED':
                what = 'src=%s dst=%s' % (f.get('ipv4_src'),
                                          f.get('ipv4_dst'))
            elif kind == 'SPOOF_BLOCKED':
                what = 'host port %s sent a forged identity' % f.get('in_port')
            else:
                what = 'src=%s' % f.get('ipv4_src')
            self.audit(kind, '%s +%d packets (s%d)'
                       % (what, st.packet_count - last, dp.id))

    def _watch_security(self):
        while True:
            hub.sleep(1)
            new = self._read_limit()
            if new == self.limit_kbps:
                continue
            self.limit_kbps = new
            for dp in list(self.dps.values()):
                if dp.id in fabric.LEAVES:
                    self._meter(dp, dp.ofproto.OFPMC_MODIFY)
            self.audit('POLICY_CHANGE', 'Guest rate limit now %s' %
                       ('off' if new <= 0 else '%d kbps' % new))
