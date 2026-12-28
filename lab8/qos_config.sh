#!/bin/bash
# Lab 8 QoS configurations for switch s1 (bottleneck = port toward h3, s1-eth3)
# Usage: ./qos_config.sh none|queues|meter|combined|reset  [tc]
EGRESS=s1-eth3
OF="sudo ovs-ofctl -O OpenFlow13"
MODE=$1

do_reset() {
  sudo ovs-vsctl --if-exists clear Port $EGRESS qos
  sudo ovs-vsctl --all destroy QoS
  sudo ovs-vsctl --all destroy Queue
  $OF del-meters s1
  $OF del-flows s1
  for n in 1 2 3 4; do
    $OF add-flow s1 "priority=10,dl_dst=00:00:00:00:00:0$n,actions=output:$n"
  done
}
do_bottleneck() {
  sudo ovs-vsctl set Port $EGRESS qos=@q -- --id=@q create QoS type=linux-htb other-config:max-rate=10000000
}
do_queues() {
  sudo ovs-vsctl set Port $EGRESS qos=@newqos -- --id=@newqos create QoS type=linux-htb other-config:max-rate=10000000 queues:1=@q1 queues:2=@q2 -- --id=@q1 create Queue other-config:min-rate=3000000 other-config:max-rate=5000000 -- --id=@q2 create Queue other-config:min-rate=1000000 other-config:max-rate=3000000
}
do_classify() {   # $1 = optional action prefix for the UDP rule, e.g. "meter:1,"
  $OF add-flow s1 "priority=100,in_port=1,udp,nw_dst=10.0.0.3,actions=${1}set_queue:1,output:3"
  $OF add-flow s1 "priority=100,in_port=1,icmp,nw_dst=10.0.0.3,actions=set_queue:1,output:3"
  $OF add-flow s1 "priority=100,in_port=2,tcp,nw_dst=10.0.0.3,actions=set_queue:2,output:3"
}
do_meter() {
  $OF add-meter s1 "meter=1,kbps,band=type=drop,rate=2000"
}
do_meterflow() {
  $OF add-flow s1 "priority=200,in_port=1,udp,nw_dst=10.0.0.3,actions=meter:1,output:3"
}
do_tcfix() {      # fallback: classify with tc into the HTB classes OVS created
  Q1=$(sudo tc class show dev $EGRESS | awk '/ceil 5Mbit/ {print $3; exit}')
  Q2=$(sudo tc class show dev $EGRESS | awk '/ceil 3Mbit/ {print $3; exit}')
  echo "queue 1 class = $Q1, queue 2 class = $Q2"
  [ -z "$Q1" ] || [ -z "$Q2" ] && { echo "could not find the classes; run: sudo tc class show dev $EGRESS"; return 1; }
  sudo tc filter add dev $EGRESS parent 1: protocol ip prio 1 u32 match ip src 10.0.0.1/32 flowid $Q1
  sudo tc filter add dev $EGRESS parent 1: protocol ip prio 2 u32 match ip src 10.0.0.2/32 match ip protocol 6 0xff flowid $Q2
}

set -x
case "$MODE" in
  reset)    do_reset ;;
  none)     do_reset; do_bottleneck ;;
  queues)   do_reset; do_queues; do_classify "" ;;
  meter)    do_reset; do_bottleneck; do_meter; do_meterflow ;;
  combined) do_reset; do_queues; do_meter; do_classify "meter:1," ;;
  *) set +x; echo "usage: $0 none|queues|meter|combined|reset [tc]"; exit 1 ;;
esac
[ "$2" = "tc" ] && do_tcfix
set +x
