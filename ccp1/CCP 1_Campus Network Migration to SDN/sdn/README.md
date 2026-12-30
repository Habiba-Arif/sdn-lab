# CCP 1 - SDN half (Open vSwitch + Ryu, OpenFlow 1.3)

Files
  campus_config.json   departments, VLANs, hosts, links (single source of truth, no flows)
  campus_ryu.py        Ryu controller: VLAN pipeline, ARP proxy, inter-VLAN routing, REST policy
  campus_topo.py       Mininet topology (same 6 hosts, 3 switches) + automatic test suite
  offline_logic_test.py  simulated-packet check of the controller logic (20 checks, no Mininet)

## Run (Codespace)
Terminal 1 (controller):
  source ~/ryu-lab/ryu-venv/bin/activate
  sudo mn -c
  cd /workspaces/sdn-lab/ccp1/sdn
  ryu-manager campus_ryu.py

Terminal 2 (network + tests):
  cd /workspaces/sdn-lab/ccp1/sdn
  ./../../setup.sh            # only if your earlier labs used it to start ovs-vswitchd; else skip
  sudo python3 campus_topo.py --test

Interactive instead of --test:
  sudo python3 campus_topo.py       # then: pingall, cs1 ping -c3 ee1
  curl -X PUT    http://127.0.0.1:8080/policy/block/EE      # block department EE
  curl -X DELETE http://127.0.0.1:8080/policy/block/EE      # restore
  curl -X PUT    http://127.0.0.1:8080/policy/isolate/EE    # isolate (like legacy Method B)
  curl http://127.0.0.1:8080/policy                         # current state
