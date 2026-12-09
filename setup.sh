#!/bin/bash
# Starts Open vSwitch in userspace mode (run once per Codespace session)
sudo service openvswitch-switch start
sudo ovs-vswitchd --pidfile --detach --log-file
pgrep -a ovs-vswitchd || echo "WARNING: ovs-vswitchd not running"
sudo ovs-vsctl show
