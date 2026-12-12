"""Shared fabric layout (pure Python: used by controller, topology, tests).

         s1 (spine A)           s6 (spine B)
        /   |    |   \         /   |    |   \
      s2   s3   s4   s5      s2   s3   s4   s5      (leaves)
     (HQ) (DC) (B1) (B2)

Leaf ports: 1 = uplink to s1, 2 = uplink to s6, 3.. = hosts
Spine ports: 1..4 = leaves s2..s5
"""
SPINES = [1, 6]
LEAVES = [2, 3, 4, 5]

HOST_LEAF = {'h1': 2, 'h2': 3, 'h3': 3, 'h4': 4,
             'h5': 4, 'h6': 4, 'h7': 5, 'h8': 5}
HOST_IP = {'h1': '10.1.20.11', 'h2': '10.2.40.11', 'h3': '10.2.50.11',
           'h4': '10.11.10.11', 'h5': '10.11.30.11', 'h6': '10.11.50.11',
           'h7': '10.12.10.11', 'h8': '10.12.30.11'}


def host_mac(name):
    return '00:00:00:00:00:%02x' % int(name[1:])


def host_port(name):
    leaf = HOST_LEAF[name]
    mates = sorted((h for h in HOST_LEAF if HOST_LEAF[h] == leaf),
                   key=lambda h: int(h[1:]))
    return 3 + mates.index(name)


def uplink_port(spine):
    return SPINES.index(spine) + 1


def spine_port(leaf):
    return LEAVES.index(leaf) + 1
