"""Pure-Python policy logic (no Ryu/Mininet imports), shared by the
controller (bank_policy.py) and the test script (phase2_test.py)."""

SEGMENTS = {10: 'ATM', 20: 'Staff', 30: 'Guest', 40: 'Payment',
            50: 'Remittance'}
DC_SITE = 2

KNOWN_HOSTS = ['10.1.20.11', '10.2.40.11', '10.2.50.11', '10.11.10.11',
               '10.11.30.11', '10.11.50.11', '10.12.10.11', '10.12.30.11']


def seg_of(ip):
    return SEGMENTS.get(int(ip.split('.')[2]), '?')


def is_gateway(ip):
    """The remittance gateway lives in the Data Center (site 2)."""
    return seg_of(ip) == 'Remittance' and int(ip.split('.')[1]) == DC_SITE


def verdict(a, b):
    """Return 'allow', 'deny' or 'tcp443' for traffic from IP a to IP b."""
    sa, sb = seg_of(a), seg_of(b)
    if sa == sb:
        if sa == 'Remittance' and is_gateway(a) != is_gateway(b):
            return 'tcp443'          # terminal <-> gateway: TCP 443 only
        return 'allow'
    pair = {sa, sb}
    if pair in ({'ATM', 'Payment'}, {'Staff', 'Payment'}):
        return 'allow'
    if 'Remittance' in pair:
        remit, other = (a, sb) if sa == 'Remittance' else (b, sa)
        if is_gateway(remit) and other in ('Payment', 'Staff'):
            return 'allow'
    return 'deny'
