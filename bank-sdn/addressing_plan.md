# Bank SDN - Addressing Plan (scaled-down emulation)

## Segments
| Segment   | VLAN | VNI   | Third octet | Trust           |
|-----------|------|-------|-------------|-----------------|
| ATM       | 10   | 10010 | 10          | Controlled      |
| Staff     | 20   | 10020 | 20          | Trusted         |
| Guest     | 30   | 10030 | 30          | Untrusted       |
| Payment   | 40   | 10040 | 40          | Highest         |
| Remittance| 50   | 10050 | 50          | High (added)    |

## Sites
HQ = 1, DC = 2, B1 = 11, B2 = 12 (B3-B5 = 13-15 reserved)
Host addresses: 10.<site>.<vlan>.<host>  (mask /8 in emulation: one L2 domain)

## Hosts
| Host | Site | Segment    | IP          | Switch |
|------|------|------------|-------------|--------|
| h1   | HQ   | Staff      | 10.1.20.11  | s2     |
| h2   | DC   | Payment    | 10.2.40.11  | s3     |
| h3   | DC   | Remittance (gateway) | 10.2.50.11 | s3 |
| h4   | B1   | ATM        | 10.11.10.11 | s4     |
| h5   | B1   | Guest      | 10.11.30.11 | s4     |
| h6   | B1   | Remittance (terminal) | 10.11.50.11 | s4 |
| h7   | B2   | ATM        | 10.12.10.11 | s5     |
| h8   | B2   | Guest      | 10.12.30.11 | s5     |

## Switches and links (loop-free in Phase 0)
| Link        | Bandwidth | Delay |
|-------------|-----------|-------|
| s1(core)-s2 (HQ) | 100 Mbps | 5 ms  |
| s1-s3 (DC)       | 100 Mbps | 5 ms  |
| s1-s4 (B1)       | 100 Mbps | 10 ms |
| s1-s5 (B2)       | 100 Mbps | 10 ms |
| host-access links| 100 Mbps | 1 ms  |

Controller: Ryu on 127.0.0.1:6633, OpenFlow 1.3.
