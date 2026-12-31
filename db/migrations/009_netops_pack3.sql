-- 009: NetOps families from missions3.js (nb1-nb3, nt1-nt3), missing from the catalog since 0e65faf
INSERT OR IGNORE INTO catalog (fam, dom, kind, topic, dif, lv, dif0, lv0) VALUES
  ('nb1', 'net', 'build', 'new access switch: management VLAN, SVI, default gateway, SSH', 2, 1, 2, 1),
  ('nb2', 'net', 'build', 'new team desks: access ports, VLAN, DHCP for new PCs', 2, 1, 2, 1),
  ('nt1', 'net', 'incident', 'one PC cannot reach anything after moving desks: gateway, network or mask', 1, 1, 1, 1),
  ('nt2', 'net', 'incident', 'branch has no internet after a change: route, next hop, NAT inside or ACL', 3, 2, 3, 2),
  ('nt3', 'net', 'incident', 'switch unmanageable for NMS: SVI, gateway, trunk, RSA keys or vty transport', 3, 2, 3, 2),
  ('nb3', 'net', 'build', 'backup WAN circuit: floating static route and failover test', 4, 3, 4, 3);
