///|
test "published network primitives for two independent consumers" {
  assert_eq(@fw.version(), "moon-fwcheck 0.3.0")
  let subnet = @fw.IpRange::parse_cidr("192.0.2.0/24").unwrap()
  let host = @fw.IpRange::parse_cidr("192.0.2.10/32").unwrap()
  let other = @fw.IpRange::parse_cidr("203.0.113.9/32").unwrap()
  let v6 = @fw.IpRange::parse_cidr("2001:db8::/32").unwrap()
  assert_true(subnet.contains(host))
  assert_false(subnet.overlaps(other))
  assert_false(subnet.overlaps(v6))
  assert_true(v6.contains(@fw.IpRange::parse_cidr("2001:db8::10/128").unwrap()))
  let ports = @fw.PortSet::parse_list("22,443").unwrap()
  assert_true(ports.contains_port(22))
  assert_false(ports.contains_port(6379))
  let space = @fw.MatchSpace::from_port_sets(
    subnet,
    @fw.IpRange::any_v4(),
    Tcp,
    @fw.PortSet::any(),
    ports,
  ).unwrap()
  let src = @fw.Ipv4Addr::parse("192.0.2.10").unwrap()
  let dst = @fw.Ipv4Addr::parse("198.51.100.20").unwrap()
  assert_true(space.matches_v4(src, dst, Tcp, 42000, 22))
  assert_false(space.matches_v4(src, dst, Udp, 42000, 22))
}
