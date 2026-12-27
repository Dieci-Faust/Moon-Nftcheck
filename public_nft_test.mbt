///|
/// Synthetic policies and local expectations. The IDs refer to the input
/// features in nftables 1.1.3 tests, not to upstream packet verdicts.
test "N1 IPv4 source prefix covers both endpoints of a /31" {
  let text =
    #|table ip sites {
    #|  chain incoming {
    #|    type filter hook input priority 0; policy accept;
    #|    ip saddr 198.51.100.14/31 drop
    #|  }
    #|}
  let packets = compat_sources([
    "198.51.100.13", "198.51.100.14", "198.51.100.15", "198.51.100.16",
  ])
  let rows = @moon_nftcheck.parse_nft(text).evaluate(packets)
  assert_eq(rows.map(row => row.nft.to_string()), [
    "ACCEPT policy L3", "DROP rule L4", "DROP rule L4", "ACCEPT policy L3",
  ])
}

///|
test "N2 swapping TCP ports falls through to the default policy" {
  let text =
    #|table ip services {
    #|  chain incoming {
    #|    type filter hook input priority filter; policy drop;
    #|    tcp dport 8443 accept
    #|  }
    #|}
  let packets =
    #|[
    #|  {"src":"192.0.2.31","dst":"203.0.113.9","proto":"tcp","sport":53000,"dport":8443},
    #|  {"src":"192.0.2.31","dst":"203.0.113.9","proto":"tcp","sport":8443,"dport":53000}
    #|]
  let rows = @moon_nftcheck.parse_nft(text).evaluate(packets)
  assert_eq(rows.map(row => row.nft.to_string()), [
    "ACCEPT rule L4", "DROP policy L3",
  ])
}

///|
test "N3 connection state after a same-line drop still blocks evaluation" {
  let text =
    #|table ip sessions {
    #|  chain incoming {
    #|    type filter hook input priority 0; policy drop;
    #|    drop; ct state established accept
    #|  }
    #|}
  assert_true(nft_issue(text) is Unsupported("nft:4:11", _))
}

///|
test "N4 a priority offset cannot silently resolve to filter" {
  let text =
    #|table ip order {
    #|  chain incoming {
    #|    type filter hook input priority filter - 7; policy accept;
    #|  }
    #|}
  assert_true(nft_issue(text) is Unsupported("nft:3:5", _))
}
