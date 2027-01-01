///|
/// Keep the source port inside the test interval even for the two misses.
fn range_packets(ports : Array[Int32]) -> String {
  let packets = ports.map(p => {
    "{\"src\":\"203.0.113.9\",\"dst\":\"198.51.100.20\",\"proto\":\"tcp\",\"sport\":8001,\"dport\":\{p}}"
  })
  "[\{packets.join(",")}]"
}

///|
fn range_chain(body : String) -> String {
  let text =
    #|table ip demo {
    #|    chain inbound {
    #|        type filter hook input priority 0; policy accept;
    #|        BODY
    #|    }
    #|}
  text.replace(old="BODY", new=body)
}

///|
test "closed range swap changes only the intersection verdict" {
  let packets = range_packets([7999, 8000, 8001, 8002, 8003])
  let span = "tcp dport 8000-8002 drop"
  let exact = "tcp dport 8001 accept"
  let before = range_chain("\{span}\n        \{exact}")
  let after = range_chain("\{exact}\n        \{span}")
  let a = @moon_nftcheck.parse_nft(before).evaluate(packets)
  let b = @moon_nftcheck.parse_nft(after).evaluate(packets)
  assert_eq(a.map(r => r.nft.to_string()), [
    "ACCEPT policy L3", "DROP rule L4", "DROP rule L4", "DROP rule L4", "ACCEPT policy L3",
  ])
  assert_eq(b.map(r => r.nft.to_string()), [
    "ACCEPT policy L3", "DROP rule L5", "ACCEPT rule L4", "DROP rule L5", "ACCEPT policy L3",
  ])
  for (text, single) in [(before, a), (after, b)] {
    let multi = @moon_nftcheck.parse_ruleset(text).evaluate(packets)
    assert_eq(
      multi.map(r => r.path[0].hits[0].decision),
      single.map(r => r.nft),
    )
    assert_eq(multi.map(r => r.verdict), single.map(r => r.nft.verdict))
    assert_eq(single.map(r => r.nft.column), [44, 9, 9, 9, 44])
  }
}

///|
test "closed range endpoints include both extremes and equal bounds" {
  let packets = range_packets([0, 1, 442, 443, 444, 65534, 65535])
  let all_ports = @moon_nftcheck.parse_nft(
    range_chain("tcp dport 0-65535 drop"),
  )
  assert_true(all_ports.evaluate(packets).all(r => r.nft.verdict is Drop))
  for port in [0, 443, 65535] {
    let one = range_chain("tcp dport \{port} drop")
    let same = range_chain("tcp dport \{port}-\{port} drop")
    assert_eq(
      @moon_nftcheck.parse_nft(same).evaluate(packets),
      @moon_nftcheck.parse_nft(one).evaluate(packets),
    )
  }
}

///|
test "closed range overlap respects source conditions and same-line order" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy drop;
    #|    tcp dport 440-450 drop; tcp dport 442-6500 accept
    #|    ip saddr 192.0.2.0/24 tcp dport 20-24 drop; tcp dport 22 accept
    #|  }
    #|}
  let rows = @moon_nftcheck.parse_nft(text).evaluate(
    sample_queries,
    iptables_v4=sample_reference,
  )
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L4:29", "DROP rule L4:5", "ACCEPT rule L5:49", "DROP rule L5:5",
  ])
  assert_eq(rows.map(r => r.iptables.unwrap().to_string()), [
    "DROP rule L7", "ACCEPT rule L6", "DROP policy L3", "ACCEPT rule L8",
  ])
  let wildcard = range_chain(
    "ip saddr 203.0.113.0/24 drop; tcp dport 20-24 accept; drop",
  )
  let stops = @moon_nftcheck.parse_nft(wildcard).evaluate(sample_queries)
  assert_eq(stops.map(r => r.nft.to_string()), [
    "DROP rule L4:9", "DROP rule L4:9", "DROP rule L4:9", "ACCEPT rule L4:39",
  ])
}

///|
test "closed range diagnostics reject a malformed last rule before evaluation" {
  for
    value in [
      "81-80", "65535-65536", "65536-65537", "0-4294967296", "-80", "80-", "80--81",
      "80-81-82", "08-90", "80-0099", "+80-81", "80-+81",
    ] {
    let bad = range_chain("accept; tcp dport \{value} drop")
    assert_true(nft_issue(bad) is Invalid("nft:4:17", _))
    assert_true(multi_input_issue(bad) is Invalid("nft:4:17", _))
  }
  for
    value in [
      "022-80", "80-0100", "0x10-32", "80-0XFF", "80 - 81", "80:81", "80-81,90",
      "http-https", "{ 80-81, 81-82 }", "$lo-81", "80-81 counter",
    ] {
    let other = range_chain("accept; tcp dport \{value} drop")
    assert_true(nft_issue(other) is Unsupported("nft:4:17", _))
  }
  let no_action = range_chain("tcp dport 80-81")
  assert_true(nft_issue(no_action) is Unsupported("nft:4", _))
  assert_true(nft_issue(range_chain("tcp dport 81-80")) is Invalid("nft:4", _))
}

///|
test "closed range tied drops retain every possible visit and only required hits" {
  let text =
    #|table ip demo {
    #|  chain first {
    #|    type filter hook input priority -10; policy drop;
    #|    tcp dport 8000-8003 accept
    #|  }
    #|  chain B {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport 8001-8002 drop
    #|  }
    #|  chain A {
    #|    type filter hook input priority filter; policy accept;
    #|    tcp dport 8000-8001 drop
    #|  }
    #|  chain audit {
    #|    type filter hook input priority 10; policy accept;
    #|    tcp dport 7998-7999 drop
    #|  }
    #|}
  let packets = range_packets([7999, 8000, 8001, 8002, 8003])
  let rows = @moon_nftcheck.parse_ruleset(text).evaluate(packets)
  assert_eq(rows.map(r => r.verdict), [Drop, Drop, Drop, Drop, Accept])
  assert_eq(rows.map(r => r.order_known), [true, false, false, false, false])
  assert_eq(rows.map(r => r.path.length()), [1, 2, 2, 2, 3])
  for i in 1..<5 {
    let path = rows[i].path
    assert_eq(path[0].hits[0].decision.to_string(), "ACCEPT rule L4")
    assert_false(path[1].order_known)
    assert_eq(path[1].hits.map(h => h.chain), ["A", "B"])
    assert_eq(path[1].hits.map(h => h.required), [
      i == 1 || i == 4,
      i == 3 || i == 4,
    ])
  }
  assert_eq(rows[2].path[1].hits.map(h => h.decision.to_string()), [
    "DROP rule L12", "DROP rule L8",
  ])
  assert_eq(rows[4].path.map(s => s.priority), [-10, 0, 10])
  assert_eq(rows[4].path[2].hits[0].decision.to_string(), "ACCEPT policy L15")
  let bad = text.replace(old="7998-7999", new="7999-7998")
  assert_true(multi_input_issue(bad) is Invalid("nft:16", _))
}
