///|
test "anonymous set swap changes only port 8001 and preserves rule locations" {
  let packets = range_packets([22, 7999, 8000, 8001, 8002, 8003])
  let ports = "tcp dport { 22, 8000-8002 } drop"
  let exact = "tcp dport 8001 accept"
  let before = range_chain("\{ports}\n        \{exact}")
  let after = range_chain("\{exact}\n        \{ports}")
  let a = @moon_nftcheck.parse_nft(before).evaluate(packets)
  let b = @moon_nftcheck.parse_nft(after).evaluate(packets)
  assert_eq(a.map(r => r.nft.to_string()), [
    "DROP rule L4", "ACCEPT policy L3", "DROP rule L4", "DROP rule L4", "DROP rule L4",
    "ACCEPT policy L3",
  ])
  assert_eq(b.map(r => r.nft.to_string()), [
    "DROP rule L5", "ACCEPT policy L3", "DROP rule L5", "ACCEPT rule L4", "DROP rule L5",
    "ACCEPT policy L3",
  ])
  for (text, rows) in [(before, a), (after, b)] {
    assert_eq(rows.map(r => r.nft.column), [9, 44, 9, 9, 9, 44])
    let multi = @moon_nftcheck.parse_ruleset(text).evaluate(packets)
    assert_eq(multi.map(r => r.path[0].hits[0].decision), rows.map(r => r.nft))
  }
}

///|
test "anonymous set membership includes endpoints but excludes gaps" {
  let packets = range_packets([0, 1, 79, 80, 81, 82, 83, 84, 65534, 65535, 0])
  for value in ["{65535,0,80-81,82,83-83}", "{ 82,\t80-81, 0,83-83,65535, }"] {
    let text = range_chain("tcp dport \{value} drop")
    let rows = @moon_nftcheck.parse_nft(text).evaluate(packets)
    assert_eq(rows.map(r => r.nft.verdict), [
      Drop,
      Accept,
      Accept,
      Drop,
      Drop,
      Drop,
      Drop,
      Accept,
      Accept,
      Drop,
      Drop,
    ])
  }
  for value in ["0", "80-81", "0-65535"] {
    let plain = range_chain("tcp dport \{value} drop")
    let single = range_chain("tcp dport { \{value} } drop")
    assert_eq(
      @moon_nftcheck.parse_nft(single).evaluate(packets),
      @moon_nftcheck.parse_nft(plain).evaluate(packets),
    )
  }
}

///|
test "anonymous set same-line conflicts keep source and reference evidence" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy drop;
    #|    ip saddr 203.0.113.0/24 tcp dport {22,443} drop; tcp dport {22,440-443} accept
    #|    tcp dport 6379 accept; tcp dport {6379,6380} drop
    #|  }
    #|}
  let rows = @moon_nftcheck.parse_nft(text).evaluate(
    sample_queries,
    iptables_v4=sample_reference,
  )
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L5:5", "DROP rule L4:5", "DROP rule L4:5", "ACCEPT rule L4:54",
  ])
  assert_eq(rows.map(r => r.iptables.unwrap().to_string()), [
    "DROP rule L7", "ACCEPT rule L6", "DROP policy L3", "ACCEPT rule L8",
  ])
  let overlap = range_chain(
    "tcp dport {22, 8001-8003} drop; tcp dport 8000-8002 accept; drop",
  )
  let stops = @moon_nftcheck.parse_nft(overlap).evaluate(
    range_packets([7999, 8000, 8001, 8002]),
  )
  assert_eq(stops.map(r => r.nft.to_string()), [
    "DROP rule L4:69", "ACCEPT rule L4:41", "DROP rule L4:9", "DROP rule L4:9",
  ])
}

///|
test "anonymous set multiline comments retain physical lines and columns" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport 9 drop; tcp dport { # ignored ; }
    #|      22
    #|      , # ignored 443
    #|      8000-8002
    #|    } drop; tcp dport 8003 accept
    #|    tcp dport 8443 drop
    #|  }
    #|}
  let packets = range_packets([9, 22, 443, 8001, 8003, 8443])
  for policy in [text, text.replace_all(old="\n", new="\r\n")] {
    let rows = @moon_nftcheck.parse_nft(policy).evaluate(packets)
    assert_eq(rows.map(r => r.nft.to_string()), [
      "DROP rule L4:5", "DROP rule L4:23", "ACCEPT policy L3", "DROP rule L4:23",
      "ACCEPT rule L8:13", "DROP rule L9",
    ])
    let bad = policy.replace(old="8000-8002", new="8002-8000")
    assert_true(nft_issue(bad) is Invalid("nft:4:23", _))
    let tail = policy.replace(old="8003 accept", new="65536 accept")
    assert_true(nft_issue(tail) is Invalid("nft:8:13", _))
  }
}

///|
test "anonymous set invalid syntax cannot hide after an unconditional accept" {
  for
    value in [
      "{}", "{   }", "{,22}", "{22,,443}", "{22, ,}", "{22 443}", "{22 80-81}", "{1-3 8}",
      "{22,\n  tcp  dport {80}", "{22\n443}", "{22,443 drop\ntcp dport 80 accept",
      "{8 0,443}", "{22,443", "{22; 443}", "{22,81-80}", "{65536}", "{80-}", "{08}",
      "{22,65535-65536}", "{22,80--81}",
    ] {
    let text = range_chain("accept; tcp dport \{value} drop")
    assert_true(nft_issue(text) is Invalid("nft:4:17", _), msg=value)
    assert_true(multi_input_issue(text) is Invalid("nft:4:17", _), msg=value)
  }
}

///|
test "anonymous set unsupported overlaps and expressions stop the whole input" {
  for
    value in [
      "{22,22}", "{80,79-81}", "{3-5,1-3}", "{443,443-443}", "{0-65535,22}", "{022}",
      "{0x16}", "{http}", "{80 - 81}", "{{22},443}", "@ports", "{22,$port}", "{22,443} counter",
      "{22 : 443}", "{22 : drop}", "{22:accept}", "{22,\n\n443}", "{22}drop",
    ] {
    let text = range_chain("accept; tcp dport \{value} drop")
    assert_true(nft_issue(text) is Unsupported("nft:4:17", _), msg=value)
  }
  let bare = range_chain("tcp dport {22,443}")
  assert_true(nft_issue(bare) is Unsupported("nft:4", _))
}

///|
test "anonymous set paths distinguish mandatory and possible tied drops" {
  let text =
    #|table ip demo {
    #|  chain first {
    #|    type filter hook input priority -10; policy drop;
    #|    tcp dport {22,7999-8003} accept
    #|  }
    #|  chain B {
    #|    type filter hook input priority filter; policy accept;
    #|    tcp dport {8001-8002} drop
    #|  }
    #|  chain A {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport {22,8000-8001} drop
    #|  }
    #|  chain audit {
    #|    type filter hook input priority 10; policy accept;
    #|    tcp dport {7999,9000} drop
    #|  }
    #|}
  let packets = range_packets([21, 22, 7999, 8000, 8001, 8002, 8003])
  let rows = @moon_nftcheck.parse_ruleset(text).evaluate(packets)
  assert_eq(rows.map(r => r.verdict), [
    Drop,
    Drop,
    Drop,
    Drop,
    Drop,
    Drop,
    Accept,
  ])
  assert_eq(rows.map(r => r.path.length()), [1, 2, 3, 2, 2, 2, 3])
  assert_true(rows[0].order_known)
  // Each pair is ordered for display as [A, B], starting at the 22 probe.
  let required = [
    [true, false],
    [true, true],
    [true, false],
    [false, false],
    [false, true],
    [true, true],
  ]
  for i, visits in required {
    let row = rows[i + 1]
    assert_false(row.order_known)
    assert_eq(row.path[0].hits[0].decision.to_string(), "ACCEPT rule L4")
    let tied = row.path[1]
    assert_false(tied.order_known)
    assert_eq(tied.hits.map(h => h.chain), ["A", "B"])
    assert_eq(tied.hits.map(h => h.required), visits)
  }
  assert_eq(rows[4].path[1].hits.map(h => h.decision.to_string()), [
    "DROP rule L12", "DROP rule L8",
  ])
  assert_eq(rows[2].path[2].hits[0].decision.to_string(), "DROP rule L16")
  assert_eq(rows[6].path[2].hits[0].decision.to_string(), "ACCEPT policy L15")
  let bad = text.replace(old="7999,9000", new="7999,9000-8999")
  assert_true(multi_input_issue(bad) is Invalid("nft:16", _))
}

///|
test "a shared-line port set counts as one word and keeps its column at the limit" {
  // tcp, dport, the entire set and drop leave room for 28 more words.
  // At 32 words the rule parser rejects counter. At 33 the lexer stops first.
  for count in [28, 29] {
    let text = range_chain(
      "accept; tcp dport { 22, 443 } " + "counter ".repeat(count) + "drop",
    )
    for issue in [nft_issue(text), multi_input_issue(text)] {
      assert_true(
        issue is Unsupported("nft:4:17", why) &&
        why.contains("32 words") == (count == 29),
      )
    }
  }
}

///|
test "set resource limits count raw members across the whole document" {
  let values = []
  for i in 0..<1024 {
    values.push((i * 2).to_string())
  }
  let body = values.join(",")
  let rule = "tcp dport {\{body}} drop\n"
  let full = range_chain(rule.repeat(16))
  let rows = @moon_nftcheck.parse_nft(full).evaluate(
    range_packets([0, 1, 1024, 1025, 2046, 2047]),
  )
  assert_eq(rows.map(r => r.nft.verdict), [
    Drop,
    Accept,
    Drop,
    Accept,
    Drop,
    Accept,
  ])
  let over = range_chain(rule.repeat(16) + "tcp dport {1} accept")
  let issue = try {
    ignore(@moon_nftcheck.parse_nft(over))
    None
  } catch {
    err => Some(err)
  }
  assert_true(issue is Some(Unsupported("nft:20", _)))
  let extra = range_chain("tcp dport {\{body},2048} drop")
  assert_true(nft_issue(extra) is Unsupported("nft:4", _))
  let padding = " ".repeat(16_384 - 4)
  let exact = range_chain("tcp dport {22\{padding}} drop")
  let too_long = range_chain("tcp dport {22 \{padding}} drop")
  assert_eq(@moon_nftcheck.parse_nft(exact).name, "inbound")
  assert_true(nft_issue(too_long) is Unsupported("nft:4", _))
}
