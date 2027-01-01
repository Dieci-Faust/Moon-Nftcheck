///|
test "dport cuts defaults and endpoints cover the whole domain" {
  for
    body in [
      "", "accept", "ip saddr 192.0.2.0/24 drop", "tcp dport 0-65535 drop", "tcp dport {0-65535} accept",
    ] {
    let chain = @moon_nftcheck.parse_nft(range_chain(body))
    assert_eq(chain.dport_cuts(), [0, 65536])
  }
  for
    body in [
      "tcp dport 65535 accept; tcp dport 0 drop", "tcp dport 0-0 drop; tcp dport 65535-65535 drop",
      "tcp dport {65535,0} drop",
    ] {
    let chain = @moon_nftcheck.parse_nft(range_chain(body))
    assert_eq(chain.dport_cuts(), [0, 1, 65535, 65536])
  }
}

///|
test "dport cuts retain shadowed predicates once regardless of rule order" {
  let span = "tcp dport 8000-8002 drop"
  let exact = "tcp dport 8001 accept"
  let set = "tcp dport {22,8000-8002} drop"
  for body in ["\{span}; \{exact}", "\{exact}; \{span}"] {
    let chain = @moon_nftcheck.parse_nft(range_chain(body))
    assert_eq(chain.dport_cuts(), [0, 8000, 8001, 8002, 8003, 65536])
  }
  for
    body in [
      "\{exact}; \{set}",
      "\{set}; \{exact}",
      "\{span}; \{exact}; tcp dport {22} drop",
      "accept; \{exact}; \{span}; \{set}; \{exact}",
    ] {
    let chain = @moon_nftcheck.parse_nft(range_chain(body))
    assert_eq(chain.dport_cuts(), [0, 22, 23, 8000, 8001, 8002, 8003, 65536])
  }
}

///|
test "dport cuts preserve adjacent members even when the source misses" {
  let text = range_chain(
    "ip\tsaddr 192.0.2.0/24 tcp\tdport { # } ; tcp dport 99 drop\n  3-4,\n  2, } drop; tcp dport 8-9 accept",
  ).replace_all(old="\n", new="\r\n")
  let chain = @moon_nftcheck.parse_nft(text)
  assert_eq(chain.dport_cuts(), [0, 2, 3, 5, 8, 10, 65536])
  let rows = chain.evaluate(range_packets([2, 3, 4, 8, 9, 99]))
  assert_eq(rows.map(r => r.nft.origin), [
    Policy,
    Policy,
    Policy,
    Rule,
    Rule,
    Policy,
  ])
}

///|
test "dport cuts snapshots are isolated from each other and from decisions" {
  let chain = @moon_nftcheck.parse_nft(
    range_chain(
      "tcp dport 8001 accept\n        tcp dport 8000-8002 drop\n        tcp dport {22,65535} drop",
    ),
  )
  let packets = range_packets([0, 22, 8000, 8001, 8002, 65535])
  let before = chain.evaluate(packets)
  assert_eq(
    before.map(r => (r.nft.verdict, r.nft.origin, r.nft.line, r.nft.column)),
    [
      (Accept, Policy, 3, 44),
      (Drop, Rule, 6, 9),
      (Drop, Rule, 5, 9),
      (Accept, Rule, 4, 9),
      (Drop, Rule, 5, 9),
      (Drop, Rule, 6, 9),
    ],
  )
  let expected = [0, 22, 23, 8000, 8001, 8002, 8003, 65535, 65536]
  let first = chain.dport_cuts()
  let second = chain.dport_cuts()
  assert_eq(first, expected)
  first[4] = 42
  first.push(-1)
  assert_eq(second, expected)
  assert_eq(chain.dport_cuts(), expected)
  assert_eq(chain.evaluate(packets), before)
}

///|
test "dport cuts exceed the query limit without truncation" {
  // Even singletons give 0..8191. The extra 8191 also contributes 8192.
  let even = Array::makei(4096, i => "tcp dport \{2 * i} drop")
  let chain = @moon_nftcheck.parse_nft(
    range_chain(even.join("\n") + "\ntcp dport 8191 drop"),
  )
  let cuts = chain.dport_cuts()
  assert_eq(cuts.length(), 8194)
  for i in 0..<=8192 {
    assert_eq(cuts[i], i)
  }
  assert_eq(cuts[8193], 65536)
}
