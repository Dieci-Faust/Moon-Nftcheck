///|
test "splitting a /29 into adjacent /30s preserves every verdict but moves the upper half" {
  let whole =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy drop;
    #|    ip saddr 192.0.2.8/29 accept
    #|  }
    #|}
  let halves = whole.replace(
    old="192.0.2.8/29 accept",
    new="192.0.2.8/30 accept\n    ip saddr 192.0.2.12/30 accept",
  )
  let sources = []
  for n in 7..<17 {
    sources.push("192.0.2.\{n}")
  }
  let packets = compat_sources(sources)
  let before = @moon_nftcheck.parse_nft(whole).evaluate(packets)
  let after = @moon_nftcheck.parse_nft(halves).evaluate(packets)
  assert_eq(before.length(), sources.length())
  assert_eq(after.length(), sources.length())
  for i, row in before {
    let n = 7 + i
    let want = if n < 8 || n > 15 { "DROP policy L3" } else { "ACCEPT rule L4" }
    assert_eq(row.nft.to_string(), want)
    if n >= 12 && n <= 15 {
      assert_eq(after[i].nft.to_string(), "ACCEPT rule L5")
    } else {
      assert_eq(after[i], row)
    }
  }
}

///|
test "swapping disjoint rules moves evidence, swapping overlapping rules also changes the intersection" {
  let packets = compat_sources(["203.0.113.9", "192.0.2.10", "198.51.100.20"])
  fn run(
    left : String,
    right : String,
  ) -> Array[String] raise @moon_nftcheck.Problem {
    let text =
      #|table ip demo {
      #|  chain inbound {
      #|    type filter hook input priority 0; policy drop;
      #|    LEFT; RIGHT
      #|  }
      #|}
    let input = text
      .replace(old="LEFT", new=left)
      .replace(old="RIGHT", new=right)
    let rows = @moon_nftcheck.parse_nft(input).evaluate(packets)
    rows.map(row => row.nft.to_string())
  }
  let deny = "ip saddr 192.0.2.0/24 drop"
  let separate = "ip saddr 203.0.113.0/24 tcp dport 22 accept"
  let overlap = "ip saddr 0.0.0.0/0 tcp dport 22 accept"
  assert_eq(run(deny, separate), [
    "ACCEPT rule L4:33", "DROP rule L4:5", "DROP policy L3",
  ])
  assert_eq(run(separate, deny), [
    "ACCEPT rule L4:5", "DROP rule L4:50", "DROP policy L3",
  ])
  assert_eq(run(deny, overlap), [
    "ACCEPT rule L4:33", "DROP rule L4:5", "ACCEPT rule L4:33",
  ])
  assert_eq(run(overlap, deny), [
    "ACCEPT rule L4:5", "ACCEPT rule L4:5", "ACCEPT rule L4:5",
  ])
}

///|
test "changing untested destination addresses and source ports preserves both decisions" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let baseline = chain.evaluate(sample_queries, iptables_v4=sample_reference)
  assert_eq(baseline.length(), 4)
  assert_true(baseline.all(row => row.iptables is Some(_)))
  for
    (field, value) in [
      ("198.51.100.20", "192.0.2.10"),
      ("198.51.100.20", "203.0.113.9"),
      ("42000", "0"),
      ("42000", "22"),
      ("42000", "65535"),
    ] {
    let changed = sample_queries.replace_all(old=field, new=value)
    assert_true(changed != sample_queries)
    assert_eq(chain.evaluate(changed, iptables_v4=sample_reference), baseline)
  }
}

///|
test "a failed batch leaves repeated, split and reordered queries independent" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  fn evaluate(
    src : Array[String],
  ) -> Array[@moon_nftcheck.Finding] raise @moon_nftcheck.Problem {
    chain.evaluate(compat_sources(src), iptables_v4=sample_reference)
  }
  let a = "192.0.2.10"
  let b = "203.0.113.9"
  let first = evaluate([a, b])
  assert_eq(first.map(row => row.nft.to_string()), [
    "ACCEPT rule L6", "DROP policy L3",
  ])
  assert_eq(first.map(row => row.iptables.unwrap().to_string()), [
    "ACCEPT rule L8", "DROP policy L3",
  ])
  let err = @test.expect_error(() => evaluate([a, b, "192.0.2.256"]))
  assert_true(err is Invalid("packets[2].src", _))
  assert_eq(evaluate([b, a, a, b]), [first[1], first[0], first[0], first[1]])
  assert_eq(evaluate([a]), [first[0]])
  assert_eq(evaluate([b]), [first[1]])
}
