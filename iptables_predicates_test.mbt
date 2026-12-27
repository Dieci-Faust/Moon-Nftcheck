///|
test "reference insert positions change precedence but preserve original lines" {
  let table =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 6379 -j DROP
    #|-A INPUT -j DROP
    #|-I INPUT 1 -p tcp --dport 6379 -j ACCEPT
    #|-I INPUT 2 -p tcp --dport 443:6379 -j RETURN
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(sample_queries, iptables_v4=table)
  assert_eq(rows.map(row => row.iptables.unwrap().to_string()), [
    "ACCEPT rule L5", "ACCEPT policy L2", "DROP rule L4", "DROP rule L4",
  ])
}

///|
test "negated destination range is inclusive and independent of source negation" {
  let table =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m tcp ! --dport 22:443 -j ACCEPT
    #|-A INPUT ! -s 203.0.113.0/24 -j ACCEPT
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(sample_queries, iptables_v4=table)
  assert_eq(rows.map(row => row.iptables.unwrap().to_string()), [
    "ACCEPT rule L3", "DROP policy L2", "DROP policy L2", "ACCEPT rule L4",
  ])
  let outside = sample_queries
    .replace(old="443", new="444")
    .replace_all(old=":22}", new=":21}")
  let inside = sample_queries.replace(old="443", new="222")
  assert_eq(
    chain.evaluate(inside, iptables_v4=table)[1].iptables,
    rows[1].iptables,
  )
  let neighbors = chain.evaluate(outside, iptables_v4=table)
  assert_eq(neighbors.map(row => row.iptables.unwrap().to_string()), [
    "ACCEPT rule L3", "ACCEPT rule L3", "ACCEPT rule L3", "ACCEPT rule L3",
  ])
}

///|
test "saved user chain names have a byte limit even if the chain is unreachable" {
  fn saved(name : String) -> String {
    "*filter\n:INPUT DROP [0:0]\n:\{name} - [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n"
  }
  for name in ["A".repeat(28), "链".repeat(9) + "A"] {
    assert_eq(input_stops(saved(name))[0], "ACCEPT rule L4")
  }
  for name in ["A".repeat(29), "链".repeat(9) + "AB", "-name", "!name"] {
    assert_true(reference_issue(saved(name)) is Invalid("iptables:3", _))
  }
  assert_true(reference_issue(saved("NFQUEUE")) is Unsupported("iptables:3", _))
}

///|
test "interface names include the wildcard suffix in their byte limit" {
  fn saved(name : String) -> String {
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\n-A INPUT -i \{name} -j DROP\nCOMMIT\n"
  }
  for name in ["x".repeat(15), "x".repeat(14) + "+", "网".repeat(5)] {
    assert_eq(input_stops(saved(name))[0], "ACCEPT rule L3")
  }
  for name in ["x".repeat(16), "x".repeat(15) + "+", "网".repeat(5) + "a"] {
    assert_true(reference_issue(saved(name)) is Invalid("iptables:4", _))
  }
}

///|
test "an embedded NUL never truncates a policy or its diagnostics" {
  let bad = sample_reference.replace(old="*filter", new="*filter\u0000")
  assert_true(reference_issue(bad) is Invalid("iptables:2", _))
  assert_true(nft_issue("#\u0000\n" + sample_nft) is Invalid("nft:1", _))
}

///|
test "multiport requires its module and strictly increasing closed ranges" {
  fn saved(options : String) -> String {
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp \{options} -j ACCEPT\nCOMMIT\n"
  }
  for
    options in [
      "--dports 22,443", "-m multiport --dports 22:22", "-m multiport --sports 42000:",
      "-m multiport --destination-ports :443", "-m multiport --dports 80,443:443",
      "--sports 42000 -m multiport",
    ] {
    assert_true(
      reference_issue(saved(options)) is Invalid("iptables:3", _),
      msg=options,
    )
  }
  let missing = saved(
    "-m multiport --dports 22,443 -j DROP\n-A INPUT -p tcp --dports 22,443",
  )
  assert_true(reference_issue(missing) is Invalid("iptables:4", _))
  assert_eq(input_stops(saved("--dport 22:22"))[2], "ACCEPT rule L3")
  assert_eq(
    input_stops(saved("-m multiport --dports 22:443,6379"))[1],
    "ACCEPT rule L3",
  )
  assert_eq(
    input_stops(saved("-m comment --comment \"--dports 22:22\""))[0],
    "ACCEPT rule L3",
  )
}
