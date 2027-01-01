///|
test "the four hand-written expectations use local evidence on each side" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  assert_eq(chain.priority, 0)
  let rows = chain.evaluate(sample_queries, iptables_v4=sample_reference)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "DROP rule L5", "ACCEPT rule L4", "DROP policy L3", "ACCEPT rule L6",
  ])
  assert_eq(rows.map(r => r.iptables.unwrap().to_string()), [
    "DROP rule L7", "ACCEPT rule L6", "DROP policy L3", "ACCEPT rule L8",
  ])
}

///|
test "only packet four changes when nft SSH shrinks from /24 to /30" {
  let narrowed = sample_nft.replace(old="/24", new="/30")
  let rows = @moon_nftcheck.parse_nft(narrowed).evaluate(
    sample_queries,
    iptables_v4=sample_reference,
  )
  assert_eq(rows.map(r => r.nft.to_string()), [
    "DROP rule L5", "ACCEPT rule L4", "DROP policy L3", "DROP policy L3",
  ])
  assert_eq(rows[3].iptables.unwrap().to_string(), "ACCEPT rule L8")
}

///|
test "a later input chain invalidates even a prior accept" {
  for priority in ["0", "10"] {
    let extra = "    chain later {\n        type filter hook input priority \{priority}; policy drop;\n    }\n"
    let text = sample_nft.replace(old="    }\n}", new="    }\n" + extra + "}")
    let err = @test.expect_error(() => @moon_nftcheck.parse_nft(text))
    assert_true(err is Unsupported("nft:8", _))
  }
  let err = @test.expect_error(() => {
    @moon_nftcheck.parse_nft(sample_nft + sample_nft)
  })
  assert_true(err is Unsupported("nft:9", _))
}

///|
test "first match wins, including under a nonzero priority and a different chain name" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority -10;
    #|    policy accept;
    #|    # first exception
    #|    ip saddr 192.0.2.0/24 drop
    #|    tcp dport 22 accept
    #|  }
    #|}
  let chain = @moon_nftcheck.parse_nft(text.replace_all(old="\n", new="\r\n"))
  assert_eq(chain.priority, -10)
  let rows = chain.evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT policy L4", "ACCEPT policy L4", "ACCEPT rule L7", "DROP rule L6",
  ])
  assert_true(rows.all(r => r.iptables is None))
}

///|
test "source and destination port are conjunctive and preserve duplicates" {
  let packet = "{\"src\":\"192.0.2.3\",\"dst\":\"198.51.100.1\",\"proto\":\"tcp\",\"sport\":0,\"dport\":22}"
  let last = packet.replace(old=".3\"", new=".4\"")
  let wrong_port = packet.replace(old=":22}", new=":65535}")
  let chain = @moon_nftcheck.parse_nft(sample_nft.replace(old="/24", new="/30"))
  let rows = chain.evaluate("[\{packet},\{last},\{wrong_port},\{packet}]")
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L6", "DROP policy L3", "DROP policy L3", "ACCEPT rule L6",
  ])
}

///|
test "malformed input cannot turn into a default policy" {
  for value in ["65536", "-1", "2147483648"] {
    let err = @test.expect_error(() => {
      @moon_nftcheck.parse_nft(sample_nft.replace(old="443", new=value))
    })
    assert_true(err is Invalid("nft:4", _))
  }
  let bad = @test.expect_error(() => {
    @moon_nftcheck.parse_nft(sample_nft.replace(old="/24", new="/33"))
  })
  assert_true(bad is Invalid("nft:6", _))
  let truncated = @test.expect_error(() => {
    @moon_nftcheck.parse_nft(sample_nft.replace(old="    }\n}", new="    }"))
  })
  assert_true(truncated is Invalid(_, _))
}

///|
test "unsupported syntax cannot be silently skipped" {
  for
    pair in [
      ("table ip", "table inet"),
      ("hook input", "hook forward"),
      ("policy drop;", ""),
      ("tcp dport 443", "udp dport 443"),
      ("tcp dport 443", "ct state new"),
      ("443 accept", "443 counter accept"),
      ("6379 drop", "6379 jump next"),
      ("443", "{ 80, https }"),
      ("443", "https"),
      ("443", "@web"),
      ("443", "440-450,500-510"),
    ] {
    let (old, new) = pair
    let err = @test.expect_error(() => {
      @moon_nftcheck.parse_nft(sample_nft.replace(old~, new~))
    })
    assert_true(err is Unsupported(_, _))
  }
}

///|
test "missing input, unsupported queries and malformed JSON are distinct" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let absent = @test.expect_error(() => chain.evaluate("[{}]"))
  assert_true(absent is Incomplete("packets[0].src", _))
  let proto = @test.expect_error(() => {
    chain.evaluate(sample_queries.replace(old="tcp", new="udp"))
  })
  assert_true(proto is Unsupported("packets[0].proto", _))
  for
    q in [
      "[",
      "{}",
      "[false]",
      "[{\"src\":1}]",
      "[{\"src\":1,\"src\":2}]",
      sample_queries.replace(old="42000", new="1.5"),
      sample_queries.replace(old="42000", new="65536"),
      sample_queries.replace(old="203.0.113.9", new="203.0.113.999"),
    ] {
    let err = @test.expect_error(() => chain.evaluate(q))
    assert_true(err is Invalid(_, _))
  }
}

///|
test "incomplete and uncertain reference traces never become a decision" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let missing = sample_reference.replace(old="COMMIT", new="")
  let err = @test.expect_error(() => {
    chain.evaluate(sample_queries, iptables_v4=missing)
  })
  assert_true(err is Incomplete(_, _))
  let with_iface = sample_reference.replace(
    old="--dport 443",
    new="-i eth0 --dport 443",
  )
  let unknown = @test.expect_error(() => {
    chain.evaluate(sample_queries, iptables_v4=with_iface)
  })
  assert_true(unknown is Incomplete(_, _))
}

///|
test "a bare ACCEPT cannot stand in for a saved filter table" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  for
    saved in [
      "-A INPUT -j ACCEPT", "# generated\n:INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT",
      "*filter\n-A INPUT -j ACCEPT\nCOMMIT", "*filter\n:OUTPUT ACCEPT [0:0]\nCOMMIT",
    ] {
    let err = @test.expect_error(() => {
      chain.evaluate(sample_queries, iptables_v4=saved)
    })
    assert_true(err is Incomplete(_, _))
  }
}

///|
test "REJECT is never reported as DROP and parse errors give no rows" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let reject = sample_reference.replace(old="-j DROP", new="-j REJECT")
  let err = @test.expect_error(() => {
    chain.evaluate(sample_queries, iptables_v4=reject)
  })
  assert_true(err is Unsupported("iptables:7 packets[0]", _))
  let invalid = sample_reference.replace(old=":INPUT DROP", new=":INPUT DENY")
  let err = @test.expect_error(() => {
    chain.evaluate(sample_queries, iptables_v4=invalid)
  })
  assert_true(err is Invalid("iptables:3", _))
}

///|
test "filter priority, wildcard prefix and inclusive TCP port endpoints" {
  let text =
    #|table ip filter {
    #|  chain check {
    #|    type filter hook input priority filter; policy drop;
    #|    ip saddr 0.0.0.0/0 tcp dport 65535 accept
    #|    tcp dport 0 accept
    #|    drop
    #|  }
    #|}
  let chain = @moon_nftcheck.parse_nft(text)
  assert_eq(chain.priority, 0)
  let packets = sample_queries
    .replace(old="6379", new="65535")
    .replace(old="443", new="0")
  let rows = chain.evaluate(packets)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L4", "ACCEPT rule L5", "DROP rule L6", "DROP rule L6",
  ])
}

///|
test "no silent query coercions" {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let empty = @test.expect_error(() => chain.evaluate("[]"))
  assert_true(empty is Incomplete("packets", _))
  let v6 = @test.expect_error(() => {
    chain.evaluate(sample_queries.replace(old="203.0.113.9", new="2001:db8::1"))
  })
  assert_true(v6 is Unsupported("packets[0].src", _))
  let extra = @test.expect_error(() => {
    chain.evaluate(
      sample_queries.replace(old="6379", new="6379,\"in\":\"eth0\""),
    )
  })
  assert_true(extra is Unsupported("packets[0]", _))
  let rounded = @test.expect_error(() => {
    chain.evaluate(
      sample_queries.replace(old="6379", new="6379.0000000000000001"),
    )
  })
  assert_true(rounded is Invalid("packets[0].dport", _))
}
