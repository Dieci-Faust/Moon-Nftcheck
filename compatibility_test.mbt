///|
/// Synthetic queries only. IPv4 endpoints exercise the address arithmetic.
fn compat_sources(sources : Array[String]) -> String {
  let packets = sources.map(src => {
    "{\"src\":\"\{src}\",\"dst\":\"198.51.100.20\",\"proto\":\"tcp\",\"sport\":42000,\"dport\":22}"
  })
  "[\{packets.join(",")}]"
}

///|
test "empty base chains preserve signed priority limits and explicit policy locations" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0;
    #|    policy drop;
    #|  }
    #|}
  for
    (number, action, expected) in [
      ("-2147483648", "accept", "ACCEPT policy L4"),
      ("2147483647", "drop", "DROP policy L4"),
    ] {
    let input = text
      .replace(old="priority 0", new="priority \{number}")
      .replace(old="drop", new=action)
    let chain = @moon_nftcheck.parse_nft(input)
    assert_eq(chain.priority.to_string(), number)
    assert_eq(chain.policy.column, 5)
    assert_eq(chain.policy.to_string(), expected)
    let rows = chain.evaluate(sample_queries)
    assert_eq(rows.length(), 4)
    assert_true(rows.all(row => row.nft == chain.policy))
  }
}

///|
test "IPv4 endpoint hosts override a /0 only when they occur first" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority filter; policy drop;
    #|    ip saddr 0.0.0.0/32 drop
    #|    ip saddr 255.255.255.255/32 tcp dport 22 drop
    #|    ip saddr 0.0.0.0/0 accept
    #|    ip saddr 0.0.0.1/32 tcp dport 22 drop
    #|  }
    #|}
  let packets = compat_sources([
    "0.0.0.0", "0.0.0.1", "255.255.255.254", "255.255.255.255",
  ])
  let rows = @moon_nftcheck.parse_nft(text).evaluate(packets)
  assert_eq(rows.map(row => row.nft.to_string()), [
    "DROP rule L4", "ACCEPT rule L6", "ACCEPT rule L6", "DROP rule L5",
  ])
}

///|
test "nonzero host bits in a source prefix are masked before matching" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy drop;
    #|    ip saddr 192.0.2.11/30 accept
    #|  }
    #|}
  let packets = compat_sources([
    "192.0.2.7", "192.0.2.8", "192.0.2.11", "192.0.2.12",
  ])
  let rows = @moon_nftcheck.parse_nft(text).evaluate(packets)
  assert_eq(rows.map(row => row.nft.to_string()), [
    "DROP policy L3", "ACCEPT rule L4", "ACCEPT rule L4", "DROP policy L3",
  ])
}

///|
test "an ambiguous leading zero in an IPv4 octet cannot change the source silently" {
  for addr in ["192.0.2.010", "192.00.2.10", "0192.0.2.10"] {
    let text = sample_nft.replace(old="192.0.2.0/24", new="\{addr}/32")
    assert_true(nft_issue(text) is Invalid("nft:6", _))
    assert_true(
      query_issue(compat_sources([addr])) is Invalid("packets[0].src", _),
    )
  }
}

///|
test "an unconditional verdict cannot hide an unsupported or invalid later rule" {
  for verdict in ["accept", "drop"] {
    let text = sample_nft.replace(old="tcp dport 443 accept", new=verdict)
    for
      rule in [
        "ip daddr 198.51.100.0/24 accept", "tcp dport { 22, 443 } counter drop",
      ] {
      let input = text.replace(old="tcp dport 6379 drop", new=rule)
      assert_true(nft_issue(input) is Unsupported("nft:5", _))
    }
    for rule in ["ip saddr 192.0.2.0/33 accept", "tcp dport 65536 drop"] {
      let input = text.replace(old="tcp dport 6379 drop", new=rule)
      assert_true(nft_issue(input) is Invalid("nft:5", _))
    }
  }
}
