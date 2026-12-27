///|
/// Sources and changes for G1, K1 and K2 are listed in docs/public-cases.md.
test "G1 a second chain on input cannot be dismissed by its name" {
  let both =
    #|table ip dual {
    #|  chain inbound {
    #|    type filter hook input priority filter; policy accept;
    #|  }
    #|  chain forward {
    #|    type filter hook input priority filter; policy drop;
    #|  }
    #|}
  assert_true(nft_issue(both) is Unsupported("nft:5", _))
  let single =
    #|table ip single {
    #|  chain forward {
    #|    type filter hook input priority filter; policy drop;
    #|  }
    #|}
  let chain = @moon_nftcheck.parse_nft(single)
  assert_eq(chain.name, "forward")
  let rows = chain.evaluate(sample_queries)
  assert_eq(rows.length(), 4)
  assert_true(rows.all(row => row.nft.to_string() == "DROP policy L3"))
}

///|
test "K1 a negated source set cannot be reduced to a positive prefix" {
  let text =
    #|table ip services {
    #|  chain entry {
    #|    type filter hook input priority -110; policy accept;
    #|    ip saddr != { 192.0.2.0/26 } drop
    #|  }
    #|}
  assert_true(nft_issue(text) is Unsupported("nft:4", _))
  let negated = text.replace(old="{ 192.0.2.0/26 }", new="192.0.2.0/26")
  assert_true(nft_issue(negated) is Unsupported("nft:4", _))
  let positive = negated.replace(old="!= ", new="")
  let rows = @moon_nftcheck.parse_nft(positive).evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT policy L3", "ACCEPT policy L3", "ACCEPT policy L3", "DROP rule L4",
  ])
}

///|
test "K2 a single host drop applies to every queried port for that source" {
  let text =
    #|table ip hosts {
    #|  chain entry {
    #|    type filter hook input priority 0; policy accept;
    #|    ip saddr 203.0.113.9/32 drop
    #|  }
    #|}
  let chain = @moon_nftcheck.parse_nft(text)
  let rows = chain.evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "DROP rule L4", "DROP rule L4", "DROP rule L4", "ACCEPT policy L3",
  ])
  let neighbors = chain.evaluate(
    compat_sources(["203.0.113.8", "203.0.113.10"]),
  )
  assert_eq(neighbors.map(r => r.nft.to_string()), [
    "ACCEPT policy L3", "ACCEPT policy L3",
  ])
}
