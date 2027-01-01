///|
test "published root package preserves ordered and possible visits" {
  let text =
    #|table ip demo {
    #|  chain late {
    #|    type filter hook input priority 10; policy drop;
    #|  }
    #|  chain early {
    #|    type filter hook input priority filter; policy drop;
    #|    ip saddr 192.0.2.0/24 tcp dport 443 accept
    #|  }
    #|}
  let packets =
    #|[{"src":"192.0.2.10","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":443}]
  let rules : @nft.Ruleset = @nft.parse_ruleset(text)
  let row = rules.evaluate(packets)[0]
  assert_true(row.order_known && row.verdict is Drop)
  assert_eq(row.path.map(s => s.priority), [0, 10])
  assert_eq(row.path.map(s => s.hits[0].decision.to_string()), [
    "ACCEPT rule L7", "DROP policy L3",
  ])
  let tied = text.replace(old="priority 10", new="priority 0")
  let other = @nft.parse_ruleset(tied).evaluate(packets)[0]
  assert_true(!other.order_known && other.verdict is Drop)
  assert_eq(other.path.length(), 1)
  let step = other.path[0]
  assert_false(step.order_known)
  assert_eq(step.hits.map(h => (h.chain, h.required)), [
    ("early", false), ("late", true),
  ])
  let both = tied.replace(old="443 accept", new="443 drop")
  let stopped = @nft.parse_ruleset(both).evaluate(packets)[0]
  assert_true(!stopped.order_known && stopped.verdict is Drop)
  assert_eq(stopped.path.length(), 1)
  assert_eq(stopped.path[0].hits.map(h => (h.decision.verdict, h.required)), [
    (Drop, false), (Drop, false),
  ])
}

///|
test "registry 0.1.0 rejects candidate-only port syntax" {
  let template =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport PORT drop
    #|  }
    #|}
  for value in ["440-450", "{ 22, 440, 443, 450 }", "{ 22, 440-450 }"] {
    let text = template.replace(old="PORT", new=value)
    let single = @test.expect_error(() => @nft.parse_nft(text))
    let multi = @test.expect_error(() => @nft.parse_ruleset(text))
    assert_true(single is Unsupported("nft:4", _))
    assert_true(multi is Unsupported("nft:4", _))
  }
}
