///|
fn multi_input_issue(text : String) -> @moon_nftcheck.Problem raise {
  @test.expect_error(() => @moon_nftcheck.parse_ruleset(text))
}

///|
/// Declare C first and B last. The contract's execution order is A, B, C.
fn shuffled_contract() -> String {
  let a = contract_a.replace(old="priority filter", new="priority -10")
  let c = contract_c.replace(old="priority filter", new="priority 10")
  "table ip demo {\n\{c}\n\{a}\n\{contract_b}\n}\n"
}

///|
test "distinct priorities reproduce the independent single-chain paths and original locations" {
  let rules = @moon_nftcheck.parse_ruleset(shuffled_contract())
  let rows = rules.evaluate(sample_queries)
  let paths = []
  for row in rows {
    assert_true(row.order_known && row.iptables is None)
    let mut path = ""
    for step in row.path {
      assert_true(step.order_known)
      assert_eq(step.hits.length(), 1)
      let hit = step.hits[0]
      assert_true(hit.required)
      assert_eq(hit.table, "demo")
      let sign = if hit.decision.verdict is Accept { "+" } else { "-" }
      path += hit.chain + sign
    }
    paths.push(path)
  }
  let expected = contract_paths([
    isolated_input(contract_a, "-10"),
    isolated_input(contract_b, "filter"),
    isolated_input(contract_c, "10"),
  ])
  assert_eq(paths, expected)
  assert_eq(rows.map(r => r.verdict), [Drop, Drop, Drop, Accept])
  assert_eq(rows[3].path.map(s => s.priority), [-10, 0, 10])
  let decisions = rows.map(r => r.path.map(s => s.hits[0].decision.to_string()))
  assert_eq(decisions, [
    ["DROP rule L8"],
    ["ACCEPT rule L9", "DROP policy L12"],
    ["ACCEPT policy L7", "ACCEPT rule L14", "DROP rule L4"],
    ["ACCEPT policy L7", "ACCEPT rule L13", "ACCEPT policy L3"],
  ])
}

///|
test "cross-table names coexist and Int32 extremes sort independently of declaration order" {
  let late =
    #|table ip late {
    #|  chain gate {
    #|    type filter hook input priority 2147483647; policy drop;
    #|    tcp dport 22 accept
    #|  }
    #|}
  let early =
    #|table ip early {
    #|  chain gate {
    #|    type filter hook input priority -2147483648; policy accept;
    #|    tcp dport 6379 drop; tcp dport 443 accept
    #|  }
    #|}
  for
    (first, second, early_line, late_line) in [
      (late, early, 10, 3),
      (early, late, 4, 9),
    ] {
    let text = "\{first}\n\{second}\n".replace_all(old="\n", new="\r\n")
    assert_true(nft_issue(text) is Unsupported("nft:7", _))
    let rows = @moon_nftcheck.parse_ruleset(text).evaluate(sample_queries)
    assert_eq(rows.map(r => r.verdict), [Drop, Drop, Accept, Accept])
    assert_eq(rows.map(r => r.path.length()), [1, 2, 2, 2])
    assert_eq(rows[1].path.map(s => s.priority), [-2147483648, 2147483647])
    assert_eq(rows[1].path.map(s => (s.hits[0].table, s.hits[0].chain)), [
      ("early", "gate"),
      ("late", "gate"),
    ])
    let first_hit = rows[0].path[0].hits[0].decision
    let next_hit = rows[1].path[0].hits[0].decision
    let fallback = rows[1].path[1].hits[0].decision
    assert_eq(first_hit.to_string(), "DROP rule L\{early_line}:5")
    assert_eq(next_hit.to_string(), "ACCEPT rule L\{early_line}:26")
    assert_eq(
      (fallback.origin, fallback.line, fallback.column),
      (Policy, late_line, 49),
    )
  }
}

///|
test "the single-chain ruleset agrees with the original API including reference evidence" {
  assert_true(nft_issue(shuffled_contract()) is Unsupported("nft:6", _))
  let old = @moon_nftcheck.parse_nft(sample_nft).evaluate(
    sample_queries,
    iptables_v4=sample_reference,
  )
  let rows = @moon_nftcheck.parse_ruleset(sample_nft).evaluate(
    sample_queries,
    iptables_v4=sample_reference,
  )
  assert_eq(rows.length(), 4)
  for i, row in rows {
    assert_true(row.order_known && row.path.length() == 1)
    assert_true(row.path[0].order_known && row.path[0].hits.length() == 1)
    let hit = row.path[0].hits[0]
    assert_true(hit.required)
    assert_eq((hit.table, hit.chain), ("filter", "input"))
    assert_eq(hit.decision, old[i].nft)
    assert_eq(row.verdict, old[i].nft.verdict)
    assert_eq(row.iptables, old[i].iptables)
  }
}

///|
test "a failed batch never changes the next evaluation or the independent INPUT evidence" {
  let rules = @moon_nftcheck.parse_ruleset(shuffled_contract())
  let bad = sample_queries.replace(old="192.0.2.10", new="192.0.2.256")
  assert_true(
    @test.expect_error(() => rules.evaluate(bad))
    is Invalid("packets[3].src", _),
  )
  let unknown = sample_reference.replace(
    old="--dport 443",
    new="--dport 443 -i lab9",
  )
  let err = @test.expect_error(() => {
    rules.evaluate(sample_queries, iptables_v4=unknown)
  })
  assert_true(err is Incomplete("iptables:6 packets[1]", _))
  let rows = rules.evaluate(sample_queries, iptables_v4=sample_reference)
  assert_eq(rows.map(r => r.verdict), [Drop, Drop, Drop, Accept])
  assert_eq(rows.map(r => r.iptables.unwrap().to_string()), [
    "DROP rule L7", "ACCEPT rule L6", "DROP policy L3", "ACCEPT rule L8",
  ])
  let repeated = rules.evaluate(
    compat_sources(["192.0.2.10", "203.0.113.9", "192.0.2.10"]),
  )
  assert_eq(repeated.map(r => r.verdict), [Accept, Drop, Accept])
  assert_true(repeated.all(r => r.iptables is None))
  assert_eq(repeated[0], repeated[2])
}

///|
test "an unconditional early denial never hides an invalid or unmodeled later chain" {
  let text =
    #|table ip demo {
    #|  chain first {
    #|    type filter hook input priority -10; policy drop;
    #|  }
    #|  chain later {
    #|    type filter hook input priority 20; policy accept;
    #|    ct state established accept
    #|  }
    #|}
  assert_true(multi_input_issue(text) is Unsupported("nft:7", _))
  let bad = text.replace(old="ct state established", new="tcp dport 65536")
  assert_true(multi_input_issue(bad) is Invalid("nft:7", _))
  let hook = text.replace(old="input priority 20", new="forward priority 20")
  assert_true(multi_input_issue(hook) is Unsupported("nft:6:5", _))
}

///|
test "duplicate names and incomplete tables stop at the offending declaration" {
  let a = contract_a.replace(old="priority filter", new="priority -10")
  let first = "table ip demo {\n\{a}\n}\n"
  let again = "table ip demo {\n\{contract_b}\n}\n"
  assert_true(multi_input_issue(first + again) is Invalid("nft:8", _))
  let duplicate = contract_b.replace(old="chain B", new="chain A")
  assert_true(
    multi_input_issue("table ip demo {\n\{a}\n\{duplicate}\n}")
    is Invalid("nft:7", _),
  )
  let inet = again.replace(old="ip demo", new="inet second")
  assert_true(multi_input_issue(first + inet) is Unsupported("nft:8", _))
  assert_true(
    multi_input_issue(first + "table ip second {\n" + contract_b)
    is Invalid("nft:13", _),
  )
  assert_true(multi_input_issue(first + "}\n") is Invalid("nft:8", _))
  assert_true(multi_input_issue("") is Invalid("nft:1", _))
  assert_true(
    multi_input_issue("table ip empty {\n}\n") is Unsupported("nft:2", _),
  )
  let set = "set hosts {\n  type ipv4_addr\n}\n"
  assert_true(
    multi_input_issue("table ip demo {\n\{set}\{a}\n}")
    is Unsupported("nft:2", _),
  )
  assert_true(
    multi_input_issue("table ip demo {\n\{a}\n\{set}}")
    is Unsupported("nft:7", _),
  )
}

///|
test "ambiguous identifiers after last stop at the later table or chain" {
  let a = contract_a.replace(old="priority filter", new="priority -10")
  let first = a.replace(old="chain A", new="chain last")
  for name in ["used", "never"] {
    let b = contract_b.replace(old="chain B", new="chain \{name}")
    let pair = "table ip demo {\n\{first}\n\{b}\n}\n"
    assert_true(multi_input_issue(pair) is Unsupported("nft:7", _))
    let other = "table ip last {\n\{a}\n}\ntable ip \{name} {\n\{contract_b}\n}\n"
    assert_true(multi_input_issue(other) is Unsupported("nft:8", _))
    let standalone = @moon_nftcheck.parse_ruleset("table ip demo {\n\{b}\n}\n")
    assert_eq(
      standalone.evaluate(sample_queries)[0].path[0].hits[0].chain,
      name,
    )
  }
}
