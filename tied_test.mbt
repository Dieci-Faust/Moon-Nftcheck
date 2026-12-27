///|
test "tied required membership follows all six permutations" {
  let a = isolated_input(contract_a, "0")
  let b = isolated_input(contract_b, "filter")
  let c = isolated_input(contract_c, "0")
  let orders = [
    [a, b, c],
    [a, c, b],
    [b, a, c],
    [b, c, a],
    [c, a, b],
    [c, b, a],
  ]
  let paths = []
  for order in orders {
    paths.push(contract_paths(order))
  }
  let text = "table ip demo {\n\{contract_c}\n\{contract_b}\n\{contract_a}\n}\n"
  let rows = @moon_nftcheck.parse_ruleset(text).evaluate(sample_queries)
  assert_eq(rows.map(r => r.verdict), [Drop, Drop, Drop, Accept])
  for i, row in rows {
    assert_false(row.order_known)
    assert_eq(row.path.length(), 1)
    let step = row.path[0]
    assert_eq(step.priority, 0)
    assert_false(step.order_known)
    assert_eq(step.hits.map(h => h.chain), ["A", "B", "C"])
    for hit in step.hits {
      let sign = if hit.decision.verdict is Accept { "+" } else { "-" }
      let mark = hit.chain + sign
      assert_true(paths.any(p => p[i].contains(mark)))
      assert_eq(hit.required, paths.all(p => p[i].contains(mark)))
    }
  }
  assert_eq(rows.map(r => r.path[0].hits.map(h => h.required)), [
    [false, false, false],
    [false, true, false],
    [false, false, true],
    [true, true, true],
  ])
}

///|
test "tied allows continue to a later drop" {
  let c = contract_c.replace(old="priority filter", new="priority 10")
  let text = "table ip demo {\n\{c}\n\{contract_b}\n\{contract_a}\n}\n"
  let rows = @moon_nftcheck.parse_ruleset(text).evaluate(sample_queries)
  assert_eq(rows.map(r => r.verdict), [Drop, Drop, Drop, Accept])
  assert_eq(rows.map(r => r.path.length()), [1, 1, 2, 2])
  for row in rows {
    assert_false(row.order_known)
    assert_false(row.path[0].order_known)
  }
  for i in [2, 3] {
    assert_eq(rows[i].path.map(s => s.priority), [0, 10])
    assert_eq(rows[i].path[0].hits.map(h => h.required), [true, true])
    let tail = rows[i].path[1]
    assert_true(
      tail.order_known && tail.hits.length() == 1 && tail.hits[0].required,
    )
    assert_eq(tail.hits[0].chain, "C")
  }
  assert_eq(rows[2].path[1].hits[0].decision.to_string(), "DROP rule L4")
  assert_eq(rows[3].path[1].hits[0].decision.to_string(), "ACCEPT policy L3")
}

///|
test "unreached ties leave the path order known" {
  let a = contract_a.replace(old="priority filter", new="priority -10")
  let text = "table ip demo {\n\{contract_b}\n\{a}\n\{contract_c}\n}\n"
  let rows = @moon_nftcheck.parse_ruleset(text).evaluate(sample_queries)
  assert_eq(rows.map(r => r.order_known), [true, false, false, false])
  assert_eq(rows.map(r => r.path.length()), [1, 2, 2, 2])
  let first = rows[0].path[0]
  assert_true(first.order_known && first.hits.length() == 1)
  assert_eq(first.hits[0].chain, "A")
  assert_true(first.hits[0].required && first.hits[0].decision.verdict is Drop)
  assert_eq(rows[1].path.map(s => s.order_known), [true, false])
}

///|
test "tied display order preserves cross-table identities" {
  let text =
    #|table ip zeta {
    #|  chain gate {
    #|    type filter hook input priority filter; policy drop;
    #|    tcp dport 6379 accept; tcp dport 443 drop
    #|  }
    #|}
    #|table ip alpha {
    #|  chain z {
    #|    type filter hook input priority 0; policy accept;
    #|  }
    #|  chain gate {
    #|    type filter hook input priority 0; policy accept;
    #|  }
    #|}
  let rules = @moon_nftcheck.parse_ruleset(text)
  let plain = rules.evaluate(sample_queries)
  let rows = rules.evaluate(sample_queries, iptables_v4=sample_reference)
  assert_eq(rows.map(r => r.verdict), [Accept, Drop, Drop, Drop])
  assert_eq(rows.map(r => r.iptables.unwrap().to_string()), [
    "DROP rule L7", "ACCEPT rule L6", "DROP policy L3", "ACCEPT rule L8",
  ])
  for i, row in rows {
    assert_eq(row.path, plain[i].path)
    assert_true(plain[i].iptables is None)
    assert_false(row.order_known)
    assert_eq(row.path.length(), 1)
    let hits = row.path[0].hits
    assert_eq(hits.map(h => (h.table, h.chain)), [
      ("alpha", "gate"),
      ("alpha", "z"),
      ("zeta", "gate"),
    ])
    assert_eq(hits.map(h => h.required), [i == 0, i == 0, true])
    assert_eq((hits[0].decision.line, hits[0].decision.column), (12, 40))
    assert_eq((hits[1].decision.line, hits[1].decision.column), (9, 40))
  }
  assert_eq(rows.map(r => r.path[0].hits[2].decision.to_string()), [
    "ACCEPT rule L4:5", "DROP rule L4:28", "DROP policy L3", "DROP policy L3",
  ])
}
