///|
fn chain(body : String, policy~ : String = "accept") -> String {
  let text =
    #|table ip filter {
    #|    chain input {
    #|        type filter hook input priority 0; policy POLICY;
    #|        BODY
    #|    }
    #|}
  text.replace(old="POLICY", new=policy).replace(old="BODY", new=body)
}

///|
fn compare(before : String, after : String) -> Array[Span] raise @nft.Problem {
  let left = @nft.parse_nft(before)
  let right = @nft.parse_nft(after)
  compare_chains(left, right)
}

///|
fn problem(before : String, after : String) -> @nft.Problem raise {
  ignore(compare(before, after)) catch {
    err => return err
  }
  fail("expected the entire comparison to fail")
}

///|
test "one representative per interval with fixed IPv4 TCP fields and no sentinel" {
  let expected =
    #|[{"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":0},{"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":65535}]
  assert_eq(queries([0, 65535, 65536]), expected)
}

///|
test "both rule orders expose the same complete cuts before any evaluation" {
  for text in [range_first, exact_first] {
    let cuts = @nft.parse_nft(text).dport_cuts()
    assert_eq(cuts, [0, 8000, 8001, 8002, 8003, 65536])
  }
  for text in [set_first, set_exact_first] {
    let cuts = @nft.parse_nft(text).dport_cuts()
    assert_eq(cuts, [0, 22, 23, 8000, 8001, 8002, 8003, 65536])
  }
}

///|
test "the union keeps interleaved cuts and counts shared gaps only once" {
  let a = @nft.parse_nft(chain("tcp dport {0,3-4,5,65535} drop"))
  let b = @nft.parse_nft(chain("tcp dport 1-3 drop; tcp dport 65534 drop"))
  let expected = [0, 1, 3, 4, 5, 6, 65534, 65535, 65536]
  assert_eq(merge_cuts(a.dport_cuts(), b.dport_cuts()), expected)
  assert_eq(merge_cuts(b.dport_cuts(), a.dport_cuts()), expected)
}

///|
test "closed endpoints, cuts unique to each side and first-match shadowing" {
  let a = chain("tcp dport 0-1 drop\n        tcp dport 65534-65535 drop")
  let b = chain(
    "tcp dport { 0, 65534-65535 } drop\n        tcp dport 65535 accept",
  )
  let expected =
    #|edges
    #|[0,0] DROP rule L4:9 -> DROP rule L4:9 (same)
    #|[1,1] DROP rule L4:9 -> ACCEPT policy L3:44 (verdict)
    #|[2,65533] ACCEPT policy L3:44 -> ACCEPT policy L3:44 (same)
    #|[65534,65535] DROP rule L5:9 -> DROP rule L4:9 (evidence-only)
    #|intervals=4 ports=65536 verdict=1 evidence-only=2 same=65533
  assert_eq(report("edges", compare(a, b)), expected)
  let one = chain("tcp dport 65535-65535 accept")
  let other = chain("tcp dport 0 drop")
  let spans = compare(one, other)
  assert_eq(spans.map(s => (s.low, s.high)), [
    (0, 0),
    (1, 65534),
    (65535, 65535),
  ])
  assert_eq(spans.map(s => (s.before.origin, s.after.origin)), [
    (Policy, Rule),
    (Policy, Policy),
    (Rule, Policy),
  ])
}

///|
test "empty and entirely missed chains keep the actual default policy" {
  let miss = chain(
    "ip saddr 192.0.2.0/24 tcp dport {0,22,65535} accept",
    policy="drop",
  )
  let expected =
    #|empty
    #|[0,65535] ACCEPT policy L3:44 -> DROP policy L3:44 (verdict)
    #|intervals=1 ports=65536 verdict=65536 evidence-only=0 same=0
  assert_eq(report("empty", compare(chain(""), miss)), expected)
  let shadowed = chain("accept; tcp dport 3-9 drop; tcp dport 6 drop")
  // The extra statements affect the CLI's optional column display only.
  assert_eq(
    report("same", compare(shadowed, chain("accept"))),
    (
      #|same
      #|[0,65535] ACCEPT rule L4:9 -> ACCEPT rule L4:9 (same)
      #|intervals=1 ports=65536 verdict=0 evidence-only=0 same=65536
    ),
  )
}

///|
test "equal action and coordinates still distinguish policy from rule" {
  let policy = chain("").replace(
    old="; policy accept;\n        ",
    new=";\n        policy accept;",
  )
  let explicit = chain("tcp dport 42 accept")
  let spans = compare(policy, explicit)
  assert_eq(spans.length(), 3)
  assert_eq(evidence(spans[1].before), "ACCEPT policy L4:9")
  assert_eq(evidence(spans[1].after), "ACCEPT rule L4:9")
  assert_true(!same_hit(spans[1].before, spans[1].after))
  // All other ports still fall through, but the policy itself moved.
  assert_true(
    report("source", spans).has_suffix("verdict=0 evidence-only=65536 same=0"),
  )
}

///|
test "same line and action with different starting columns cannot merge" {
  let a = chain("tcp dport 4 accept; tcp dport 5 accept")
  let b = chain("tcp dport 4 accept;   tcp dport 5 accept")
  let expected =
    #|columns
    #|[0,3] ACCEPT policy L3:44 -> ACCEPT policy L3:44 (same)
    #|[4,4] ACCEPT rule L4:9 -> ACCEPT rule L4:9 (same)
    #|[5,5] ACCEPT rule L4:29 -> ACCEPT rule L4:31 (evidence-only)
    #|[6,65535] ACCEPT policy L3:44 -> ACCEPT policy L3:44 (same)
    #|intervals=4 ports=65536 verdict=0 evidence-only=1 same=65535
  assert_eq(report("columns", compare(a, b)), expected)
}

///|
test "only dport operands cut, including multiline sets, tabs and source CIDR" {
  let rules = chain(
    "ip\tsaddr 203.0.113.9/32 tcp\tdport\t{ # } ; tcp dport 99 drop\n  3-4,\n  2, 6, } drop; tcp dport 5 drop",
  ).replace_all(old="\n", new="\r\n")
  let spans = compare(chain(""), rules)
  assert_eq(spans.map(s => (s.low, s.high, evidence(s.after))), [
    (0, 1, "ACCEPT policy L3:44"),
    (2, 4, "DROP rule L4:9"),
    (5, 5, "DROP rule L6:17"),
    (6, 6, "DROP rule L4:9"),
    (7, 65535, "ACCEPT policy L3:44"),
  ])
}

///|
test "both complete texts preflight even behind a terminal verdict" {
  let good = chain("accept")
  for
    bad in [
      "tcp dport 65536 drop", "tcp dport {8,9 drop", "tcp dport 9-3 accept",
    ] {
    let text = chain("accept\n" + bad)
    assert_true(problem(text, good) is Invalid("nft:5", _))
    assert_true(problem(good, text) is Invalid("nft:5", _))
  }
  for
    unknown in [
      "tcp dport @named drop", "ct state new accept", "udp dport 8 drop",
    ] {
    let text = chain("drop\n" + unknown)
    assert_true(problem(text, good) is Unsupported("nft:5", _))
    assert_true(problem(good, text) is Unsupported("nft:5", _))
  }
  let extra = good.replace(old="    }\n}", new="    }\nchain other {\n}\n}")
  assert_true(problem(good, extra) is Unsupported("nft:6", _))
  assert_true(problem(extra, good) is Unsupported("nft:6", _))
  let huge_set = chain("accept; tcp dport {" + "1,".repeat(1024) + "2} drop")
  assert_true(problem(huge_set, good) is Unsupported("nft:4:17", _))
  assert_true(problem(good, huge_set) is Unsupported("nft:4:17", _))
}

///|
test "one batch per side at 8192 representatives and 8388608 checks, then one over" {
  // Even singletons supply cuts 0..8191. Each representative misses all
  // 1024 source predicates on the other side. A final exact 0 costs one more.
  let even = Array::makei(4096, i => "tcp dport \{2 * i} drop").join("\n")
  let ports = chain(even)
  let misses = "ip saddr 192.0.2.0/24 drop\n".repeat(1024)
  let spans = compare(ports, chain(misses))
  assert_eq(spans.length(), 8192)
  assert_eq((spans[8191].low, spans[8191].high), (8191, 65535))
  let costly = chain(misses + "tcp dport 0 drop")
  let checks = "batch exceeds 8388608 rule checks"
  assert_eq(problem(ports, costly), @nft.Unsupported("after nft", checks))
  assert_eq(problem(costly, ports), @nft.Unsupported("before nft", checks))
  // The extra cut is contributed by the second input alone.
  assert_true(
    problem(ports, chain("tcp dport 8191 drop")) is Unsupported("m44", _),
  )
  // Even a fully shadowed chain must not bypass the representative limit.
  let over = chain("accept\n" + even + "\ntcp dport 8191 drop")
  assert_true(problem(over, chain("")) is Unsupported("m44", _))
  assert_true(problem(chain(""), over) is Unsupported("m44", _))
  assert_true(
    problem(over, chain("accept\ntcp dport 65536 drop")) is Invalid("nft:5", _),
  )
  assert_true(
    problem(over, chain("accept\nct state new drop")) is Unsupported("nft:5", _),
  )
}
