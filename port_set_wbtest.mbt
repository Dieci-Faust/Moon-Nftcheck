///|
test "set candidate costs match a linear scan of the original rules" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport 443 accept
    #|    ip saddr 192.0.2.0/24 tcp dport {0-65535} drop
    #|    tcp dport {65535,8000-8002,0,22} drop
    #|    tcp dport 80-81 accept
    #|    tcp dport {443} drop
    #|    tcp dport 8080-8080 drop
    #|  }
    #|}
  let chain = parse_nft(text)
  assert_eq(chain.by_port.length(), 2)
  assert_eq(chain.general.length(), 4)
  assert_eq(chain.general[0].members.unwrap().length(), 1)
  assert_eq(chain.general[1].members.unwrap().length(), 4)
  assert_eq(chain.general[3].members.unwrap().length(), 1)
  let packet =
    #|[{"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":443,"dport":0}]
  let base = read_queries(packet)[0]
  for in_network in [true, false] {
    let src = if in_network {
      @fw.Ipv4Addr::parse("192.0.2.7").unwrap()
    } else {
      base.src
    }
    for
      dport in [
        0, 1, 22, 80, 81, 82, 443, 7999, 8000, 8001, 8002, 8003, 8080, 65535,
      ] {
      // Hand-written predicates in source order. None skips an unrelated
      // exact bucket. Any inspected predicate, including false, costs one.
      let terms = [
        if dport == 443 {
          Some(true)
        } else {
          None
        },
        Some(in_network),
        Some(
          dport == 65535 ||
          (8000 <= dport && dport <= 8002) ||
          dport == 0 ||
          dport == 22,
        ),
        Some(dport == 80 || dport == 81),
        Some(dport == 443),
        if dport == 8080 {
          Some(true)
        } else {
          None
        },
      ]
      let mut checks = 0
      let mut line = 3
      for i, term in terms {
        if term is Some(hit) {
          checks += 1
          if hit {
            line = 4 + i
            break
          }
        }
      }
      let budget = Budget::new()
      let before = budget.checks
      let decision = chain.decide({ ..base, src, dport, }, budget)
      assert_eq(decision.line, line)
      assert_eq(before - budget.checks, checks)
    }
  }
}

///|
test "set ties charge possible visits even after a dropping member" {
  let text =
    #|table ip demo {
    #|  chain A {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport {22,8000-8001} drop
    #|  }
    #|  chain B {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport {8001-8002} drop
    #|  }
    #|}
  let group = parse_ruleset(text).groups[0]
  let packet =
    #|[{"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":22,"dport":0}]
  let q = read_queries(packet)[0]
  let budget = Budget::new()
  budget.checks = 12
  for dport in [22, 7999, 8000, 8001, 8002, 8003] {
    let before = budget.checks
    let (step, _) = group.resolve({ ..q, dport, }, budget)
    assert_eq(step.hits.length(), 2)
    assert_eq(before - budget.checks, 2)
  }
  assert_eq(budget.checks, 0)
}
