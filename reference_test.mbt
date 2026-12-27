///|
fn reference_issue(text : String) -> @moon_nftcheck.Problem raise {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  @test.expect_error(() => chain.evaluate(sample_queries, iptables_v4=text))
}

///|
test "reference preserves destination address and source port independently" {
  let saved =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -d 198.51.100.20/32 -p tcp -m tcp --sport 42000 -j ACCEPT
    #|COMMIT
  let packets =
    #|[
    #|  {"src":"192.0.2.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":443},
    #|  {"src":"192.0.2.9","dst":"198.51.100.21","proto":"tcp","sport":42000,"dport":443},
    #|  {"src":"192.0.2.9","dst":"198.51.100.20","proto":"tcp","sport":42001,"dport":443}
    #|]
  let rows = @moon_nftcheck.parse_nft(sample_nft).evaluate(
    packets,
    iptables_v4=saved,
  )
  assert_eq(rows.map(r => r.iptables.unwrap().to_string()), [
    "ACCEPT rule L3", "DROP policy L2", "DROP policy L2",
  ])
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L4", "ACCEPT rule L4", "ACCEPT rule L4",
  ])
}

///|
test "illegal built-in interface directions invalidate even wildcard and unreachable rules" {
  for
    rule in [
      "-A INPUT -o + -j ACCEPT", "-A INPUT ! --out-interface eth0 -j DROP", "-I INPUT --out-interface + -j DROP",
      "-A OUTPUT -i + -j DROP", "-A OUTPUT --in-interface eth0 -j ACCEPT",
    ] {
    let text = "*filter\n:INPUT DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\n\{rule}\nCOMMIT\n"
    assert_true(
      reference_issue(text) is Invalid("iptables:5", why) &&
      why.contains("interface"),
    )
  }
}

///|
test "direction checks respect comments, valid built-ins, and user chains" {
  let text =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:FORWARD DROP [0:0]
    #|:LOCAL - [0:0]
    #|# -A INPUT -o + -j DROP
    #|-A INPUT -i + -m comment --comment "-o eth0 --out-interface +" -j LOCAL
    #|-A LOCAL -o + -j ACCEPT
    #|-A FORWARD -i eth0 -o eth1 -j ACCEPT
    #|-A OUTPUT --out-interface eth0 -j ACCEPT
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(sample_queries, iptables_v4=text)
  assert_true(
    rows.all(row => row.iptables.unwrap().to_string() == "ACCEPT rule L8"),
  )
  let specific = text.replace(old="-i +", new="-i eth0")
  assert_true(
    reference_issue(specific) is Incomplete("iptables:7 packets[0]", _),
  )
}

///|
test "malformed COMMIT or invalid contents are not mere truncation" {
  let header = "*filter\n:INPUT DROP [0:0]\n"
  assert_true(reference_issue(header) is Incomplete("iptables:1", _))
  assert_true(
    reference_issue(header + "COMMIT extra\n") is Invalid("iptables:3", _),
  )
  assert_true(
    reference_issue(header + "-A INPUT -s bad -j ACCEPT\n")
    is Invalid("iptables:3", _),
  )
  assert_true(
    reference_issue("*filter\n:INPUT DENY [0:0]\n") is Invalid("iptables:2", _),
  )
}

///|
test "CRLF preserves saved locations, a bare CR is invalid even in a comment" {
  let text = sample_reference.replace_all(old="\n", new="\r\n")
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(sample_queries, iptables_v4=text)
  assert_eq(rows[3].iptables.unwrap().line, 8)
  assert_true(reference_issue("# comment\r" + text) is Invalid("iptables:1", _))
  assert_true(
    reference_issue(text.replace(old="*filter\r\n", new="*filter\r"))
    is Invalid("iptables:2", _),
  )
}

///|
test "an earlier ACCEPT does not excuse unresolved or illegal chain targets" {
  for action in ["-g MISSING", "-j MISSING", "-j INPUT", "-g NFQUEUE"] {
    let text = "*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\n-A INPUT \{action}\nCOMMIT\n"
    let err = reference_issue(text)
    assert_true(err is Invalid("iptables:4", why) && why.contains("FW005"))
  }
}

///|
test "the filter graph must be acyclic even if no sample reaches the cycle" {
  let text =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:A - [0:0]
    #|:B - [0:0]
    #|-A INPUT -j ACCEPT
    #|-A INPUT -j A
    #|-A A -g B
    #|-A B -j A
    #|COMMIT
  let err = reference_issue(text)
  assert_true(err is Invalid("iptables:8", why) && why.contains("FW004"))
}

///|
test "unreachable chains and shadowed rules alone are not malformed" {
  let text =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SPARE - [0:0]
    #|:CHECK - [0:0]
    #|-A INPUT -j CHECK
    #|-A CHECK -j ACCEPT
    #|-A CHECK -j DROP
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(sample_queries, iptables_v4=text)
  assert_true(
    rows.all(row => row.iptables.unwrap().to_string() == "ACCEPT rule L6"),
  )
}

///|
test "the extra table is located whether it precedes or follows filter" {
  let nat = "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"
  let filter = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
  assert_true(reference_issue(filter + nat) is Unsupported("iptables:4", _))
  assert_true(reference_issue(nat + filter) is Unsupported("iptables:1", _))
  assert_true(reference_issue(filter + filter) is Invalid("iptables:4", _))
}

///|
test "a known extension is not a missing chain or an interface" {
  let text = "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j NFQUEUE\nCOMMIT\n"
  let err = reference_issue(text)
  assert_true(
    err is Unsupported("iptables:3 packets[1]", why) && why.contains("NFQUEUE"),
  )
  let iface = reference_issue(
    text.replace(old="-j NFQUEUE", new="-i lan0 -j ACCEPT"),
  )
  assert_true(
    iface is Incomplete("iptables:3 packets[1]", why) &&
    why.contains("interface"),
  )
}

///|
test "an unmodeled match names the unsupported condition on the actual query" {
  let text =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 443 -m conntrack --ctstate ESTABLISHED -j ACCEPT
    #|COMMIT
  let err = reference_issue(text)
  assert_true(
    err is Unsupported("iptables:3 packets[1]", why) &&
    why.contains("conntrack"),
  )
}

///|
test "reference columns point to the saved declaration and rule" {
  let text =
    #|*filter
    #|  :INPUT DROP [0:0]
    #|    -A INPUT -p tcp --dport 443 -j ACCEPT
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(sample_queries, iptables_v4=text)
  let policy = rows[0].iptables.unwrap()
  let rule = rows[1].iptables.unwrap()
  assert_eq((policy.to_string(), policy.column), ("DROP policy L2", 3))
  assert_eq((rule.to_string(), rule.column), ("ACCEPT rule L3", 5))
}
