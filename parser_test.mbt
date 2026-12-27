///|
fn nft_issue(text : String) -> @moon_nftcheck.Problem raise {
  @test.expect_error(() => @moon_nftcheck.parse_nft(text))
}

///|
test "unquoted table and chain names cannot be global nft tokens" {
  for
    keyword in [
      "drop", "accept", "jump", "set", "ip", "tcp", "table", "chain", "or", "priority",
    ] {
    let table = sample_nft.replace(old="ip filter", new="ip \{keyword}")
    let chain = sample_nft.replace(old="chain input", new="chain \{keyword}")
    assert_true(nft_issue(table) is Invalid("nft:1", _))
    assert_true(nft_issue(chain) is Invalid("nft:2", _))
  }
}

///|
test "contextual names and case-sensitive spellings still work" {
  for name in ["input", "filter", "dport", "saddr", "last", "Drop", "drop_v4"] {
    let text = sample_nft.replace(old="chain input", new="chain \{name}")
    assert_eq(@moon_nftcheck.parse_nft(text).name, name)
  }
}

///|
test "the longest unquoted ASCII table and chain names fit a 256 byte field including NUL" {
  let longest = "a".repeat(255)
  let text = sample_nft
    .replace(old="ip filter", new="ip \{longest}")
    .replace(old="chain input", new="chain \{longest}")
  let chain = @moon_nftcheck.parse_nft(text)
  assert_eq((chain.table, chain.name), (longest, longest))
  for field in ["ip filter", "chain input"] {
    let prefix = if field == "ip filter" { "ip" } else { "chain" }
    let err = nft_issue(
      sample_nft.replace(old=field, new="\{prefix} \{longest}a"),
    )
    assert_true(err is Invalid(_, why) && why.contains("255"))
  }
}

///|
test "duplicate or malformed policy is invalid, omitted policy is outside the subset" {
  for bad in ["policy drop; policy accept;", "policy reject;", "policy;"] {
    let err = nft_issue(sample_nft.replace(old="policy drop;", new=bad))
    assert_true(
      err is Invalid(at, why) &&
      at.has_prefix("nft:3") &&
      why.contains("policy"),
    )
  }
  for other in ["", "policy $fallback;"] {
    assert_true(
      nft_issue(sample_nft.replace(old="policy drop;", new=other))
      is Unsupported(_, _),
    )
  }
}

///|
test "missing operands and malformed priority are not unsupported features" {
  for
    bad in [
      "tcp dport accept", "ip saddr drop", "ip saddr tcp dport 22 accept", "ip saddr 192.0.2.0/24 tcp dport drop",
      "tcp dport", "ip saddr", "ip saddr 192.0.2.0/24 tcp dport", "tcp dport accept drop",
    ] {
    assert_true(
      nft_issue(sample_nft.replace(old="tcp dport 443 accept", new=bad))
      is Invalid("nft:4", _),
    )
  }
  for bad in ["priority 2147483648", "priority -2147483649", "priority", ""] {
    assert_true(
      nft_issue(sample_nft.replace(old="priority 0", new=bad)) is Invalid(_, _),
    )
  }
  assert_true(
    nft_issue(sample_nft.replace(old="443 accept", new="443"))
    is Unsupported("nft:4", _),
  )
  assert_true(
    nft_issue(sample_nft.replace(old="priority 0", new="priority filter + 5"))
    is Unsupported(_, _),
  )
}

///|
test "unknown chain declarations are distinct from known but unmodeled hooks" {
  for
    spec in [
      "type fliter hook input", "type filter hook inpt", "type filter hook ingress",
      "type filter hook egress",
    ] {
    let text = sample_nft.replace(old="type filter hook input", new=spec)
    assert_true(nft_issue(text) is Invalid("nft:3:9", _))
  }
  for
    spec in [
      "type nat hook input", "type route hook output", "type filter hook forward",
      "type filter hook prerouting", "type filter hook postrouting", "type $kind hook input",
      "type filter hook $where",
    ] {
    let text = sample_nft.replace(old="type filter hook input", new=spec)
    assert_true(nft_issue(text) is Unsupported("nft:3:9", _))
  }
}

///|
test "input priority names are specific to their family and hook" {
  for bad in ["dstnat", "out", "fliter", "filter_2"] {
    let text = sample_nft.replace(old="priority 0", new="priority \{bad}")
    assert_true(nft_issue(text) is Invalid("nft:3:9", _))
  }
  for
    other in [
      "raw", "mangle", "security", "srcnat", "$weight", "filter+2", "filter - 1",
    ] {
    let text = sample_nft.replace(old="priority 0", new="priority \{other}")
    assert_true(nft_issue(text) is Unsupported("nft:3:9", _))
  }
}

///|
test "octal and hexadecimal numbers must not be read as decimal fields" {
  for number in ["017777777777", "-020000000000", "-0x10"] {
    let text = sample_nft.replace(old="priority 0", new="priority \{number}")
    assert_true(nft_issue(text) is Unsupported("nft:3:9", _))
  }
  for port in ["022", "0x16"] {
    let text = sample_nft.replace(old="443", new=port)
    assert_true(nft_issue(text) is Unsupported("nft:4", _))
  }
  for prefix in ["024", "0X18"] {
    let text = sample_nft.replace(old="/24", new="/\{prefix}")
    assert_true(nft_issue(text) is Unsupported("nft:6", _))
  }
  for prefix in ["08", "0x", "0x2g"] {
    let text = sample_nft.replace(old="/24", new="/\{prefix}")
    assert_true(nft_issue(text) is Invalid("nft:6", _))
  }
  for cidr in ["300.0.0.1/024", "192.0.2.0/024/1"] {
    let text = sample_nft.replace(old="192.0.2.0/24", new=cidr)
    assert_true(nft_issue(text) is Invalid("nft:6", _))
  }
}

///|
test "extra braces and malformed CR are never ignored" {
  assert_true(nft_issue(sample_nft + "}\n") is Invalid("nft:9", _))
  let text = sample_nft.replace(old="443 accept\n", new="443 accept\r\r\n")
  assert_true(nft_issue(text) is Invalid("nft:4", _))
}

///|
test "same-line hits carry the start column, counting tabs as one" {
  let text = sample_nft.replace(
    old="tcp dport 443 accept",
    new="tcp dport 443 accept;\ttcp dport 6379 accept",
  )
  let rows = @moon_nftcheck.parse_nft(text).evaluate(sample_queries)
  assert_eq(rows[0].nft.to_string(), "ACCEPT rule L4:31")
  assert_eq(rows[1].nft.to_string(), "ACCEPT rule L4:9")
  assert_eq(rows[2].nft.to_string(), "DROP policy L3")
  assert_eq((rows[0].nft.column, rows[1].nft.column), (31, 9))
  assert_eq(rows[2].nft.column, 44)
}

///|
test "a malformed later statement is located before evaluation" {
  let text = sample_nft.replace(
    old="tcp dport 443 accept",
    new="tcp dport 443 accept; tcp dport 99999 drop",
  )
  assert_true(nft_issue(text) is Invalid("nft:4:31", _))
}

///|
test "invalid operands stay invalid even in a match without a verdict" {
  for
    bad in [
      "tcp dport 65536", "ip saddr 192.0.2.0/33", "ip saddr 192.0.2.0/24 tcp dport 65536",
    ] {
    let text = sample_nft.replace(old="tcp dport 443 accept", new=bad)
    assert_true(nft_issue(text) is Invalid("nft:4", _))
  }
  let text = sample_nft.replace(old="443 accept", new="443")
  assert_true(nft_issue(text) is Unsupported("nft:4", _))
}

///|
test "source sets and variables are unsupported regardless of spacing" {
  for net in ["{192.0.2.0/24}", "{ 192.0.2.0/24 }", "$net/24"] {
    let text = sample_nft.replace(old="192.0.2.0/24", new=net)
    assert_true(nft_issue(text) is Unsupported("nft:6", _))
  }
}

///|
test "omitted table family and malformed table headers are distinct" {
  let implicit = sample_nft.replace(old="table ip filter", new="table filter")
  assert_true(nft_issue(implicit) is Unsupported("nft:1", _))
  for header in ["table ip", "table typo filter"] {
    let text = sample_nft.replace(old="table ip filter", new=header)
    assert_true(nft_issue(text) is Invalid("nft:1", _))
  }
}

///|
test "a quoted second statement points to its start, a quote in a comment is harmless" {
  let text = sample_nft.replace(
    old="tcp dport 443 accept",
    new="tcp dport 443 accept; tcp dport \"https\" drop",
  )
  assert_true(nft_issue(text) is Unsupported("nft:4:31", _))
  let comment = sample_nft.replace(
    old="443 accept",
    new="443 accept # \"https\"",
  )
  let rows = @moon_nftcheck.parse_nft(comment).evaluate(sample_queries)
  assert_eq(rows[1].nft.to_string(), "ACCEPT rule L4")
}

///|
test "source-only, exact port and unconditional rules compete in text order" {
  let text =
    #|table ip filter {
    #|  chain input {
    #|    type filter hook input priority 0; policy accept;
    #|    ip saddr 192.0.2.0/24 tcp dport 22 drop
    #|    ip saddr 198.51.100.0/24 accept
    #|    tcp dport 443 accept
    #|    ip saddr 203.0.113.0/24 drop
    #|    tcp dport 22 accept
    #|    accept
    #|  }
    #|}
  let rows = @moon_nftcheck.parse_nft(text).evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "DROP rule L7", "ACCEPT rule L6", "DROP rule L7", "DROP rule L4",
  ])
}

///|
test "same-line wildcard priority and exact-port fallback are stable" {
  let text =
    #|table ip filter {
    #|  chain input {
    #|    type filter hook input priority 0; policy accept;
    #|    ip saddr 192.0.2.0/24 drop; tcp dport 22 accept
    #|    tcp dport 443 drop; accept
    #|  }
    #|}
  let chain = @moon_nftcheck.parse_nft(text)
  let rows = chain.evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L5:25", "DROP rule L5:5", "ACCEPT rule L4:33", "DROP rule L4:5",
  ])
  assert_eq(chain.evaluate(sample_queries), rows)
}

///|
test "same port candidates must still check source, and unrelated ports fall through" {
  let text =
    #|table ip filter {
    #|  chain input {
    #|    type filter hook input priority 0; policy drop;
    #|    ip saddr 192.0.2.0/24 tcp dport 22 accept
    #|    ip saddr 203.0.113.9/32 tcp dport 22 drop
    #|    tcp dport 22 accept
    #|  }
    #|}
  let rows = @moon_nftcheck.parse_nft(text).evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "DROP policy L3", "DROP policy L3", "DROP rule L5", "ACCEPT rule L4",
  ])
}
