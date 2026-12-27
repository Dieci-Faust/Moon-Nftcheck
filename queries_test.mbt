///|
fn query_issue(text : String) -> @moon_nftcheck.Problem raise {
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  @test.expect_error(() => chain.evaluate(text))
}

///|
test "destination is required and validated even without a reference" {
  let missing = sample_queries.replace(old="\"dst\":\"198.51.100.20\",", new="")
  let v6 = sample_queries.replace(old="198.51.100.20", new="2001:db8::1")
  let bad = sample_queries.replace(old="198.51.100.20", new="198.51.100.256")
  assert_true(query_issue(missing) is Incomplete("packets[0].dst", _))
  assert_true(query_issue(v6) is Unsupported("packets[0].dst", _))
  assert_true(query_issue(bad) is Invalid("packets[0].dst", _))
}

///|
test "JSON syntax errors carry one-based line and UTF-16 column" {
  assert_true(query_issue("[\r\n{\"src\":\r\n}]") is Invalid("packets:3:1", _))
  assert_true(query_issue("[\"🔥\",!]") is Invalid("packets:1:7", _))
  let duplicate = query_issue("[\n{\"src\":1,\n\"sr\\u0063\":2}]")
  assert_true(duplicate is Invalid("packets:3:1", why) && why.contains("src"))
}

///|
test "truncated JSON points to the next input position" {
  assert_true(query_issue("") is Invalid("packets:1:1", _))
  assert_true(query_issue("[{\"src\":") is Invalid("packets:1:9", _))
  assert_true(query_issue("[\n{\"x\":1}\n") is Invalid("packets:3:1", _))
  assert_true(query_issue("[\"🔥\"") is Invalid("packets:1:6", _))
}

///|
test "additional query keys are identified and escaped once" {
  let text = sample_queries.replace(old="6379}", new="6379,\"in\\niface\":1}")
  let err = query_issue(text)
  assert_true(
    err is Unsupported("packets[0]", why) && why.contains("\"in\\niface\""),
  )
  assert_false(err.to_string().contains("\n"))
}

///|
test "a missing, blank, or unsupported protocol is distinguished" {
  let missing = sample_queries.replace(old="\"proto\":\"tcp\",", new="")
  assert_true(query_issue(missing) is Incomplete("packets[0].proto", _))
  for value in ["", " "] {
    let blank = sample_queries.replace(old="tcp", new=value)
    assert_true(query_issue(blank) is Invalid("packets[0].proto", _))
  }
  for value in ["udp", "TCP", "6"] {
    let other = sample_queries.replace(old="tcp", new=value)
    assert_true(query_issue(other) is Unsupported("packets[0].proto", _))
  }
}

///|
test "the last query cannot hide a noncanonical TCP port behind earlier valid rows" {
  for value in ["22.0", "22e0", "-0", "65536", "\"22\"", "null"] {
    let text = sample_queries.replace(old="22}\n]", new="\{value}}\n]")
    assert_true(query_issue(text) is Invalid("packets[3].dport", _))
  }
}

///|
test "both candidate lists may have nonmatching prefixes and a matching tail" {
  let text =
    #|table ip filter {
    #|  chain input {
    #|    type filter hook input priority 0; policy drop;
    #|    ip saddr 198.51.100.1/32 tcp dport 22 drop
    #|    ip saddr 198.51.100.2/32 drop
    #|    ip saddr 192.0.2.0/24 tcp dport 22 accept
    #|    ip saddr 203.0.113.0/24 accept
    #|    tcp dport 22 drop
    #|  }
    #|}
  let chain = @moon_nftcheck.parse_nft(text)
  let rows = chain.evaluate(sample_queries)
  assert_eq(rows.map(r => r.nft.to_string()), [
    "ACCEPT rule L7", "ACCEPT rule L7", "ACCEPT rule L7", "ACCEPT rule L6",
  ])
  let changed = sample_queries.replace_all(
    old="203.0.113.9",
    new="198.51.100.3",
  )
  let tail = chain.evaluate(changed)
  assert_eq(tail.map(r => r.nft.to_string()), [
    "DROP policy L3", "DROP policy L3", "DROP rule L8", "ACCEPT rule L6",
  ])
}
