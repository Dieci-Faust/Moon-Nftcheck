///|
test "the text budget counts UTF-16 units and identifies the oversized input" {
  let limit = 2_097_152
  // The last character occupies two UTF-16 units but four UTF-8 bytes.
  let padding = " ".repeat(limit - sample_nft.length() - 3)
  let exact = sample_nft + "#" + padding + "🌙"
  assert_eq(exact.length(), limit)
  assert_eq(@moon_nftcheck.parse_nft(exact).name, "input")
  assert_true(nft_issue(exact + " ") is Unsupported("nft", _))
  assert_true(
    query_issue(sample_queries + padding) is Unsupported("packets", _),
  )
  assert_true(
    reference_issue(sample_reference + "#" + padding)
    is Unsupported("iptables", _),
  )
}

///|
test "JSON depth counts arrays and objects, but skips escaped quotes and backslashes" {
  let nested = "[".repeat(15) +
    "{\"x\":".repeat(15) +
    "0" +
    "}".repeat(15) +
    "]".repeat(15)
  // The batch and packet add two more levels. At 32 the field validator runs.
  assert_true(
    query_issue("[{\"src\":\{nested}}]") is Invalid("packets[0].src", _),
  )
  let extra = query_issue("[{\"src\":[\{nested}]}]")
  assert_true(extra is Unsupported(at, _) && at.has_prefix("packets"))
  let brackets = "[{".repeat(33)
  let quoted = "[{\"src\":\"\\\"\{brackets}\\\\\"}]"
  assert_true(query_issue(quoted) is Invalid("packets[0].src", _))
  // Two backslashes end the escape before the quote, so the next array counts.
  let after = query_issue("[\"\\\\\",[[\{nested}]]]")
  assert_true(after is Unsupported(at, _) && at.has_prefix("packets"))
}

///|
test "the query count is checked before decoding individual fields" {
  let wide = "[[" + "0,".repeat(65_537) + "0]]"
  assert_true(query_issue(wide) is Unsupported("packets", _))
  let commas = ",".repeat(8192)
  assert_true(query_issue("[\"\{commas}\"]") is Invalid("packets[0]", _))
  // Small placeholders distinguish the batch limit from a missing field.
  let prefix = "{},".repeat(8_191)
  assert_true(query_issue("[\{prefix}{}, ]") is Invalid(_, _))
  assert_true(query_issue("[\{prefix}{}]") is Incomplete("packets[0].src", _))
  let over = query_issue("[\{prefix}{},{}]")
  assert_true(over is Unsupported(at, _) && at.has_prefix("packets"))
}

///|
test "the nft statement count includes declarations and both closing braces" {
  let head =
    #|table ip demo {
    #|  chain input {
    #|    type filter hook input priority 0; policy drop;
    #|    # Ignored ; ; ;
    #|
  // Four leading declarations and two closing braces leave 16,378 rules.
  let body = "drop;".repeat(16_378)
  let exact = head + ";;" + body + "\n  }\n}\n"
  assert_eq(@moon_nftcheck.parse_nft(exact).name, "input")
  let over = nft_issue(head + "accept;" + body + "\n  }\n}\n")
  assert_true(over is Unsupported("nft:7", _))
}

///|
test "long nft statements cannot be truncated to a supported initial rule" {
  let bad = sample_nft.replace(
    old="tcp dport 443 accept",
    new="accept ".repeat(33),
  )
  assert_true(nft_issue(bad) is Unsupported("nft:4", _))
}

///|
test "the saved chain budget includes INPUT, skips comments and counts unused declarations" {
  let lines = ["*filter", ":INPUT ACCEPT [0:0]", "# :NOT_A_CHAIN - [0:0]"]
  for n in 0..<127 {
    lines.push(":LAN\{n} - [0:0]")
  }
  let base = lines.join("\n")
  let rows = input_stops(base + "\nCOMMIT\n")
  assert_eq(rows, [
    "ACCEPT policy L2", "ACCEPT policy L2", "ACCEPT policy L2", "ACCEPT policy L2",
  ])
  let over = reference_issue(base + "\n  :EXTRA - [0:0]\nCOMMIT\n")
  assert_true(over is Unsupported("iptables:131", _))
}

///|
test "a saved table that exceeds the record limit only at COMMIT stops before tracing" {
  let blanks = "\n".repeat(65_536)
  assert_true(
    reference_issue(blanks + sample_reference)
    is Unsupported("iptables:65537", _),
  )
  let text = "*filter\n:INPUT DROP [0:0]\n" +
    "-A INPUT -j ACCEPT\n".repeat(16_382) +
    "COMMIT\n"
  assert_true(reference_issue(text) is Unsupported("iptables:16385", _))
}
