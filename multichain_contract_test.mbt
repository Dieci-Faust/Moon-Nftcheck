///|
/// Synthetic single-chain inputs. Keep the blocks reusable when checking a
/// combined document, where the original line numbers will be different.
let contract_a =
  #|  chain A {
  #|    type filter hook input priority filter; policy accept;
  #|    tcp dport 6379 drop
  #|    tcp dport 443 accept
  #|  }

///|
let contract_b =
  #|  chain B {
  #|    type filter hook input priority filter; policy drop;
  #|    ip saddr 192.0.2.0/24 accept
  #|    tcp dport 22 accept
  #|  }

///|
let contract_c =
  #|  chain C {
  #|    type filter hook input priority filter; policy accept;
  #|    ip saddr 203.0.113.0/24 tcp dport 22 drop
  #|  }

///|
fn isolated_input(
  block : String,
  priority : String,
) -> @moon_nftcheck.Chain raise @moon_nftcheck.Problem {
  let body = block.replace(old="priority filter", new="priority \{priority}")
  @moon_nftcheck.parse_nft("table ip demo {\n\{body}\n}\n")
}

///|
/// Replay the four queries for one chain permutation. Each letter records
/// one visited chain, + means accept and - means drop. No sorting or choice
/// of a preferred order is made here.
fn contract_paths(order : Array[@moon_nftcheck.Chain]) -> Array[String] raise {
  let paths = ["", "", "", ""]
  for chain in order {
    let rows = chain.evaluate(sample_queries)
    assert_eq(rows.length(), paths.length())
    for i, row in rows {
      if !paths[i].has_suffix("-") {
        let sign = match row.nft.verdict {
          Accept => "+"
          Drop => "-"
        }
        paths[i] = paths[i] + chain.name + sign
      }
    }
  }
  paths
}

///|
test "ascending priorities allow an early drop, later policy or rule drop, and all accepts" {
  let a = isolated_input(contract_a, "-10")
  let b = isolated_input(contract_b, "filter")
  let c = isolated_input(contract_c, "10")
  assert_true(a.priority < b.priority && b.priority < c.priority)
  assert_eq(a.evaluate(sample_queries).map(r => r.nft.to_string()), [
    "DROP rule L4", "ACCEPT rule L5", "ACCEPT policy L3", "ACCEPT policy L3",
  ])
  assert_eq(b.evaluate(sample_queries).map(r => r.nft.to_string()), [
    "DROP policy L3", "DROP policy L3", "ACCEPT rule L5", "ACCEPT rule L4",
  ])
  assert_eq(c.evaluate(sample_queries).map(r => r.nft.to_string()), [
    "ACCEPT policy L3", "ACCEPT policy L3", "DROP rule L4", "ACCEPT policy L3",
  ])
  assert_eq(contract_paths([a, b, c]), ["A-", "A+B-", "A+B+C-", "A+B+C+"])
}

///|
test "a tied pair is ambiguous only for queries reaching that priority" {
  let a = isolated_input(contract_a, "-10")
  let b = isolated_input(contract_b, "filter")
  let c = isolated_input(contract_c, "0")
  assert_true(a.priority < b.priority && b.priority == c.priority)
  // Packet one ends before the tie. The last packet traverses both chains
  // in an unknown order even though neither can drop it.
  assert_eq(contract_paths([a, b, c]), ["A-", "A+B-", "A+B+C-", "A+B+C+"])
  assert_eq(contract_paths([a, c, b]), ["A-", "A+C+B-", "A+C-", "A+C+B+"])
}

///|
test "both orders of an accepting pair must continue to a later priority" {
  let a = isolated_input(contract_a, "filter")
  let b = isolated_input(contract_b, "0")
  let c = isolated_input(contract_c, "10")
  assert_true(a.priority == b.priority && b.priority < c.priority)
  assert_eq(contract_paths([a, b]), ["A-", "A+B-", "A+B+", "A+B+"])
  assert_eq(contract_paths([b, a]), ["B-", "B-", "B+A+", "B+A+"])
  assert_eq(contract_paths([a, b, c]), ["A-", "A+B-", "A+B+C-", "A+B+C+"])
  assert_eq(contract_paths([b, a, c]), ["B-", "B-", "B+A+C-", "B+A+C+"])
}

///|
test "three tied chains have six possible orders and no unique observed path" {
  let a = isolated_input(contract_a, "0")
  let b = isolated_input(contract_b, "filter")
  let c = isolated_input(contract_c, "0")
  assert_true(a.priority == b.priority && b.priority == c.priority)
  // A and B both drop packet one. Even its stopping chain is ambiguous.
  // The final actions for all six orders are DROP, DROP, DROP, ACCEPT.
  assert_eq(contract_paths([a, b, c]), ["A-", "A+B-", "A+B+C-", "A+B+C+"])
  assert_eq(contract_paths([a, c, b]), ["A-", "A+C+B-", "A+C-", "A+C+B+"])
  assert_eq(contract_paths([b, a, c]), ["B-", "B-", "B+A+C-", "B+A+C+"])
  assert_eq(contract_paths([b, c, a]), ["B-", "B-", "B+C-", "B+C+A+"])
  assert_eq(contract_paths([c, a, b]), ["C+A-", "C+A+B-", "C-", "C+A+B+"])
  assert_eq(contract_paths([c, b, a]), ["C+B-", "C+B-", "C-", "C+B+A+"])
}
