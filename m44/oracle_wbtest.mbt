///|
/// Hand table for the four original files. Neither the parser nor the
/// comparison's cuts, representative packets or classifications define it.
fn oracle_hit(d : @nft.Decision) -> (@nft.Verdict, @nft.Origin, Int32, Int32) {
  (d.verdict, d.origin, d.line, d.column)
}

///|
fn oracle_pair(
  port : Int32,
  with_set : Bool,
  before : @nft.Decision,
  after : @nft.Decision,
) -> Bool {
  let old = oracle_hit(before)
  let new = oracle_hit(after)
  if port == 8001 {
    old == (Drop, Rule, 4, 9) && new == (Accept, Rule, 4, 9)
  } else if port == 8000 || port == 8002 || (with_set && port == 22) {
    old == (Drop, Rule, 4, 9) && new == (Drop, Rule, 5, 9)
  } else {
    old == (Accept, Policy, 3, 44) && new == (Accept, Policy, 3, 44)
  }
}

///|
fn audit_spans(
  spans : Array[Span],
  with_set : Bool,
  reverse~ : Bool = false,
) -> Result[(Int32, Int32, Int32), String] {
  let mut next = 0
  let mut changed = 0
  let mut moved = 0
  let mut same = 0
  for i, s in spans {
    guard s.low == next && s.low <= s.high && s.high <= 65535 else {
      return Err("bad coverage at \{next}")
    }
    if i > 0 &&
      oracle_hit(spans[i - 1].before) == oracle_hit(s.before) &&
      oracle_hit(spans[i - 1].after) == oracle_hit(s.after) {
      return Err("redundant split at \{next}")
    }
    let (old, new) = if reverse {
      (s.after, s.before)
    } else {
      (s.before, s.after)
    }
    while next <= s.high {
      guard oracle_pair(next, with_set, old, new) else {
        return Err("wrong evidence at \{next}")
      }
      if s.before.verdict != s.after.verdict {
        changed += 1
      } else if oracle_hit(s.before) != oracle_hit(s.after) {
        moved += 1
      } else {
        same += 1
      }
      next += 1
    }
  }
  guard next == 65536 else { return Err("bad coverage at \{next}") }
  Ok((changed, moved, same))
}

///|
test "independent hand table covers each pair exactly once at all 65536 ports" {
  let ranges = compare(range_first, exact_first)
  let sets = compare(set_first, set_exact_first)
  assert_eq(audit_spans(ranges, false), Ok((1, 2, 65533)))
  assert_eq(audit_spans(sets, true), Ok((1, 3, 65532)))
  assert_eq(ranges.length(), 5)
  assert_eq(sets.length(), 7)
}

///|
test "reversing the input files exchanges both pieces of evidence at every port" {
  let ranges = compare(exact_first, range_first)
  let sets = compare(set_exact_first, set_first)
  assert_eq(audit_spans(ranges, false, reverse=true), Ok((1, 2, 65533)))
  assert_eq(audit_spans(sets, true, reverse=true), Ok((1, 3, 65532)))
  assert_eq(ranges.length(), 5)
  assert_eq(sets.length(), 7)
  assert_eq(audit_spans(ranges, false), Err("wrong evidence at 8000"))
  assert_eq(audit_spans(sets, true), Err("wrong evidence at 22"))
}

///|
test "audit rejects gaps, overlaps, shifted evidence, false merges and splits" {
  guard compare(range_first, exact_first) is [a, b, c, d, e] else {
    fail("expected five ranges")
  }
  assert_eq(audit_spans([a, c, d, e], false), Err("bad coverage at 8000"))
  assert_eq(audit_spans([a, b, b, c, d, e], false), Err("bad coverage at 8001"))
  assert_eq(
    audit_spans([a, b, c, d, { ..e, high: 65534, }], false),
    Err("bad coverage at 65535"),
  )
  let moved = { ..b, after: b.before, }
  assert_eq(
    audit_spans([a, moved, c, d, e], false),
    Err("wrong evidence at 8000"),
  )
  let fallthrough = { ..c, after: a.after, }
  assert_eq(
    audit_spans([a, b, fallthrough, d, e], false),
    Err("wrong evidence at 8001"),
  )
  let merged = { ..b, high: 8002, }
  assert_eq(audit_spans([a, merged, e], false), Err("wrong evidence at 8001"))
  let split = [{ ..a, high: 0, }, { ..a, low: 1, }, b, c, d, e]
  assert_eq(audit_spans(split, false), Err("redundant split at 1"))
}

///|
test "direct point queries also match the hand table independently of compare" {
  // Only this extra cross-check uses multiple calls per file. Each call
  // evaluates 8192 real query entries, with no representatives or merging.
  for
    (before, after, with_set) in [
      (range_first, exact_first, false),
      (set_first, set_exact_first, true),
    ] {
    let left = @nft.parse_nft(before)
    let right = @nft.parse_nft(after)
    for batch in 0..<8 {
      let base = batch * 8192
      let packets = Array::makei(8192, i => {
        "{\"src\":\"203.0.113.9\",\"dst\":\"198.51.100.20\",\"proto\":\"tcp\",\"sport\":42000,\"dport\":\{base + i}}"
      })
      let input = "[\{packets.join(",")}]"
      let a = left.evaluate(input)
      let b = right.evaluate(input)
      assert_eq(a.length(), 8192)
      assert_eq(b.length(), 8192)
      for i in 0..<8192 {
        guard oracle_pair(base + i, with_set, a[i].nft, b[i].nft) else {
          fail("direct query mismatch at \{base + i}, set=\{with_set}")
        }
      }
    }
  }
}
