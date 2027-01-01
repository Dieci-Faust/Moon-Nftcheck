///|
#derive(@json.FromJson)
priv struct OfficialCase {
  id : String
  target : String
  old : String
  new : String
  model : String
  tool : String
  diagnostic : String
}

///|
/// Use an unchanged baseline or one unambiguous edit to a single fixture.
fn OfficialCase::apply(self : OfficialCase, base : String) -> String raise {
  if self.old.is_empty() {
    assert_eq(self.new, "", msg=self.id)
    return base
  }
  assert_true(self.old != self.new, msg=self.id)
  let first = base.find(self.old)
  assert_true(first is Some(_) && first == base.rev_find(self.old), msg=self.id)
  base.replace(old=self.old, new=self.new)
}

///|
fn OfficialCase::outcome(self : OfficialCase) -> String raise {
  let input = match self.target {
    "nft" => self.apply(sample_nft)
    "iptables" => self.apply(sample_reference)
    _ => fail("unknown target in \{self.id}")
  }
  assert_true(input.has_suffix("\n") && !input.contains_char('\r'), msg=self.id)
  let (nft, reference) = if self.target == "nft" {
    (input, sample_reference)
  } else {
    (sample_nft, input)
  }
  let rows = @moon_nftcheck.parse_nft(nft).evaluate(
    sample_queries,
    iptables_v4=reference,
  ) catch {
    Invalid(at, _) => return "invalid \{at}"
    Unsupported(at, _) => return "unsupported \{at}"
    Incomplete(at, _) => return "incomplete \{at}"
  }
  assert_eq(rows.length(), 4, msg=self.id)
  // Only the endpoint variant removes the original HTTPS exception.
  let https = if self.id == "nft-endpoints" {
    "DROP policy L3"
  } else {
    "ACCEPT rule L4"
  }
  assert_eq(
    rows.map(row => row.nft.to_string()),
    ["DROP rule L5", https, "DROP policy L3", "ACCEPT rule L6"],
    msg=self.id,
  )
  assert_eq(
    rows.map(row => row.iptables.unwrap().to_string()),
    ["DROP rule L7", "ACCEPT rule L6", "DROP policy L3", "ACCEPT rule L8"],
    msg=self.id,
  )
  "ok"
}

///|
/// The external check has its own expectations. This test runs offline.
test "shared official tool inputs have independent model results and locations" {
  let cases : Array[OfficialCase] = @json.from_json(
    @json.parse(sample_official, reject_duplicate_keys=true),
  )
  let seen : Map[String, Bool] = Map([])
  let controls : Map[(String, String), Bool] = Map([])
  for item in cases {
    assert_false(item.id.is_blank() || seen.contains(item.id), msg=item.id)
    seen[item.id] = true
    let baseline = (item.target, "baseline")
    if item.old.is_empty() {
      assert_false(controls.contains(baseline), msg=item.id)
      assert_eq((item.model, item.tool), ("ok", "accept"), msg=item.id)
      controls[baseline] = true
    } else {
      assert_true(controls.contains(baseline), msg=item.id)
      controls[(item.target, item.tool)] = true
    }
    match item.tool {
      "reject" => assert_false(item.diagnostic.is_blank(), msg=item.id)
      "accept" => assert_eq(item.diagnostic, "", msg=item.id)
      _ => fail("unknown tool expectation in \{item.id}")
    }
    let actual = item.outcome()
    // Keep the signed-off M2.4 archive immutable. M4.2 now models this input.
    if item.id == "nft-set" {
      assert_eq((item.new, item.model), ("{ 443, 8443 }", "unsupported nft:4"))
      assert_eq(actual, "ok", msg=item.id)
    } else {
      assert_eq(actual, item.model, msg=item.id)
    }
  }
  assert_true(seen.contains("nft-set"))
  for target in ["nft", "iptables"] {
    for kind in ["baseline", "accept", "reject"] {
      assert_true(controls.contains((target, kind)), msg="\{target} \{kind}")
    }
  }
}
