///|
/// The registry consumer in scripts/consumer_test.mbt rejects these same inputs.
test "local candidate accepts ranges and sets on both entry points" {
  let template =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy accept;
    #|    tcp dport PORT drop
    #|  }
    #|}
  let packets = range_packets([22, 439, 440, 443, 450, 451])
  for value in ["440-450", "{ 22, 440, 443, 450 }", "{ 22, 440-450 }"] {
    let text = template.replace(old="PORT", new=value)
    let expected : Array[@moon_nftcheck.Verdict] = [
      if value == "440-450" {
        Accept
      } else {
        Drop
      },
      Accept,
      Drop,
      Drop,
      Drop,
      Accept,
    ]
    let single = @moon_nftcheck.parse_nft(text).evaluate(packets)
    let multi = @moon_nftcheck.parse_ruleset(text).evaluate(packets)
    assert_eq(single.map(row => row.nft.verdict), expected)
    assert_eq(multi.map(row => row.verdict), expected)
    assert_eq(
      multi.map(row => row.path[0].hits[0].decision),
      single.map(row => row.nft),
    )
  }
}
