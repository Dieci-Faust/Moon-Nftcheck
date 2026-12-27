///|
/// Hand-written expectations for iptables(8) TARGETS, --jump and --goto.
fn input_stops(saved : String) -> Array[String] raise @moon_nftcheck.Problem {
  let rows = @moon_nftcheck.parse_nft(sample_nft).evaluate(
    sample_queries,
    iptables_v4=saved,
  )
  rows.map(row => row.iptables.unwrap().to_string())
}

///|
test "INPUT jump resumes after explicit and implicit return, goto takes the policy" {
  let jump =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SERVICE - [0:0]
    #|-A INPUT -j SERVICE
    #|-A INPUT -j ACCEPT
    #|-A SERVICE -p tcp --dport 6379 -j RETURN
    #|-A SERVICE -p tcp --dport 443 -j ACCEPT
    #|-A SERVICE -s 192.0.2.10/32 -j DROP
    #|COMMIT
  let go = jump.replace(old="-j SERVICE", new="-g SERVICE")
  assert_eq(input_stops(jump), [
    "ACCEPT rule L5", "ACCEPT rule L7", "ACCEPT rule L5", "DROP rule L8",
  ])
  assert_eq(input_stops(go), [
    "DROP policy L2", "ACCEPT rule L7", "DROP policy L2", "DROP rule L8",
  ])
}

///|
test "nested goto discards only its own continuation and keeps the previous jump" {
  let mixed =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:OUTER - [0:0]
    #|:MIDDLE - [0:0]
    #|:LEAF - [0:0]
    #|-A INPUT -j OUTER
    #|-A INPUT -j DROP
    #|-A OUTER -g MIDDLE
    #|-A OUTER -j ACCEPT
    #|-A MIDDLE -j LEAF
    #|-A MIDDLE -p tcp --dport 443 -j ACCEPT
    #|-A MIDDLE -j RETURN
    #|-A LEAF -p tcp --dport 6379 -j DROP
    #|-A LEAF -p tcp --dport 443 -j RETURN
    #|-A LEAF -s 192.0.2.0/24 -j ACCEPT
    #|COMMIT
  assert_eq(input_stops(mixed), [
    "DROP rule L13", "ACCEPT rule L11", "DROP rule L7", "ACCEPT rule L15",
  ])
  let jumps = mixed.replace(old="-g MIDDLE", new="-j MIDDLE")
  assert_eq(input_stops(jumps), [
    "DROP rule L13", "ACCEPT rule L11", "ACCEPT rule L9", "ACCEPT rule L15",
  ])
  let gotos = mixed.replace(old="-j LEAF", new="-g LEAF")
  assert_eq(input_stops(gotos), [
    "DROP rule L13", "DROP rule L7", "DROP rule L7", "ACCEPT rule L15",
  ])
}

///|
test "RETURN in INPUT uses the declared policy and a targetless rule continues" {
  let saved =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 443
    #|-A INPUT -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  assert_eq(input_stops(saved), [
    "DROP rule L5", "DROP rule L5", "ACCEPT policy L2", "ACCEPT policy L2",
  ])
}

///|
test "the same user chain may return to two different call sites for one packet" {
  let saved =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:CHECK_SOURCE - [0:0]
    #|-A INPUT -j CHECK_SOURCE
    #|-A INPUT -p tcp --dport 22 -j CHECK_SOURCE
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|-A INPUT -j ACCEPT
    #|-A CHECK_SOURCE -s 192.0.2.0/24 -j ACCEPT
    #|-A CHECK_SOURCE -j RETURN
    #|COMMIT
  assert_eq(input_stops(saved), [
    "ACCEPT rule L7", "ACCEPT rule L7", "DROP rule L6", "ACCEPT rule L8",
  ])
}

///|
test "nested uncertainty belongs to the reachable leaf and the first affected packet" {
  let saved =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SSH - [0:0]
    #|:PEERS - [0:0]
    #|-A INPUT -p tcp --dport 22 -j SSH
    #|-A INPUT -j DROP
    #|-A SSH -g PEERS
    #|-A PEERS -s 203.0.113.0/24 -j ACCEPT
    #|-A PEERS -i lab9 -j ACCEPT
    #|COMMIT
  assert_true(
    reference_issue(saved) is Incomplete("iptables:9 packets[3]", why) &&
    why.contains("interface"),
  )
  let reject = saved.replace(old="-i lab9 -j ACCEPT", new="-j REJECT")
  assert_true(
    reference_issue(reject) is Unsupported("iptables:9 packets[3]", why) &&
    why.contains("REJECT"),
  )
  let resolved = saved.replace(old="-i lab9", new="-i +")
  assert_eq(input_stops(resolved), [
    "DROP rule L6", "DROP rule L6", "ACCEPT rule L8", "ACCEPT rule L9",
  ])
}
