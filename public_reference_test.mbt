///|
/// Synthetic inputs for I1 and I2. Change only the port, then only the source.
let public_reference_queries : String =
  #|[
  #|  {"src":"192.0.2.81","dst":"198.51.100.2","proto":"tcp","sport":41000,"dport":9443},
  #|  {"src":"192.0.2.81","dst":"198.51.100.2","proto":"tcp","sport":41000,"dport":8443},
  #|  {"src":"192.0.2.82","dst":"198.51.100.2","proto":"tcp","sport":41000,"dport":8443}
  #|]

///|
test "I1 only the source and port pair reaches the accepting user chain" {
  let saved =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:LAB_PASS - [0:0]
    #|-A INPUT -p tcp --dport 8443 -s 192.0.2.81/32 -j LAB_PASS
    #|-A LAB_PASS -j ACCEPT
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let rows = chain.evaluate(public_reference_queries, iptables_v4=saved)
  assert_eq(rows.map(row => row.iptables.unwrap().to_string()), [
    "DROP policy L2", "ACCEPT rule L5", "DROP policy L2",
  ])
}

///|
test "I2 an unknown input interface stops a possible jump before fallback" {
  let saved =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:LAB_PEERS - [0:0]
    #|-A INPUT -p tcp --dport 8443 -i lab9 -j LAB_PEERS
    #|-A INPUT -j DROP
    #|-A LAB_PEERS -s 192.0.2.81/32 -j ACCEPT
    #|COMMIT
  let chain = @moon_nftcheck.parse_nft(sample_nft)
  let err = @test.expect_error(() => {
    chain.evaluate(public_reference_queries, iptables_v4=saved)
  })
  assert_true(
    err is Incomplete("iptables:4 packets[1]", why) && why.contains("interface"),
  )
  let any_iface = saved.replace(old="-i lab9", new="-i +")
  let rows = chain.evaluate(public_reference_queries, iptables_v4=any_iface)
  assert_eq(rows.map(row => row.iptables.unwrap().to_string()), [
    "DROP rule L5", "ACCEPT rule L6", "DROP rule L5",
  ])
}
