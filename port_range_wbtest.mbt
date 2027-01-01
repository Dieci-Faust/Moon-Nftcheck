///|
test "closed range index stores one copy and charges only visited candidates" {
  let text =
    #|table ip demo {
    #|  chain inbound {
    #|    type filter hook input priority 0; policy drop;
    #|    tcp dport 22-22 drop
    #|    tcp dport 1-80 accept
    #|    ip saddr 192.0.2.0/24 tcp dport 0-65535 drop
    #|    tcp dport 443 accept
    #|    drop
    #|  }
    #|}
  let chain = parse_nft(text)
  assert_eq(chain.general.length(), 3)
  assert_eq(chain.by_port.length(), 2)
  assert_eq(chain.by_port[22].length(), 1)
  assert_eq(chain.by_port[443].length(), 1)
  let batch =
    #|[{"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":443}]
  let query = read_queries(batch)[0]
  let budget = Budget::new()
  // Port miss, source miss, exact hit. The singleton 22 and final drop
  // are never inspected, even though the full-width rule spans 65536 ports.
  budget.checks = 3
  assert_eq(chain.decide(query, budget).to_string(), "ACCEPT rule L7")
  assert_eq(budget.checks, 0)
}
