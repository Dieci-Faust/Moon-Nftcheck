///|
/// A complete document of IPv4 filter/input base chains.
pub struct Ruleset {
  priv chains : Array[Chain]
}

///|
#derive(Eq, Debug)
pub struct ChainHit {
  table : String
  chain : String
  required : Bool
  decision : Decision
}

///|
#derive(Eq, Debug)
pub struct PriorityStep {
  priority : Int32
  order_known : Bool
  hits : Array[ChainHit]
}

///|
#derive(Eq, Debug)
pub struct PathFinding {
  verdict : Verdict
  order_known : Bool
  path : Array[PriorityStep]
  iptables : Decision?
}

///|
/// Parse all tables before ordering their base chains by signed priority.
pub fn parse_ruleset(text : String) -> Ruleset raise Problem {
  let chains = parse_chains(text, true)
  chains.sort_by((a, b) => a.priority.compare(b.priority))
  for i in 1..<chains.length() {
    if chains[i].priority == chains[i - 1].priority {
      raise Unsupported(
        "nft", "equal base-chain priorities have no defined order",
      )
    }
  }
  { chains, }
}

///|
/// An accept completes just one base chain. A drop prevents later visits.
pub fn Ruleset::evaluate(
  self : Ruleset,
  packets : String,
  iptables_v4? : String,
) -> Array[PathFinding] raise Problem {
  let mut remaining = 65_536
  evaluate_batch(packets, iptables_v4, (q, budget, iptables) => {
    let path : Array[PriorityStep] = []
    let mut verdict : Verdict = Accept
    for chain in self.chains {
      if remaining == 0 {
        raise Unsupported("nft", "batch exceeds 65536 path members")
      }
      remaining -= 1
      let decision = chain.decide(q, budget)
      let hit : ChainHit = {
        table: chain.table,
        chain: chain.name,
        required: true,
        decision,
      }
      path.push({ priority: chain.priority, order_known: true, hits: [hit], })
      if decision.verdict is Drop {
        verdict = Drop
        break
      }
    }
    { verdict, order_known: true, path, iptables, }
  })
}
