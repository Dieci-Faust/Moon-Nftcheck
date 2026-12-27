///|
/// A complete document of IPv4 filter/input base chains.
struct Ruleset {
  groups : Array[PriorityGroup]
}

///|
priv struct PriorityGroup {
  priority : Int32
  chains : Array[Chain]
}

///|
/// One possible visit. Required means present in every allowed ordering.
#derive(Eq, Debug)
pub struct ChainHit {
  table : String
  chain : String
  required : Bool
  decision : Decision
}

///|
/// Unordered hits are sorted by (table, chain) solely for stable display.
#derive(Eq, Debug)
pub struct PriorityStep {
  priority : Int32
  order_known : Bool
  hits : Array[ChainHit]
}

///|
/// The verdict applies only to the supplied input base chains. The path is
/// a sequence of priority groups, not an observed kernel execution trace.
#derive(Eq, Debug)
pub struct PathFinding {
  verdict : Verdict
  order_known : Bool
  path : Array[PriorityStep]
  iptables : Decision?
}

///|
/// Validate all tables before grouping by signed priority. Never use
/// subtraction for ordering: both endpoints of Int32 are valid.
pub fn parse_ruleset(text : String) -> Ruleset raise Problem {
  let chains = parse_chains(text, true)
  chains.sort_by((a, b) => {
    let rank = a.priority.compare(b.priority)
    if rank != 0 {
      rank
    } else if a.table != b.table {
      a.table.lexical_compare(b.table)
    } else {
      a.name.lexical_compare(b.name)
    }
  })
  let groups : Array[PriorityGroup] = []
  for chain in chains {
    if groups.last() is Some(group) && group.priority == chain.priority {
      group.chains.push(chain)
    } else {
      groups.push({ priority: chain.priority, chains: [chain], })
    }
  }
  { groups, }
}

///|
/// All predicates are pure. Any tied chain could be first, so even a drop
/// cannot exclude the other members from the set of possible visits.
fn PriorityGroup::resolve(
  self : PriorityGroup,
  q : Query,
  budget : Budget,
) -> (PriorityStep, Verdict) raise Problem {
  let decisions = self.chains.map(c => c.decide(q, budget))
  let drops = decisions.iter().filter(d => d.verdict is Drop).count()
  let hits : Array[ChainHit] = []
  for i, chain in self.chains {
    let decision = decisions[i]
    // With no drops every chain runs. A unique drop is mandatory. With
    // multiple drops each can be preempted by a different dropping chain.
    let required = drops == 0 || (drops == 1 && decision.verdict is Drop)
    hits.push({ table: chain.table, chain: chain.name, required, decision, })
  }
  let step : PriorityStep = {
    priority: self.priority,
    order_known: hits.length() == 1,
    hits,
  }
  (step, if drops > 0 { Drop } else { Accept })
}

///|
/// Stop only after resolving the entire first dropping priority. Never
/// charge unvisited later groups or mark their ties as reached.
pub fn Ruleset::evaluate(
  self : Ruleset,
  packets : String,
  iptables_v4? : String,
) -> Array[PathFinding] raise Problem {
  let mut remaining = 65_536
  evaluate_batch(packets, iptables_v4, (q, budget, iptables) => {
    let path : Array[PriorityStep] = []
    let mut verdict : Verdict = Accept
    let mut order_known = true
    for group in self.groups {
      if remaining < group.chains.length() {
        raise Unsupported("nft", "batch exceeds 65536 path members")
      }
      remaining -= group.chains.length()
      let (step, action) = group.resolve(q, budget)
      order_known = order_known && step.order_known
      path.push(step)
      if action is Drop {
        verdict = Drop
        break
      }
    }
    { verdict, order_known, path, iptables, }
  })
}
