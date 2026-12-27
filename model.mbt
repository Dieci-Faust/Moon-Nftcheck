///|
/// The first argument identifies the offending file/line or query field.
#derive(Eq, Debug)
pub(all) suberror Problem {
  Invalid(String, String)
  Unsupported(String, String)
  Incomplete(String, String)
}

///|
pub fn Problem::to_string(self : Problem) -> String {
  match self {
    Invalid(at, why) => "invalid \{at}: \{why}"
    Unsupported(at, why) => "unsupported \{at}: \{why}"
    Incomplete(at, why) => "incomplete \{at}: \{why}"
  }
}

///|
#derive(Eq, Debug)
pub(all) enum Verdict {
  Accept
  Drop
}

///|
#derive(Eq, Debug)
pub(all) enum Origin {
  Rule
  Policy
}

///|
/// Line is one-based and refers only to this decision's own input.
#derive(Eq, Debug)
pub struct Decision {
  verdict : Verdict
  origin : Origin
  line : Int32
}

///|
pub fn Decision::to_string(self : Decision) -> String {
  let action = match self.verdict {
    Accept => "ACCEPT"
    Drop => "DROP"
  }
  let source = match self.origin {
    Rule => "rule"
    Policy => "policy"
  }
  "\{action} \{source} L\{self.line}"
}

///|
#derive(Eq, Debug)
pub struct Finding {
  nft : Decision
  iptables : Decision?
}

///|
priv struct NftRule {
  space : @fw.MatchSpace
  decision : Decision
}

///|
/// A validated IPv4 filter chain at hook input. Implicit policy is outside M1.
pub struct Chain {
  table : String
  name : String
  priority : Int32
  policy : Decision
  priv rules : Array[NftRule]
}
