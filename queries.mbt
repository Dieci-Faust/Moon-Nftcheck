///|
priv struct Query {
  src : @fw.Ipv4Addr
  dst : @fw.Ipv4Addr
  sport : Int32
  dport : Int32
}

///|
fn field(
  obj : Map[String, Json],
  key : String,
  pos : String,
) -> Json raise Problem {
  guard obj.get(key) is Some(value) else {
    raise Incomplete("\{pos}.\{key}", "required query field is missing")
  }
  value
}

///|
fn address(
  obj : Map[String, Json],
  key : String,
  pos : String,
) -> @fw.Ipv4Addr raise Problem {
  guard field(obj, key, pos) is String(raw) else {
    raise Invalid("\{pos}.\{key}", "expected an IPv4 address string")
  }
  match @fw.IpAddr::parse(raw) {
    Some(V4(addr)) => addr
    Some(V6(_)) => raise Unsupported("\{pos}.\{key}", "IPv6 query")
    None => raise Invalid("\{pos}.\{key}", "invalid IP address")
  }
}

///|
fn port(
  obj : Map[String, Json],
  key : String,
  pos : String,
) -> Int32 raise Problem {
  // Check the original spelling as well, before accepting a rounded Double.
  guard field(obj, key, pos) is Number(n, repr=Some(raw)) &&
    n >= 0 &&
    n <= 65535 &&
    raw == n.to_int().to_string() else {
    raise Invalid("\{pos}.\{key}", "expected an integer port in 0..65535")
  }
  n.to_int()
}

///|
fn read_queries(text : String) -> Array[Query] raise Problem {
  let json = @json.parse(
    text,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    err => raise Invalid("packets", err.to_string())
  }
  guard json is Array(items) else {
    raise Invalid("packets", "expected a JSON array")
  }
  if items.is_empty() {
    raise Incomplete("packets", "no queries")
  }
  let queries = []
  for i, item in items {
    let pos = "packets[\{i}]"
    guard item is Object(obj) else { raise Invalid(pos, "expected an object") }
    let src = address(obj, "src", pos)
    let dst = address(obj, "dst", pos)
    guard field(obj, "proto", pos) is String(proto) else {
      raise Invalid("\{pos}.proto", "expected a protocol string")
    }
    if proto != "tcp" {
      raise Unsupported("\{pos}.proto", "only tcp queries are modeled")
    }
    let sport = port(obj, "sport", pos)
    let dport = port(obj, "dport", pos)
    if obj.length() != 5 {
      raise Unsupported(
        pos, "unexpected field outside src, dst, proto, sport, dport",
      )
    }
    queries.push({ src, dst, sport, dport, })
  }
  queries
}

///|
fn Chain::decide(self : Chain, q : Query) -> Decision {
  for rule in self.rules {
    if rule.space.matches_v4(q.src, q.dst, Tcp, q.sport, q.dport) {
      return rule.decision
    }
  }
  self.policy
}

///|
/// Evaluate an ordered JSON batch. No row is returned on an uncertain trace.
/// The optional reference traces only filter/INPUT, using its own source lines.
pub fn Chain::evaluate(
  self : Chain,
  packets : String,
  iptables_v4? : String,
) -> Array[Finding] raise Problem {
  let queries = read_queries(packets)
  let reference = match iptables_v4 {
    Some(text) => Some(parse_reference(text))
    None => None
  }
  let rows = []
  for i, query in queries {
    let iptables = match reference {
      Some(policy) => Some(trace_reference(policy, query, i))
      None => None
    }
    rows.push({ nft: self.decide(query), iptables, })
  }
  rows
}
