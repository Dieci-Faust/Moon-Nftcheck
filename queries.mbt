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
/// JSON reports one-based lines and zero-based UTF-16 offsets. Keep file
/// locations one-based, separately from zero-based packet array indices.
fn json_problem(text : String, err : @json.ParseError) -> Problem {
  fn at(pos : Json, reason : String) -> Problem {
    guard pos is { "line": Number(line, ..), "column": Number(col, ..), .. } else {
      return Invalid("packets", err.to_string())
    }
    Invalid("packets:\{line.to_int()}:\{col.to_int() + 1}", reason)
  }
  // ParseError constructors are being made abstract. Use the public
  // ToJson representation and fall back to the core message on shape changes.
  match @json.to_json(err) {
    ["InvalidChar", pos, String(c)] =>
      at(pos, "invalid JSON character \{c.escape()}")
    ["InvalidNumber", pos, _] => at(pos, "invalid JSON number")
    ["InvalidIdentEscape", pos] => at(pos, "invalid JSON escape")
    ["DuplicateKey", pos, String(key)] =>
      at(pos, "duplicate JSON key \{key.escape()}")
    "InvalidEof" => {
      let mut line = 1
      let mut column = 1
      for unit in text.code_units() {
        if unit == '\n' {
          line += 1
          column = 1
        } else {
          column += 1
        }
      }
      Invalid("packets:\{line}:\{column}", "unexpected end of JSON")
    }
    _ => Invalid("packets", err.to_string())
  }
}

///|
fn read_queries(text : String) -> Array[Query] raise Problem {
  check_json_size(text)
  let json = @json.parse(
    text,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    err => raise json_problem(text, err)
  }
  guard json is Array(items) else {
    raise Invalid("packets", "expected a JSON array")
  }
  if items.length() > MAX_QUERIES {
    raise Unsupported("packets", "more than 8192 queries")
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
    if proto.is_blank() {
      raise Invalid("\{pos}.proto", "expected a nonblank protocol string")
    }
    if proto != "tcp" {
      raise Unsupported("\{pos}.proto", "only tcp queries are modeled")
    }
    let sport = port(obj, "sport", pos)
    let dport = port(obj, "dport", pos)
    if obj.length() > 5 {
      for key in obj.keys() {
        match key {
          "src" | "dst" | "proto" | "sport" | "dport" => ()
          _ => raise Unsupported(pos, "unexpected field \{key.escape()}")
        }
      }
    }
    queries.push({ src, dst, sport, dport, })
  }
  queries
}

///|
fn Query::matches(self : Query, rule : NftRule) -> Bool {
  guard rule.space.matches_v4(self.src, self.dst, Tcp, self.sport, self.dport) else {
    return false
  }
  match rule.members {
    None => true
    Some(ranges) => member_matches(ranges, self.dport)
  }
}

///|
/// Merge by statement order, even on shared lines. General rules include
/// sets, unrestricted ports and non-singleton ranges. Charge each inspected
/// candidate once, even when its port range or source does not match.
fn Chain::decide(
  self : Chain,
  q : Query,
  budget : Budget,
) -> Decision raise Problem {
  let exact : ArrayView[NftRule] = match self.by_port.get(q.dport) {
    Some(rules) => rules[:]
    None => []
  }
  let general = self.general
  let mut i = 0
  let mut j = 0
  while i < general.length() && j < exact.length() {
    budget.charge()
    let rule = if general[i].order < exact[j].order {
      let next = general[i]
      i += 1
      next
    } else {
      let next = exact[j]
      j += 1
      next
    }
    if q.matches(rule) {
      return rule.decision
    }
  }
  // A single list (including the all-wildcard case) needs no merging.
  let tail = if i < general.length() { general[i:] } else { exact[j:] }
  for rule in tail {
    budget.charge()
    if q.matches(rule) {
      return rule.decision
    }
  }
  self.policy
}

///|
/// Both entry points validate the whole batch, trace INPUT only once per
/// packet and share budgets across all of their chain visits.
fn[T] evaluate_batch(
  packets : String,
  iptables_v4 : String?,
  decide : (Query, Budget, Decision?) -> T raise Problem,
) -> Array[T] raise Problem {
  let queries = read_queries(packets)
  let reference = match iptables_v4 {
    Some(text) => Some(parse_reference(text))
    None => None
  }
  let rows = []
  let budget = Budget::new()
  for i, query in queries {
    let iptables = match reference {
      Some(policy) => Some(trace_reference(policy, query, i, budget))
      None => None
    }
    rows.push(decide(query, budget, iptables))
  }
  rows
}

///|
/// Evaluate an ordered JSON batch. No row is returned on an uncertain trace.
/// The optional reference traces only filter/INPUT, using its own source lines.
pub fn Chain::evaluate(
  self : Chain,
  packets : String,
  iptables_v4? : String,
) -> Array[Finding] raise Problem {
  evaluate_batch(packets, iptables_v4, (query, budget, iptables) => {
    nft: self.decide(query, budget),
    iptables,
  })
}
