///|
/// Each statement is confined to one source line. Only a semicolon or
/// newline separates statements. Braces must occupy the documented positions.
priv struct Statement {
  line : Int32
  words : Array[String]
}

///|
fn statements(text : String) -> Array[Statement] raise Problem {
  let result = []
  for i, raw in text.split("\n").collect() {
    let line = i + 1
    let body = match raw.split_once("#") {
      Some((head, _)) => head
      None => raw
    }
    let body = body.trim_end(chars="\r").to_owned()
    if body.contains_any(chars="\r\\\"") {
      raise Unsupported("nft:\{line}", "quotes, bare CR and line continuations")
    }
    for part in body.replace_all(old="\t", new=" ").split(";") {
      let words = part
        .split(" ")
        .filter(s => !s.is_empty())
        .map(s => s.to_owned())
        .collect()
      if !words.is_empty() {
        result.push({ line, words, })
      }
    }
  }
  result
}

///|
fn identifier(name : String, line : Int32) -> String raise Problem {
  for i, c in name {
    if !c.is_ascii_alphabetic() && !(i > 0 && (c.is_ascii_digit() || c == '_')) {
      raise Unsupported(
        "nft:\{line}",
        "expected a simple table or chain identifier",
      )
    }
  }
  name
}

///|
fn priority_of(s : Statement) -> Int32 raise Problem {
  let pos = "nft:\{s.line}"
  guard s.words is ["type", kind, "hook", hook, "priority", number] else {
    raise Unsupported(
      pos, "expected type filter hook input priority <integer or filter>",
    )
  }
  if kind != "filter" || hook != "input" {
    raise Unsupported(pos, "only type filter hook input is modeled")
  }
  if number == "filter" {
    return 0
  }
  let n = @string.parse_int(number, radix=10) catch {
    _ =>
      raise Unsupported(
        pos, "expected a signed 32-bit decimal priority or filter",
      )
  }
  if n.to_string() != number {
    raise Unsupported(pos, "use a canonical decimal priority")
  }
  n
}

///|
fn verdict_of(word : String, line : Int32) -> Verdict raise Problem {
  match word {
    "accept" => Accept
    "drop" => Drop
    _ => raise Unsupported("nft:\{line}", "expected accept or drop")
  }
}

///|
fn source_range(cidr : String, pos : String) -> @fw.IpRange raise Problem {
  if !cidr.contains("/") {
    raise Unsupported(pos, "expected an IPv4 source CIDR")
  }
  guard @fw.IpRange::parse_cidr(cidr) is Some(net) else {
    raise Invalid(pos, "invalid source CIDR")
  }
  if net.is_v6() {
    raise Unsupported(pos, "IPv6 source")
  }
  net
}

///|
fn port_set(value : String, pos : String) -> @fw.PortSet raise Problem {
  if value.contains_any(chars="{,:@$}") ||
    value.iter().any(c => c.is_ascii_alphabetic()) ||
    (value.contains("-") && !value.has_prefix("-")) {
    raise Unsupported(pos, "only one numeric TCP destination port is modeled")
  }
  let n = @string.parse_int(value, radix=10) catch {
    _ => raise Invalid(pos, "expected a decimal TCP port in 0..65535")
  }
  guard n.to_string() == value && @fw.PortRange::single(n) is Some(port) else {
    raise Invalid(pos, "expected a decimal TCP port in 0..65535")
  }
  @fw.PortSet::from_range(port)
}

///|
fn rule_of(s : Statement) -> NftRule raise Problem {
  let line = s.line
  let pos = "nft:\{line}"
  guard s.words is [.. conditions, last] else {
    raise Invalid(pos, "empty rule")
  }
  let verdict = verdict_of(last, line)
  let any = @fw.IpRange::any_v4()
  let ports = @fw.PortSet::any()
  let (src, proto, dst_port) : (@fw.IpRange, @fw.Protocol, @fw.PortSet) = match
    conditions {
    [] => (any, Any, ports)
    ["ip", "saddr", net] => (source_range(net, pos), Any, ports)
    ["tcp", "dport", port] => (any, Tcp, port_set(port, pos))
    ["ip", "saddr", net, "tcp", "dport", port] =>
      (source_range(net, pos), Tcp, port_set(port, pos))
    _ =>
      raise Unsupported(
        pos, "expected [ip saddr CIDR] [tcp dport PORT] before the verdict",
      )
  }
  guard @fw.MatchSpace::from_port_sets(src, any, proto, ports, dst_port)
    is Some(space) else {
    raise Invalid(pos, "incompatible network conditions")
  }
  { space, decision: { verdict, origin: Rule, line, }, }
}

///|
/// Validate the entire candidate before any query can observe an accept.
pub fn parse_nft(text : String) -> Chain raise Problem {
  let stmts = statements(text)
  fn require(i : Int32) -> Statement raise Problem {
    guard stmts.get(i) is Some(s) else {
      let line = text.split("\n").count()
      raise Invalid("nft:\{line}", "unexpected end of input")
    }
    s
  }
  let t = require(0)
  guard t.words is ["table", family, table, "{"] else {
    raise Invalid("nft:\{t.line}", "expected table ip NAME {")
  }
  if family != "ip" {
    raise Unsupported("nft:\{t.line}", "only the ip family is modeled")
  }
  let table = identifier(table, t.line)
  let c = require(1)
  guard c.words is ["chain", name, "{"] else {
    raise Unsupported("nft:\{c.line}", "expected one base chain")
  }
  let name = identifier(name, c.line)
  let priority = priority_of(require(2))
  let p = require(3)
  guard p.words is ["policy", action] else {
    raise Unsupported(
      "nft:\{p.line}",
      "explicit policy accept or drop required",
    )
  }
  let policy : Decision = {
    verdict: verdict_of(action, p.line),
    origin: Policy,
    line: p.line,
  }
  let rules = []
  let mut i = 4
  while true {
    let s = require(i)
    i += 1
    if s.words is ["}"] {
      break
    }
    rules.push(rule_of(s))
  }
  let end = require(i)
  if end.words is ["chain", ..] {
    raise Unsupported(
      "nft:\{end.line}",
      "multiple chains: accept may be followed by drop",
    )
  }
  guard end.words is ["}"] else {
    raise Invalid("nft:\{end.line}", "expected end of table")
  }
  if stmts.get(i + 1) is Some(extra) {
    raise Unsupported(
      "nft:\{extra.line}",
      "additional tables or statements after the table",
    )
  }
  { table, name, priority, policy, rules, }
}
