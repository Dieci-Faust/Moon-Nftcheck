///|
/// Each statement is confined to one source line. Only a semicolon or
/// newline separates statements. Braces must occupy the documented positions.
priv struct Statement {
  line : Int32
  column : Int32
  shared : Bool
  words : Array[String]
}

///|
fn Statement::position(self : Statement) -> String {
  if self.shared {
    "nft:\{self.line}:\{self.column}"
  } else {
    "nft:\{self.line}"
  }
}

///|
/// Keep diagnostics and the upstream parser on the same physical lines.
fn policy_text(text : String, source : String) -> String raise Problem {
  check_text_size(text, source)
  if text.split_once("\u0000") is Some((before, _)) {
    let line = before.split("\n").count()
    raise Invalid("\{source}:\{line}", "embedded NUL in rule text")
  }
  if !text.contains_char('\r') {
    return text
  }
  let normalized = text.replace_all(old="\r\n", new="\n")
  if normalized.split_once("\r") is Some((before, _)) {
    let line = before.split("\n").count()
    raise Invalid("\{source}:\{line}", "expected LF or CRLF")
  }
  normalized
}

///|
fn statements(text : String) -> Array[Statement] raise Problem {
  let result = []
  let lines = policy_text(text, "nft").split("\n")
  for i, raw in lines {
    let line = i + 1
    let body = match raw.split_once("#") {
      Some((head, _)) => head
      None => raw
    }
    let body = body.replace_all(old="\t", new=" ")
    let shared = body.split(";").filter(p => !p.is_blank()).take(2).count() > 1
    let mut start = 1
    for part in body.split(";") {
      let column = start + part.length() - part.trim_start(chars=" ").length()
      start += part.length() + 1
      let words = part
        .split(" ")
        .filter(s => !s.is_empty())
        .take(33)
        .map(s => s.to_owned())
        .collect()
      if !words.is_empty() {
        if result.length() >= MAX_STATEMENTS || words.length() > 32 {
          raise Unsupported(
            "nft:\{line}",
            "limit of 16384 statements and 32 words per statement",
          )
        }
        let s : Statement = { line, column, shared, words, }
        if part.contains_any(chars="\\\"") {
          raise Unsupported(s.position(), "quotes and line continuations")
        }
        result.push(s)
      }
    }
  }
  result
}

///|
fn simple_identifier(name : String) -> Bool {
  for i, c in name {
    if !c.is_ascii_alphabetic() && !(i > 0 && (c.is_ascii_digit() || c == '_')) {
      return false
    }
  }
  !name.is_empty()
}

///|
fn identifier(name : String, pos : String) -> String raise Problem {
  if is_reserved(name) {
    raise Invalid(pos, "reserved word '\{name}' cannot be an unquoted name")
  }
  if !simple_identifier(name) {
    raise Unsupported(pos, "expected a simple table or chain identifier")
  }
  // Accepted identifiers are ASCII. NFT_NAME_MAXLEN includes a NUL byte.
  if name.length() > 255 {
    raise Invalid(pos, "table and chain names may contain at most 255 bytes")
  }
  name
}

///|
fn priority_of(s : Statement) -> Int32 raise Problem {
  let pos = s.position()
  if s.words
    is (["type", "filter", "hook", "input", "priority"]
    | ["type", "filter", "hook", "input"]) {
    raise Invalid(pos, "missing priority value")
  }
  guard s.words is ["type", kind, "hook", hook, "priority", number] else {
    raise Unsupported(
      pos, "expected type filter hook input priority <integer or filter>",
    )
  }
  if kind.has_prefix("$") || hook.has_prefix("$") {
    raise Unsupported(pos, "chain declaration variable")
  }
  // nftables 1.1.3 checks the chain type and resolves the hook in its
  // family before evaluating priority. This parser only reaches IPv4 here.
  guard kind is ("filter" | "nat" | "route") else {
    raise Invalid(pos, "unknown chain type")
  }
  guard hook is ("prerouting" | "input" | "forward" | "output" | "postrouting") else {
    raise Invalid(pos, "invalid hook for the ip family")
  }
  if kind != "filter" || hook != "input" {
    raise Unsupported(pos, "only type filter hook input is modeled")
  }
  if number == "filter" {
    return 0
  }
  // Only simple names are checked. Variables and expressions remain outside
  // the model. See std_prio_family_hook_compat in nftables src/rule.c.
  if simple_identifier(number) &&
    !(number is ("raw" | "mangle" | "security" | "srcnat")) {
    raise Invalid(pos, "invalid named priority for the ip input hook")
  }
  let digits = number.strip_prefix("-").unwrap_or(number[:])
  if nondecimal_literal(digits) ||
    (!digits.is_empty() && !digits.iter().all(c => c.is_ascii_digit())) {
    raise Unsupported(pos, "expected a decimal priority or filter")
  }
  let n = @string.parse_int(number, radix=10) catch {
    _ => raise Invalid(pos, "priority must be a signed 32-bit integer")
  }
  if n.to_string() != number {
    raise Unsupported(pos, "use a canonical decimal priority")
  }
  n
}

///|
fn policy_of(s : Statement) -> Decision raise Problem {
  let pos = s.position()
  let verdict : Verdict = match s.words {
    ["policy", "accept"] => Accept
    ["policy", "drop"] => Drop
    ["policy", variable] if variable.has_prefix("$") =>
      raise Unsupported(pos, "policy variable")
    ["policy", ..] =>
      raise Invalid(pos, "expected policy accept or policy drop")
    _ => raise Unsupported(pos, "explicit policy accept or drop required")
  }
  {
    verdict,
    origin: Policy,
    line: s.line,
    column: s.column,
    show_column: false,
  }
}

///|
/// The nft lexer treats a leading 0 as octal and 0x as hexadecimal.
/// Recognize those spellings for diagnostics only. A bare 0 is canonical.
fn nondecimal_literal(value : StringView) -> Bool {
  if value.has_prefix("0x") || value.has_prefix("0X") {
    return value.length() > 2 &&
      value[2:].iter().all(c => c.is_ascii_hexdigit())
  }
  value.length() > 1 &&
  value.has_prefix("0") &&
  value.iter().all(c => c >= '0' && c <= '7')
}

///|
fn source_range(cidr : String, pos : String) -> @fw.IpRange raise Problem {
  if !cidr.contains("/") ||
    cidr.has_prefix("$") ||
    (cidr.has_prefix("{") && cidr.has_suffix("}")) {
    raise Unsupported(pos, "expected an IPv4 source CIDR")
  }
  guard @fw.IpRange::parse_cidr(cidr) is Some(net) else {
    if cidr.split_once("/") is Some((addr, prefix)) &&
      nondecimal_literal(prefix) &&
      @fw.Ipv4Addr::parse(addr.to_owned()) is Some(_) {
      raise Unsupported(pos, "expected a decimal IPv4 prefix length")
    }
    raise Invalid(pos, "invalid source CIDR")
  }
  if net.is_v6() {
    raise Unsupported(pos, "IPv6 source")
  }
  net
}

///|
fn single_port(value : String, pos : String) -> @fw.PortRange raise Problem {
  if nondecimal_literal(value[:]) ||
    value.contains_any(chars="{,:@$}") ||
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
  port
}

///|
fn rule_of(s : Statement, order : Int32) -> (Int32?, NftRule) raise Problem {
  let line = s.line
  let pos = s.position()
  // A complete match can stand alone in nft. Diagnose absent operands
  // before deciding whether the statement has a supported final verdict.
  match s.words {
    ["policy", ..] => raise Invalid(pos, "duplicate policy declaration")
    ["ip", "saddr"] | ["ip", "saddr", "accept" | "drop" | "tcp", ..] =>
      raise Invalid(pos, "missing ip saddr value")
    ["tcp", "dport"]
    | ["tcp", "dport", "accept" | "drop", ..]
    | ["ip", "saddr", _, "tcp", "dport"]
    | ["ip", "saddr", _, "tcp", "dport", "accept" | "drop", ..] =>
      raise Invalid(pos, "missing tcp dport value")
    _ => ()
  }
  let (conditions, action) : (ArrayView[String], Verdict?) = match s.words {
    [.. terms, "accept"] => (terms, Some(Accept))
    [.. terms, "drop"] => (terms, Some(Drop))
    _ => (s.words[:], None)
  }
  let any = @fw.IpRange::any_v4()
  let ports = @fw.PortRange::any()
  let (src, proto, dst_port) : (@fw.IpRange, @fw.Protocol, @fw.PortRange) = match
    conditions {
    [] => (any, Any, ports)
    ["ip", "saddr", net] => (source_range(net, pos), Any, ports)
    ["tcp", "dport", port] => (any, Tcp, single_port(port, pos))
    ["ip", "saddr", net, "tcp", "dport", port] =>
      (source_range(net, pos), Tcp, single_port(port, pos))
    [.., "accept"] | [.., "drop"] =>
      raise Invalid(pos, "multiple verdicts in a rule")
    _ =>
      raise Unsupported(
        pos, "expected [ip saddr CIDR] [tcp dport PORT] before the verdict",
      )
  }
  guard action is Some(verdict) else {
    raise Unsupported(pos, "rule must terminate with accept or drop")
  }
  guard @fw.MatchSpace::new(src, any, proto, ports, dst_port) is Some(space) else {
    raise Invalid(pos, "incompatible network conditions")
  }
  let decision : Decision = {
    verdict,
    origin: Rule,
    line,
    column: s.column,
    show_column: s.shared,
  }
  // Only a singleton destination range can exclude every other port.
  let key = if dst_port.start == dst_port.end {
    Some(dst_port.start)
  } else {
    None
  }
  (key, { order, space, decision, })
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
  // nft defaults an omitted family to IPv4. Our subset requires it explicitly.
  if t.words is ["table", name, "{"] && !is_reserved(name) {
    raise Unsupported(t.position(), "expected an explicit ip family")
  }
  guard t.words is ["table", family, table, "{"] else {
    raise Invalid(t.position(), "expected table ip NAME {")
  }
  match family {
    "ip" => ()
    "ip6" | "inet" | "arp" | "bridge" | "netdev" =>
      raise Unsupported(t.position(), "only the ip family is modeled")
    _ => raise Invalid(t.position(), "unknown table family")
  }
  let table = identifier(table, t.position())
  let c = require(1)
  guard c.words is ["chain", name, "{"] else {
    if c.words is ["chain", ..] {
      raise Invalid(c.position(), "expected chain NAME {")
    }
    raise Unsupported(c.position(), "expected one base chain")
  }
  let name = identifier(name, c.position())
  // The scanner enters SCANSTATE_LAST even for a table name. In that
  // context "never" and "used" are tokens, not unquoted chain names.
  if table == "last" && name is ("never" | "used") {
    raise Invalid(c.position(), "reserved chain name after table last")
  }
  let priority = priority_of(require(2))
  let policy = policy_of(require(3))
  let any_port = []
  let by_port : Map[Int32, Array[NftRule]] = Map([])
  let mut i = 4
  while true {
    let s = require(i)
    i += 1
    if s.words is ["}"] {
      break
    }
    let (key, rule) = rule_of(s, i)
    match key {
      Some(port) => by_port.get_or_init(port, () => []).push(rule)
      None => any_port.push(rule)
    }
  }
  let end = require(i)
  if end.words is ["chain", ..] {
    raise Unsupported(
      end.position(),
      "multiple chains: accept may be followed by drop",
    )
  }
  guard end.words is ["}"] else {
    raise Invalid(end.position(), "expected end of table")
  }
  if stmts.get(i + 1) is Some(extra) {
    if extra.words is ["}", ..] {
      raise Invalid(extra.position(), "unexpected closing brace")
    }
    raise Unsupported(
      extra.position(),
      "additional tables or statements after the table",
    )
  }
  { table, name, priority, policy, any_port, by_port, }
}
