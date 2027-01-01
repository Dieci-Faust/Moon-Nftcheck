///|
/// A statement starts at a physical line and column. Only a TCP port set
/// operand may continue onto later lines.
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
fn statement_words(part : StringView) -> Array[String] {
  part
  .split(" ")
  .filter(s => !s.is_empty())
  .take(33)
  .map(s => s.to_owned())
  .collect()
}

///|
fn statements(text : String) -> Array[Statement] raise Problem {
  let result = []
  let mut pending : OpenSet? = None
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
      let separated = start + part.length() <= body.length()
      start += part.length() + 1
      let current = match pending {
        Some(open) => Some((open, part))
        None => OpenSet::begin(part, line, column, shared)
      }
      let s : Statement = match current {
        Some((open, _)) => open.statement
        None => { line, column, shared, words: statement_words(part), }
      }
      if part.contains_any(chars="\\\"") {
        raise Unsupported(s.position(), "quotes and line continuations")
      }
      if current is Some((open, fragment)) {
        if !open.consume(fragment, separated) {
          pending = Some(open)
          continue
        }
        pending = None
      }
      if !s.words.is_empty() {
        if result.length() >= MAX_STATEMENTS || s.words.length() > 32 {
          raise Unsupported(
            s.position(),
            "limit of 16384 statements and 32 words per statement",
          )
        }
        result.push(s)
      }
    }
  }
  if pending is Some(open) {
    raise Invalid(open.statement.position(), "unterminated TCP port set")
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
fn port_endpoint(value : StringView, pos : String) -> Int32 raise Problem {
  if nondecimal_literal(value) {
    raise Unsupported(pos, "use a decimal TCP port without a leading zero")
  }
  guard value.length() <= 5 &&
    !value.is_empty() &&
    (value.length() == 1 || !value.has_prefix("0")) &&
    value.iter().all(c => c >= '0' && c <= '9') else {
    raise Invalid(pos, "expected a decimal TCP port in 0..65535")
  }
  @string.parse_int(value, radix=10) catch {
    _ => raise Invalid(pos, "expected a decimal TCP port in 0..65535")
  }
}

///|
/// Split only once, even for a very long malformed token. The public range
/// constructor enforces the 16-bit limits and rejects descending bounds.
fn destination_ports(
  value : String,
  pos : String,
) -> @fw.PortRange raise Problem {
  if value.contains_any(chars="{,:@$}") ||
    value.iter().any(c => c.is_ascii_alphabetic()) {
    raise Unsupported(pos, "expected a numeric TCP port or one LOW-HIGH range")
  }
  let (low, high) = match value.split_once("-") {
    None => {
      let n = port_endpoint(value[:], pos)
      (n, n)
    }
    Some((left, right)) => {
      if left.is_empty() || right.is_empty() || right.contains("-") {
        raise Invalid(pos, "expected two TCP port endpoints in LOW-HIGH")
      }
      (port_endpoint(left, pos), port_endpoint(right, pos))
    }
  }
  guard @fw.PortRange::new(low, high) is Some(ports) else {
    raise Invalid(pos, "expected TCP ports with 0 <= LOW <= HIGH <= 65535")
  }
  ports
}

///|
fn rule_of(
  s : Statement,
  order : Int32,
  remaining : Int32,
) -> (Int32?, NftRule) raise Problem {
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
  let (src, proto, (dst_port, members)) : (
    @fw.IpRange,
    @fw.Protocol,
    (@fw.PortRange, Array[@fw.PortRange]?),
  ) = match conditions {
    [] => (any, Any, (ports, None))
    ["ip", "saddr", net] => (source_range(net, pos), Any, (ports, None))
    ["tcp", "dport", port] => (any, Tcp, port_condition(port, pos, remaining))
    ["ip", "saddr", net, "tcp", "dport", port] =>
      (source_range(net, pos), Tcp, port_condition(port, pos, remaining))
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
  (key, { order, space, members, decision, })
}

///|
fn table_name(t : Statement) -> String raise Problem {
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
  identifier(table, t.position())
}

///|
fn chain_name(c : Statement) -> String raise Problem {
  guard c.words is ["chain", name, "{"] else {
    if c.words is ["chain", ..] {
      raise Invalid(c.position(), "expected chain NAME {")
    }
    raise Unsupported(c.position(), "expected a base chain")
  }
  identifier(name, c.position())
}

///|
/// Parse one complete document, retaining physical coordinates. Keep the
/// single-chain entry point strict even if an additional chain looks harmless.
fn parse_chains(text : String, multi : Bool) -> Array[Chain] raise Problem {
  let stmts = statements(text)
  fn require(i : Int32) -> Statement raise Problem {
    guard stmts.get(i) is Some(s) else {
      let line = text.split("\n").count()
      raise Invalid("nft:\{line}", "unexpected end of input")
    }
    s
  }
  let tables : Map[String, Bool] = Map([])
  let chains : Array[Chain] = []
  let mut i = 0
  let mut after_last = false
  let mut remaining = MAX_TOTAL_MEMBERS
  while true {
    let t = require(i)
    let table = table_name(t)
    if tables.contains(table) {
      raise Invalid(t.position(), "duplicate table declaration")
    }
    if after_last && table is ("never" | "used") {
      raise Unsupported(t.position(), "ambiguous identifier after last")
    }
    tables[table] = true
    after_last = after_last || table == "last"
    let names : Map[String, Bool] = Map([])
    i += 1
    while true {
      let c = require(i)
      let name = chain_name(c)
      if names.contains(name) {
        raise Invalid(c.position(), "duplicate chain declaration in table")
      }
      // The scanner enters SCANSTATE_LAST even for a table name. The
      // adjacent case is tool-verified. Do not guess across later blocks.
      if after_last && name is ("never" | "used") {
        if table == "last" && names.is_empty() {
          raise Invalid(c.position(), "reserved chain name after table last")
        }
        raise Unsupported(c.position(), "ambiguous identifier after last")
      }
      if chains.length() >= MAX_CHAINS {
        raise Unsupported(c.position(), "more than 128 base chains")
      }
      names[name] = true
      after_last = after_last || name == "last"
      let priority = priority_of(require(i + 1))
      let policy = policy_of(require(i + 2))
      let general = []
      let by_port : Map[Int32, Array[NftRule]] = Map([])
      i += 3
      while true {
        let s = require(i)
        i += 1
        if s.words is ["}"] {
          break
        }
        let (key, rule) = rule_of(s, i, remaining)
        if rule.members is Some(members) {
          remaining -= members.length()
        }
        match key {
          Some(port) => by_port.get_or_init(port, () => []).push(rule)
          None => general.push(rule)
        }
      }
      chains.push({ table, name, priority, policy, general, by_port, })
      let end = require(i)
      if end.words is ["chain", ..] {
        if !multi {
          raise Unsupported(
            end.position(),
            "multiple chains: accept may be followed by drop",
          )
        }
        continue
      }
      guard end.words is ["}"] else {
        if multi &&
          end.words
          is [
            "set"
            | "map"
            | "flowtable"
            | "counter"
            | "flags"
            | "comment"
            | "define"
            | "include"
            | "quota"
            | "limit"
            | "ct",
            ..,
          ] {
          raise Unsupported(
            end.position(),
            "only base chains are modeled inside the table",
          )
        }
        raise Invalid(end.position(), "expected end of table")
      }
      i += 1
      break
    }
    guard stmts.get(i) is Some(extra) else { break }
    if extra.words is ["}", ..] {
      raise Invalid(extra.position(), "unexpected closing brace")
    }
    if !multi || !(extra.words is ["table", ..]) {
      raise Unsupported(
        extra.position(),
        "additional tables or statements after the table",
      )
    }
  }
  chains
}

///|
/// Validate the entire candidate before any query can observe an accept.
pub fn parse_nft(text : String) -> Chain raise Problem {
  parse_chains(text, false)[0]
}
