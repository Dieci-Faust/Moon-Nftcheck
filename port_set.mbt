///|
/// Only the operand of a supported dport predicate can span lines. Keep the
/// original start, never reflow the rest of the closing physical line.
priv struct OpenSet {
  statement : Statement
  literal : StringBuilder
  mut units : Int32
}

///|
fn OpenSet::begin(
  part : StringView,
  line : Int32,
  column : Int32,
  shared : Bool,
) -> (OpenSet, StringView)? {
  guard part.split_once("{") is Some((head, tail)) && head.has_suffix(" ") else {
    return None
  }
  let words = statement_words(head)
  guard words is (["tcp", "dport"] | ["ip", "saddr", _, "tcp", "dport"]) else {
    return None
  }
  let literal = StringBuilder()
  literal.write_char('{')
  let statement : Statement = { line, column, shared, words, }
  Some(({ statement, literal, units: 1, }, tail))
}

///|
/// The opening brace is already counted. A missing closing brace may only
/// continue across a newline. The outer scanner retains both braces as one
/// word, so that a set never consumes the general word budget per member.
fn OpenSet::consume(
  self : OpenSet,
  fragment : StringView,
  separated : Bool,
) -> Bool raise Problem {
  let pos = self.statement.position()
  let (chunk, rest) = match fragment.split_once("}") {
    Some((chunk, rest)) => (chunk, Some(rest))
    None => (fragment, None)
  }
  // Charge either a closing brace or the newline after this fragment.
  let continuing = self.units > 1
  self.units += chunk.length() + 1
  if self.units > MAX_SET_UNITS {
    raise Unsupported(pos, "TCP port set exceeds 16384 UTF-16 code units")
  }
  if chunk.contains_any(chars=":@$") {
    raise Unsupported(
      pos, "mappings, named sets and variables in a TCP port set",
    )
  }
  if continuing {
    let head = chunk.split(" ").filter(w => !w.is_empty()).take(2).collect()
    if head is (["tcp", "dport"] | ["ip", "saddr"]) {
      raise Invalid(pos, "missing } before next rule")
    }
  }
  if chunk.split(" ").any(w => w is ("accept" | "drop")) {
    raise Invalid(pos, "missing } before verdict")
  }
  if chunk.contains_char('{') {
    raise Unsupported(pos, "nested TCP port sets")
  }
  self.literal.write_view(chunk)
  guard rest is Some(tail) else {
    if separated {
      raise Invalid(pos, "expected } before semicolon in TCP port set")
    }
    self.literal.write_char('\n')
    return false
  }
  if !tail.is_empty() && !tail.has_prefix(" ") {
    raise Unsupported(
      pos, "separate the TCP port set and verdict with whitespace",
    )
  }
  self.literal.write_char('}')
  self.statement.words.push(self.literal.to_string())
  self.statement.words.append(statement_words(tail))
  true
}

///|
/// Strip only the whitespace admitted around a member, without joining
/// tokens across lines. Keep an empty component for missing-member errors.
fn set_member(raw : StringView, pos : String) -> StringView raise Problem {
  let front = raw.trim_start(chars=" ")
  let text = front.strip_prefix("\n").unwrap_or(front).trim(chars=" ")
  let item = text.strip_suffix("\n").unwrap_or(text).trim_end(chars=" ")
  if item.contains_any(chars=" \n") {
    let words = item
      .replace_all(old="\n", new=" ")
      .split(" ")
      .filter(w => !w.is_empty())
    let mut count = 0
    for word in words {
      if word.has_prefix("-") ||
        word.has_suffix("-") ||
        !word.iter().all(c => c.is_ascii_digit() || c == '-') {
        break
      }
      count += 1
    }
    if count > 1 {
      raise Invalid(pos, "missing comma between TCP ports")
    }
    raise Unsupported(
      pos, "expected a single numeric TCP port or LOW-HIGH per member",
    )
  }
  if item.is_empty() && text.has_suffix("\n") {
    raise Unsupported(pos, "at most one newline on each side of a set member")
  }
  item
}

///|
/// The lexer has bounded the entire literal, including whitespace. Enforce
/// both element budgets before sorting or comparing overlapping members.
fn port_condition(
  value : String,
  pos : String,
  remaining : Int32,
) -> (@fw.PortRange, Array[@fw.PortRange]?) raise Problem {
  if !value.has_prefix("{") {
    return (destination_ports(value, pos), None)
  }
  guard value.has_suffix("}") else {
    raise Invalid(pos, "unterminated TCP port set")
  }
  let body = value[1:value.length() - 1]
  let ranges : Array[@fw.PortRange] = []
  let mut offset = 0
  for raw in body.split(",") {
    offset += raw.length()
    let item = set_member(raw, pos)
    if item.is_empty() {
      if offset == body.length() && !ranges.is_empty() {
        break // Optional trailing comma.
      }
      raise Invalid(pos, "expected a nonempty TCP port set member")
    }
    if ranges.length() >= MAX_SET_MEMBERS {
      raise Unsupported(pos, "more than 1024 members in a TCP port set")
    }
    if ranges.length() >= remaining {
      raise Unsupported(
        pos, "more than 16384 TCP port set members in the document",
      )
    }
    ranges.push(destination_ports(item.to_owned(), pos))
    offset += 1
  }
  if ranges.is_empty() {
    raise Invalid(pos, "empty TCP port set")
  }
  ranges.sort_by((a, b) => a.start.compare(b.start))
  for i in 1..<ranges.length() {
    if ranges[i - 1].overlaps(ranges[i]) {
      raise Unsupported(pos, "duplicate or overlapping TCP port set members")
    }
  }
  (@fw.PortRange::any(), Some(ranges))
}

///|
/// Find the first range whose end is not below the requested port. The
/// validated disjoint ranges are strictly increasing at both endpoints.
fn member_matches(ranges : Array[@fw.PortRange], port : Int32) -> Bool {
  let mut lo = 0
  let mut hi = ranges.length()
  while lo < hi {
    let mid = (lo + hi) / 2
    if ranges[mid].end < port {
      lo = mid + 1
    } else {
      hi = mid
    }
  }
  lo < ranges.length() && ranges[lo].contains_port(port)
}
