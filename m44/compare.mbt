///|
priv struct Span {
  low : Int32
  high : Int32
  before : @nft.Decision
  after : @nft.Decision
}

///|
/// Only called on operands from two fully validated single chains. 65536
/// is an exclusive boundary in Int, never sent to the query interface.
fn add_member(
  cuts : @hashset.HashSet[Int32],
  item : StringView,
) -> Unit raise @nft.Problem {
  fn number(s : StringView) -> Int32 raise @nft.Problem {
    @string.parse_int(s, radix=10) catch {
      _ => raise @nft.Unsupported("m44", "unrecognized port after preflight")
    }
  }
  let (low, high) = match item.split_once("-") {
    Some((a, b)) => (number(a), number(b))
    None => {
      let port = number(item)
      (port, port)
    }
  }
  cuts.insert(low)
  cuts.insert(high + 1)
  // The complete comparison needs one query per gap on each side.
  if cuts.length() - 1 > 8192 {
    raise @nft.Unsupported("m44", "more than 8192 representative ports")
  }
}

///|
/// Chain keeps its predicates private. Only recover numeric dport operands
/// here. A set can cross lines, but each validated member fits on one line.
/// Comments, headers (including names like dport), CIDRs and priorities
/// must not contribute cuts. Original text remains intact for evaluation.
fn collect_cuts(
  text : String,
  cuts : @hashset.HashSet[Int32],
) -> Unit raise @nft.Problem {
  let mut in_set = false
  for raw in text.split("\n") {
    let line = match raw.split_once("#") {
      Some((body, _)) => body
      None => raw.trim_end(chars="\r")
    }
    let body = line.replace_all(old="\t", new=" ")
    for part in body.split(";") {
      let stmt = part.trim_start(chars=" ")
      let fragment = if in_set {
        stmt
      } else {
        guard (stmt.has_prefix("tcp ") || stmt.has_prefix("ip ")) &&
          stmt.split_once("dport ") is Some((_, tail)) else {
          continue
        }
        let operand = tail.trim_start(chars=" ")
        guard operand.strip_prefix("{") is Some(rest) else {
          guard operand.split_once(" ") is Some((port, _)) else {
            raise @nft.Unsupported("m44", "missing verdict after port")
          }
          add_member(cuts, port)
          continue
        }
        rest
      }
      let members = match fragment.split_once("}") {
        Some((items, _)) => {
          in_set = false
          items
        }
        None => {
          in_set = true
          fragment
        }
      }
      for raw_item in members.split(",") {
        let item = raw_item.trim(chars=" ")
        if !item.is_empty() {
          add_member(cuts, item)
        }
      }
    }
  }
  if in_set {
    raise @nft.Unsupported("m44", "unterminated set after preflight")
  }
}

///|
fn same_hit(a : @nft.Decision, b : @nft.Decision) -> Bool {
  a.verdict == b.verdict &&
  a.origin == b.origin &&
  a.line == b.line &&
  a.column == b.column
}

///|
fn queries(cuts : Array[Int32]) -> String {
  let packets = Array::makei(cuts.length() - 1, i => {
    "{\"src\":\"203.0.113.9\",\"dst\":\"198.51.100.20\",\"proto\":\"tcp\",\"sport\":42000,\"dport\":\{cuts[i]}}"
  })
  "[\{packets.join(",")}]"
}

///|
/// Within a gap all dport predicates are constant. The other four fields
/// are fixed, so the first matching statement (or policy) is constant too.
fn compare(before : String, after : String) -> Array[Span] raise @nft.Problem {
  let left = @nft.parse_nft(before)
  let right = @nft.parse_nft(after)
  let endpoints = @hashset.from_array([0, 65536])
  collect_cuts(before, endpoints)
  collect_cuts(after, endpoints)
  let cuts = endpoints.iter().collect()
  cuts.sort()
  let packets = queries(cuts)
  let old = left.evaluate(packets)
  let new = right.evaluate(packets)
  let spans : Array[Span] = []
  for i in 0..<(cuts.length() - 1) {
    let low = cuts[i]
    let high = cuts[i + 1] - 1
    let a = old[i].nft
    let b = new[i].nft
    if spans.last() is Some(prev) &&
      prev.high + 1 == low &&
      same_hit(prev.before, a) &&
      same_hit(prev.after, b) {
      spans[spans.length() - 1] = { ..prev, high, }
    } else {
      spans.push({ low, high, before: a, after: b, })
    }
  }
  spans
}
