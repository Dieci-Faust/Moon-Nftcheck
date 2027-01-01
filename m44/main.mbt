///|
fn evidence(d : @nft.Decision) -> String {
  let action = match d.verdict {
    Accept => "ACCEPT"
    Drop => "DROP"
  }
  let origin = match d.origin {
    Rule => "rule"
    Policy => "policy"
  }
  "\{action} \{origin} L\{d.line}:\{d.column}"
}

///|
fn report(pair : String, spans : Array[Span]) -> String {
  let lines = [pair]
  let mut changed = 0
  let mut moved = 0
  let mut same = 0
  for s in spans {
    let count = s.high - s.low + 1
    let kind = if s.before.verdict != s.after.verdict {
      changed += count
      "verdict"
    } else if !same_hit(s.before, s.after) {
      moved += count
      "evidence-only"
    } else {
      same += count
      "same"
    }
    lines.push(
      "[\{s.low},\{s.high}] \{evidence(s.before)} -> \{evidence(s.after)} (\{kind})",
    )
  }
  lines.push(
    "intervals=\{spans.length()} ports=\{changed + moved + same} verdict=\{changed} evidence-only=\{moved} same=\{same}",
  )
  lines.join("\n")
}

///|
#cfg(target="wasm")
const ARG_OFFSET = 1

///|
#cfg(target="js")
const ARG_OFFSET = 2

///|
fn comparison_report(
  pair : String,
  left : @nft.Chain,
  right : @nft.Chain,
) -> String {
  let spans = compare_chains(left, right) catch {
    err => fatal("\{pair}: \{err.to_string()}")
  }
  report(pair, spans)
}

///|
const MODEL = "model | IPv4 TCP 203.0.113.9:42000 -> 198.51.100.20 | filter/input"

///|
fn demo() -> String {
  let lines = ["M4.4 \{MODEL}"]
  for
    (pair, before, after) in [
      ("range-first.nft -> exact-first.nft", range_first, exact_first),
      ("set-first.nft -> set-exact-first.nft", set_first, set_exact_first),
    ] {
    let left = parse_side("\{pair} before", before)
    let right = parse_side("\{pair} after", after)
    lines.push(comparison_report(pair, left, right))
  }
  lines.join("\n\n")
}

///|
/// Validate each file in argument order. Only publish a complete result.
async fn main {
  let args = @env.args()[ARG_OFFSET:]
  let output = match args {
    [] => demo()
    [before, after] => {
      let left = load_chain("before", before)
      let right = load_chain("after", after)
      let pair = "\{label(before)} -> \{label(after)}"
      "M4.6 \{MODEL}\n\n" + comparison_report(pair, left, right)
    }
    _ => fatal("usage: m44 [<before.nft> <after.nft>]")
  }
  println(output)
}
