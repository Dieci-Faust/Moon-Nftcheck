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
/// Only the four embedded source files are inputs. Never ignore an attempted
/// file override, or emit a partial report if either comparison fails.
fn main {
  if @env.args().length() != ARG_OFFSET {
    eprintln("M4.4 takes no arguments (fixed fixtures)")
    @env.exit(2)
  }
  let lines = [
    "M4.4 model | IPv4 TCP 203.0.113.9:42000 -> 198.51.100.20 | filter/input",
  ]
  for
    (pair, before, after) in [
      ("range-first.nft -> exact-first.nft", range_first, exact_first),
      ("set-first.nft -> set-exact-first.nft", set_first, set_exact_first),
    ] {
    let spans = compare(before, after) catch {
      err => {
        eprintln("\{pair}: \{err.to_string()}")
        @env.exit(2)
      }
    }
    lines.push(report(pair, spans))
  }
  println(lines.join("\n\n"))
}
