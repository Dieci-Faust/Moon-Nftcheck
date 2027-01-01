///|
priv struct Span {
  low : Int32
  high : Int32
  before : @nft.Decision
  after : @nft.Decision
}

///|
/// Both chains end at the same exclusive cut, so both cursors finish
/// together. Count each gap once, before merging any equal decisions.
fn merge_cuts(
  left : Array[Int32],
  right : Array[Int32],
) -> Array[Int32] raise @nft.Problem {
  let cuts = []
  let mut i = 0
  let mut j = 0
  while i < left.length() && j < right.length() {
    let cut = Int32::min(left[i], right[j])
    cuts.push(cut)
    if cuts.length() - 1 > 8192 {
      raise @nft.Unsupported("m44", "more than 8192 representative ports")
    }
    if left[i] == cut {
      i += 1
    }
    if right[j] == cut {
      j += 1
    }
  }
  cuts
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
fn evaluate_side(
  side : String,
  chain : @nft.Chain,
  packets : String,
) -> Array[@nft.Finding] raise @nft.Problem {
  chain.evaluate(packets) catch {
    Invalid(at, why) => raise @nft.Invalid("\{side} \{at}", why)
    Unsupported(at, why) => raise @nft.Unsupported("\{side} \{at}", why)
    Incomplete(at, why) => raise @nft.Incomplete("\{side} \{at}", why)
  }
}

///|
/// Within a gap all dport predicates are constant. The other four fields
/// are fixed, so the first matching statement (or policy) is constant too.
fn compare_chains(
  left : @nft.Chain,
  right : @nft.Chain,
) -> Array[Span] raise @nft.Problem {
  let cuts = merge_cuts(left.dport_cuts(), right.dport_cuts())
  let packets = queries(cuts)
  let old = evaluate_side("before", left, packets)
  let new = evaluate_side("after", right, packets)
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
