///|
/// Keep iptables parsing and execution on the published public API.
fn parse_reference(text : String) -> @fw.PolicyFile raise Problem {
  let parsed = @fw.parse_iptables_v4(text)
  let filter = parsed.policy.find_table("filter")
  if filter is Some(table) {
    let line = table.span.line
    // v0.3.0 also accepts bare ACL snippets as an implicit committed
    // filter table. Its public span points to the first rule in that case.
    guard text.split("\n").nth(line - 1) is Some(header) &&
      header.trim().has_prefix("*filter") else {
      raise Incomplete(
        "iptables:\{line}",
        "expected an explicit *filter header",
      )
    }
    if !table.committed {
      raise Incomplete("iptables:\{line}", "filter table is missing COMMIT")
    }
    // A missing declaration can leave a synthetic ACCEPT on the
    // built-in chain. The declaration diagnostic points to its first rule.
    if table.find_chain("INPUT") is Some(chain) &&
      parsed.diagnostics is [first, ..] &&
      first.code == "PARSE003" &&
      first.span == chain.span {
      raise Incomplete(
        "iptables:\{chain.span.line}",
        "missing INPUT policy declaration",
      )
    }
  }
  if parsed.diagnostics is [d, ..] {
    raise Invalid(
      "iptables:\{d.span.line}",
      "\{d.code} \{@json.to_json(d.message).stringify()}",
    )
  }
  guard filter is Some(table) else {
    raise Incomplete("iptables", "missing filter table")
  }
  if parsed.policy.tables.length() != 1 {
    raise Unsupported(
      "iptables:\{table.span.line}",
      "expected a single filter table",
    )
  }
  if table.find_chain("INPUT") is None {
    raise Incomplete("iptables:\{table.span.line}", "missing INPUT chain")
  }
  parsed.policy
}

///|
fn trace_reference(
  policy : @fw.PolicyFile,
  q : Query,
  index : Int32,
) -> Decision raise Problem {
  guard @fw.Packet::new(V4(q.src), V4(q.dst), Tcp, q.sport, q.dport)
    is Some(packet) else {
    raise Invalid("packets[\{index}]", "invalid reference packet")
  }
  let trace = @fw.trace_packet(policy, packet, "filter", "INPUT")
  guard trace.stop_span is Some(span) else {
    raise Incomplete(
      "iptables packets[\{index}]",
      "missing trace stop position",
    )
  }
  let line = span.line
  let pos = "iptables:\{line} packets[\{index}]"
  let (origin, action) : (Origin, @fw.TraceVerdict) = match trace.outcome {
    RuleVerdict(v) => (Rule, v)
    DefaultPolicy(v) => (Policy, v)
    UncertainMatch => {
      if trace.steps.last() is Some({ event: Uncertain(_, reasons), .. }) &&
        reasons.any(reason => reason is UnmodeledMatch(_)) {
        raise Unsupported(pos, "unmodeled iptables match")
      }
      raise Incomplete(pos, "iptables requires interface information")
    }
    NoDefaultPolicy | IncompletePolicy(_) =>
      raise Incomplete(pos, "incomplete iptables policy")
    _ =>
      raise Unsupported(pos, "iptables trace did not reach a modeled verdict")
  }
  let verdict : Verdict = match action {
    Accept => Accept
    Drop => Drop
    Reject => raise Unsupported(pos, "REJECT is distinct from DROP")
  }
  { verdict, origin, line, }
}
