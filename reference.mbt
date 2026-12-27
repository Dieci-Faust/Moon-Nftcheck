///|
/// Keep iptables parsing and execution on the published public API.
fn parse_reference(text : String) -> @fw.PolicyFile raise Problem {
  let text = policy_text(text, "iptables")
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
  for extra in parsed.policy.tables {
    if extra.name == "filter" {
      continue
    }
    raise Unsupported(
      "iptables:\{extra.span.line}",
      "expected a single filter table",
    )
  }
  if table.find_chain("INPUT") is None {
    raise Incomplete("iptables:\{table.span.line}", "missing INPUT chain")
  }
  // Trace sees only one path. Check every edge once per saved table, including
  // edges behind terminal rules. An unused chain alone (FW006) is harmless.
  for d in @fw.analyze_table_topology(table) {
    if d.code == "FW004" || d.code == "FW005" {
      raise Invalid(
        "iptables:\{d.span.line}",
        "\{d.code} \{@json.to_json(d.message).stringify()}",
      )
    }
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
      if trace.steps.last() is Some({ event: Uncertain(_, reasons), .. }) {
        for reason in reasons {
          if reason is UnmodeledMatch(conditions) {
            raise Unsupported(
              pos,
              "unmodeled iptables match \{@json.to_json(conditions).stringify()}",
            )
          }
        }
      }
      raise Incomplete(pos, "iptables requires interface information")
    }
    NoDefaultPolicy
    | MissingEntryChain
    | MissingTable
    | IncompletePolicy(MissingCommit) =>
      raise Incomplete(pos, "incomplete iptables policy")
    IncompletePolicy(ParseErrors) => raise Invalid(pos, "iptables parse errors")
    FamilyMismatch => raise Invalid(pos, "iptables address family mismatch")
    UnmodeledTarget(target) =>
      raise Unsupported(
        pos,
        "unmodeled iptables target \{@json.to_json(target).stringify()}",
      )
    MissingTarget(target) | InvalidTarget(target) =>
      raise Invalid(
        pos,
        "invalid iptables target \{@json.to_json(target).stringify()}",
      )
    Loop(_) => raise Invalid(pos, "iptables chain cycle")
    StepLimit => raise Incomplete(pos, "iptables trace step limit reached")
  }
  let verdict : Verdict = match action {
    Accept => Accept
    Drop => Drop
    Reject => raise Unsupported(pos, "REJECT is distinct from DROP")
  }
  { verdict, origin, line, column: span.col, show_column: false, }
}
