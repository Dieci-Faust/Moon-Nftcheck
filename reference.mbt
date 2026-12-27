///|
/// Keep iptables parsing and execution on the published public API.
fn parse_reference(text : String) -> @fw.PolicyFile raise Problem {
  let text = policy_text(text, "iptables")
  check_saved_size(text)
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
    // A malformed COMMIT also leaves the table uncommitted in 0.3.0.
    // Preserve an actual syntax diagnostic and its line in that case.
    if !table.committed && !table.has_parse_errors {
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
  check_reference_names(table)
  if text.contains("ports") {
    check_multiport(text)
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
/// The published parser normalizes port ranges and loses the distinction
/// between --dport 22:22 (valid) and --dports 22:22 (invalid). Inspect only
/// the original multiport options. Do not search inside comments or quotes.
fn check_multiport(text : String) -> Unit raise Problem {
  let tokens = @fw.lex_iptables(text).tokens
  let mut loaded = false
  for i, token in tokens {
    match token.kind {
      Newline => loaded = false
      Flag("-m" | "--match") =>
        if tokens.get(i + 1)
          is Some({ kind: Word("multiport") | Quoted("multiport"), .. }) {
          loaded = true
        }
      Flag(
        "--dports"
        | "--sports"
        | "--destination-ports"
        | "--source-ports"
        | "--ports",
      ) => {
        let pos = "iptables:\{token.span.line}"
        guard loaded else {
          raise Invalid(pos, "port lists require -m multiport before the list")
        }
        guard tokens.get(i + 1) is Some({ kind: Word(list) | Quoted(list), .. }) else {
          raise Invalid(pos, "expected multiport list")
        }
        for item in list.split(",") {
          if item.split_once(":") is Some((lo, hi)) {
            let begin = @string.parse_int(lo, radix=10) catch {
              _ => raise Invalid(pos, "expected a closed multiport range")
            }
            let end = @string.parse_int(hi, radix=10) catch {
              _ => raise Invalid(pos, "expected a closed multiport range")
            }
            if begin >= end {
              raise Invalid(pos, "multiport range must increase")
            }
          }
        }
      }
      _ => ()
    }
  }
}

///|
/// iptables 1.8.13 xshared.c checks byte counts including any trailing '+'.
/// Both C buffers reserve one byte for the terminating NUL.
fn check_reference_names(table : @fw.Table) -> Unit raise Problem {
  for chain in table.chains {
    if @utf8.encode(chain.name).length() > 28 ||
      chain.name.has_prefix("-") ||
      chain.name.has_prefix("!") {
      raise Invalid(
        "iptables:\{chain.span.line}",
        "invalid chain name (maximum 28 bytes, no initial '-' or '!')",
      )
    }
    if @fw.is_builtin_target_extension(chain.name) {
      raise Unsupported(
        "iptables:\{chain.span.line}",
        "chain name conflicts with a known target extension",
      )
    }
    for rule in chain.rules {
      if (rule.in_iface is Some(name) && @utf8.encode(name).length() > 15) ||
        (rule.out_iface is Some(name) && @utf8.encode(name).length() > 15) {
        raise Invalid(
          "iptables:\{rule.line}",
          "interface name exceeds 15 bytes",
        )
      }
      if chain.name == "INPUT" && rule.out_iface is Some(_) {
        raise Invalid(
          "iptables:\{rule.line}",
          "INPUT cannot use --out-interface",
        )
      }
      if chain.name == "OUTPUT" && rule.in_iface is Some(_) {
        raise Invalid(
          "iptables:\{rule.line}",
          "OUTPUT cannot use --in-interface",
        )
      }
    }
  }
}

///|
fn trace_reference(
  policy : @fw.PolicyFile,
  q : Query,
  index : Int32,
  budget : Budget,
) -> Decision raise Problem {
  guard @fw.Packet::new(V4(q.src), V4(q.dst), Tcp, q.sport, q.dport)
    is Some(packet) else {
    raise Invalid("packets[\{index}]", "invalid reference packet")
  }
  let max_steps = if budget.steps < 10_000 { budget.steps } else { 10_000 }
  if max_steps <= 0 {
    raise Unsupported("iptables packets[\{index}]", "batch trace limit reached")
  }
  let trace = @fw.trace_packet(policy, packet, "filter", "INPUT", max_steps~)
  if trace.outcome is StepLimit && max_steps < 10_000 {
    raise Unsupported("iptables packets[\{index}]", "batch trace limit reached")
  }
  budget.steps -= trace.steps.length()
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
