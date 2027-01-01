///|
/// All limits apply to one invocation, never to subsequent batches.
const MAX_TEXT_UNITS = 2_097_152

///|
const MAX_STATEMENTS = 16_384

///|
const MAX_SET_UNITS = 16_384

///|
const MAX_SET_MEMBERS = 1024

///|
const MAX_TOTAL_MEMBERS = 16_384

///|
const MAX_QUERIES = 8192

///|
const MAX_CHAINS = 128

///|
fn check_text_size(text : String, source : String) -> Unit raise Problem {
  if text.length() > MAX_TEXT_UNITS {
    raise Unsupported(source, "text exceeds 2097152 UTF-16 code units")
  }
}

///|
/// Count containers, not braces inside JSON strings. Leave syntax, escaped
/// fields and duplicate keys to core/json. Its max_nesting_depth switches
/// parsing strategies and does not impose a hard limit on accepted input.
fn check_json_size(text : String) -> Unit raise Problem {
  check_text_size(text, "packets")
  let mut quoted = false
  let mut escaped = false
  let mut depth = 0
  let mut commas = 0
  let mut separators = 0
  let mut batch = false
  for unit in text.code_units() {
    if commas >= MAX_QUERIES &&
      unit != ' ' &&
      unit != '\t' &&
      unit != '\r' &&
      unit != '\n' {
      if unit == ']' || unit == ',' {
        // A trailing or repeated comma is a syntax error, not a query.
        return
      }
      raise Unsupported("packets", "more than 8192 queries")
    }
    if quoted {
      if escaped {
        escaped = false
      } else if unit == '\\' {
        escaped = true
      } else if unit == '"' {
        quoted = false
      }
    } else if unit == '"' {
      quoted = true
    } else if unit == '[' || unit == '{' {
      if depth == 0 {
        batch = unit == '['
      }
      depth += 1
      if depth > 32 {
        raise Unsupported("packets", "JSON nesting exceeds 32 levels")
      }
    } else if unit == ']' || unit == '}' {
      depth -= 1
      if depth < 0 {
        return
      }
    } else if unit == ',' {
      separators += 1
      if separators > 65_536 {
        raise Unsupported("packets", "more than 65536 JSON separators")
      }
      if batch && depth == 1 {
        commas += 1
      }
    }
  }
}

///|
/// Bound the input to the public parser before it builds the topology.
fn check_saved_size(text : String) -> Unit raise Problem {
  let mut chains = 0
  let mut records = 0
  for i, raw in text.split("\n") {
    if i >= 65_536 && (i > 65_536 || !raw.is_empty()) {
      raise Unsupported("iptables:\{i+1}", "more than 65536 physical lines")
    }
    let row = raw.trim_start()
    if row.is_empty() || row.has_prefix("#") {
      continue
    }
    if row.has_prefix(":") {
      chains += 1
      if chains > MAX_CHAINS {
        raise Unsupported("iptables:\{i+1}", "more than 128 chains")
      }
    }
    records += 1
    if records > MAX_STATEMENTS {
      raise Unsupported("iptables:\{i+1}", "more than 16384 saved records")
    }
  }
}

///|
priv struct Budget {
  mut checks : Int32
  mut steps : Int32
}

///|
fn Budget::new() -> Budget {
  { checks: 8_388_608, steps: 1_048_576, }
}

///|
fn Budget::charge(self : Budget) -> Unit raise Problem {
  if self.checks == 0 {
    raise Unsupported("nft", "batch exceeds 8388608 rule checks")
  }
  self.checks -= 1
}
