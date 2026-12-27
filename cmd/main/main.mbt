///|
/// Keep file names and input diagnostics on one terminal line. JSON escaping
/// alone can leave C1, Unicode line separators and bidi controls intact.
fn diagnostic_line(message : String) -> String {
  let out = StringBuilder()
  for c in message {
    let cp = c.to_int()
    if cp < 0x20 ||
      (cp >= 0x7f && cp <= 0x9f) ||
      cp == 0x061c ||
      cp == 0x200e ||
      cp == 0x200f ||
      (cp >= 0x2028 && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) {
      out.write_string("\\u{" + cp.to_string(radix=16) + "}")
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}

///|
fn[T] fatal(message : String) -> T {
  eprintln("moon-nftcheck: \{diagnostic_line(message)}")
  @env.exit(2)
}

///|
fn paths(prefix : Int32) -> (Bool, ArrayView[String]) {
  let args = @env.args()[prefix:]
  let multi = args is ["--multi", ..]
  let files = if multi { args[1:] } else { args }
  guard (files.length() == 2 || files.length() == 3) &&
    !files.contains("--multi") else {
    fatal(
      "usage: moon-nftcheck [--multi] <input.nft> <packets.json> [after.v4]",
    )
  }
  (multi, files)
}

///|
fn decode(path : String, bytes : Bytes?) -> String {
  guard bytes is Some(contents) else {
    fatal("cannot read \{@json.to_json(path).stringify()}")
  }
  // Consume one leading UTF-8 signature per file, never malformed bytes.
  @utf8.decode(contents, ignore_bom=true) catch {
    _ => fatal("invalid UTF-8 in \{@json.to_json(path).stringify()}")
  }
}

///|
fn verdict_json(verdict : @nft.Verdict) -> Json {
  match verdict {
    Accept => "ACCEPT"
    Drop => "DROP"
  }
}

///|
fn decision_json(d : @nft.Decision) -> Json {
  {
    "verdict": verdict_json(d.verdict),
    "origin": match d.origin {
      Rule => "rule"
      Policy => "policy"
    },
    "line": Json(d.line),
    "column": Json(d.column),
  }
}

///|
fn hit_json(hit : @nft.ChainHit) -> Json {
  {
    "table": Json(hit.table),
    "chain": Json(hit.chain),
    "required": Json(hit.required),
    "decision": decision_json(hit.decision),
  }
}

///|
fn step_json(step : @nft.PriorityStep) -> Json {
  {
    "priority": Json(step.priority),
    "order_known": Json(step.order_known),
    "hits": Json::array(step.hits.map(hit_json)),
  }
}

///|
fn path_json(packet : Int32, row : @nft.PathFinding) -> Json {
  {
    "packet": Json(packet),
    "verdict": verdict_json(row.verdict),
    "order_known": Json(row.order_known),
    "path": Json::array(row.path.map(step_json)),
    "iptables": match row.iptables {
      Some(d) => decision_json(d)
      None => Json::null()
    },
  }
}

///|
fn run(files : Array[String], multi~ : Bool) -> Unit {
  let reference = files.get(2)
  if multi {
    let rows = @nft.parse_ruleset(files[0]).evaluate(
      files[1],
      iptables_v4?=reference,
    ) catch {
      err => fatal(err.to_string())
    }
    for i, row in rows {
      println(path_json(i + 1, row).stringify())
    }
    return
  }
  let rows = @nft.parse_nft(files[0]).evaluate(files[1], iptables_v4?=reference) catch {
    err => fatal(err.to_string())
  }
  for i, row in rows {
    let suffix = match row.iptables {
      Some(d) => " iptables=\{d.to_string()}"
      None => ""
    }
    println("#\{i + 1} nft=\{row.nft.to_string()}\{suffix}")
  }
}

///|
/// The worst case is three UTF-8 bytes per UTF-16 unit, plus one BOM.
const MAX_FILE_BYTES = 6_291_459

///|
fn file_limit(i : Int32) -> Unit {
  let source = ["nft", "packets", "iptables"][i]
  fatal("unsupported \{source}: file exceeds 6291459 bytes")
}

///|
#cfg(any(target="native", target="wasm"))
async fn read_file(path : String, i : Int32) -> Bytes? {
  guard @fs.kind(path, follow_symlink=true) is Regular else { return None }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  guard file.kind() is Regular else { return None }
  let size = file.size()
  if size < 0L {
    return None
  }
  if size > MAX_FILE_BYTES.to_int64() {
    file_limit(i)
  }
  let data = file.read_exactly(size.to_int())
  let probe = FixedArray::make(1, b'\x00')
  if file.read_into(probe.mut_view()) == 0 {
    Some(data)
  } else {
    None
  }
}

///|
#cfg(any(target="native", target="wasm"))
async fn main {
  let (multi, names) = paths(1)
  let files = []
  for i, path in names {
    let bytes = read_file(path, i) catch { _ => None }
    files.push(decode(path, bytes))
  }
  run(files, multi~)
}

///|
/// Node >=22.3 supplies the same fs module in ES modules and CommonJS.
/// Empty on I/O error, two entries for an oversized file, singleton otherwise.
#cfg(target="js")
extern "js" fn read_node(path : String, limit : Int32) -> FixedArray[Bytes] =
  #| (path, limit) => {
  #|   const fs = process.getBuiltinModule("fs")
  #|   try {
  #|     const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK)
  #|     try {
  #|       const info = fs.fstatSync(fd)
  #|       if (!info.isFile()) return []
  #|       if (info.size > limit) return [Buffer.alloc(0), Buffer.alloc(0)]
  #|       const data = Buffer.alloc(info.size)
  #|       for (let i = 0; i < data.length;) {
  #|         const n = fs.readSync(fd, data, i, data.length - i, null)
  #|         if (!n) return []
  #|         i += n
  #|       }
  #|       return fs.readSync(fd, Buffer.alloc(1), 0, 1, null) ? [] : [data]
  #|     } finally { fs.closeSync(fd) }
  #|   }
  #|   catch { return [] }
  #| }

///|
#cfg(target="js")
fn main {
  let (multi, names) = paths(2)
  let files = []
  for i, path in names {
    let result = read_node(path, MAX_FILE_BYTES)
    if result.length() > 1 {
      file_limit(i)
    }
    files.push(decode(path, result.get(0)))
  }
  run(files, multi~)
}
