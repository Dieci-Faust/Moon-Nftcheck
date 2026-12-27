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
fn paths(prefix : Int32) -> ArrayView[String] {
  let args = @env.args()[prefix:]
  guard args.length() == 2 || args.length() == 3 else {
    fatal("usage: moon-nftcheck <input.nft> <packets.json> [after.v4]")
  }
  args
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
fn run(files : Array[String]) -> Unit {
  let reference = files.get(2)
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
#cfg(any(target="native", target="wasm"))
async fn main {
  let files = []
  for path in paths(1) {
    let bytes = Some(@fs.read_binary(path)) catch { _ => None }
    files.push(decode(path, bytes))
  }
  run(files)
}

///|
/// Node >=22.3 supplies the same fs module in ES modules and CommonJS.
/// Return a singleton even for a zero-byte file, and an empty array on I/O error.
#cfg(target="js")
extern "js" fn read_node(path : String) -> FixedArray[Bytes] =
  #| (path) => {
  #|   try { return [process.getBuiltinModule("fs").readFileSync(path)] }
  #|   catch { return [] }
  #| }

///|
#cfg(target="js")
fn main {
  let files = []
  for path in paths(2) {
    files.push(decode(path, read_node(path).get(0)))
  }
  run(files)
}
