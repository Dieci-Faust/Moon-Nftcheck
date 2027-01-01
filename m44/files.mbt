///|
/// Match the root CLI's byte ceiling before decoding or allocating a buffer.
const MAX_FILE_BYTES = 6_291_459

///|
/// Keep untrusted filenames and parser diagnostics on a single terminal line.
fn single_line(text : String) -> String {
  let out = StringBuilder()
  for c in text {
    let n = c.to_int()
    if n < 0x20 ||
      (n >= 0x7f && n <= 0x9f) ||
      n == 0x061c ||
      n == 0x200e ||
      n == 0x200f ||
      (n >= 0x2028 && n <= 0x202e) ||
      (n >= 0x2066 && n <= 0x2069) {
      out.write_string("\\u{" + n.to_string(radix=16) + "}")
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}

///|
fn label(path : String) -> String {
  single_line(@json.to_json(path).stringify())
}

///|
fn[T] fatal(message : String) -> T {
  eprintln("m44: \{single_line(message)}")
  @env.exit(2)
}

///|
fn too_large(source : String) -> Unit {
  fatal("\{source}: file exceeds \{MAX_FILE_BYTES} bytes")
}

///|
/// Check the opened file as well as the path. Reject short reads and growth.
#cfg(target="wasm")
async fn read_file(path : String, source : String) -> Bytes? {
  guard @fs.kind(path, follow_symlink=true) is Regular else { return None }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  guard file.kind() is Regular else { return None }
  let size = file.size()
  if size < 0L {
    return None
  }
  if size > MAX_FILE_BYTES.to_int64() {
    too_large(source)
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
/// Node supplies raw bytes only. [] means I/O failure, [bytes] success,
/// two entries indicate the byte limit was exceeded before allocation.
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
/// The Node reader is synchronous behind the same async interface as Wasm.
#cfg(target="js")
#warnings("-unused_async")
async fn read_file(path : String, source : String) -> Bytes? {
  let result = read_node(path, MAX_FILE_BYTES)
  if result.length() > 1 {
    too_large(source)
  }
  result.get(0)
}

///|
fn parse_side(source : String, text : String) -> @nft.Chain {
  @nft.parse_nft(text) catch {
    err => fatal("\{source}: \{err.to_string()}")
  }
}

///|
async fn load_chain(side : String, path : String) -> @nft.Chain {
  let source = "\{side} \{label(path)}"
  let data = read_file(path, source) catch { _ => None }
  guard data is Some(bytes) else { fatal("\{source}: cannot read") }
  let text = @utf8.decode(bytes, ignore_bom=true) catch {
    _ => fatal("\{source}: invalid UTF-8")
  }
  parse_side(source, text)
}
