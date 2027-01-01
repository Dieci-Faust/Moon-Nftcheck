///|
/// Return a fresh, strictly increasing array of TCP destination port cuts.
/// It always starts at 0 and ends at 65536 (exclusive, never a query port).
/// Each closed range [a,b], including singletons and individual set members,
/// contributes a and b+1, even if shadowed or restricted by source. A rule
/// without dport adds no interior cuts. Adjacent cuts p,q delimit [p,q).
/// At most 65537 integers are returned, independently of query batch limits.
pub fn Chain::dport_cuts(self : Chain) -> Array[Int32] {
  let cuts : Map[Int32, Unit] = { 0: (), 65536: () }
  for port in self.by_port.keys() {
    cuts[port] = ()
    cuts[port + 1] = ()
  }
  for rule in self.general {
    // A set's match space has unrestricted ports. Its actual members are
    // stored separately, including boundaries between adjacent members.
    let ranges = match rule.members {
      Some(members) => members
      None => rule.space.dst_port.ranges()
    }
    for range in ranges {
      cuts[range.start] = ()
      cuts[range.end + 1] = ()
    }
  }
  let result = cuts.keys().collect()
  result.sort()
  result
}
