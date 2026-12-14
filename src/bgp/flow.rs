use super::{Result, read_array, take_bytes};
use crate::net::{Afi, IpPrefix, IpPrefixError, IpWithPrefix, IpWithPrefixErrorKind};
use itertools::Itertools;
use serde::{Deserialize, Deserializer, Serialize};
use smallvec::{SmallVec, smallvec};
use std::cmp::Ordering;
use std::fmt::{self, Debug, Display, Formatter, Write};
use std::hash::{Hash, Hasher};
use std::io;
use std::marker::PhantomData;
use std::net::IpAddr;
use strum::{EnumDiscriminants, FromRepr};
use thiserror::Error;

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Flowspec {
  afi: Afi,
  components: Box<[Component]>,
}

impl<'de> Deserialize<'de> for Flowspec {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct Repr {
      afi: Afi,
      components: Vec<Component>,
    }

    let Repr { afi, components } = Repr::deserialize(deserializer)?;
    Self::try_from_components(afi, components).map_err(serde::de::Error::custom)
  }
}

impl Flowspec {
  /// Construct a flowspec from components supplied in any order.
  pub fn try_from_components(afi: Afi, components: impl IntoIterator<Item = Component>) -> Result<Self, FlowError> {
    let mut components: Vec<_> = components.into_iter().collect();
    components.sort_unstable_by_key(Component::kind);
    Self::from_sorted_components(afi, components)
  }

  fn from_sorted_components(afi: Afi, components: Vec<Component>) -> Result<Self, FlowError> {
    if components.is_empty() {
      return Err(FlowError::Empty);
    }
    if components.iter().any(|c| !c.is_valid(afi)) {
      return Err(FlowError::Invalid);
    }
    // RFC 8955 Section 4.2 requires strictly increasing component types.
    for pair in components.windows(2) {
      let kind = pair[0].kind();
      match kind.cmp(&pair[1].kind()) {
        Ordering::Less => {}
        Ordering::Equal => return Err(FlowError::Duplicate(kind)),
        Ordering::Greater => return Err(FlowError::Unsorted),
      }
    }
    Ok(Self { afi, components: components.into_boxed_slice() })
  }

  pub fn afi(&self) -> Afi {
    self.afi
  }
  pub fn is_ipv4(&self) -> bool {
    self.afi == Afi::Ipv4
  }
  pub fn is_ipv6(&self) -> bool {
    self.afi == Afi::Ipv6
  }

  pub fn components(&self) -> impl Iterator<Item = &Component> {
    self.components.iter()
  }

  pub fn get(&self, kind: ComponentKind) -> Option<&Component> {
    let index = self.components.binary_search_by_key(&kind, Component::kind).ok()?;
    Some(&self.components[index])
  }

  pub fn dst_prefix(&self) -> IpPrefix {
    match self.get(ComponentKind::DstPrefix) {
      Some(Component::DstPrefix(prefix, 0)) => *prefix,
      _ if self.is_ipv4() => IpPrefix::V4_ALL,
      _ => IpPrefix::V6_ALL,
    }
  }

  pub fn write(&self, buf: &mut Vec<u8>) {
    let mut buf2 = Vec::new();
    self.components().for_each(|c| c.write(&mut buf2));
    let len: u16 = buf2.len().try_into().expect("flowspec length should fit in u16");
    assert!(len < 0xf000);
    if len < 240 {
      buf.push(len.try_into().unwrap());
    } else if len < 4096 {
      buf.extend((len | 0xf000).to_be_bytes());
    } else {
      panic!("flowspec length exceeds 0xfff");
    }
    buf.extend(buf2);
  }

  pub fn read(reader: &mut &[u8], afi: Afi) -> Result<Option<Self>> {
    if reader.is_empty() {
      return Ok(None);
    }
    let [first] = read_array(reader)?;
    let len = if first < 240 {
      u16::from(first)
    } else {
      let [second] = read_array(reader)?;
      u16::from_be_bytes([first & 0x0f, second])
    };
    let mut flow_reader = take_bytes(reader, len.into())?;
    let mut components = Vec::new();
    while !flow_reader.is_empty() {
      components.push(Component::read(&mut flow_reader, afi)?);
    }
    Ok(Some(Self::from_sorted_components(afi, components)?))
  }

  pub fn read_v4(reader: &mut &[u8]) -> Result<Option<Self>> {
    Self::read(reader, Afi::Ipv4)
  }
  pub fn read_v6(reader: &mut &[u8]) -> Result<Option<Self>> {
    Self::read(reader, Afi::Ipv6)
  }
}

impl Debug for Flowspec {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    Display::fmt(self, f)
  }
}

impl Display for Flowspec {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    match self.afi {
      Afi::Ipv4 => f.write_str("flow4 { ")?,
      Afi::Ipv6 => f.write_str("flow6 { ")?,
    }
    write!(f, "{} }}", self.components().format("; "))
  }
}

impl PartialOrd for Flowspec {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for Flowspec {
  fn cmp(&self, other: &Self) -> Ordering {
    match self.afi.cmp(&other.afi) {
      Ordering::Equal => {}
      ord => return ord,
    }
    for (a, b) in self.components().zip(other.components()) {
      match a.cmp(b) {
        Ordering::Equal => {}
        ord => return ord,
      }
    }
    // RFC 8955 Appendix A: after a shared sequence, the rule with more
    // components takes precedence over the one that ends here.
    other.components.len().cmp(&self.components.len())
  }
}

#[derive(Clone, PartialEq, Eq, Hash, EnumDiscriminants, Serialize, Deserialize)]
#[strum_discriminants(name(ComponentKind), derive(FromRepr, PartialOrd, Ord))]
#[repr(u8)]
pub enum Component {
  DstPrefix(IpPrefix, u8) = 1,
  SrcPrefix(IpPrefix, u8) = 2,
  Protocol(Ops<Numeric>) = 3,
  Port(Ops<Numeric>) = 4,
  DstPort(Ops<Numeric>) = 5,
  SrcPort(Ops<Numeric>) = 6,
  IcmpType(Ops<Numeric>) = 7,
  IcmpCode(Ops<Numeric>) = 8,
  TcpFlags(Ops<Bitmask>) = 9,
  PacketLen(Ops<Numeric>) = 10,
  Dscp(Ops<Numeric>) = 11,
  Fragment(Ops<Bitmask>) = 12,
  FlowLabel(Ops<Numeric>) = 13,
}

impl Component {
  #[allow(non_snake_case)]
  pub fn DstPrefixV4(p: IpPrefix) -> Self {
    assert!(p.is_ipv4());
    Self::DstPrefix(p, 0)
  }

  #[allow(non_snake_case)]
  pub fn SrcPrefixV4(p: IpPrefix) -> Self {
    assert!(p.is_ipv4());
    Self::SrcPrefix(p, 0)
  }

  pub fn kind(&self) -> ComponentKind {
    self.into()
  }

  pub fn write(&self, buf: &mut Vec<u8>) {
    buf.push(self.kind() as u8);
    match self {
      Self::DstPrefix(prefix, offset) | Self::SrcPrefix(prefix, offset) => {
        if let IpAddr::V6(v6) = prefix.prefix() {
          let pattern_bytes = (prefix.len() - offset).div_ceil(8);
          buf.extend([prefix.len(), *offset]);
          buf.extend((v6.to_bits() << offset).to_be_bytes().into_iter().take(pattern_bytes.into()));
        } else {
          prefix.write(buf);
        }
      }
      Self::Protocol(ops)
      | Self::Port(ops)
      | Self::DstPort(ops)
      | Self::SrcPort(ops)
      | Self::IcmpType(ops)
      | Self::IcmpCode(ops)
      | Self::PacketLen(ops)
      | Self::Dscp(ops)
      | Self::FlowLabel(ops) => ops.write(buf),
      Self::TcpFlags(ops) | Self::Fragment(ops) => ops.write(buf),
    }
  }

  pub fn read(reader: &mut &[u8], afi: Afi) -> Result<Self> {
    use ComponentKind as CK;

    let [kind] = read_array(reader)?;
    let result = match ComponentKind::from_repr(kind) {
      Some(CK::DstPrefix) if afi == Afi::Ipv4 => Self::parse_v4_prefix(Self::DstPrefix, reader)?,
      Some(CK::SrcPrefix) if afi == Afi::Ipv4 => Self::parse_v4_prefix(Self::SrcPrefix, reader)?,
      Some(CK::DstPrefix) if afi == Afi::Ipv6 => Self::parse_v6_prefix_pattern(Self::DstPrefix, reader)?,
      Some(CK::SrcPrefix) if afi == Afi::Ipv6 => Self::parse_v6_prefix_pattern(Self::SrcPrefix, reader)?,
      Some(CK::Protocol) => Self::Protocol(Ops::read(reader)?),
      Some(CK::Port) => Self::Port(Ops::read(reader)?),
      Some(CK::DstPort) => Self::DstPort(Ops::read(reader)?),
      Some(CK::SrcPort) => Self::SrcPort(Ops::read(reader)?),
      Some(CK::IcmpType) => Self::IcmpType(Ops::read(reader)?),
      Some(CK::IcmpCode) => Self::IcmpCode(Ops::read(reader)?),
      Some(CK::TcpFlags) => Self::TcpFlags(Ops::read(reader)?),
      Some(CK::PacketLen) => Self::PacketLen(Ops::read(reader)?),
      Some(CK::Dscp) => Self::Dscp(Ops::read(reader)?),
      Some(CK::Fragment) => Self::Fragment(Ops::read(reader)?),
      Some(CK::FlowLabel) => Self::FlowLabel(Ops::read(reader)?),
      _ => return Err(FlowError::UnsupportedKind(kind).into()),
    };
    Ok(result)
  }

  pub fn is_valid(&self, afi: Afi) -> bool {
    match afi {
      Afi::Ipv4 => self.is_valid_v4(),
      Afi::Ipv6 => self.is_valid_v6(),
    }
  }

  pub fn is_valid_v4(&self) -> bool {
    use Component::*;
    match self {
      DstPrefix(prefix, offset) | SrcPrefix(prefix, offset) => prefix.is_ipv4() && *offset == 0,
      Fragment(ops) => ops.0.iter().all(|x| x.value & !0b1111 == 0),
      FlowLabel(_) => false,
      _ => true,
    }
  }

  pub fn is_valid_v6(&self) -> bool {
    use Component::*;
    match self {
      DstPrefix(prefix, offset) | SrcPrefix(prefix, offset) => prefix.is_ipv6() && *offset < prefix.len(),
      Fragment(ops) => ops.0.iter().all(|x| x.value & !0b1110 == 0),
      _ => true,
    }
  }

  fn parse_v4_prefix(f: fn(IpPrefix, u8) -> Self, reader: &mut &[u8]) -> Result<Self> {
    let prefix = IpPrefix::read(reader, Afi::Ipv4)?;
    Ok(f(prefix, 0))
  }

  fn parse_v6_prefix_pattern(f: fn(IpPrefix, u8) -> Self, reader: &mut &[u8]) -> Result<Self> {
    let [len] = read_array(reader)?;
    if len > 128 {
      return Err(IpPrefixError { kind: IpWithPrefixErrorKind::PrefixLenTooLong(len, 128).into(), value: None }.into());
    }
    let [offset] = read_array(reader)?;
    if offset >= len {
      return Err(FlowError::PrefixOffsetTooBig(offset, len).into());
    }
    let mut buf = [0; 16];
    let pattern_bytes = (len - offset).div_ceil(8);
    let pattern = take_bytes(reader, pattern_bytes.into())?;
    buf[..pattern.len()].copy_from_slice(pattern);
    let pattern = u128::from_be_bytes(buf) >> offset;
    let prefix = IpWithPrefix::new(IpAddr::V6(pattern.into()), len).prefix();
    Ok(f(prefix, offset))
  }

  fn prefix_offset(&self) -> Option<(IpPrefix, u8)> {
    use Component::*;
    match self {
      DstPrefix(p, o) | SrcPrefix(p, o) => Some((*p, *o)),
      _ => None,
    }
  }

  fn numeric_ops(&self) -> Option<&Ops<Numeric>> {
    use Component::*;
    match self {
      Protocol(ops) | Port(ops) | DstPort(ops) | SrcPort(ops) | IcmpType(ops) | IcmpCode(ops) | PacketLen(ops)
      | Dscp(ops) | FlowLabel(ops) => Some(ops),
      _ => None,
    }
  }

  fn bitmask_ops(&self) -> Option<&Ops<Bitmask>> {
    use Component::*;
    match self {
      TcpFlags(ops) | Fragment(ops) => Some(ops),
      _ => None,
    }
  }
}

impl Debug for Component {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "Component({self})")
  }
}

impl Display for Component {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    match self {
      Self::DstPrefix(pat, off) if pat.is_ipv6() && *off != 0 => {
        write!(f, "dst_ip in {}/{}-{}", pat.prefix(), off, pat.len())
      }
      Self::DstPrefix(pat, _) => write!(f, "dst_ip in {pat}"),
      Self::SrcPrefix(pat, off) if pat.is_ipv6() && *off != 0 => {
        write!(f, "src_ip in {}/{}-{}", pat.prefix(), off, pat.len())
      }
      Self::SrcPrefix(pat, _) => write!(f, "src_ip in {pat}"),
      Self::Protocol(ops) => write!(f, "protocol {ops}"),
      Self::Port(ops) => write!(f, "port {ops}"),
      Self::DstPort(ops) => write!(f, "dst_port {ops}"),
      Self::SrcPort(ops) => write!(f, "src_port {ops}"),
      Self::IcmpType(ops) => write!(f, "icmp.type {ops}"),
      Self::IcmpCode(ops) => write!(f, "icmp.code {ops}"),
      Self::TcpFlags(ops) => write!(f, "tcp.flags {ops}"),
      Self::PacketLen(ops) => write!(f, "len {ops}"),
      Self::Dscp(ops) => write!(f, "dscp {ops}"),
      Self::Fragment(ops) => write!(f, "frag {ops}"),
      Self::FlowLabel(ops) => write!(f, "flow_label {ops}"),
    }
  }
}

impl PartialOrd for Component {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for Component {
  fn cmp(&self, other: &Self) -> Ordering {
    match self.kind().cmp(&other.kind()) {
      Ordering::Equal => {}
      ord => return ord,
    }
    if let (Some((ip1, off1)), Some((ip2, off2))) = (self.prefix_offset(), other.prefix_offset()) {
      // RFC 8956 compares offsets first. RFC 8955 Section 5.1 gives longer
      // prefixes precedence only when the two networks overlap.
      off1.cmp(&off2).then_with(|| {
        if ip1.overlaps(ip2) {
          ip2.len().cmp(&ip1.len())
        } else {
          ip1.prefix().cmp(&ip2.prefix())
        }
      })
    } else if let (Some(ops1), Some(ops2)) = (self.numeric_ops(), other.numeric_ops()) {
      ops1.cmp(ops2)
    } else if let (Some(ops1), Some(ops2)) = (self.bitmask_ops(), other.bitmask_ops()) {
      ops1.cmp(ops2)
    } else {
      unreachable!()
    }
  }
}

/// Operator sequence with values.
#[derive(Serialize, Deserialize)]
pub struct Ops<K: OpKind>(pub SmallVec<[Op<K>; 4]>);

impl<K: OpKind> Ops<K> {
  pub fn new(op: Op<K>) -> Self {
    Self(smallvec![op.make_or()])
  }

  pub fn with(mut self, op: Op<K>) -> Self {
    self.0.push(op);
    self
  }
  pub fn and(self, op: Op<K>) -> Self {
    self.with(op.make_and())
  }
  pub fn or(self, op: Op<K>) -> Self {
    self.with(op.make_or())
  }

  pub fn write(&self, buf: &mut Vec<u8>) {
    self.0[..self.0.len() - 1].iter().for_each(|x| x.write(buf, false));
    self.0.last().unwrap().write(buf, true);
  }

  pub fn read(reader: &mut &[u8]) -> io::Result<Self> {
    let (first, mut eol) = Op::read(reader)?;
    let mut ops = Self::new(first);
    while !eol {
      let (op, last) = Op::read(reader)?;
      ops.0.push(op);
      eol = last;
    }
    Ok(ops)
  }

  pub fn op(&self, data: u64) -> bool {
    let mut result = false;
    for op in &self.0 {
      if op.is_and() {
        result &= op.op(data);
      } else if result {
        return true;
      } else {
        result |= op.op(data);
      }
    }
    result
  }
}

impl<K: OpKind> From<Op<K>> for Ops<K> {
  fn from(op: Op<K>) -> Self {
    Self::new(op)
  }
}

impl<K: OpKind> Debug for Ops<K> {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "Ops({self})")
  }
}

impl<K: OpKind> Display for Ops<K> {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    if self.0.len() > 1 {
      f.write_char('(')?;
    }
    K::fmt(f, self.0[0].flags, self.0[0].value)?;
    if self.0.len() > 1 {
      for op in &self.0[1..] {
        if op.is_and() {
          f.write_str(" && ")?;
        } else {
          f.write_str(" || ")?;
        }
        K::fmt(f, op.flags, op.value)?;
      }
    }
    if self.0.len() > 1 {
      f.write_char(')')?;
    }
    Ok(())
  }
}

impl<K: OpKind> Clone for Ops<K> {
  fn clone(&self) -> Self {
    Self(self.0.clone())
  }
}

impl<K: OpKind> PartialEq for Ops<K> {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

impl<K: OpKind> Eq for Ops<K> {}

impl<K: OpKind> PartialOrd for Ops<K> {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl<K: OpKind> Ord for Ops<K> {
  fn cmp(&self, other: &Self) -> Ordering {
    let mut self_buf = Vec::new();
    let mut other_buf = Vec::new();
    self.write(&mut self_buf);
    other.write(&mut other_buf);
    self_buf.cmp(&other_buf)
  }
}

impl<K: OpKind> Hash for Ops<K> {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.0.hash(state);
  }
}

#[derive(Serialize, Deserialize)]
pub struct Op<K: OpKind> {
  pub flags: u8,
  pub value: u64,
  pub _k: PhantomData<K>,
}

impl<K: OpKind> Op<K> {
  pub const AND: u8 = 0b0100_0000;

  pub fn op(self, data: u64) -> bool {
    K::op(self.flags, data, self.value)
  }

  pub fn is_and(self) -> bool {
    self.flags & Self::AND != 0
  }
  pub fn is_or(self) -> bool {
    !self.is_and()
  }
  pub fn make_and(mut self) -> Self {
    self.flags |= Self::AND;
    self
  }
  pub fn make_or(mut self) -> Self {
    self.flags &= !Self::AND;
    self
  }
  pub fn and(self, op: Self) -> Ops<K> {
    Ops::new(self).and(op)
  }
  pub fn or(self, op: Self) -> Ops<K> {
    Ops::new(self).or(op)
  }

  fn write(self, buf: &mut Vec<u8>, eol: bool) {
    let op_pos = buf.len();
    buf.push(0);
    let len = match self.value {
      0x0..=0xff => 0,
      0x100..=0xffff => 1,
      0x10000..=0xffffffff => 2,
      0x100000000..=0xffffffffffffffff => 3,
    };
    match len {
      0 => buf.push(self.value as _),
      1 => buf.extend(u16::to_be_bytes(self.value as _)),
      2 => buf.extend(u32::to_be_bytes(self.value as _)),
      3 => buf.extend(u64::to_be_bytes(self.value)),
      _ => unreachable!(),
    };
    buf[op_pos] = (self.flags & K::FLAGS_MASK) | (len << 4) | (u8::from(eol) << 7);
  }

  fn read(reader: &mut &[u8]) -> io::Result<(Self, bool)> {
    let [flags] = read_array(reader)?;
    let len = (flags & 0b0011_0000) >> 4;
    let value = match len {
      0 => u8::from_be_bytes(read_array(reader)?).into(),
      1 => u16::from_be_bytes(read_array(reader)?).into(),
      2 => u32::from_be_bytes(read_array(reader)?).into(),
      3 => u64::from_be_bytes(read_array(reader)?),
      _ => unreachable!(),
    };
    let eol = flags & 0b1000_0000 != 0;
    let flags = flags & K::FLAGS_MASK;
    let _k = PhantomData;
    Ok((Self { flags, value, _k }, eol))
  }
}

impl Op<Numeric> {
  pub fn num(flags: NumericFlags, value: u64) -> Self {
    Self { flags: flags as u8, value, _k: PhantomData }
  }
  pub fn lt(value: u64) -> Self {
    Self::num(NumericFlags::Lt, value)
  }
  pub fn gt(value: u64) -> Self {
    Self::num(NumericFlags::Gt, value)
  }
  pub fn eq(value: u64) -> Self {
    Self::num(NumericFlags::Eq, value)
  }
  pub fn le(value: u64) -> Self {
    Self::num(NumericFlags::Le, value)
  }
  pub fn ge(value: u64) -> Self {
    Self::num(NumericFlags::Ge, value)
  }
  pub fn ne(value: u64) -> Self {
    Self::num(NumericFlags::Ne, value)
  }
}

impl Op<Bitmask> {
  pub const DONT_FRAG: u64 = 1;
  pub const IS_FRAG: u64 = 1 << 1;
  pub const FIRST_FRAG: u64 = 1 << 2;
  pub const LAST_FRAG: u64 = 1 << 3;

  pub const FIN: u64 = 1;
  pub const SYN: u64 = 1 << 1;
  pub const RST: u64 = 1 << 2;
  pub const PSH: u64 = 1 << 3;
  pub const ACK: u64 = 1 << 4;
  pub const URG: u64 = 1 << 5;
  pub const ECE: u64 = 1 << 6;
  pub const CWR: u64 = 1 << 7;

  pub fn bit(flags: BitmaskFlags, value: u64) -> Self {
    Self { flags: flags as u8, value, _k: PhantomData }
  }
  pub fn any(value: u64) -> Self {
    Self::bit(BitmaskFlags::Any, value)
  }
  pub fn not_any(value: u64) -> Self {
    Self::bit(BitmaskFlags::NotAny, value)
  }
  pub fn all(value: u64) -> Self {
    Self::bit(BitmaskFlags::All, value)
  }
  pub fn not_all(value: u64) -> Self {
    Self::bit(BitmaskFlags::NotAll, value)
  }
}

impl<K: OpKind> Debug for Op<K> {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "Op({self})")
  }
}

impl<K: OpKind> Display for Op<K> {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    if self.is_and() {
      f.write_str("&& ")?;
    } else {
      f.write_str("|| ")?;
    }
    K::fmt(f, self.flags, self.value)
  }
}

impl<K: OpKind> Clone for Op<K> {
  fn clone(&self) -> Self {
    *self
  }
}

impl<K: OpKind> Copy for Op<K> {}

impl<K: OpKind> PartialEq for Op<K> {
  fn eq(&self, other: &Self) -> bool {
    self.flags == other.flags && self.value == other.value
  }
}

impl<K: OpKind> Eq for Op<K> {}

impl<K: OpKind> Hash for Op<K> {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.flags.hash(state);
    self.value.hash(state);
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr)]
#[repr(u8)]
pub enum NumericFlags {
  False = 0b000,
  Lt = 0b100,
  Gt = 0b010,
  Eq = 0b001,
  Le = 0b101,
  Ge = 0b011,
  Ne = 0b110,
  True = 0b111,
}

#[derive(Serialize, Deserialize)]
pub enum Numeric {}

impl OpKind for Numeric {
  const FLAGS_MASK: u8 = 0b0100_0111;

  fn op(flags: u8, data: u64, value: u64) -> bool {
    let mut result = false;
    result |= flags & 0b100 != 0 && data < value;
    result |= flags & 0b010 != 0 && data > value;
    result |= flags & 0b001 != 0 && data == value;
    result
  }

  fn fmt(f: &mut Formatter, flags: u8, value: u64) -> fmt::Result {
    use NumericFlags::*;
    match NumericFlags::from_repr(flags & NumericFlags::True as u8).unwrap() {
      False => f.write_str("false"),
      Lt => write!(f, "<{value}"),
      Gt => write!(f, ">{value}"),
      Eq => write!(f, "={value}"),
      Le => write!(f, "<={value}"),
      Ge => write!(f, ">={value}"),
      Ne => write!(f, "!={value}"),
      True => f.write_str("true"),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr)]
#[repr(u8)]
pub enum BitmaskFlags {
  Any = 0b00,
  NotAny = 0b10,
  All = 0b01,
  NotAll = 0b11,
}

#[derive(Serialize, Deserialize)]
pub enum Bitmask {}

impl Bitmask {
  const NOT: u8 = 0b10;
  const MATCH: u8 = 0b01;
}

impl OpKind for Bitmask {
  const FLAGS_MASK: u8 = 0b0100_0011;

  fn op(flags: u8, d: u64, v: u64) -> bool {
    let result = if flags & Self::MATCH == 0 {
      d & v != 0
    } else {
      d & v == v
    };
    if flags & Self::NOT == 0 { result } else { !result }
  }

  fn fmt(f: &mut Formatter, flags: u8, value: u64) -> fmt::Result {
    use BitmaskFlags::*;
    match BitmaskFlags::from_repr(flags & (Self::NOT | Self::MATCH)).unwrap() {
      Any => write!(f, "<0b{value:b}"),
      NotAny => write!(f, ">0b{value:b}"),
      All => write!(f, "=0b{value:b}"),
      NotAll => write!(f, "!=0b{value:b}"),
    }
  }
}

pub trait OpKind {
  const FLAGS_MASK: u8;
  fn op(flags: u8, data: u64, value: u64) -> bool;
  fn fmt(f: &mut Formatter, flags: u8, value: u64) -> fmt::Result;
}

#[derive(Debug, Error)]
pub enum FlowError {
  #[error("empty flowspec")]
  Empty,
  #[error("invalid component")]
  Invalid,
  #[error("duplicate component {0:?}")]
  Duplicate(ComponentKind),
  #[error("components are not sorted")]
  Unsorted,
  #[error("unsupported component kind {0}")]
  UnsupportedKind(u8),
  #[error("IPv6 prefix component offset too big: {0} >= {1}")]
  PrefixOffsetTooBig(u8, u8),
}

#[cfg(test)]
mod tests {
  use super::*;
  use test_case::test_case;

  #[test_case("10.0.0.0/8")]
  #[test_case("2001:db8::/32")]
  fn flowspec_component_precedence(dst: &str) -> anyhow::Result<()> {
    use Component::*;

    let prefix: IpPrefix = dst.parse()?;
    let afi = prefix.afi();
    let dst = DstPrefix(prefix, 0);
    let protocol = Protocol(Op::eq(17).into());
    let fallback = Flowspec::try_from_components(afi, [dst.clone()])?;
    let udp = Flowspec::try_from_components(afi, [dst.clone(), protocol.clone()])?;
    let specific = Flowspec::try_from_components(afi, [dst.clone(), protocol, DstPort(Op::eq(5000).into())])?;
    let tcp = Flowspec::try_from_components(afi, [dst, Protocol(Op::eq(6).into())])?;

    assert!(specific < udp);
    assert!(udp < fallback);
    assert!(tcp < specific);
    assert_ne!(tcp, udp);
    assert_eq!(specific.cmp(&specific), Ordering::Equal);
    Ok(())
  }

  #[test]
  fn flowspec_prefix_precedence() -> anyhow::Result<()> {
    use Component::*;

    let broad = DstPrefix("10.0.0.0/8".parse()?, 0);
    let nested = DstPrefix("10.1.0.0/16".parse()?, 0);
    let disjoint = DstPrefix("192.0.2.0/24".parse()?, 0);
    assert!(nested < broad);
    assert!(broad < disjoint);

    let lower_offset = SrcPrefix("2001:db8::/32".parse()?, 0);
    let higher_offset = SrcPrefix("::1234:0:0:0:0/64".parse()?, 48);
    assert!(lower_offset < higher_offset);
    Ok(())
  }

  #[test_case(Afi::Ipv4, &[0]; "empty")]
  #[test_case(Afi::Ipv6, &[0xf0, 0]; "empty extended length")]
  #[test_case(Afi::Ipv4, &[3]; "missing payload")]
  #[test_case(Afi::Ipv4, &[6, 1, 24, 192, 0, 2]; "truncated after complete prefix")]
  #[test_case(Afi::Ipv6, &[0xf0, 0xf0, 3, 0x81, 6]; "truncated extended length")]
  fn test_invalid_flowspec_length(afi: Afi, mut bytes: &[u8]) {
    assert!(Flowspec::read(&mut bytes, afi).is_err());
  }

  #[test]
  fn reject_unordered_wire_components() {
    let mut bytes = &[6, 5, 0x81, 80, 3, 0x81, 6][..];
    assert!(matches!(
      Flowspec::read_v4(&mut bytes),
      Err(crate::bgp::Error::Flow(FlowError::Unsorted))
    ));
  }

  #[test]
  fn reject_duplicate_wire_components() {
    let mut bytes = &[6, 3, 0x81, 6, 3, 0x81, 17][..];
    assert!(matches!(
      Flowspec::read_v4(&mut bytes),
      Err(crate::bgp::Error::Flow(FlowError::Duplicate(ComponentKind::Protocol)))
    ));
  }

  #[test]
  fn reject_invalid_components() -> anyhow::Result<()> {
    use Component::*;

    assert!(matches!(
      Flowspec::try_from_components(Afi::Ipv4, []),
      Err(FlowError::Empty)
    ));
    let v4 = Component::SrcPrefixV4("10.0.0.0/8".parse()?);
    assert!(matches!(
      Flowspec::try_from_components(Afi::Ipv6, [v4]),
      Err(FlowError::Invalid)
    ));
    let components = [
      Protocol(Op::eq(6).into()),
      DstPort(Op::eq(80).into()),
      Protocol(Op::eq(17).into()),
    ];
    assert!(matches!(
      Flowspec::try_from_components(Afi::Ipv4, components),
      Err(FlowError::Duplicate(ComponentKind::Protocol))
    ));
    Ok(())
  }

  #[test]
  fn test_flowspec_boundaries() -> anyhow::Result<()> {
    // Two complete flowspecs, each with one protocol component.
    let mut bytes = &[3, 3, 0x81, 6, 3, 3, 0x81, 17][..];
    for protocol in [6, 17] {
      let expected = Flowspec::try_from_components(Afi::Ipv4, [Component::Protocol(Op::eq(protocol).into())])?;
      assert_eq!(Flowspec::read_v4(&mut bytes)?, Some(expected));
    }
    assert_eq!(Flowspec::read_v4(&mut bytes)?, None);
    Ok(())
  }

  #[test]
  fn test_flowspec() -> anyhow::Result<()> {
    use Component::*;
    use ComponentKind as CK;

    // Programmatic construction accepts any order and writes canonical wire
    // order.
    let f = Flowspec::try_from_components(Afi::Ipv6, [
      TcpFlags(Op::all(Op::SYN | Op::ACK).into()),
      DstPrefix("::1:1234:5678:9800:0/104".parse()?, 63),
      DstPort(Op::ge(80).and(Op::le(443))),
    ])?;

    let mut buf = Vec::new();
    f.write(&mut buf);

    #[rustfmt::skip]
    let buf_expected = [
      18,
      CK::DstPrefix as u8, 0x68, 0x3f, 0x89, 0x1a, 0x2b, 0x3c, 0x4c, 0x00,
      CK::DstPort as u8, 0x03, 0x50, 0xd5, 0x01, 0xbb,
      CK::TcpFlags as u8, 0x81, (Op::SYN | Op::ACK).try_into().unwrap(),
    ];

    println!("{f}");
    println!("{buf:02x?}");
    assert_eq!(buf, buf_expected);
    assert_eq!(f, Flowspec::read_v6(&mut &buf[..])?.unwrap());

    Ok(())
  }

  const OP_NUM: PhantomData<Numeric> = PhantomData;
  const OP_BIT: PhantomData<Bitmask> = PhantomData;

  #[test_case(OP_NUM, &[0b00000011, 114, 0b01010100, 2, 2, 0b10000001, 1], &[1, 114, 200], &[0, 2, 514]; "n ge 114 AND n lt 514 OR n eq 1")]
  #[test_case(OP_BIT, &[0b10000001, 0b101], &[85, 1365, 65525, 65535], &[0, 1, 2, 114, 514]; "n bitand 0b101 eq 0b101")]
  fn test_ops<K: OpKind>(_op: PhantomData<K>, mut seq: &[u8], aye: &[u64], nay: &[u64]) -> anyhow::Result<()> {
    let ops = Ops::<K>::read(&mut seq)?;
    aye.iter().for_each(|&n| assert!(ops.op(n), "!ops.op({n})"));
    nay.iter().for_each(|&n| assert!(!ops.op(n), "ops.op({n})"));
    Ok(())
  }
}
