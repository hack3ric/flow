use super::nlri::{NextHop, Nlri, NlriContent, NlriKind};
use super::route::{AsSegment, AsSegmentKind, Origin, RouteInfo};
use super::{Result, extend_with_u8_len, extend_with_u16_len, read_array, take_bytes};
use crate::bgp::route::{Community, ExtCommunity, Ipv6ExtCommunity, LargeCommunity};
use crate::net::Afi;
use HeaderError::*;
use OpenError::*;
use UpdateError::*;
use log::warn;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::future::Future;
use std::io;
use std::io::ErrorKind::UnexpectedEof;
use strum::{Display, EnumDiscriminants, FromRepr};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const AS_TRANS: u16 = 23456;
const HEADER_LEN: usize = 19;

/// Cancellation-safe BGP frame reader.
///
/// Bytes read from the socket stay in `buf` until a complete frame is
/// available, so cancelling `read_frame` cannot discard a partial message.
#[derive(Debug, Default)]
pub(super) struct MessageReader {
  buf: Vec<u8>,
}

impl MessageReader {
  pub(super) async fn read_frame<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> io::Result<Vec<u8>> {
    loop {
      if let Some(header) = self.buf.first_chunk() {
        // Invalid headers must trigger a notification without waiting for a
        // body.
        let frame_len = parse_header(header).map_or(HEADER_LEN, |(_, len)| len);
        if self.buf.len() >= frame_len {
          return Ok(self.buf.drain(..frame_len).collect());
        }
      }

      if reader.read_buf(&mut self.buf).await? == 0 {
        return Err(UnexpectedEof.into());
      }
    }
  }

  pub(super) fn clear(&mut self) {
    self.buf.clear();
  }
}

pub trait MessageSend {
  fn write_data(&self, buf: &mut Vec<u8>);

  fn write_msg(&self, buf: &mut Vec<u8>) {
    let start_pos = buf.len();
    buf.extend([u8::MAX; 16]); // marker
    buf.extend([0; 2]); // reserved for length
    self.write_data(buf);
    let total_len = u16::try_from(buf.len() - start_pos).expect("total_len should fit in u16");
    buf[start_pos + 16..start_pos + 18].copy_from_slice(&total_len.to_be_bytes());
  }

  fn send<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> impl Future<Output = io::Result<()>> {
    async {
      let mut buf = Vec::new();
      self.write_msg(&mut buf);
      writer.write_all(&buf).await?;
      writer.flush().await?;
      Ok(())
    }
  }
}

#[derive(Debug, Clone, EnumDiscriminants)]
#[strum_discriminants(name(MessageKind), derive(FromRepr))]
#[allow(clippy::large_enum_variant)]
#[repr(u8)]
pub enum Message<'a> {
  Open(OpenMessage<'a>) = 1,
  Update(UpdateMessage<'a>) = 2,
  Notification(Notification<'a>) = 3,
  Keepalive = 4,
}

impl Message<'_> {
  pub fn kind(&self) -> MessageKind {
    self.into()
  }
}

fn parse_header(header: &[u8; HEADER_LEN]) -> Result<(MessageKind, usize), HeaderError> {
  if header[..16] != [u8::MAX; 16] {
    return Err(ConnNotSynced);
  }
  let len = u16::from_be_bytes([header[16], header[17]]);
  let kind = header[18];
  let keepalive = kind == MessageKind::Keepalive as u8;
  if usize::from(len) < HEADER_LEN || (usize::from(len) == HEADER_LEN) != keepalive {
    return Err(BadLen(len));
  }
  Ok((MessageKind::from_repr(kind).ok_or(BadType(kind))?, len.into()))
}

impl Message<'static> {
  pub fn parse(frame: &[u8]) -> Result<Self> {
    let (header, body) = frame.split_first_chunk().ok_or_else(|| io::Error::from(UnexpectedEof))?;
    let (kind, len) = parse_header(header).map_err(Notification::Header)?;
    if frame.len() != len {
      return Err(Notification::Header(BadLen(len as u16)).into());
    }
    match kind {
      MessageKind::Open => OpenMessage::read(body).map(Self::Open),
      MessageKind::Update => UpdateMessage::read(body).map(Self::Update),
      MessageKind::Notification => Notification::read(body).map(Self::Notification),
      MessageKind::Keepalive => Ok(Self::Keepalive),
    }
  }

  pub(super) async fn parse_and_notify<S: AsyncWrite + Unpin>(frame: &[u8], socket: &mut S) -> Result<Self> {
    match Self::parse(frame) {
      Ok(Message::Notification(n)) => Err(super::Error::Remote(n)),
      Err(super::Error::Notification(n)) => {
        n.send(socket).await?;
        Err(n.into())
      }
      other => other,
    }
  }
}

impl MessageSend for Message<'_> {
  fn write_data(&self, buf: &mut Vec<u8>) {
    match self {
      Self::Open(x) => x.write_data(buf),
      Self::Update(x) => x.write_data(buf),
      Self::Notification(x) => x.write_data(buf),
      Self::Keepalive => buf.push(MessageKind::Keepalive as u8),
    }
  }
}

pub const OPT_PARAM_CAP: u8 = 2;

pub const CAP_4B_ASN: u8 = 65;
pub const CAP_BGP_MP: u8 = 1;
pub const CAP_EXT_NEXT_HOP: u8 = 5;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenMessage<'a> {
  pub my_as: u32,
  pub hold_time: u16,
  pub bgp_id: u32,

  pub supports_4b_asn: bool,
  pub bgp_mp: BTreeSet<(u16, u16)>,
  pub ext_next_hop: BTreeSet<(u16, u16, u16)>,

  pub other_caps: Vec<(u8, Cow<'a, [u8]>)>,
  pub other_opt_params: Vec<(u8, Cow<'a, [u8]>)>,
}

impl OpenMessage<'static> {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn with_caps(my_as: u32, hold_time: u16, bgp_id: u32) -> Self {
    let mp = [
      (Afi::Ipv4, NlriKind::Unicast),
      (Afi::Ipv6, NlriKind::Unicast),
      (Afi::Ipv4, NlriKind::Flow),
      (Afi::Ipv6, NlriKind::Flow),
    ];
    let enh = [(Afi::Ipv4, NlriKind::Unicast, Afi::Ipv6)];
    Self {
      my_as,
      hold_time,
      bgp_id,
      supports_4b_asn: true,
      bgp_mp: mp.into_iter().map(|(a, b)| (a as _, b as _)).collect(),
      ext_next_hop: enh.into_iter().map(|(a, b, c)| (a as _, b as _, c as _)).collect(),
      ..Default::default()
    }
  }

  fn read(input: &[u8]) -> Result<Self> {
    match input.split_first() {
      Some((4, body)) => Self::read_v4(body).map_err(|_| Notification::Open(Unspecific).into()),
      Some(_) => Err(Notification::Open(UnsupportedVersion(4)).into()),
      None => Err(Notification::Open(Unspecific).into()),
    }
  }

  fn read_v4(mut input: &[u8]) -> io::Result<Self> {
    fn parameter<'a>(input: &mut &'a [u8]) -> io::Result<(u8, &'a [u8])> {
      let [kind, len] = read_array(input)?;
      Ok((kind, take_bytes(input, len.into())?))
    }

    let mut msg = Self {
      my_as: u16::from_be_bytes(read_array(&mut input)?).into(),
      hold_time: u16::from_be_bytes(read_array(&mut input)?),
      bgp_id: u32::from_be_bytes(read_array(&mut input)?),
      ..Self::default()
    };
    let [params_len] = read_array(&mut input)?;
    if input.len() != usize::from(params_len) {
      return Err(io::ErrorKind::InvalidData.into());
    }
    while !input.is_empty() {
      let (kind, mut param) = parameter(&mut input)?;
      if kind != OPT_PARAM_CAP {
        msg.other_opt_params.push((kind, param.to_vec().into()));
        continue;
      }
      while !param.is_empty() {
        let (kind, mut cap) = parameter(&mut param)?;
        match kind {
          CAP_4B_ASN if cap.len() == 4 => {
            msg.supports_4b_asn = true;
            msg.my_as = u32::from_be_bytes(read_array(&mut cap)?);
          }
          CAP_BGP_MP if cap.len() == 4 => {
            let afi = u16::from_be_bytes(read_array(&mut cap)?);
            let safi = u16::from_be_bytes(read_array(&mut cap)?);
            msg.bgp_mp.insert((afi, safi));
          }
          CAP_EXT_NEXT_HOP if !cap.is_empty() => {
            while !cap.is_empty() {
              let afi = u16::from_be_bytes(read_array(&mut cap)?);
              let safi = u16::from_be_bytes(read_array(&mut cap)?);
              let next_hop_afi = u16::from_be_bytes(read_array(&mut cap)?);
              msg.ext_next_hop.insert((afi, safi, next_hop_afi));
            }
          }
          CAP_4B_ASN | CAP_BGP_MP | CAP_EXT_NEXT_HOP => return Err(io::ErrorKind::InvalidData.into()),
          _ => msg.other_caps.push((kind, cap.to_vec().into())),
        }
      }
    }
    Ok(msg)
  }
}

impl MessageSend for OpenMessage<'_> {
  fn write_data(&self, buf: &mut Vec<u8>) {
    assert!(self.my_as != AS_TRANS as u32);

    buf.extend([MessageKind::Open as u8, 4]); // message type, BGP version
    buf.extend(u16::to_be_bytes(self.my_as.try_into().unwrap_or(AS_TRANS))); // my AS (2b)
    buf.extend(u16::to_be_bytes(self.hold_time));
    buf.extend(u32::to_be_bytes(self.bgp_id));

    // Optional Parameters
    extend_with_u8_len(buf, |buf| {
      // Capabilities
      buf.push(OPT_PARAM_CAP);
      extend_with_u8_len(buf, |buf| {
        self.bgp_mp.iter().for_each(|(afi, safi)| {
          buf.extend([CAP_BGP_MP, 4]);
          buf.extend(u16::to_be_bytes(*afi as _));
          buf.extend([0, *safi as u8]);
        });
        if self.supports_4b_asn {
          buf.extend([CAP_4B_ASN, 4]);
          buf.extend(u32::to_be_bytes(self.my_as));
        }
        if !self.ext_next_hop.is_empty() {
          buf.extend([
            CAP_EXT_NEXT_HOP,
            u8::try_from(self.ext_next_hop.len() * 6).expect("extended next hop capability length should fit in u8"),
          ]);
          self.ext_next_hop.iter().for_each(|&(a, b, c)| {
            buf.extend(u16::to_be_bytes(a as _));
            buf.extend([0, b as _]);
            buf.extend(u16::to_be_bytes(c as _));
          });
        }
        self.other_caps.iter().for_each(|(kind, value)| {
          let len = u8::try_from(value.len()).expect("opt_param_len should fit in u8");
          buf.extend([*kind, len]);
          buf.extend(&value[..]);
        });
      });

      self.other_opt_params.iter().for_each(|(kind, value)| {
        let len = u8::try_from(value.len()).expect("opt_param_len should fit in u8");
        buf.extend([*kind, len]);
        buf.extend(&value[..]);
      });
    });
  }
}

// Path attribute flags
pub const PF_OPTIONAL: u8 = 0b1000_0000;
pub const PF_TRANSITIVE: u8 = 0b0100_0000;
pub const PF_PARTIAL: u8 = 0b0010_0000;
pub const PF_EXT_LEN: u8 = 0b0001_0000;
pub const PF_WELL_KNOWN: u8 = 0b0100_0000;

#[derive(Debug, Display, Clone, Copy, PartialEq, Eq, FromRepr)]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum PathAttr {
  Origin = 1,
  AsPath = 2,
  NextHop = 3,
  MultiExitDesc = 4,
  LocalPref = 5,
  AtomicAggregate = 6,
  Aggregator = 7,
  Communities = 8,
  MpReachNlri = 14,
  MpUnreachNlri = 15,
  ExtCommunities = 16,
  Ipv6ExtCommunities = 25,
  LargeCommunities = 32,
}

// Strictly, according to RFC 7606 Section 5.1, one UPDATE message MUST NOT
// contain more than one kind of (un)reachability information. However we allow
// it here for compatibility reasons stated in the same section.
#[derive(Debug, Clone, Default)]
pub struct UpdateMessage<'a> {
  pub withdrawn: Option<Nlri>,
  pub old_withdrawn: Option<Nlri>,
  pub nlri: Option<Nlri>,
  pub old_nlri: Option<Nlri>,
  pub route_info: RouteInfo<'a>,
}

impl UpdateMessage<'_> {
  pub fn is_end_of_rib(&self) -> Option<(Afi, NlriKind)> {
    use NlriContent::*;
    if self.old_withdrawn.is_some() || self.nlri.is_some() || self.old_nlri.is_some() || !self.route_info.is_empty() {
      return None;
    }
    match &self.withdrawn {
      Some(Nlri { afi, content: c @ Unicast { prefixes, .. } }) if prefixes.is_empty() => Some((*afi, c.into())),
      Some(Nlri { afi, content: c @ Flow { specs } }) if specs.is_empty() => Some((*afi, c.into())),
      Some(_) => None,
      None => Some((Afi::Ipv4, NlriKind::Unicast)),
    }
  }

  pub fn contains_nlri(&self) -> bool {
    self.nlri.is_some() || self.old_nlri.is_some()
  }

  pub fn contains_withdrawn(&self) -> bool {
    self.withdrawn.is_some() || self.old_withdrawn.is_some()
  }
}

/// The original encoding is needed for error reports and unknown transitive
/// attributes. Only the value is passed to attribute-specific decoders.
struct PathAttribute<'a> {
  flags: u8,
  kind: u8,
  raw: &'a [u8],
  value: &'a [u8],
}

impl<'a> PathAttribute<'a> {
  fn read(input: &mut &'a [u8]) -> io::Result<Self> {
    let start = *input;
    let [flags, kind] = read_array(input)?;
    let len = if flags & PF_EXT_LEN == 0 {
      let [len] = read_array(input)?;
      usize::from(len)
    } else {
      usize::from(u16::from_be_bytes(read_array(input)?))
    };
    let value = take_bytes(input, len)?;
    let raw = &start[..start.len() - input.len()];
    Ok(Self { flags, kind, raw, value })
  }

  fn encoded(&self) -> Cow<'static, [u8]> {
    self.raw.to_vec().into()
  }

  fn chunks<const N: usize>(&self) -> Result<&[[u8; N]], UpdateError<'static>> {
    match self.value.as_chunks() {
      (chunks, []) => Ok(chunks),
      _ => Err(AttrLen(self.encoded())),
    }
  }

  fn valid_flags(&self, kind: Option<PathAttr>) -> bool {
    use PathAttr::*;
    let flags = self.flags & (PF_OPTIONAL | PF_TRANSITIVE | PF_PARTIAL);
    match kind {
      Some(Origin | AsPath | NextHop | LocalPref | AtomicAggregate) => flags == PF_WELL_KNOWN,
      Some(Aggregator | Communities | ExtCommunities | Ipv6ExtCommunities | LargeCommunities) => {
        flags & !PF_PARTIAL == (PF_OPTIONAL | PF_TRANSITIVE)
      }
      Some(MultiExitDesc | MpReachNlri | MpUnreachNlri) => flags == PF_OPTIONAL,
      None => flags == PF_OPTIONAL || flags & !PF_PARTIAL == (PF_OPTIONAL | PF_TRANSITIVE),
    }
  }

  fn apply(
    &self,
    msg: &mut UpdateMessage<'static>,
    next_hop: &mut Option<NextHop>,
  ) -> Result<(), UpdateError<'static>> {
    let kind = PathAttr::from_repr(self.kind);
    if !self.valid_flags(kind) {
      return Err(AttrFlags(self.encoded()));
    }
    let info = &mut msg.route_info;
    let value = self.value;
    let bad_len = || AttrLen(self.encoded());
    match kind {
      Some(PathAttr::Origin) => {
        let &[origin] = value else { return Err(bad_len()) };
        info.origin = Origin::from_repr(origin).ok_or_else(|| InvalidOrigin(self.encoded()))?;
      }
      Some(PathAttr::AsPath) => info.as_path = read_as_path(value).ok_or(MalformedAsPath)?,
      Some(PathAttr::NextHop) => {
        let addr = <[u8; 4]>::try_from(value).map_err(|_| InvalidNextHop(self.encoded()))?;
        *next_hop = Some(NextHop::V4(addr.into()));
      }
      Some(PathAttr::LocalPref) => {
        info.local_pref = Some(u32::from_be_bytes(value.try_into().map_err(|_| bad_len())?));
      }
      Some(PathAttr::AtomicAggregate) => {
        if value.is_empty() {
          info.atomic_aggregate = true;
        } else {
          warn!("ATOMIC_AGGREGATE length is not zero, ignoring");
        }
      }
      Some(PathAttr::Aggregator) => {
        // Discard a malformed AGGREGATOR (RFC 7606 Section 7.7).
        if let ([asn, addr], []) = value.as_chunks::<4>() {
          info.aggregator = Some((u32::from_be_bytes(*asn), u32::from_be_bytes(*addr)));
        } else {
          warn!("AGGREGATOR length is {}, expected 8, ignoring", value.len());
        }
      }
      Some(PathAttr::Communities) => {
        info.comm = self.chunks()?.iter().copied().map(Community::from_bytes).collect();
      }
      Some(PathAttr::ExtCommunities) => {
        info.ext_comm = self.chunks()?.iter().copied().map(ExtCommunity::from_bytes).collect();
      }
      Some(PathAttr::Ipv6ExtCommunities) => {
        info.ipv6_ext_comm = self
          .chunks()?
          .iter()
          .copied()
          .map(Ipv6ExtCommunity::from_bytes)
          .collect::<Option<_>>()
          .ok_or_else(|| OptAttr(self.encoded()))?;
      }
      Some(PathAttr::LargeCommunities) => {
        info.large_comm = self.chunks()?.iter().copied().map(LargeCommunity::from_bytes).collect();
      }
      Some(PathAttr::MultiExitDesc) => {
        info.med = Some(u32::from_be_bytes(value.try_into().map_err(|_| bad_len())?));
      }
      Some(PathAttr::MpReachNlri) => {
        msg.nlri = Some(Nlri::read_mp(value, true).map_err(|_| OptAttr(self.encoded()))?);
      }
      Some(PathAttr::MpUnreachNlri) => {
        msg.withdrawn = Some(Nlri::read_mp(value, false).map_err(|_| OptAttr(self.encoded()))?);
      }
      None if self.flags & PF_TRANSITIVE != 0 => {
        info.other_attrs.insert(self.kind, self.encoded());
      }
      None => {}
    }
    Ok(())
  }
}

fn read_as_path(mut input: &[u8]) -> Option<SmallVec<[AsSegment; 1]>> {
  let mut path = SmallVec::new();
  while !input.is_empty() {
    let [kind, count] = read_array(&mut input).ok()?;
    if count == 0 {
      return None;
    }
    let bytes = take_bytes(&mut input, usize::from(count) * 4).ok()?;
    let asns = bytes.as_chunks().0.iter().copied().map(u32::from_be_bytes);
    path.push(match AsSegmentKind::from_repr(kind)? {
      AsSegmentKind::Set => AsSegment::Set(asns.collect()),
      AsSegmentKind::Sequence => AsSegment::Sequence(asns.collect()),
      AsSegmentKind::ConfedSequence => AsSegment::ConfedSequence(asns.collect()),
      AsSegmentKind::ConfedSet => AsSegment::ConfedSet(asns.collect()),
    });
  }
  Some(path)
}

impl UpdateMessage<'static> {
  fn read(input: &[u8]) -> Result<Self> {
    match Self::read_inner(input) {
      Err(super::Error::Io(e)) if e.kind() == UnexpectedEof => Err(Notification::Update(MalformedAttrList).into()),
      other => other,
    }
  }

  fn read_inner(mut input: &[u8]) -> Result<Self> {
    let mut result = Self::default();
    let withdrawn_len = u16::from_be_bytes(read_array(&mut input)?);
    let withdrawn = take_bytes(&mut input, withdrawn_len.into())?;
    // RFC 7606 Section 3(b) requires a notification if the list exceeds
    // the UPDATE. Only errors within a bounded list can be recovered.
    let attrs_len = u16::from_be_bytes(read_array(&mut input)?);
    let mut attrs = take_bytes(&mut input, attrs_len.into())?;
    if !withdrawn.is_empty() {
      let prefixes = Nlri::read_prefixes(withdrawn, Afi::Ipv4)?;
      result.old_withdrawn = Some(Nlri::new_route(Afi::Ipv4, prefixes, None)?);
    }

    let mut visited = BTreeSet::new();
    let mut old_next_hop = None;
    let mut withdraw = None;
    while !attrs.is_empty() {
      let Ok(attr) = PathAttribute::read(&mut attrs) else {
        withdraw.get_or_insert(MalformedAttrList);
        break;
      };
      let mp = matches!(
        PathAttr::from_repr(attr.kind),
        Some(PathAttr::MpReachNlri | PathAttr::MpUnreachNlri)
      );
      if !visited.insert(attr.kind) {
        if mp {
          return Err(Notification::Update(AttrFlags(attr.encoded())).into());
        }
        warn!("duplicate path attribute {}, ignoring", attr.kind);
        continue;
      }
      if let Err(error) = attr.apply(&mut result, &mut old_next_hop) {
        // A malformed MP payload makes the affected NLRI unknowable.
        if mp && matches!(error, OptAttr(_)) {
          return Err(Notification::Update(error).into());
        }
        withdraw.get_or_insert(error);
      }
    }
    let old_prefixes = Nlri::read_prefixes(input, Afi::Ipv4).map_err(|_| Notification::Update(InvalidNetwork))?;

    if let Some(next_hop) = old_next_hop {
      result.old_nlri = Some(Nlri::new_route(Afi::Ipv4, old_prefixes, Some(next_hop))?);
    } else if !old_prefixes.is_empty() {
      warn!("missing NEXT_HOP while containing BGP-4 NLRI");
      withdraw.get_or_insert(MissingWellKnownAttr(PathAttr::NextHop as u8));
    }

    if result.nlri.is_some() || result.old_nlri.is_some() {
      for attr in [PathAttr::Origin, PathAttr::AsPath] {
        let attr_num = attr as u8;
        if !visited.contains(&attr_num) {
          warn!("missing well-known mandatory attribute {attr}");
          withdraw.get_or_insert(MissingWellKnownAttr(attr_num));
        }
      }
    }

    if let Some(error) = withdraw {
      let nlris: Vec<_> = [result.nlri, result.old_nlri, result.withdrawn, result.old_withdrawn]
        .into_iter()
        .flatten()
        .collect();
      if nlris.is_empty() {
        Err(Notification::Update(error).into())
      } else {
        Err(super::Error::Withdraw(error, nlris))
      }
    } else {
      // XXX: we don't have a way to check semantics of next hop
      Ok(result)
    }
  }
}

impl MessageSend for UpdateMessage<'_> {
  /// Flow does not actually send UPDATE messages, but the serialization
  /// implementation is still done for the sake of completeness. It also helps
  /// test the correctness of the deserialization logic. With that said, it is
  /// important to make this function correct as well.
  fn write_data(&self, buf: &mut Vec<u8>) {
    let old_nlri = match &self.old_nlri.as_ref().map(|x| &x.content) {
      Some(NlriContent::Unicast { prefixes, next_hop: NextHop::V4(next_hop), .. }) => Some((prefixes, next_hop)),
      Some(_) => panic!("BGP-4 NLRI supports IPv4 only"),
      None => None,
    };

    buf.push(MessageKind::Update as u8);

    // BGP-4 withdrawn routes
    extend_with_u16_len(buf, |buf| {
      let Some(NlriContent::Unicast { prefixes, .. }) = &self.old_withdrawn.as_ref().map(|x| &x.content) else {
        panic!("BGP-4 withdrawn routes support IPv4 only");
      };
      prefixes.iter().for_each(|p| {
        assert!(p.is_ipv4(), "BGP-4 withdrawn routes support IPv4 only");
        p.write(buf)
      });
    });

    extend_with_u16_len(buf, |buf| {
      if let Some(n) = self.nlri.as_ref() {
        n.write_mp_reach(buf)
      }
      if let Some(w) = self.withdrawn.as_ref() {
        w.write_mp_unreach(buf)
      }

      // Path attributes
      buf.extend([PF_WELL_KNOWN, PathAttr::Origin as u8, 1, self.route_info.origin as u8]);

      let segs_len: u16 = (self.route_info.as_path.iter())
        .fold(0u32, |a, x| a + u32::from(x.bytes_len()))
        .try_into()
        .expect("AS_PATH segment length should fit in u16");
      if let Ok(len) = u8::try_from(segs_len) {
        buf.extend([PF_WELL_KNOWN, PathAttr::AsPath as u8, len]);
      } else {
        buf.extend([PF_WELL_KNOWN | PF_EXT_LEN, PathAttr::AsPath as u8]);
        buf.extend(u16::to_be_bytes(segs_len));
      }
      self.route_info.as_path.iter().for_each(|x| x.write(buf));

      // BGP-4 next hop
      if let Some((_, next_hop)) = &old_nlri {
        buf.extend([PF_WELL_KNOWN, PathAttr::NextHop as u8, 4]);
        buf.extend(next_hop.octets());
      }

      if !self.route_info.comm.is_empty() {
        buf.extend([PF_OPTIONAL | PF_TRANSITIVE | PF_EXT_LEN, PathAttr::Communities as u8]);
        buf.extend(
          u16::try_from(self.route_info.comm.len() * 4)
            .expect("communities length should fit in u16")
            .to_be_bytes(),
        );
        buf.extend((self.route_info.comm.iter()).flat_map(|x| x.0).flat_map(u16::to_be_bytes));
      }

      if !self.route_info.ext_comm.is_empty() {
        buf.extend([PF_OPTIONAL | PF_TRANSITIVE | PF_EXT_LEN, PathAttr::ExtCommunities as u8]);
        buf.extend(
          u16::try_from(self.route_info.ext_comm.len() * 8)
            .expect("extended communities length should fit in u16")
            .to_be_bytes(),
        );
        buf.extend(self.route_info.ext_comm.iter().filter(|x| x.is_transitive()).flat_map(|x| x.0));
      }

      if !self.route_info.ipv6_ext_comm.is_empty() {
        buf.extend([
          PF_OPTIONAL | PF_TRANSITIVE | PF_EXT_LEN,
          PathAttr::Ipv6ExtCommunities as u8,
        ]);
        buf.extend(
          u16::try_from(self.route_info.ipv6_ext_comm.len() * 20)
            .expect("IPv6 extended communities length should fit in u16")
            .to_be_bytes(),
        );
        buf.extend(
          (self.route_info.ipv6_ext_comm.iter())
            .filter(|x| x.is_transitive())
            .flat_map(|x| {
              [x.kind, x.sub_kind]
                .into_iter()
                .chain(x.global_admin.octets())
                .chain(x.local_admin.to_be_bytes())
            }),
        );
      }

      if !self.route_info.large_comm.is_empty() {
        buf.extend([
          PF_OPTIONAL | PF_TRANSITIVE | PF_EXT_LEN,
          PathAttr::LargeCommunities as u8,
        ]);
        buf.extend(
          u16::try_from(self.route_info.large_comm.len() * 12)
            .expect("large communities length should fit in u16")
            .to_be_bytes(),
        );
        buf.extend(self.route_info.large_comm.iter().flat_map(|x| x.0).flat_map(u32::to_be_bytes));
      }

      self.route_info.other_attrs.values().for_each(|x| buf.extend(&x[..]));
    });

    // BGP-4 NLRI
    if let Some((prefixes, _)) = &old_nlri {
      prefixes.iter().for_each(|p| {
        assert!(p.is_ipv4(), "BGP-4 NLRI supports IPv4 only");
        p.write(buf);
      })
    }
  }
}

#[derive(Debug, Clone, EnumDiscriminants, Error)]
#[strum_discriminants(name(NotificationKind), derive(FromRepr))]
#[repr(u8)]
pub enum Notification<'a> {
  #[error("message header error: {0}")]
  Header(#[from] HeaderError) = 1,

  #[error("OPEN message error: {0}")]
  Open(#[from] OpenError) = 2,

  #[error("UPDATE message error: {0}")]
  Update(UpdateError<'a>) = 3,

  #[error("hold timer expired")]
  HoldTimerExpired = 4,

  #[error("finite state machine error")]
  Fsm = 5,

  #[error("ceasing operation")]
  Cease = 6,

  #[error("unknown BGP error: ({0}, {1}, {2:02x?})")]
  Unknown(u8, u8, Cow<'a, [u8]>),
}

impl Notification<'_> {
  pub fn code(&self) -> u8 {
    match self {
      Self::Unknown(code, ..) => *code,
      _ => NotificationKind::from(self) as u8,
    }
  }

  pub fn subcode(&self) -> u8 {
    match self {
      Self::Header(x) => HeaderErrorKind::from(x) as u8,
      Self::Open(x) => OpenErrorKind::from(x) as u8,
      Self::Update(x) => UpdateErrorKind::from(x) as u8,
      Self::HoldTimerExpired | Self::Fsm | Self::Cease => 0,
      Self::Unknown(_, subcode, _) => *subcode,
    }
  }
}

impl Notification<'static> {
  fn read(mut data: &[u8]) -> Result<Self> {
    use HeaderErrorKind as HEK;
    use Notification::*;
    use NotificationKind as NK;
    use OpenErrorKind as OEK;
    use UpdateErrorKind as UEK;

    let [code, subcode] = read_array(&mut data)?;
    let notification = match NK::from_repr(code) {
      Some(NK::Header) => match HEK::from_repr(subcode) {
        Some(HEK::ConnNotSynced) => Header(ConnNotSynced),
        Some(HEK::BadLen) => Header(BadLen(u16::from_be_bytes(read_array(&mut data)?))),
        Some(HEK::BadType) => Header(BadType(u8::from_be_bytes(read_array(&mut data)?))),
        _ => Unknown(code, subcode, data.to_vec().into()),
      },
      Some(NK::Open) => match OEK::from_repr(subcode) {
        Some(OEK::Unspecific) => Open(Unspecific),
        Some(OEK::UnsupportedVersion) => Open(UnsupportedVersion(u16::from_be_bytes(read_array(&mut data)?))),
        Some(OEK::BadPeerAs) => Open(BadPeerAs),
        Some(OEK::BadBgpId) => Open(BadBgpId),
        Some(OEK::UnsupportedOptParam) => Open(UnsupportedOptParam),
        Some(OEK::UnacceptableHoldTime) => Open(UnacceptableHoldTime),
        _ => Unknown(code, subcode, data.to_vec().into()),
      },
      Some(NK::Update) => match UEK::from_repr(subcode) {
        Some(UEK::MalformedAttrList) => Update(MalformedAttrList),
        Some(UEK::MissingWellKnownAttr) => Update(MissingWellKnownAttr(u8::from_be_bytes(read_array(&mut data)?))),
        Some(UEK::InvalidNetwork) => Update(InvalidNetwork),
        Some(UEK::MalformedAsPath) => Update(MalformedAsPath),
        Some(UEK::UnrecognizedWellKnownAttr) => Update(UnrecognizedWellKnownAttr(data.to_vec().into())),
        Some(UEK::AttrFlags) => Update(AttrFlags(data.to_vec().into())),
        Some(UEK::AttrLen) => Update(AttrLen(data.to_vec().into())),
        Some(UEK::InvalidOrigin) => Update(InvalidOrigin(data.to_vec().into())),
        Some(UEK::InvalidNextHop) => Update(InvalidNextHop(data.to_vec().into())),
        Some(UEK::OptAttr) => Update(OptAttr(data.to_vec().into())),
        _ => Unknown(code, subcode, data.to_vec().into()),
      },
      Some(NK::HoldTimerExpired) => HoldTimerExpired,
      Some(NK::Fsm) => Fsm,
      Some(NK::Cease) => Cease,
      _ => Unknown(code, subcode, data.to_vec().into()),
    };
    Ok(notification)
  }
}

impl MessageSend for Notification<'_> {
  fn write_data(&self, buf: &mut Vec<u8>) {
    buf.extend([MessageKind::Notification as u8, self.code(), self.subcode()]);
    match self {
      Self::Header(BadLen(x)) | Self::Open(UnsupportedVersion(x)) => buf.extend(u16::to_be_bytes(*x)),
      Self::Header(BadType(x)) | Self::Update(MissingWellKnownAttr(x)) => buf.push(*x),
      Self::Update(UnrecognizedWellKnownAttr(v))
      | Self::Update(AttrFlags(v))
      | Self::Update(AttrLen(v))
      | Self::Update(InvalidOrigin(v))
      | Self::Update(InvalidNextHop(v))
      | Self::Update(OptAttr(v)) => buf.extend(&v[..]),
      Self::Unknown(_, _, data) => buf.extend(&data[..]),
      _ => {}
    }
  }
}

impl<'a> From<UpdateError<'a>> for Notification<'a> {
  fn from(value: UpdateError<'a>) -> Self {
    Self::Update(value)
  }
}

pub trait SendAndReturn {
  fn send_and_return<W: AsyncWrite + Unpin>(self, writer: &mut W) -> impl Future<Output = Result<()>>;
}

impl<T: Into<Notification<'static>>> SendAndReturn for T {
  async fn send_and_return<W: AsyncWrite + Unpin>(self, writer: &mut W) -> Result<()> {
    let n = self.into();
    n.send(writer).await?;
    Err(n.into())
  }
}

#[derive(Debug, Clone, EnumDiscriminants, Error)]
#[strum_discriminants(name(HeaderErrorKind), derive(FromRepr))]
#[repr(u8)]
pub enum HeaderError {
  #[error("connection not synchronised")]
  ConnNotSynced = 1,

  #[error("bad message length: {0}")]
  BadLen(u16) = 2,

  #[error("bad message type: {0}")]
  BadType(u8) = 3,
}

#[derive(Debug, Clone, EnumDiscriminants, Error)]
#[strum_discriminants(name(OpenErrorKind), derive(FromRepr))]
#[repr(u8)]
pub enum OpenError {
  #[error("malformed optional parameter")]
  Unspecific = 0,

  #[error("unsupported version number; we support at least/at most version {0}")]
  UnsupportedVersion(u16) = 1,

  #[error("bad peer AS")]
  BadPeerAs = 2,

  #[error("bad BGP ID")]
  BadBgpId = 3,

  #[error("unsupported optional parameters")]
  UnsupportedOptParam = 4,

  // value 5 is deprecated
  #[error("unacceptable hold time")]
  UnacceptableHoldTime = 6,
}

#[derive(Debug, Clone, EnumDiscriminants, Error)]
#[strum_discriminants(name(UpdateErrorKind), derive(FromRepr))]
#[repr(u8)]
pub enum UpdateError<'a> {
  #[error("malformed attribute list")]
  MalformedAttrList = 1,

  #[error("unrecognized well-known attribute: {0:02x?}")]
  UnrecognizedWellKnownAttr(Cow<'a, [u8]>) = 2,

  #[error("missing well-known attribute type {0}")]
  MissingWellKnownAttr(u8) = 3,

  #[error("attribute flags error: {0:02x?}")]
  AttrFlags(Cow<'a, [u8]>) = 4,

  #[error("attribute length error: {0:02x?}")]
  AttrLen(Cow<'a, [u8]>) = 5,

  #[error("invalid ORIGIN attribute: {0:02x?}")]
  InvalidOrigin(Cow<'a, [u8]>) = 6,

  // value 7 is deprecated
  #[error("invalid NEXT_HOP attribute: {0:02x?}")]
  InvalidNextHop(Cow<'a, [u8]>) = 8,

  #[error("optional attribute error: {0:02x?}")]
  OptAttr(Cow<'a, [u8]>) = 9,

  #[error("invalid network field")]
  InvalidNetwork = 10,

  #[error("malformed AS_PATH")]
  MalformedAsPath = 11,
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::bgp::Error;
  use smallvec::smallvec;
  use std::task::Poll;
  use test_case::test_case;
  use tokio::io::{AsyncWriteExt, duplex};

  #[test]
  fn open_capability_boundaries() -> anyhow::Result<()> {
    let mut open = OpenMessage::with_caps(65000, 90, 1);
    open.ext_next_hop.insert((1, 2, 2));
    open.other_caps.push((200, vec![1, 2].into()));
    let mut frame = Vec::new();
    open.write_msg(&mut frame);
    let Message::Open(parsed) = Message::parse(&frame)? else {
      panic!("expected OPEN")
    };
    assert_eq!(parsed.ext_next_hop, open.ext_next_hop);
    assert_eq!(parsed.other_caps, open.other_caps);

    // The last parameter has one byte left, too little for a capability header.
    let mut body = vec![4, 0xfd, 0xe8, 0, 90, 0, 0, 0, 1];
    body.extend([3, OPT_PARAM_CAP, 1, CAP_4B_ASN]);
    assert!(matches!(
      OpenMessage::read(&body),
      Err(Error::Notification(Notification::Open(Unspecific)))
    ));
    Ok(())
  }

  #[test]
  fn flowspec_withdrawal_boundaries() -> anyhow::Result<()> {
    fn withdraw(specs: &[u8]) -> Result<UpdateMessage<'static>> {
      let mut buf = vec![0, 0];
      extend_with_u16_len(&mut buf, |buf| {
        buf.extend([PF_OPTIONAL, PathAttr::MpUnreachNlri as u8]);
        extend_with_u8_len(buf, |buf| {
          buf.extend([0, 2, 133]); // IPv6 flowspec
          buf.extend_from_slice(specs);
        });
      });
      UpdateMessage::read(&buf)
    }

    // An empty list signals End-of-RIB. A zero-length entry is malformed.
    assert_eq!(withdraw(&[])?.is_end_of_rib(), Some((Afi::Ipv6, NlriKind::Flow)));
    assert!(withdraw(&[0]).is_err());
    let msg = withdraw(&[3, 3, 0x81, 6])?;
    assert_eq!(msg.withdrawn.unwrap().into_flow().unwrap().len(), 1);
    assert!(withdraw(&[4, 3, 0x81, 6]).is_err());
    Ok(())
  }

  fn read_flow_update(attrs: &[u8]) -> Result<UpdateMessage<'static>> {
    let mut buf = vec![0, 0]; // No withdrawn routes
    extend_with_u16_len(&mut buf, |buf| {
      // MP_REACH_NLRI for a flowspec matching destination 192.0.2.0/24.
      buf.extend([PF_OPTIONAL, PathAttr::MpReachNlri as u8, 11]);
      buf.extend([0, 1, 133, 0, 0, 5, 1, 24, 192, 0, 2]);
      buf.extend([PF_WELL_KNOWN, PathAttr::Origin as u8, 1, Origin::Igp as u8]);
      buf.extend([PF_WELL_KNOWN, PathAttr::AsPath as u8, 0]);
      buf.extend_from_slice(attrs);
      buf.extend([PF_WELL_KNOWN, PathAttr::LocalPref as u8, 4, 0, 0, 0, 100]);
    });
    UpdateMessage::read(&buf)
  }

  #[test]
  fn skip_route_reflector_attributes() -> anyhow::Result<()> {
    let msg = read_flow_update(&[
      0x80, 9, 4, 10, 0, 0, 1, // ORIGINATOR_ID
      0x80, 10, 4, 10, 0, 0, 2, // CLUSTER_LIST
    ])?;
    assert!(msg.route_info.other_attrs.is_empty());
    assert_eq!(msg.route_info.local_pref, Some(100));
    assert_eq!(msg.nlri.unwrap().into_flow().unwrap().len(), 1);
    Ok(())
  }

  #[test]
  fn skip_extended_length_attribute_and_keep_transitive_attribute() -> anyhow::Result<()> {
    let mut attrs = vec![PF_OPTIONAL | PF_EXT_LEN, 240];
    extend_with_u16_len(&mut attrs, |buf| buf.extend([0; 256]));
    let transitive = [PF_OPTIONAL | PF_TRANSITIVE, 241, 2, 1, 2];
    attrs.extend(transitive);
    let msg = read_flow_update(&attrs)?;
    assert_eq!(msg.route_info.other_attrs.len(), 1);
    assert_eq!(msg.route_info.other_attrs[&241].as_ref(), transitive);
    assert_eq!(msg.route_info.local_pref, Some(100));
    Ok(())
  }

  #[test]
  fn oversized_attribute_list_resets_session() {
    // The second MP_UNREACH_NLRI is one byte short. The first must not
    // allow recovery when the declared list extends past the UPDATE.
    let mut buf = vec![0, 0, 0, 12];
    buf.extend([PF_OPTIONAL, PathAttr::MpUnreachNlri as u8, 3, 0, 2, 133]);
    buf.extend([PF_OPTIONAL, PathAttr::MpUnreachNlri as u8, 3, 0, 2]);
    let error = UpdateMessage::read(&buf).unwrap_err();
    assert!(
      matches!(error, Error::Notification(Notification::Update(MalformedAttrList))),
      "{error:?}"
    );
  }

  #[test]
  fn reject_truncated_unknown_optional_attribute() {
    let error = read_flow_update(&[PF_OPTIONAL, 240, 20, 1, 2]).unwrap_err();
    assert!(matches!(error, Error::Withdraw(MalformedAttrList, nlris) if nlris.len() == 1));
  }

  #[test_case(0xc0; "optional transitive")]
  #[test_case(0xe0; "partial")]
  fn med_and_aggregator_preserve_flowspec(flags: u8) -> anyhow::Result<()> {
    let msg = read_flow_update(&[
      0x90, 4, 0, 4, 0, 0, 0, 123, // MED with extended length
      flags, 7, 8, 0, 1, 0, 1, 192, 0, 2, 1, // AS65537, 192.0.2.1
    ])?;
    assert_eq!(msg.route_info.med, Some(123));
    assert_eq!(msg.route_info.aggregator, Some((65537, 0xc0000201)));
    assert_eq!(msg.route_info.local_pref, Some(100));
    assert_eq!(msg.nlri.unwrap().into_flow().unwrap().len(), 1);
    Ok(())
  }

  #[test_case(&[0x40, 6, 1, 0]; "ATOMIC_AGGREGATE")]
  #[test_case(&[0xc0, 7, 6, 0xfd, 0xe8, 192, 0, 2, 1]; "AGGREGATOR")]
  fn discard_wrong_length_aggregation_attribute(attrs: &[u8]) -> anyhow::Result<()> {
    let msg = read_flow_update(attrs)?;
    assert!(!msg.route_info.atomic_aggregate);
    assert_eq!(msg.route_info.aggregator, None);
    assert_eq!(msg.route_info.local_pref, Some(100));
    assert!(msg.nlri.is_some());
    Ok(())
  }

  #[test_case(&[0xc0, 4, 4, 0, 0, 0, 1]; "transitive MED")]
  #[test_case(&[0x80, 7, 8, 0, 1, 0, 1, 192, 0, 2, 1]; "non-transitive AGGREGATOR")]
  #[test_case(&[0x40, 7, 8, 0, 1, 0, 1, 192, 0, 2, 1]; "non-optional AGGREGATOR")]
  #[test_case(&[0x80, 8, 4, 0xfd, 0xe8, 0, 1]; "non-transitive COMMUNITIES")]
  fn invalid_attribute_flags_withdraw_flowspec(attrs: &[u8]) {
    let error = read_flow_update(attrs).unwrap_err();
    assert!(matches!(error, Error::Withdraw(AttrFlags(_), nlris) if nlris.len() == 1));
  }

  #[test]
  fn invalid_origin_preserves_following_flowspec() {
    let origin = [PF_WELL_KNOWN, PathAttr::Origin as u8, 1, 3];
    let mut buf = vec![0, 0];
    extend_with_u16_len(&mut buf, |buf| {
      buf.extend(origin);
      buf.extend([PF_OPTIONAL, PathAttr::MpReachNlri as u8, 11]);
      buf.extend([0, 1, 133, 0, 0, 5, 1, 24, 192, 0, 2]);
      buf.extend([PF_WELL_KNOWN, PathAttr::AsPath as u8, 0]);
    });
    let error = UpdateMessage::read(&buf).unwrap_err();
    let Error::Withdraw(InvalidOrigin(raw), nlris) = error else {
      panic!("expected treat-as-withdraw, got {error:?}");
    };
    assert_eq!(raw.as_ref(), origin);
    assert!(matches!(&nlris[..], [Nlri { content: NlriContent::Flow { specs }, .. }] if specs.len() == 1));
  }

  #[test]
  fn wrong_length_med_withdraws_flowspec() {
    let error = read_flow_update(&[0x80, 4, 2, 0, 1]).unwrap_err();
    assert!(matches!(error, Error::Withdraw(AttrLen(_), nlris) if nlris.len() == 1));
  }

  fn read_update_with_as_path(path: &[u8]) -> Result<UpdateMessage<'static>> {
    let mut buf = vec![0, 0]; // No withdrawn routes
    extend_with_u16_len(&mut buf, |buf| {
      buf.extend([PF_WELL_KNOWN, PathAttr::Origin as u8, 1, Origin::Igp as u8]);
      buf.extend([PF_WELL_KNOWN | PF_EXT_LEN, PathAttr::AsPath as u8]);
      extend_with_u16_len(buf, |buf| buf.extend_from_slice(path));
      buf.extend([PF_WELL_KNOWN, PathAttr::NextHop as u8, 4, 192, 0, 2, 1]);
    });
    buf.extend([24, 192, 0, 2]);
    UpdateMessage::read(&buf)
  }

  #[test]
  fn as_path_segments() -> anyhow::Result<()> {
    assert!(read_update_with_as_path(&[])?.route_info.as_path.is_empty());
    let msg = read_update_with_as_path(&[
      3, 1, 0, 0, 0xfd, 0xe8, // AS_CONFED_SEQUENCE
      2, 2, 0, 0, 0xfd, 0xe9, 0, 1, 0, 0, // AS_SEQUENCE
    ])?;
    assert_eq!(msg.route_info.as_path.as_slice(), [
      AsSegment::ConfedSequence(smallvec![65000]),
      AsSegment::Sequence(smallvec![65001, 65536])
    ]);
    assert!(msg.old_nlri.is_some());
    Ok(())
  }

  #[test]
  fn as_path_max_segment_length() -> anyhow::Result<()> {
    let segment = AsSegment::Sequence((1..=255).collect());
    let mut path = Vec::new();
    segment.write(&mut path);
    let msg = read_update_with_as_path(&path)?;
    assert_eq!(msg.route_info.as_path.as_slice(), [segment]);
    assert_eq!(usize::from(msg.route_info.as_path[0].bytes_len()), path.len());
    Ok(())
  }

  #[test]
  fn malformed_as_path_withdraws_announced_prefix() {
    for path in [
      &[2][..],                     // Missing count
      &[2, 0],                      // Empty segment
      &[2, 1, 0, 0, 0xfd],          // Truncated ASN
      &[5, 1, 0, 0, 0xfd, 0xe8],    // Unknown segment type
      &[2, 1, 0, 0, 0xfd, 0xe8, 2], // Incomplete second segment
    ] {
      let error = read_update_with_as_path(path).unwrap_err();
      assert!(
        matches!(error, Error::Withdraw(MalformedAsPath, ref nlris) if nlris.len() == 1),
        "{path:?}: {error:?}"
      );
    }
  }

  #[tokio::test]
  async fn invalid_header_triggers_notification_without_body() -> anyhow::Result<()> {
    let mut header = vec![0xff; 16];
    header.extend([0, 20, MessageKind::Keepalive as u8]);
    let mut reader = MessageReader::default();
    let frame = reader.read_frame(&mut header.as_slice()).await?;
    let mut reply = Vec::new();
    assert!(matches!(
      Message::parse_and_notify(&frame, &mut reply).await,
      Err(Error::Notification(Notification::Header(BadLen(20))))
    ));
    assert!(matches!(
      Message::parse(&reply)?,
      Message::Notification(Notification::Header(BadLen(20)))
    ));
    Ok(())
  }

  #[tokio::test]
  async fn message_reader_keeps_partial_frame_when_cancelled() -> anyhow::Result<()> {
    let mut frame = Vec::new();
    Message::Keepalive.write_msg(&mut frame);
    assert_eq!(frame.len(), HEADER_LEN);

    let (mut writer, mut stream) = duplex(64);
    let mut reader = MessageReader::default();
    writer.write_all(&frame[..10]).await?;

    let mut read = Box::pin(reader.read_frame(&mut stream));
    assert!(matches!(futures::poll!(read.as_mut()), Poll::Pending));
    drop(read);

    writer.write_all(&frame[10..]).await?;
    writer.write_all(&frame).await?;
    assert_eq!(reader.read_frame(&mut stream).await?, frame);
    assert_eq!(reader.read_frame(&mut stream).await?, frame);
    Ok(())
  }
}
