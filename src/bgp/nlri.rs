//! Network Layer Reachability Information (NLRI).

use super::flow::Flowspec;
use super::msg::{PF_EXT_LEN, PF_OPTIONAL, PathAttr};
use super::{Result, extend_with_u16_len, read_array};
use crate::net::{Afi, IpPrefix, IpPrefixError};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::collections::BTreeSet;
use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use strum::{EnumDiscriminants, FromRepr};
use thiserror::Error;

/// Network Layer Reachability Information (NLRI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nlri {
  pub afi: Afi,
  pub content: NlriContent,
}

/// NLRI contents, defined by (AFI, SAFI) tuple.
#[derive(Debug, Clone, PartialEq, Eq, EnumDiscriminants)]
#[strum_discriminants(name(NlriKind), derive(PartialOrd, Ord, FromRepr, Serialize, Deserialize))]
#[repr(u8)]
pub enum NlriContent {
  // We can probably use LPM trie, but B-tree is fine for now
  Unicast { prefixes: BTreeSet<IpPrefix>, next_hop: NextHop } = 1,
  Flow { specs: SmallVec<[Flowspec; 4]> } = 133,
}

impl Nlri {
  pub fn new_route(afi: Afi, prefixes: BTreeSet<IpPrefix>, next_hop: Option<NextHop>) -> Result<Self, NlriError> {
    for prefix in &prefixes {
      if prefix.afi() != afi {
        return Err(NlriError::MultipleAddrFamilies(afi));
      }
    }
    let next_hop = match next_hop {
      Some(next_hop) => next_hop,
      _ if afi == Afi::Ipv6 => NextHop::V6(Ipv6Addr::UNSPECIFIED, None),
      _ => NextHop::V4(Ipv4Addr::UNSPECIFIED),
    };
    Ok(Self { afi, content: NlriContent::Unicast { prefixes, next_hop } })
  }

  pub fn new_flow(afi: Afi, specs: SmallVec<[Flowspec; 4]>) -> Result<Self, NlriError> {
    for spec in &specs {
      if spec.afi() != afi {
        return Err(NlriError::MultipleAddrFamilies(afi));
      }
    }
    Ok(Self { afi, content: NlriContent::Flow { specs } })
  }

  pub fn into_unicast(self) -> Option<(BTreeSet<IpPrefix>, NextHop)> {
    match self.content {
      NlriContent::Unicast { prefixes, next_hop } => Some((prefixes, next_hop)),
      _ => None,
    }
  }

  pub fn into_flow(self) -> Option<SmallVec<[Flowspec; 4]>> {
    match self.content {
      NlriContent::Flow { specs } => Some(specs),
      _ => None,
    }
  }

  pub fn write_mp_reach(&self, buf: &mut Vec<u8>) {
    self.write_mp(buf, true);
  }
  pub fn write_mp_unreach(&self, buf: &mut Vec<u8>) {
    self.write_mp(buf, false);
  }
  pub fn write_mp(&self, buf: &mut Vec<u8>, reach: bool) {
    buf.extend([
      PF_OPTIONAL | PF_EXT_LEN,
      if reach {
        PathAttr::MpReachNlri
      } else {
        PathAttr::MpUnreachNlri
      } as u8,
    ]);
    buf.extend(u16::to_be_bytes(self.afi as _));
    match &self.content {
      NlriContent::Unicast { prefixes, next_hop } => {
        extend_with_u16_len(buf, |buf| {
          buf.push(NlriKind::Unicast as u8);
          if reach {
            next_hop.write_mp(buf);
            buf.push(0); // reserved
          }
          prefixes.iter().for_each(|p| p.write(buf));
        });
      }
      NlriContent::Flow { specs } => {
        extend_with_u16_len(buf, |buf| {
          buf.push(NlriKind::Flow as u8);
          if reach {
            buf.extend([0; 2]); // null next hop, reserved
          }
          specs.iter().for_each(|s| s.write(buf));
        });
      }
    }
  }

  pub(super) fn read_prefixes(mut reader: &[u8], afi: Afi) -> Result<BTreeSet<IpPrefix>, IpPrefixError> {
    let mut prefixes = BTreeSet::new();
    while !reader.is_empty() {
      prefixes.insert(IpPrefix::read(&mut reader, afi)?);
    }
    Ok(prefixes)
  }

  pub fn read_mp(mut reader: &[u8], reach: bool) -> Result<Self> {
    let afi = u16::from_be_bytes(read_array(&mut reader)?);
    let [safi] = read_array(&mut reader)?;
    let next_hop;
    if reach {
      next_hop = NextHop::read_mp(&mut reader)?;
      let [_reserved] = read_array(&mut reader)?;
    } else {
      next_hop = (safi != NlriKind::Flow as u8).then_some(NextHop::V6(Ipv6Addr::UNSPECIFIED, None));
    };
    match (Afi::from_repr(afi), NlriKind::from_repr(safi), next_hop) {
      (Some(afi @ Afi::Ipv4), Some(NlriKind::Unicast), Some(next_hop))
      | (Some(afi @ Afi::Ipv6), Some(NlriKind::Unicast), Some(next_hop @ NextHop::V6(..))) => {
        let prefixes = Self::read_prefixes(reader, afi)?;
        Ok(Self::new_route(afi, prefixes, Some(next_hop))?)
      }
      (Some(afi), Some(NlriKind::Flow), None) => {
        let mut specs = SmallVec::new_const();
        while let Some(spec) = Flowspec::read(&mut reader, afi)? {
          specs.push(spec);
        }
        Ok(Self::new_flow(afi, specs)?)
      }
      (Some(afi), Some(kind @ NlriKind::Unicast), None) | (Some(afi), Some(kind @ NlriKind::Flow), Some(_)) => {
        Err(NlriError::InvalidNextHop { afi, kind, next_hop }.into())
      }
      _ => Err(NlriError::UnknownTuple(afi, safi).into()),
    }
  }
}

/// Next hop address.
///
/// IPv6 next hop address may include a link-local IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NextHop {
  V4(Ipv4Addr),
  V6(Ipv6Addr, Option<Ipv6Addr>),
}

impl NextHop {
  fn write_mp(&self, buf: &mut Vec<u8>) {
    match self {
      Self::V4(x) => {
        buf.push(4);
        buf.extend(x.octets());
      }
      Self::V6(x, Some(y)) => {
        buf.push(32);
        buf.extend(x.octets());
        buf.extend(y.octets());
      }
      Self::V6(x, None) => {
        buf.push(16);
        buf.extend(x.octets());
      }
    }
  }

  fn read_mp(reader: &mut &[u8]) -> Result<Option<Self>> {
    let [len] = read_array(reader)?;
    match len {
      0 => Ok(None),
      4 => Ok(Some(Self::V4(u32::from_be_bytes(read_array(reader)?).into()))),
      16 => Ok(Some(Self::V6(u128::from_be_bytes(read_array(reader)?).into(), None))),
      32 => Ok(Some(Self::V6(
        u128::from_be_bytes(read_array(reader)?).into(),
        Some(u128::from_be_bytes(read_array(reader)?).into()),
      ))),
      _ => Err(NlriError::InvalidNextHopLen(len).into()),
    }
  }
}

impl Display for NextHop {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    match self {
      NextHop::V4(ip) => Display::fmt(ip, f),
      NextHop::V6(ip, None) => Display::fmt(ip, f),
      NextHop::V6(ip, Some(ll)) => write!(f, "{ip} ({ll})"),
    }
  }
}

impl From<IpAddr> for NextHop {
  fn from(ip: IpAddr) -> Self {
    match ip {
      IpAddr::V4(ip) => ip.into(),
      IpAddr::V6(ip) => ip.into(),
    }
  }
}

impl From<Ipv4Addr> for NextHop {
  fn from(ip: Ipv4Addr) -> Self {
    Self::V4(ip)
  }
}

impl From<Ipv6Addr> for NextHop {
  fn from(ip: Ipv6Addr) -> Self {
    if let [0xfe80, ..] = ip.segments() {
      Self::V6([0; 8].into(), Some(ip))
    } else {
      Self::V6(ip, None)
    }
  }
}

impl From<[Ipv6Addr; 2]> for NextHop {
  fn from(ips: [Ipv6Addr; 2]) -> Self {
    Self::V6(ips[0], Some(ips[1]))
  }
}

#[derive(Debug, Clone, Error)]
pub enum NlriError {
  #[error("{0} NLRI contains {n} information", n = if *.0 == Afi::Ipv6 { Afi::Ipv4 } else { Afi::Ipv6 })]
  MultipleAddrFamilies(Afi),

  #[error("NLRI ({afi}, {kind:?}) contains invalid next hop: {next_hop:?}")]
  InvalidNextHop { afi: Afi, kind: NlriKind, next_hop: Option<NextHop> },

  #[error("invalid next hop length: {0}")]
  InvalidNextHopLen(u8),

  #[error("unknown (AFI, SAFI) tuple: ({0}, {1})")]
  UnknownTuple(u16, u8),
}
