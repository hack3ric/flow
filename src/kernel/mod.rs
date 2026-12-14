//! Bridges flowspecs to OS kernel.
//!
//! Currently only Linux is supported. Future support may include *BSD using
//! `pf` as backend.

#[cfg(linux)]
mod linux;
#[cfg(linux)]
pub use linux::*;

#[cfg(rtnetlink_supported)]
mod rtnl;

use crate::args::RunArgs;
use crate::bgp::flow::Flowspec;
use crate::bgp::route::RouteInfo;
use crate::net::{Afi, IpPrefix};
use serde::{Deserialize, Serialize};
use std::future::pending;
use strum::Display;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelEvent {
  TargetsChanged(IpPrefix),
  ManagedRuleDeleted { afi: Afi, table_id: u32 },
  RouteDeleted { table_id: u32, prefix: IpPrefix },
  Rescan,
}

/// Kernel backend for the current session.
#[derive(Debug)]
pub enum Kernel {
  /// Dry-run mode or an unsupported platform.
  Noop,

  #[cfg(linux)]
  Linux(Box<Linux>),
}

#[cfg_attr(not(linux), allow(unused_variables))]
impl Kernel {
  pub async fn new(config: &RunArgs) -> Result<Self> {
    #[cfg(linux)]
    if !config.dry_run {
      return Ok(Self::Linux(Box::new(Linux::new(config.kernel.clone()).await?)));
    }
    Ok(Self::Noop)
  }

  pub async fn apply(
    &mut self,
    spec: &Flowspec,
    before: Option<&KernelHandle>,
    info: &RouteInfo<'_>,
  ) -> Result<KernelHandle> {
    match self {
      Self::Noop => Ok(KernelHandle::Noop),
      #[cfg(linux)]
      Self::Linux(linux) => {
        let before = match before {
          None => None,
          Some(KernelHandle::Linux(handle)) => Some(handle),
          Some(KernelHandle::Noop) => panic!("handle mismatch"),
        };
        linux.apply(spec, before, info).await.map(KernelHandle::Linux)
      }
    }
  }

  pub async fn remove(&mut self, handle: &KernelHandle) {
    match (self, handle) {
      (Self::Noop, KernelHandle::Noop) => {}
      #[cfg(linux)]
      (Self::Linux(linux), KernelHandle::Linux(handle)) => linux.remove(handle).await,
      #[cfg(linux)]
      _ => panic!("handle mismatch"),
    }
  }

  /// Wait for a notification or timer. This wait can be cancelled by select!.
  pub async fn next_event(&mut self) -> KernelEvent {
    match self {
      Self::Noop => pending().await,
      #[cfg(linux)]
      Self::Linux(linux) => linux.next_event().await,
    }
  }

  /// Apply kernel changes after the event has been selected.
  pub async fn process(&mut self, event: KernelEvent) -> Result<()> {
    match self {
      Self::Noop => Ok(()),
      #[cfg(linux)]
      Self::Linux(linux) => linux.process(event).await,
    }
  }

  pub async fn terminate(self) {
    match self {
      Self::Noop => {}
      #[cfg(linux)]
      Self::Linux(linux) => linux.terminate().await,
    }
  }
}

#[derive(Debug, Display, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KernelHandle {
  #[strum(to_string = "()")]
  Noop,

  #[cfg(linux)]
  #[strum(to_string = "{0:?}")]
  Linux(LinuxHandle),
}

#[derive(Debug, Error)]
pub enum Error {
  #[cfg(linux)]
  #[error(transparent)]
  Nftables(#[from] nftables::helper::NftablesError),

  #[cfg(rtnetlink_supported)]
  #[error(transparent)]
  RtNetlink(#[from] rtnetlink::Error),

  #[cfg(rtnetlink_supported)]
  #[error(transparent)]
  RtNetlinkSocket(#[from] std::io::Error),

  #[cfg(rtnetlink_supported)]
  #[error("no routing table available for redirect")]
  NoRoutingTable,

  #[error("nft did not return the installed rule handle")]
  MissingRuleHandle,

  #[error("flowspec matches nothing")]
  MatchNothing,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
