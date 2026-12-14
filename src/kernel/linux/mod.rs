pub(crate) mod nft;

use super::rtnl::{RouteEntry, RtNetlink, RtNetlinkArgs};
use super::{Error, Kernel, KernelEvent, Result};
use crate::bgp::flow::Flowspec;
use crate::bgp::route::RouteInfo;
use crate::net::Afi;
use crate::util::grace;
use clap::Args;
use itertools::Itertools;
use nft::Nftables;
use nftables::batch::Batch;
use nftables::schema::NfCmd;
use nftables::stmt::Statement;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::{Instant, sleep_until};

#[derive(Debug, Serialize, Deserialize)]
pub struct Linux {
  nft4: Nftables,
  nft6: Nftables,
  #[serde(skip)]
  rtnl: Option<Box<RtNetlink>>,
  #[serde(skip)]
  retry_at: Option<Instant>,
  rtnl_args: RtNetlinkArgs,
  #[serde(skip)]
  forwarding: BTreeMap<LinuxHandle, ForwardingState>,
  #[serde(skip)]
  withdrawals: BTreeMap<LinuxHandle, Withdrawal>,
  // Shared limits without forwarding targets need no netlink monitoring.
  #[serde(skip)]
  rate_chains: BTreeMap<LinuxHandle, Nftables>,
}

// nftables assigns handles within a table, so the two families can share IDs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LinuxHandle {
  pub(crate) afi: Afi,
  pub(crate) rules: BTreeSet<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forwarding {
  Redirect(u32),
  Copy(IpAddr),
}

#[derive(Debug, Clone, Copy)]
struct ActiveForwarding {
  action: Forwarding,
  rule: u32,
}

#[derive(Debug)]
struct Withdrawal {
  chain: Option<Nftables>,
  route: Option<RouteEntry>,
}

#[derive(Debug)]
struct ForwardingState {
  route: Option<RouteEntry>,
  copies: Vec<IpAddr>,
  chain: Nftables,
  sample: bool,
  active: Option<ActiveForwarding>,
}

impl ForwardingState {
  async fn refresh(&mut self, rtnl: &mut RtNetlink, event: KernelEvent) -> Result<()> {
    let route_changed = self.route.as_mut().is_some_and(|route| route.affected(event));
    let copy_changed = match event {
      KernelEvent::RouteChanged(prefix)
      | KernelEvent::RuleChanged(prefix)
      | KernelEvent::RouteDeleted { prefix, .. } => self.copies.iter().any(|&ip| prefix.contains(ip)),
      KernelEvent::Rescan => true,
    };
    if !route_changed && !copy_changed {
      return Ok(());
    }
    // Recheck copies on policy notifications, but don't retry a pending
    // redirect in response to its own policy rule rollback.
    let retry_redirect = route_changed || !matches!(event, KernelEvent::RuleChanged(_)) || self.active.is_some();
    if let Err(error) = self.update(rtnl, retry_redirect).await {
      grace(self.disable().await, "failed to disable stale forwarding");
      return Err(error);
    }
    Ok(())
  }

  async fn update(&mut self, rtnl: &mut RtNetlink, retry_redirect: bool) -> Result<()> {
    // Prefer copies over redirects among reachable targets
    // (draft-ietf-idr-flowspec-redirect-ip-16 Section 2.2).
    // If installing dup fails, do not redirect the original packet.
    for &ip in self.copies.iter().rev() {
      if rtnl.lookup_target(ip).await?.is_some() {
        self.enable(Forwarding::Copy(ip)).await?;
        if let Some(route) = &mut self.route {
          rtnl.release(route).await;
        }
        return Ok(());
      }
    }

    if !retry_redirect {
      return Ok(());
    }

    // Only issue a mark while its forwarding route is installed.
    let marked = self
      .active
      .is_some_and(|current| matches!(current.action, Forwarding::Redirect(_)));
    if let Some(route) = &mut self.route
      && let Some(table) = rtnl.refresh_forwarding(route, !marked).await?
    {
      return self.enable(Forwarding::Redirect(table)).await;
    }
    self.disable().await?;
    if let Some(route) = &mut self.route {
      rtnl.install_throw(route).await?;
    }
    Ok(())
  }

  async fn enable(&mut self, action: Forwarding) -> Result<()> {
    if self.active.is_some_and(|current| current.action == action) {
      return Ok(());
    }
    let rule = self
      .chain
      .set_forwarding(action, self.sample, self.active.map(|current| current.rule))
      .await?;
    self.active = Some(ActiveForwarding { action, rule });
    Ok(())
  }

  async fn disable(&mut self) -> Result<()> {
    if let Some(current) = self.active {
      self.chain.remove_rules([current.rule], None).await?;
      self.active = None;
    }
    Ok(())
  }
}

impl Linux {
  fn nft(&self, afi: Afi) -> &Nftables {
    match afi {
      Afi::Ipv4 => &self.nft4,
      Afi::Ipv6 => &self.nft6,
    }
  }

  async fn retry_withdrawals(&mut self) {
    for handle in self.withdrawals.keys().cloned().collect::<Vec<_>>() {
      self.remove(&handle).await;
    }
  }

  fn connect_rtnl(&mut self) -> Result<()> {
    if self.rtnl.is_none() {
      let conn = RtNetlink::new(self.rtnl_args.clone()).inspect_err(|_| {
        self.retry_at = Some(Instant::now() + Duration::from_secs(self.rtnl_args.route_scan_time));
      })?;
      self.rtnl = Some(Box::new(conn));
      self.retry_at = None;
    }
    Ok(())
  }

  #[cfg(test)]
  pub(crate) fn fail_next_route_install(&mut self) {
    self.rtnl.as_mut().unwrap().invalid_oif_once = true;
  }

  #[cfg(test)]
  pub(crate) async fn restore_missing_rule(&self, version: rtnetlink::IpVersion, table: u32) -> Result<()> {
    self.rtnl.as_ref().unwrap().restore_missing_rule(version, table).await
  }

  pub async fn new(args: KernelArgs) -> Result<Self> {
    let KernelArgs { table, chain, hooked, hook_priority, rtnl } = args;
    let (nft4, nft6) = Nftables::new_pair(table, chain, hooked, hook_priority).await?;
    Ok(Self {
      nft4,
      nft6,
      rtnl: None,
      retry_at: None,
      rtnl_args: rtnl,
      forwarding: BTreeMap::new(),
      withdrawals: BTreeMap::new(),
      rate_chains: BTreeMap::new(),
    })
  }
}

impl Kernel for Linux {
  type Handle = LinuxHandle;

  async fn apply(
    &mut self,
    spec: &Flowspec,
    before: Option<&Self::Handle>,
    info: &RouteInfo<'_>,
  ) -> Result<Self::Handle> {
    let afi = spec.afi();
    let nft = self.nft(afi);
    let before = before.filter(|h| h.afi == afi).and_then(|h| h.rules.first().copied());
    let mut total = 1usize;
    let mut base = spec
      .to_nft_stmts()?
      .map_ok(|branch| {
        let count = total;
        total *= branch.len();
        (branch, count)
      })
      .collect::<Result<Vec<_>, _>>()?;

    // Each inline limit has its own bucket. All match alternatives of a
    // flowspec must reach the same limit statement.
    let mut batch = Batch::new();
    let (mut actions, target) = info.to_nft_stmts(afi);
    let shared_limit = total > 1 && actions.iter().flatten().any(|s| matches!(s, Statement::Limit(_)));
    let chain = (target.is_some() || shared_limit).then(|| {
      let chain = nft.action_chain(&mut batch);
      for block in actions.drain(..) {
        batch.add(chain.rule(block.into_vec(), None));
      }
      actions.push(chain.jump());
      chain
    });
    if !actions.is_empty() {
      let count = total;
      total *= actions.len();
      base.push((actions, count));
    }
    let rules = (0..total).map(move |i| {
      (base.iter())
        .flat_map(|(x, v)| x[if x.len() == 1 { 0 } else { i / v % x.len() }].iter())
        .cloned()
        .collect::<Vec<_>>()
    });

    for stmts in rules {
      if let Some(before) = before {
        batch.add_cmd(NfCmd::Insert(nft.rule(stmts, Some(before))));
      } else {
        batch.add(nft.rule(stmts, None));
      }
    }
    let handle = LinuxHandle { afi, rules: nft.install(batch).await? };
    if handle.rules.len() != total {
      grace(
        nft.remove_rules(handle.rules, chain.as_ref()).await,
        "failed to roll back nftables rules",
      );
      return Err(Error::MissingRuleHandle);
    }

    if let Some(chain) = chain {
      let Some(target) = target else {
        self.rate_chains.insert(handle.clone(), chain);
        return Ok(handle);
      };
      let mut state = ForwardingState {
        route: (!target.redirects.is_empty()).then(|| RouteEntry::new(spec.dst_prefix(), target.redirects)),
        copies: target.copies,
        chain,
        sample: target.sample,
        active: None,
      };
      // The fallback is already live. Keep its handle even if forwarding
      // cannot be activated until a route change or the next scan.
      let result = match self.connect_rtnl() {
        Ok(()) => state.refresh(self.rtnl.as_mut().unwrap(), KernelEvent::Rescan).await,
        Err(error) => Err(error),
      };
      if let Err(error) = result {
        log::warn!("failed to activate forwarding for {spec}, keeping fallback actions: {error}");
      }
      self.forwarding.insert(handle.clone(), state);
    }
    Ok(handle)
  }

  async fn remove(&mut self, handle: &Self::Handle) {
    let mut withdrawal = self
      .withdrawals
      .remove(handle)
      .unwrap_or_else(|| match self.forwarding.remove(handle) {
        Some(state) => Withdrawal { chain: Some(state.chain), route: state.route },
        None => Withdrawal { chain: self.rate_chains.remove(handle), route: None },
      });
    let result = self
      .nft(handle.afi)
      .remove_rules(handle.rules.iter().copied(), withdrawal.chain.as_ref())
      .await;
    if let Err(error) = result {
      // The old mark can still match packets. Stop forwarding, but keep
      // its prefix reserved until the nftables transaction succeeds.
      if let (Some(rtnl), Some(route)) = (&self.rtnl, &withdrawal.route) {
        rtnl.retire(route).await;
      }
      log::warn!("failed to withdraw {handle:?}, retrying on rescan: {error}");
      self.withdrawals.insert(handle.clone(), withdrawal);
      if self.rtnl.is_none() {
        self.retry_at = Some(Instant::now() + Duration::from_secs(self.rtnl_args.route_scan_time));
      }
      return;
    }
    if let (Some(rtnl), Some(route)) = (&mut self.rtnl, &mut withdrawal.route) {
      rtnl.release(route).await;
    }
    if self.forwarding.is_empty() && self.withdrawals.is_empty() {
      self.rtnl = None;
      self.retry_at = None;
    }
  }

  async fn next_event(&mut self) -> KernelEvent {
    match &mut self.rtnl {
      Some(rtnl) => rtnl.next_event().await,
      None => match self.retry_at {
        Some(deadline) => {
          sleep_until(deadline).await;
          KernelEvent::Rescan
        }
        None => pending().await,
      },
    }
  }

  async fn process(&mut self, event: KernelEvent) -> Result<()> {
    if event == KernelEvent::Rescan {
      self.retry_withdrawals().await;
    }
    if self.forwarding.is_empty() {
      return Ok(());
    }
    self.connect_rtnl()?;
    let rtnl = self.rtnl.as_mut().unwrap();
    let mut first_error = rtnl.restore_rules(event).await.err();
    for (id, state) in &mut self.forwarding {
      if let Err(error) = state.refresh(rtnl, event).await {
        if first_error.is_none() {
          first_error = Some(error);
        } else {
          log::warn!("failed to refresh forwarding {id:?}: {error}");
        }
      }
    }
    first_error.map_or(Ok(()), Err)
  }

  async fn terminate(mut self) {
    self.retry_withdrawals().await;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let forwarding = self.forwarding.into_iter().map(|(id, state)| (id, state.chain));
    for (id, chain) in forwarding.chain(self.rate_chains) {
      let actions = match id.afi {
        Afi::Ipv4 => &mut v4,
        Afi::Ipv6 => &mut v6,
      };
      actions.push((id.rules, chain));
    }
    self.nft4.terminate(v4.into_iter()).await;
    self.nft6.terminate(v6.into_iter()).await;
    if let Some(rtnl) = self.rtnl {
      rtnl.terminate().await;
    }
  }
}

#[derive(Debug, Clone, Args, Serialize, Deserialize)]
pub struct KernelArgs {
  /// Table name shared by the ip and ip6 nftables families.
  ///
  /// Both tables remain when the program exits.
  #[arg(long, default_value_t = Cow::Borrowed("flowspecs"))]
  pub table: Cow<'static, str>,

  /// Chain name used in each family.
  ///
  /// Flow owns both chains, flushes them at startup and removes them at exit.
  #[arg(long, default_value_t = Cow::Borrowed("flowspecs"))]
  pub chain: Cow<'static, str>,

  /// Attach both chains to prerouting so redirects set the packet mark before
  /// the routing decision. This covers both local and transit traffic.
  ///
  /// Otherwise, jump or goto each chain from a base chain in the same
  /// family and table.
  #[arg(long)]
  pub hooked: bool,

  /// Prerouting priority. Defaults to mangle, before destination NAT.
  #[arg(long, value_name = "PRIO", default_value_t = -150, allow_negative_numbers = true)]
  pub hook_priority: i32,

  #[command(flatten)]
  pub rtnl: RtNetlinkArgs,
}
