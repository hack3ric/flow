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
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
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
  redirects: BTreeMap<LinuxHandle, Redirect>,
}

// nftables assigns handles within a table, so the two families can share IDs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LinuxHandle {
  pub(crate) afi: Afi,
  pub(crate) rules: BTreeSet<u32>,
}

#[derive(Debug)]
struct Redirect {
  route: RouteEntry,
  chain: Nftables,
  sample: bool,
  rule: Option<u32>,
}

impl Redirect {
  async fn refresh(&mut self, rtnl: &mut RtNetlink) -> Result<()> {
    // Only issue a mark while its forwarding route is installed.
    match rtnl.refresh_forwarding(&mut self.route, self.rule.is_none()).await {
      Ok(Some(table)) => self.enable(table).await,
      Ok(None) => {
        self.disable().await?;
        rtnl.install_throw(&mut self.route).await
      }
      Err(error) => {
        grace(self.disable().await, "failed to disable stale redirect");
        Err(error)
      }
    }
  }

  async fn enable(&mut self, table: u32) -> Result<()> {
    if self.rule.is_none() {
      self.rule = Some(self.chain.enable_redirect(table, self.sample).await?);
    }
    Ok(())
  }

  async fn disable(&mut self) -> Result<()> {
    if let Some(rule) = self.rule {
      self.chain.remove_rules([rule], None).await?;
      self.rule = None;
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

  pub async fn new(args: KernelArgs) -> Result<Self> {
    let KernelArgs { table, chain, hooked, hook_priority, rtnl } = args;
    let (nft4, nft6) = Nftables::new_pair(table, chain, hooked, hook_priority).await?;
    Ok(Self {
      nft4,
      nft6,
      rtnl: None,
      retry_at: None,
      rtnl_args: rtnl,
      redirects: BTreeMap::new(),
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
    let mut batch = Batch::new();
    let (mut actions, target) = info.to_nft_stmts(afi);
    let redirect = target.map(|target| {
      let chain = nft.action_chain(&mut batch);
      for block in actions.drain(..) {
        batch.add(chain.rule(block.into_vec(), None));
      }
      actions.push(chain.jump());
      Redirect {
        route: RouteEntry::new(spec.dst_prefix(), target.ips),
        chain,
        sample: target.sample,
        rule: None,
      }
    });

    let mut total = 1usize;
    let base = spec
      .to_nft_stmts()?
      .chain((!actions.is_empty()).then_some(Ok(actions)))
      .map_ok(|branch| {
        let count = total;
        total *= branch.len();
        (branch, count)
      })
      .collect::<Result<Vec<_>, _>>()?;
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
        nft.remove_rules(handle.rules, redirect.as_ref().map(|r| &r.chain)).await,
        "failed to roll back nftables rules",
      );
      return Err(Error::MissingRuleHandle);
    }

    if let Some(mut redirect) = redirect {
      // The fallback is already live. Keep its handle even if the redirect
      // cannot be activated until a route change or the next scan.
      let result = match self.connect_rtnl() {
        Ok(()) => redirect.refresh(self.rtnl.as_mut().unwrap()).await,
        Err(error) => Err(error),
      };
      if let Err(error) = result {
        log::warn!("failed to activate redirect for {spec}, keeping fallback actions: {error}");
      }
      self.redirects.insert(handle.clone(), redirect);
    }
    Ok(handle)
  }

  async fn remove(&mut self, handle: &Self::Handle) {
    let redirect = self.redirects.remove(handle);
    let chain = redirect.as_ref().map(|r| &r.chain);
    grace(
      self.nft(handle.afi).remove_rules(handle.rules.iter().copied(), chain).await,
      "failed to remove nftables rules",
    );
    if let (Some(rtnl), Some(redirect)) = (&mut self.rtnl, redirect) {
      rtnl.del(redirect.route).await;
    }
    if self.redirects.is_empty() {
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
    if self.redirects.is_empty() {
      return Ok(());
    }
    self.connect_rtnl()?;
    let rtnl = self.rtnl.as_mut().unwrap();
    let mut first_error = None;
    for (id, redirect) in &mut self.redirects {
      if !redirect.route.affected(event) {
        continue;
      }
      if let Err(error) = redirect.refresh(rtnl).await {
        if first_error.is_none() {
          first_error = Some(error);
        } else {
          log::warn!("failed to refresh redirect {id:?}: {error}");
        }
      }
    }
    first_error.map_or(Ok(()), Err)
  }

  async fn terminate(self) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (id, redirect) in self.redirects {
      let actions = match id.afi {
        Afi::Ipv4 => &mut v4,
        Afi::Ipv6 => &mut v6,
      };
      actions.push((id.rules, redirect.chain));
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
  /// Flow removes both chains when the program exits.
  #[arg(long, default_value_t = Cow::Borrowed("flowspecs"))]
  pub chain: Cow<'static, str>,

  /// Attach both chains to the nftables input hook.
  ///
  /// Otherwise, jump or goto each chain from a base chain in the same
  /// family and table.
  #[arg(long)]
  pub hooked: bool,

  /// Hook priority.
  #[arg(long, value_name = "PRIO", default_value_t = 0)]
  pub hook_priority: i32,

  #[command(flatten)]
  pub rtnl: RtNetlinkArgs,
}
