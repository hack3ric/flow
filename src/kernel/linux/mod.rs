pub(crate) mod nft;

use super::rtnl::{RouteEntry, RtNetlink, RtNetlinkArgs};
use super::{Error, Kernel, KernelEvent, Result};
use crate::bgp::flow::Flowspec;
use crate::bgp::route::RouteInfo;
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
  nft: Nftables,
  #[serde(skip)]
  rtnl: Option<Box<RtNetlink>>,
  #[serde(skip)]
  retry_at: Option<Instant>,
  rtnl_args: RtNetlinkArgs,
  #[serde(skip)]
  redirects: BTreeMap<BTreeSet<u32>, Redirect>,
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
    Ok(Self {
      nft: Nftables::new(table, chain, hooked, hook_priority).await?,
      rtnl: None,
      retry_at: None,
      rtnl_args: rtnl,
      redirects: BTreeMap::new(),
    })
  }
}

impl Kernel for Linux {
  type Handle = BTreeSet<u32>;

  async fn apply(
    &mut self,
    spec: &Flowspec,
    before: Option<&Self::Handle>,
    info: &RouteInfo<'_>,
  ) -> Result<Self::Handle> {
    let mut batch = Batch::new();
    let (mut actions, target) = info.to_nft_stmts(spec.afi());
    let redirect = target.map(|target| {
      let chain = self.nft.action_chain(&mut batch);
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
        batch.add_cmd(NfCmd::Insert(self.nft.rule(stmts, before.first().copied())));
      } else {
        batch.add(self.nft.rule(stmts, None));
      }
    }
    let handle = self.nft.install(batch).await?;
    if handle.len() != total {
      grace(
        self.nft.remove_rules(handle, redirect.as_ref().map(|r| &r.chain)).await,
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
      self.nft.remove_rules(handle.iter().copied(), chain).await,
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
    self
      .nft
      .terminate(self.redirects.into_iter().map(|(id, r)| (id, r.chain)))
      .await;
    if let Some(rtnl) = self.rtnl {
      rtnl.terminate().await;
    }
  }
}

#[derive(Debug, Clone, Args, Serialize, Deserialize)]
pub struct KernelArgs {
  /// nftables table name.
  ///
  /// The table WILL NOT be automatically deleted when the program exits.
  #[arg(long, default_value_t = Cow::Borrowed("flowspecs"))]
  pub table: Cow<'static, str>,

  /// nftables chain name.
  ///
  /// The chain WILL be automatically deleted when the program exits.
  #[arg(long, default_value_t = Cow::Borrowed("flowspecs"))]
  pub chain: Cow<'static, str>,

  /// Attach flowspec rules to nftables input hook.
  ///
  /// If not set, the nftables rule must be `jump`ed or `goto`ed from a base
  /// (hooked) chain in the same table to take effect.
  #[arg(long)]
  pub hooked: bool,

  /// Hook priority.
  #[arg(long, value_name = "PRIO", default_value_t = 0)]
  pub hook_priority: i32,

  #[command(flatten)]
  pub rtnl: RtNetlinkArgs,
}
