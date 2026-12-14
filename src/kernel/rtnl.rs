use super::{Error, KernelEvent, Result};
use crate::net::{Afi, IpPrefix};
use crate::util::grace;
use clap::Args;
use futures::channel::mpsc::UnboundedReceiver;
use futures::{StreamExt, TryStreamExt};
use libc::{EACCES, EEXIST, EHOSTUNREACH, EINVAL, ENETUNREACH};
use log::{debug, trace};
use rtnetlink::Error::NetlinkError;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::link::LinkFlags;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType, RouteVia};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, IpVersion, MulticastGroup, RouteMessageBuilder, RuleAddRequest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::select;
use tokio::time::{Interval, interval};

enum RuleState {
  Unrestricted(RuleMessage),
  Restricted,
}

#[derive(Debug)]
pub struct RtNetlink {
  args: RtNetlinkArgs,
  handle: Handle,
  msgs: UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, rtnetlink::sys::SocketAddr)>,
  rules: BTreeMap<u32, BTreeSet<IpPrefix>>,
  timer: Interval,
  #[cfg(test)]
  pub(crate) invalid_oif_once: bool,
}

impl RtNetlink {
  pub fn new(args: RtNetlinkArgs) -> io::Result<Self> {
    use MulticastGroup::*;
    // Multicast notifications can carry the same sequence number as an
    // outstanding lookup. Keep them off the request socket.
    let (monitor, _, msgs) = rtnetlink::new_multicast_connection(&[Link, Ipv4Route, Ipv6Route, Ipv4Rule, Ipv6Rule])?;
    let (conn, handle, _) = rtnetlink::new_connection()?;
    let scan_time = args.route_scan_time;
    tokio::spawn(monitor);
    tokio::spawn(conn);
    trace!("rtnetlink: spawned");
    Ok(Self {
      args,
      handle,
      msgs,
      rules: BTreeMap::new(),
      timer: interval(Duration::from_secs(scan_time)),
      #[cfg(test)]
      invalid_oif_once: false,
    })
  }

  fn rule_add(&self, table_id: u32) -> RuleAddRequest {
    (self.handle.rule().add())
      .fw_mark(table_id)
      .action(RuleAction::ToTable)
      .table_id(table_id)
      .priority(self.args.rt_rule_priority)
  }

  async fn add(&mut self, prefix: IpPrefix, attrs: Option<&[RouteAttribute]>) -> Result<u32> {
    let table_id = self.next_table_for(prefix);
    let new_table = !self.rules.contains_key(&table_id);
    if new_table {
      for version in [IpVersion::V4, IpVersion::V6] {
        if matches!(
          self.rule_states(version).await?.get(&table_id),
          Some(RuleState::Restricted)
        ) {
          return Err(Error::PolicyRuleConflict(table_id));
        }
      }
      // Install in order so a partial failure only rolls back our own rule.
      self.rule_add(table_id).v4().execute().await?;
      if let Err(error) = self.rule_add(table_id).v6().execute().await {
        self.del_rules_for(&[table_id], IpVersion::V4).await;
        return Err(error.into());
      }
    }

    if let Err(error) = self.install(prefix, table_id, attrs).await {
      if new_table {
        self.del_rules(&[table_id]).await;
      }
      return Err(error);
    }

    // Only installed routes may reserve prefixes in a shared table.
    self.rules.entry(table_id).or_default().insert(prefix);
    Ok(table_id)
  }

  // Each allocated table owns one rule per family, regardless of the
  // destinations sharing it or the address family of their next hops.
  pub async fn restore_rules(&self, event: KernelEvent) -> Result<()> {
    if self.rules.is_empty() {
      return Ok(());
    }
    let mut first_error = None;
    for (afi, version) in [(Afi::Ipv4, IpVersion::V4), (Afi::Ipv6, IpVersion::V6)] {
      match event {
        KernelEvent::Rescan => {}
        KernelEvent::RuleChanged(prefix) if prefix.afi() == afi => {}
        _ => continue,
      }
      let states = match self.rule_states(version.clone()).await {
        Ok(states) => states,
        Err(error) => {
          first_error.get_or_insert(error);
          continue;
        }
      };
      for &table in self.rules.keys() {
        match states.get(&table) {
          Some(RuleState::Unrestricted(_)) => continue,
          Some(RuleState::Restricted) => {
            first_error.get_or_insert(Error::PolicyRuleConflict(table));
            continue;
          }
          None => {}
        }
        if let Err(error) = self.restore_missing_rule(version.clone(), table).await {
          first_error.get_or_insert(error);
        }
      }
    }
    first_error.map_or(Ok(()), Err)
  }

  pub(super) async fn restore_missing_rule(&self, version: IpVersion, table: u32) -> Result<()> {
    let rule = self.rule_add(table);
    let result = match version {
      IpVersion::V4 => rule.v4().execute().await,
      IpVersion::V6 => rule.v6().execute().await,
    };
    match result {
      Ok(()) => debug!("restored {version:?} policy rule for table {table}"),
      // A competing writer may have added a restricted rule since the dump.
      Err(NetlinkError(e)) if e.raw_code() == -EEXIST => {
        if !matches!(
          self.rule_states(version).await?.get(&table),
          Some(RuleState::Unrestricted(_))
        ) {
          return Err(NetlinkError(e).into());
        }
      }
      Err(error) => return Err(error.into()),
    }
    Ok(())
  }

  // Linux deletes the first matching rule, treating omitted selectors as
  // wildcards. Never install behind a restricted rule or delete through it.
  async fn rule_states(&self, version: IpVersion) -> Result<BTreeMap<u32, RuleState>> {
    let mut states = BTreeMap::new();
    let mut rules = self.handle.rule().get(version).execute();
    while let Some(rule) = rules.try_next().await? {
      if let Some((table, state)) = self.rule_state(rule) {
        states.entry(table).or_insert(state);
      }
    }
    Ok(states)
  }

  fn rule_state(&self, rule: RuleMessage) -> Option<(u32, RuleState)> {
    use RuleAttribute::*;
    let header = &rule.header;
    if header.action != RuleAction::ToTable {
      return None;
    }
    let mut restricted = header.tos != 0 || !header.flags.is_empty() || header.src_len != 0 || header.dst_len != 0;
    let mut table = u32::from(header.table);
    let mut mark = None;
    let mut priority = 0;
    for attr in &rule.attributes {
      match *attr {
        Table(id) => table = id,
        FwMark(value) => mark = Some(value),
        Priority(value) => priority = value,
        FwMask(u32::MAX) | SuppressPrefixLen(u32::MAX) | Protocol(_) => {}
        // A rule with additional selectors cannot cover every marked packet.
        _ => restricted = true,
      }
    }
    if mark != Some(table) || priority != self.args.rt_rule_priority {
      return None;
    }
    Some((
      table,
      if restricted {
        RuleState::Restricted
      } else {
        RuleState::Unrestricted(rule)
      },
    ))
  }

  async fn install(&mut self, prefix: IpPrefix, table_id: u32, attrs: Option<&[RouteAttribute]>) -> Result<()> {
    let mut msg = RouteMessageBuilder::<IpAddr>::new()
      .destination_prefix(prefix.prefix(), prefix.len())
      .expect("destination prefix should be valid")
      .table_id(table_id)
      .build();
    if let Some(attrs) = attrs {
      msg.attributes.extend_from_slice(attrs);
    } else {
      msg.header.kind = RouteType::Throw;
    }
    #[cfg(test)]
    if std::mem::take(&mut self.invalid_oif_once) {
      msg.attributes.retain(|attr| !matches!(attr, RouteAttribute::Oif(_)));
      msg.attributes.push(RouteAttribute::Oif(u32::MAX));
    }
    self.handle.route().add(msg).replace().execute().await?;
    Ok(())
  }

  pub fn next_table(&self) -> u32 {
    (self.rules)
      .last_key_value()
      .map(|(k, _)| *k + 1)
      .unwrap_or(self.args.init_table_id)
  }

  pub fn next_table_for(&self, prefix: IpPrefix) -> u32 {
    // TODO: room for optimization
    (self.rules.iter())
      .find(|(_, v)| v.iter().all(|p| !p.overlaps(prefix)))
      .map(|(k, _)| *k)
      .unwrap_or_else(|| self.next_table())
  }

  // A failed firewall withdrawal must not free the prefix for another redirect.
  pub async fn retire(&self, route: &RouteEntry) {
    if let Some(table) = route.table_id {
      self.del_route(table, route.prefix).await;
    }
  }

  // Keep the candidates so a copy can fall back to redirect again later.
  pub async fn release(&mut self, route: &mut RouteEntry) {
    let Some(table_id) = route.table_id.take() else {
      return;
    };
    route.attrs = None;
    route.needs_install = true;
    let prefix = route.prefix;
    self.del_route(table_id, prefix).await;

    let prefixes = self.rules.get_mut(&table_id).expect("route contains non-existent table??");
    prefixes.remove(&prefix);
    if prefixes.is_empty() {
      self.rules.remove(&table_id);
      self.del_rules(&[table_id]).await;
    }
  }

  async fn del_route(&self, table_id: u32, prefix: IpPrefix) {
    let mut msg = RouteMessageBuilder::<IpAddr>::new()
      .destination_prefix(prefix.prefix(), prefix.len())
      .expect("destination prefix should be valid")
      .table_id(table_id)
      .build();
    if self.handle.route().del(msg.clone()).execute().await.is_err() {
      msg.header.kind = RouteType::Throw;
      grace(self.handle.route().del(msg).execute().await, "failed to delete route");
    }
  }

  async fn del_rules(&self, tables: &[u32]) {
    for version in [IpVersion::V4, IpVersion::V6] {
      self.del_rules_for(tables, version).await;
    }
  }

  async fn del_rules_for(&self, tables: &[u32], version: IpVersion) {
    let mut states = match self.rule_states(version.clone()).await {
      Ok(states) => states,
      Err(error) => {
        log::warn!("failed to check {version:?} rules before deletion: {error}");
        return;
      }
    };
    for table in tables {
      if let Some(RuleState::Unrestricted(rule)) = states.remove(table) {
        grace(
          self.handle.rule().del(rule).execute().await,
          &format!("failed to delete {version:?} rule for table {table}"),
        );
      }
    }
  }

  pub async fn next_event(&mut self) -> KernelEvent {
    use NetlinkPayload::*;
    use RouteNetlinkMessage::*;

    fn af_to_wildcard(f: AddressFamily) -> IpPrefix {
      if f == AddressFamily::Inet {
        IpPrefix::V4_ALL
      } else {
        IpPrefix::V6_ALL
      }
    }

    fn route_msg_dst_prefix(msg: RouteMessage) -> IpPrefix {
      use RouteAddress::{Inet, Inet6};
      use RouteAttribute::Destination;
      let dst_len = msg.header.destination_prefix_length;
      (dst_len != 0)
        .then(|| {
          (msg.attributes.into_iter())
            .filter_map(|x| match x {
              Destination(Inet(ip)) => Some(IpPrefix::new(IpAddr::V4(ip), dst_len)),
              Destination(Inet6(ip)) => Some(IpPrefix::new(IpAddr::V6(ip), dst_len)),
              _ => None,
            })
            .next()
        })
        .flatten()
        .unwrap_or_else(|| af_to_wildcard(msg.header.address_family))
    }

    loop {
      select! {
        _ = self.timer.tick() => return KernelEvent::Rescan,
        Some((msg, _)) = self.msgs.next() => {
          let InnerMessage(msg) = msg.payload else { continue };
          let event = match msg {
            // Taking a link down or deleting it can silently remove connected IPv4 routes.
            NewLink(msg)
              if msg.header.change_mask.contains(LinkFlags::Up) && !msg.header.flags.contains(LinkFlags::Up) =>
            {
              KernelEvent::Rescan
            }
            DelLink(_) => KernelEvent::Rescan,
            NewRoute(msg) => KernelEvent::RouteChanged(route_msg_dst_prefix(msg)),
            DelRoute(msg) => {
              let table_id = msg.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Table(id) => Some(*id),
                _ => None,
              }).unwrap_or(u32::from(msg.header.table));
              KernelEvent::RouteDeleted { table_id, prefix: route_msg_dst_prefix(msg) }
            }
            NewRule(msg) | DelRule(msg) => KernelEvent::RuleChanged(af_to_wildcard(msg.header.family)),
            _ => continue,
          };
          trace!("rtnetlink: {event:?}");
          return event;
        }
      }
    }
  }

  /// Leave an unreachable route in place until the caller has disabled marking.
  pub async fn refresh_forwarding(&mut self, entry: &mut RouteEntry, activating: bool) -> Result<Option<u32>> {
    // Skip targets without a usable forwarding route
    // (draft-ietf-idr-flowspec-redirect-ip-16 Section 2.2).
    // Iterate in reverse to preserve Flow's preference for the last community.
    let mut first_error = None;
    for i in (0..entry.targets.len()).rev() {
      let target = entry.targets[i];
      let result = match self.lookup_target(target).await {
        Ok(None) => continue,
        Ok(Some(rt)) => {
          let attrs = Self::redirect_attrs(rt, entry.prefix.afi(), target);
          // On activation, reinstall even if a deletion event is still queued.
          entry.needs_install |= activating;
          self.update(entry, Some(attrs)).await
        }
        Err(error) => Err(error),
      };
      match result {
        Ok(table) => return Ok(Some(table)),
        Err(error) => {
          debug!("failed to redirect {} to {target}: {error}", entry.prefix);
          first_error.get_or_insert(error);
        }
      }
    }
    if let Some(error) = first_error {
      entry.needs_install = true;
      return Err(error);
    }
    Ok(None)
  }

  pub async fn install_throw(&mut self, entry: &mut RouteEntry) -> Result<()> {
    self.update(entry, None).await?;
    Ok(())
  }

  async fn update(&mut self, entry: &mut RouteEntry, attrs: Option<Vec<RouteAttribute>>) -> Result<u32> {
    let table = match entry.table_id {
      Some(table) if !entry.needs_install && entry.attrs == attrs => return Ok(table),
      Some(table) => {
        debug!("route attrs: {:?} -> {attrs:?}", entry.attrs);
        self.install(entry.prefix, table, attrs.as_deref()).await?;
        table
      }
      None => self.add(entry.prefix, attrs.as_deref()).await?,
    };
    entry.table_id = Some(table);
    entry.attrs = attrs;
    entry.needs_install = false;
    Ok(table)
  }

  // Resolve a single next hop with the equivalent of `ip route get`.
  pub async fn lookup_target(&self, ip: IpAddr) -> Result<Option<RouteMessage>> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
      return Ok(None);
    }
    let msg = RouteMessageBuilder::<IpAddr>::new()
      .destination_prefix(ip, if ip.is_ipv4() { 32 } else { 128 })
      .expect("destination prefix should be valid")
      .build();
    match self.handle.route().get(msg).execute().next().await {
      Some(Ok(rt)) if rt.header.kind == RouteType::Unicast => Ok(Some(rt)),
      None | Some(Ok(_)) => Ok(None),
      // Only during a destination lookup, blackhole and prohibit routes
      // return EINVAL and EACCES respectively. Installation errors propagate.
      Some(Err(NetlinkError(e))) if matches!(-e.raw_code(), ENETUNREACH | EHOSTUNREACH | EINVAL | EACCES) => Ok(None),
      Some(Err(error)) => Err(error.into()),
    }
  }

  fn redirect_attrs(rt: RouteMessage, prefix_afi: Afi, ip: IpAddr) -> Vec<RouteAttribute> {
    let mut has_gateway = false;
    let mut attrs = rt
      .attributes
      .into_iter()
      .filter(|x| {
        if matches!(x, RouteAttribute::Gateway(_) | RouteAttribute::Via(_)) {
          has_gateway = true;
          true
        } else {
          matches!(x, RouteAttribute::Oif(_))
        }
      })
      .collect::<Vec<_>>();
    if !has_gateway {
      attrs.push(RouteAttribute::Gateway(ip.into()));
    }
    // IPv4 routes require RTA_VIA for both on-link and resolved IPv6 next hops.
    if prefix_afi == Afi::Ipv4 {
      for attr in &mut attrs {
        if let RouteAttribute::Gateway(RouteAddress::Inet6(gateway)) = attr {
          *attr = RouteAttribute::Via(RouteVia::Inet6(*gateway));
        }
      }
    }
    attrs
  }

  pub async fn terminate(self) {
    if !self.rules.is_empty() {
      self.del_rules(&self.rules.keys().copied().collect::<Vec<_>>()).await;
    }
    for (table_id, prefixes) in &self.rules {
      for prefix in prefixes {
        self.del_route(*table_id, *prefix).await;
      }
    }
  }
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
  prefix: IpPrefix,
  targets: Vec<IpAddr>,
  // Pending redirects own no routing table resources until add succeeds.
  table_id: Option<u32>,
  attrs: Option<Vec<RouteAttribute>>,
  needs_install: bool,
}

impl RouteEntry {
  pub fn new(prefix: IpPrefix, targets: Vec<IpAddr>) -> Self {
    Self { prefix, targets, table_id: None, attrs: None, needs_install: true }
  }

  pub fn affected(&mut self, event: KernelEvent) -> bool {
    let matches_target = |prefix: IpPrefix| self.targets.iter().any(|&ip| prefix.contains(ip));
    match event {
      // The managed destination need not contain the redirect's next hop.
      KernelEvent::RouteDeleted { table_id, prefix } if Some(table_id) == self.table_id && prefix == self.prefix => {
        self.needs_install = true;
        true
      }
      KernelEvent::RouteChanged(prefix) | KernelEvent::RouteDeleted { prefix, .. } => matches_target(prefix),
      // Retrying a pending install on its own policy rule rollback would loop.
      KernelEvent::RuleChanged(prefix) => self.table_id.is_some() && matches_target(prefix),
      KernelEvent::Rescan => true,
    }
  }
}

#[derive(Debug, Clone, Args, Serialize, Deserialize)]
pub struct RtNetlinkArgs {
  /// Time between each routing table scan.
  ///
  /// Netlink allows route change notifications and does not need to scan the
  /// entire routing table every time, so this value could be set higher.
  #[arg(long, value_name = "TIME", default_value_t = 60)]
  pub route_scan_time: u64,

  /// Initial routing table ID.
  ///
  /// Table IDs are also used as fwmarks.
  #[arg(long, value_name = "ID", default_value_t = 0xffff0000)]
  pub init_table_id: u32, // TODO: specify table range

  /// Route rule priority as shown in `ip rule`.
  #[arg(long, value_name = "PRIO", default_value_t = 100)]
  pub rt_rule_priority: u32,
}
