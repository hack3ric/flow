use super::{KernelEvent, Result};
use crate::net::{Afi, IpPrefix};
use crate::util::grace;
use clap::Args;
use futures::channel::mpsc::UnboundedReceiver;
use futures::{Stream, StreamExt};
use libc::{EACCES, EEXIST, EHOSTUNREACH, EINVAL, ENETUNREACH, ENOENT, ESRCH};
use log::{debug, trace};
use rtnetlink::Error::NetlinkError;
use rtnetlink::packet_core::{NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::link::LinkFlags;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType, RouteVia};
use rtnetlink::packet_route::rule::RuleAction;
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::sys::AsyncSocket;
use rtnetlink::{Handle, MulticastGroup, RouteMessageBuilder, RuleAddRequest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::select;
use tokio::time::{Interval, interval};

#[derive(Debug)]
pub struct RtNetlink {
  args: RtNetlinkArgs,
  handle: Handle,
  msgs: UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, rtnetlink::sys::SocketAddr)>,
  rules: BTreeMap<u32, BTreeSet<IpPrefix>>,
  timer: Interval,
  #[cfg(test)]
  pub(crate) invalid_oif_once: bool,
  #[cfg(test)]
  pub(crate) invalid_v6_rule_once: std::cell::Cell<bool>,
}

impl RtNetlink {
  pub fn new(args: RtNetlinkArgs) -> io::Result<Self> {
    use MulticastGroup::*;
    // Multicast notifications can carry the same sequence number as an
    // outstanding lookup. Keep them off the request socket.
    let (monitor, _, msgs) = rtnetlink::new_multicast_connection(&[Link, Ipv4Route, Ipv6Route, Ipv4Rule, Ipv6Rule])?;
    let (mut conn, handle, _) = rtnetlink::new_connection()?;
    // Ask the kernel to filter table dumps so allocating a table doesn't
    // require reading the entire routing database.
    if let Err(error) = conn.socket_mut().socket_mut().set_netlink_get_strict_chk(true) {
      debug!("kernel route filtering unavailable, filtering dumps locally: {error}");
    }
    conn.set_forward_done(true);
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
      #[cfg(test)]
      invalid_v6_rule_once: Default::default(),
    })
  }

  fn rule_add(&self, afi: Afi, table: u32) -> RuleAddRequest {
    let mut rule = self
      .handle
      .rule()
      .add()
      .fw_mark(table)
      .action(RuleAction::ToTable)
      .table_id(table)
      .priority(self.args.rt_rule_priority);
    rule.message_mut().header.family = address_family(afi);
    rule
  }

  async fn create_rule(&self, afi: Afi, table: u32) -> Result<(), rtnetlink::Error> {
    let rule = self.rule_add(afi, table);
    #[cfg(test)]
    let rule = if afi == Afi::Ipv6 && self.invalid_v6_rule_once.replace(false) {
      // A goto action without a destination priority is invalid.
      rule.action(RuleAction::Goto)
    } else {
      rule
    };
    rule.execute().await
  }

  // Only a table we already initialized can assume EEXIST means success.
  async fn install_rule(&self, afi: Afi, table: u32) -> Result<()> {
    match self.create_rule(afi, table).await {
      Ok(()) => Ok(()),
      Err(NetlinkError(e)) if e.raw_code() == -EEXIST => Ok(()),
      Err(error) => Err(error.into()),
    }
  }

  async fn add(&mut self, prefix: IpPrefix, attrs: Option<&[RouteAttribute]>) -> Result<u32> {
    let table_id = self.next_table_for(prefix);
    let new_table = !self.rules.contains_key(&table_id);
    if new_table {
      self.clear_table(table_id).await?;
      self.create_rule(Afi::Ipv4, table_id).await?;
      if let Err(error) = self.create_rule(Afi::Ipv6, table_id).await {
        self.del_rule(Afi::Ipv4, table_id).await;
        return Err(error.into());
      }
    }

    if let Err(error) = self.install(prefix, table_id, attrs).await {
      if new_table {
        self.del_rules(table_id).await;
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
    for afi in [Afi::Ipv4, Afi::Ipv6] {
      match event {
        KernelEvent::Rescan => {}
        KernelEvent::RuleChanged(prefix) if prefix.afi() == afi => {}
        _ => continue,
      }
      for &table in self.rules.keys() {
        if let Err(error) = self.install_rule(afi, table).await {
          first_error.get_or_insert(error);
        }
      }
    }
    first_error.map_or(Ok(()), Err)
  }

  // A previous instance may have exited without removing its routes.
  // A stale, more-specific prefix would override a newly installed redirect.
  async fn clear_table(&self, table_id: u32) -> Result<()> {
    if matches!(table_id, 0 | 253..=255) {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot clear a built-in routing table").into());
    }
    for afi in [Afi::Ipv4, Afi::Ipv6] {
      // Linux ignores omitted selectors on deletion. Remove every variant
      // with our priority, mark and table before installing unrestricted rules.
      while self.delete_matching_rule(afi, table_id).await? {}
      let mut request = RouteMessage::default();
      request.header.address_family = address_family(afi);
      request.attributes.push(RouteAttribute::Table(table_id));
      let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(request));
      request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
      let mut handle = self.handle.clone();
      let routes = Self::collect_routes(table_id, handle.request(request)?).await?;
      for route in routes {
        match self.handle.route().del(route).execute().await {
          Ok(()) => {}
          Err(NetlinkError(e)) if matches!(-e.raw_code(), ENOENT | ESRCH) => {}
          Err(error) => return Err(error.into()),
        }
      }
    }
    Ok(())
  }

  // The high-level dump streams hide NLMSG_DONE and NLM_F_DUMP_INTR.
  async fn collect_routes(
    table_id: u32,
    mut replies: impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>> + Unpin,
  ) -> Result<Vec<RouteMessage>> {
    use NetlinkPayload::*;
    let mut routes = Vec::new();
    let mut interrupted = false;
    while let Some(reply) = replies.next().await {
      interrupted |= reply.header.flags & NLM_F_DUMP_INTR != 0;
      match reply.payload {
        InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
          // Also filter locally when the kernel ignores the table selector.
          if route_table(&route) == table_id {
            routes.push(route);
          }
        }
        Done(_) if interrupted => break,
        Done(done) if done.code == 0 => return Ok(routes),
        // A filtered dump can report ENOENT when the table doesn't exist.
        Done(done) if done.code == -ENOENT && routes.is_empty() => return Ok(routes),
        Error(e) if e.raw_code() == -ENOENT && routes.is_empty() && !interrupted => return Ok(routes),
        Done(done) => return Err(io::Error::from_raw_os_error(-done.code).into()),
        Error(error) => return Err(NetlinkError(error).into()),
        _ => return Err(rtnetlink::Error::UnexpectedMessage(reply).into()),
      }
    }
    Err(io::Error::new(io::ErrorKind::Interrupted, "incomplete netlink dump").into())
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
      self.del_rules(table_id).await;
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

  async fn del_rules(&self, table: u32) {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
      self.del_rule(afi, table).await;
    }
  }

  async fn del_rule(&self, afi: Afi, table: u32) {
    if let Err(error) = self.delete_matching_rule(afi, table).await {
      log::warn!("failed to delete {afi} rule for table {table}: {error}");
    }
  }

  async fn delete_matching_rule(&self, afi: Afi, table: u32) -> Result<bool> {
    let rule = self.rule_add(afi, table).message_mut().clone();
    match self.handle.rule().del(rule).execute().await {
      Ok(()) => Ok(true),
      Err(NetlinkError(e)) if matches!(-e.raw_code(), ENOENT | ESRCH) => Ok(false),
      Err(error) => Err(error.into()),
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
              let table_id = route_table(&msg);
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
    let mut msg = RouteMessage::default();
    msg.header.address_family = if ip.is_ipv4() {
      AddressFamily::Inet
    } else {
      AddressFamily::Inet6
    };
    msg.header.destination_prefix_length = if ip.is_ipv4() { 32 } else { 128 };
    msg.attributes.push(RouteAttribute::Destination(ip.into()));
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
    for (table_id, prefixes) in &self.rules {
      self.del_rules(*table_id).await;
      for prefix in prefixes {
        self.del_route(*table_id, *prefix).await;
      }
    }
  }
}

fn address_family(afi: Afi) -> AddressFamily {
  match afi {
    Afi::Ipv4 => AddressFamily::Inet,
    Afi::Ipv6 => AddressFamily::Inet6,
  }
}

fn route_table(msg: &RouteMessage) -> u32 {
  msg
    .attributes
    .iter()
    .find_map(|attr| match attr {
      RouteAttribute::Table(id) => Some(*id),
      _ => None,
    })
    .unwrap_or(u32::from(msg.header.table))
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
  /// Reserve the tables Flow allocates from this ID onward and the
  /// corresponding fwmarks exclusively for Flow. Flow clears both families
  /// before allocating a table. IDs 0 and 253 through 255 are reserved.
  #[arg(long, value_name = "ID", default_value_t = 0xffff0000)]
  pub init_table_id: u32, // TODO: specify table range

  /// Route rule priority as shown in `ip rule`.
  ///
  /// Flow owns the IPv4 and IPv6 rules at this priority whose fwmark
  /// and lookup table both equal an allocated table ID.
  #[arg(long, value_name = "PRIO", default_value_t = 100)]
  pub rt_rule_priority: u32,
}

#[cfg(test)]
mod tests {
  use super::*;
  use futures::stream;

  #[tokio::test]
  async fn test_incomplete_dump_discards_partial_results() {
    let route = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(RouteMessage::default()));
    let mut interrupted = route.clone();
    interrupted.header.flags |= NLM_F_DUMP_INTR;
    let done = NetlinkMessage::new(Default::default(), NetlinkPayload::Done(Default::default()));
    for replies in [vec![route], vec![interrupted, done]] {
      let result = RtNetlink::collect_routes(0, stream::iter(replies)).await;
      assert!(result.is_err());
    }
  }
}
