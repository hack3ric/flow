use super::{Kernel, KernelEvent, Result};
use crate::bgp::flow::Flowspec;
use crate::net::{Afi, IpPrefix};
use crate::util::grace;
use clap::Args;
use futures::StreamExt;
use futures::channel::mpsc::UnboundedReceiver;
use libc::{EACCES, EHOSTUNREACH, EINVAL, ENETUNREACH};
use log::{debug, trace};
use rtnetlink::Error::NetlinkError;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType, RouteVia};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, MulticastGroup, RouteMessageBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::select;
use tokio::time::{Interval, interval};

#[derive(Debug)]
pub struct RtNetlink<K: Kernel> {
  args: RtNetlinkArgs,
  handle: Handle,
  msgs: UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, rtnetlink::sys::SocketAddr)>,
  routes: BTreeMap<K::Handle, RouteEntry>,
  rules: BTreeMap<u32, BTreeSet<IpPrefix>>,
  timer: Interval,
  #[cfg(test)]
  pub(crate) invalid_oif_once: bool,
}

impl<K: Kernel> RtNetlink<K> {
  pub fn new(args: RtNetlinkArgs) -> io::Result<Self> {
    use MulticastGroup::*;
    // Multicast notifications can carry the same sequence number as an
    // outstanding lookup. Keep them off the request socket.
    let (monitor, _, msgs) = rtnetlink::new_multicast_connection(&[Ipv4Route, Ipv6Route, Ipv4Rule, Ipv6Rule])?;
    let (conn, handle, _) = rtnetlink::new_connection()?;
    let scan_time = args.route_scan_time;
    tokio::spawn(monitor);
    tokio::spawn(conn);
    trace!("rtnetlink: spawned");
    Ok(Self {
      args,
      handle,
      msgs,
      routes: BTreeMap::new(),
      rules: BTreeMap::new(),
      timer: interval(Duration::from_secs(scan_time)),
      #[cfg(test)]
      invalid_oif_once: false,
    })
  }

  pub async fn add(&mut self, id: K::Handle, spec: &Flowspec, next_hop: IpAddr) -> Result<(u32, bool)> {
    let prefix = spec.dst_prefix();
    let attrs = self.get_route(prefix.afi(), next_hop).await?;
    let table_id = self.next_table_for(prefix);
    let new_table = !self.rules.contains_key(&table_id);
    if new_table {
      let rule_add = (self.handle.rule().add())
        .fw_mark(table_id)
        .action(RuleAction::ToTable)
        .table_id(table_id)
        .priority(self.args.rt_rule_priority);

      // Install in order so a partial failure only rolls back our own rule.
      rule_add.clone().v4().execute().await?;
      if let Err(error) = rule_add.v6().execute().await {
        self.del_rule_for(table_id, AddressFamily::Inet).await;
        return Err(error.into());
      }
    }

    if let Err(error) = self.install(prefix, table_id, attrs.as_deref()).await {
      if new_table {
        self.del_rule(table_id).await;
      }
      return Err(error);
    }

    // Only installed routes may reserve prefixes in a shared table.
    let reachable = attrs.is_some();
    self.rules.entry(table_id).or_default().insert(prefix);
    self.routes.insert(
      id,
      RouteEntry { prefix, next_hop, table_id, attrs, needs_install: false },
    );
    Ok((table_id, reachable))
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

  pub async fn del(&mut self, id: &K::Handle) {
    let Some(RouteEntry { prefix, table_id, .. }) = self.routes.remove(id) else {
      return;
    };
    self.del_route(table_id, prefix).await;

    let prefixes = self.rules.get_mut(&table_id).expect("route contains non-existent table??");
    prefixes.remove(&prefix);
    if prefixes.is_empty() {
      self.rules.remove(&table_id);
      self.del_rule(table_id).await;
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

  /// Deletes kernel `ip rule`. `self.rules` remains unchanged.
  async fn del_rule(&self, table_id: u32) {
    self.del_rule_for(table_id, AddressFamily::Inet).await;
    self.del_rule_for(table_id, AddressFamily::Inet6).await;
  }

  async fn del_rule_for(&self, table_id: u32, family: AddressFamily) {
    // TODO: add RuleMessageBuilder to rtnetlink crate
    let mut msg = RuleMessage::default();
    msg.header.family = family;
    msg.attributes.push(RuleAttribute::FwMark(table_id));
    msg.attributes.push(RuleAttribute::Priority(self.args.rt_rule_priority));
    msg.header.action = RuleAction::ToTable;
    if table_id > 255 {
      msg.attributes.push(RuleAttribute::Table(table_id));
    } else {
      msg.header.table = table_id as u8;
    }
    grace(
      self.handle.rule().del(msg).execute().await,
      &format!("failed to delete {family:?} rule for table {table_id}"),
    );
  }

  pub fn is_empty(&self) -> bool {
    self.routes.is_empty()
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
            NewRoute(msg) => KernelEvent::RouteChanged(route_msg_dst_prefix(msg)),
            DelRoute(msg) => {
              let table_id = msg.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Table(id) => Some(*id),
                _ => None,
              }).unwrap_or(u32::from(msg.header.table));
              KernelEvent::RouteDeleted { table_id, prefix: route_msg_dst_prefix(msg) }
            }
            NewRule(msg) | DelRule(msg) => KernelEvent::RouteChanged(af_to_wildcard(msg.header.family)),
            _ => continue,
          };
          trace!("rtnetlink: {event:?}");
          return event;
        }
      }
    }
  }

  pub fn affected(&mut self, event: KernelEvent) -> Vec<K::Handle>
  where
    K::Handle: Clone,
  {
    self
      .routes
      .iter_mut()
      .filter_map(|(id, entry)| {
        let affected = match event {
          // The managed destination need not contain the redirect's next hop.
          KernelEvent::RouteDeleted { table_id, prefix } if table_id == entry.table_id && prefix == entry.prefix => {
            entry.needs_install = true;
            true
          }
          KernelEvent::RouteChanged(prefix) | KernelEvent::RouteDeleted { prefix, .. } => {
            prefix.contains(entry.next_hop)
          }
          KernelEvent::Rescan => true,
        };
        affected.then(|| id.clone())
      })
      .collect()
  }

  /// Leave an unreachable route in place until the caller has disabled marking.
  pub async fn refresh_forwarding(&mut self, id: &K::Handle, activating: bool) -> Result<Option<u32>> {
    let entry = &self.routes[id];
    let lookup = self.get_route(entry.prefix.afi(), entry.next_hop).await;
    // A previous mark insertion may have failed after installing the route.
    // On activation, reinstall even if a deletion notification is still queued.
    let entry = self.routes.get_mut(id).unwrap();
    entry.needs_install |= match &lookup {
      Ok(attrs) => (activating && attrs.is_some()) || entry.attrs != *attrs,
      Err(_) => true,
    };
    match lookup? {
      Some(attrs) => self.update(id, Some(attrs)).await.map(Some),
      None => Ok(None),
    }
  }

  pub async fn install_throw(&mut self, id: &K::Handle) -> Result<()> {
    self.update(id, None).await?;
    Ok(())
  }

  async fn update(&mut self, id: &K::Handle, attrs: Option<Vec<RouteAttribute>>) -> Result<u32> {
    let entry = &self.routes[id];
    let table = entry.table_id;
    if entry.needs_install {
      debug!("route attrs: {:?} -> {attrs:?}", entry.attrs);
      self.install(entry.prefix, table, attrs.as_deref()).await?;
      let entry = self.routes.get_mut(id).unwrap();
      entry.attrs = attrs;
      entry.needs_install = false;
    }
    Ok(table)
  }

  // Resolve a single next hop with the equivalent of `ip route get`.
  async fn get_route(&self, prefix_afi: Afi, ip: IpAddr) -> Result<Option<Vec<RouteAttribute>>> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
      return Ok(None);
    }
    let msg = RouteMessageBuilder::<IpAddr>::new()
      .destination_prefix(ip, if ip.is_ipv4() { 32 } else { 128 })
      .expect("destination prefix should be valid")
      .build();
    let rt = match self.handle.route().get(msg).execute().next().await {
      None => return Ok(None),
      Some(Ok(rt)) if rt.header.kind == RouteType::Unicast => rt,
      Some(Ok(_)) => return Ok(None),
      // Only during a destination lookup, blackhole and prohibit routes
      // return EINVAL and EACCES respectively. Installation errors propagate.
      Some(Err(NetlinkError(e))) if matches!(-e.raw_code(), ENETUNREACH | EHOSTUNREACH | EINVAL | EACCES) => {
        return Ok(None);
      }
      Some(Err(error)) => return Err(error.into()),
    };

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
      if let (Afi::Ipv4, IpAddr::V6(v6)) = (prefix_afi, ip) {
        attrs.push(RouteAttribute::Via(RouteVia::Inet6(v6)));
      } else {
        attrs.push(RouteAttribute::Gateway(ip.into()));
      }
    }
    Ok(Some(attrs))
  }

  pub async fn terminate(self) {
    for (table_id, prefixes) in &self.rules {
      self.del_rule(*table_id).await;
      for prefix in prefixes {
        self.del_route(*table_id, *prefix).await;
      }
    }
  }
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
  prefix: IpPrefix,
  next_hop: IpAddr,
  table_id: u32,
  attrs: Option<Vec<RouteAttribute>>,
  needs_install: bool,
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
