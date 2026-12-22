use super::helpers::bird::{ensure_bird_2, ensure_bird_2_16};
use super::helpers::cli::{CliGuard, close_cli, run_cli_with_bird, run_cli_with_exabgp};
use super::helpers::kernel::rtnl::{create_dummy_link, get_ip_route, get_ip_rule, remove_link, route_msg_normalize};
use super::helpers::kernel::{ensure_loopback_up, ensure_root, pick_port};
use super::{BIRD_CONFIG_1, EXABGP_CONFIG_1, TestEvent};
use crate::args::{Cli, Command};
use crate::bgp::flow::{Component, Flowspec, Op};
use crate::bgp::route::{Ipv6ExtCommunity, RouteInfo, TrafficFilterAction};
use crate::integration_tests::helpers::kernel::linux::{
  family_name, get_nft_stmts, print_ip_route, print_ip_rule, print_nft_chain,
};
use crate::integration_tests::helpers::kernel::rtnl::make_ip_rule_mark;
use crate::ipc::{get_sock_path, get_states};
use crate::kernel::nft::{
  ACCEPT, DROP, make_limit, make_match, make_meta, make_payload_field, make_payload_raw, mangle_stmt, prefix_stmt,
  range_stmt,
};
use crate::kernel::{Error as KernelError, Kernel, KernelEvent, Linux};
use crate::net::Afi::{Ipv4, Ipv6};
use crate::net::{Afi, IpPrefix};
use clap::Parser;
use itertools::Itertools;
use macro_rules_attribute::apply;
use nftables::expr::Expression::Number;
use nftables::expr::{self, MetaKey};
use nftables::helper::{DEFAULT_NFT, get_current_ruleset_with_args_async};
use nftables::schema::{NfListObject, NfObject, Rule};
use nftables::stmt::Statement;
use rand::Rng;
use rand::distr::Alphanumeric;
use rtnetlink::Error::NetlinkError;
use rtnetlink::packet_route::route::{RouteAttribute, RouteHeader, RouteScope, RouteType, RouteVia};
use rtnetlink::{IpVersion, LinkMessageBuilder, LinkUnspec, RouteMessageBuilder};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::time::Duration;
use test_case::test_case;
use tokio::select;
use tokio::time::sleep;

#[apply(test_local!)]
async fn test_order() -> anyhow::Result<()> {
  let (name, (_g1, _g2, chans, (_g3, sock_dir))) = run_kernel_test_bird_with_ipc_polling(0xffff0000, [
    "flow4 { dst 10.0.0.0/9; } { bgp_ext_community.add((unknown 0x8007, 0, 0)); }",
    "flow4 { dst 10.0.0.0/9; length > 1024; } { bgp_ext_community.add((unknown 0x8006, 0, 0)); }",
    "flow4 { dst 10.0.0.0/10; length > 1024; } { bgp_ext_community.add((unknown 0x8006, 0, 0x4c97a25c)); }",
    "flow6 { src fdfd::/128; next header 17; } { bgp_ext_community.add((unknown 0x800c, 0, 0)); }",
    "flow6 { dst fdfd::/16; } { bgp_ext_community.add((unknown 0x800c, 0, 0)); }",
  ])
  .await?;

  print_nft_chain(Ipv4, &name, &name).await?;
  print_nft_chain(Ipv6, &name, &name).await?;

  let result = get_nft_stmts(Ipv4, &name, &name).await?;
  let result6 = get_nft_stmts(Ipv6, &name, &name).await?;
  let mut state_buf = Vec::new();
  let (_, _, routes) = get_states(get_sock_path(&sock_dir)?, &mut state_buf).await?;
  close_cli(chans).await;

  assert_eq!(routes.flow.len(), 5);
  assert_eq!(result, [
    vec![
      prefix_stmt("daddr", "10.0.0.0/10".parse()?).unwrap(),
      range_stmt(make_payload_field("ip", "length"), &Op::gt(1024).into(), 0xffff)?.unwrap(),
      make_limit(true, 79500000, "bytes", "second"),
      DROP,
    ],
    vec![
      prefix_stmt("daddr", "10.0.0.0/10".parse()?).unwrap(),
      range_stmt(make_payload_field("ip", "length"), &Op::gt(1024).into(), 0xffff)?.unwrap(),
      ACCEPT,
    ],
    vec![
      prefix_stmt("daddr", "10.0.0.0/9".parse()?).unwrap(),
      range_stmt(make_payload_field("ip", "length"), &Op::gt(1024).into(), 0xffff)?.unwrap(),
      DROP,
    ],
    vec![prefix_stmt("daddr", "10.0.0.0/9".parse()?).unwrap(), ACCEPT],
  ]);
  assert_eq!(result6, [
    vec![prefix_stmt("daddr", "fdfd::/16".parse()?).unwrap(), DROP],
    vec![
      prefix_stmt("saddr", "fdfd::/128".parse()?).unwrap(),
      range_stmt(make_meta(MetaKey::L4proto), &Op::eq(17).into(), 0xff)?.unwrap(),
      DROP,
    ],
  ]);
  Ok(())
}

fn action_chain<'a>(rule: &'a [Statement]) -> &'a str {
  let Some(Statement::Jump(jump)) = rule.last() else {
    panic!("expected jump to action chain: {rule:?}");
  };
  &jump.target
}

fn redirect_rule(table_id: u32) -> Vec<Statement<'static>> {
  vec![mangle_stmt(make_meta(expr::MetaKey::Mark), Number(table_id)), ACCEPT]
}

async fn check_redirect(
  name: &str,
  rule: &[Statement<'static>],
  prefix: &str,
  table: Option<u32>,
  fallback: Statement<'static>,
) -> anyhow::Result<()> {
  let prefix: IpPrefix = prefix.parse()?;
  let chain = action_chain(rule);
  assert_eq!(&rule[..rule.len() - 1], [prefix_stmt("daddr", prefix).unwrap()]);
  let mut expected: Vec<_> = table.into_iter().map(redirect_rule).collect();
  expected.push(vec![fallback]);
  assert_eq!(get_nft_stmts(prefix.afi(), name, chain).await?, expected);
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_to_ip() -> anyhow::Result<()> {
  let (conn, handle, _) = rtnetlink::new_connection()?;
  tokio::spawn(conn);

  let table_id = 0xffff0001;
  let dummy_id = create_dummy_link(&handle, "10.128.128.254/24".parse()?).await?;
  let (name, (_g1, bird, chans, _g2)) = run_kernel_test_bird(table_id, [
    "flow4 { dst 172.20.0.0/16; } { bgp_ext_community.add((unknown 0x000c, 10.128.128.1, 0)); }",
    // The redirect overrides T=1, a zero rate and DSCP marking.
    "flow4 { dst 172.21.0.0/16; } {
      bgp_ext_community.add((unknown 0x010c, 10.128.128.1, 0));
      bgp_ext_community.add((unknown 0x8007, 0, 1));
      bgp_ext_community.add((unknown 0x8006, 0, 0));
      bgp_ext_community.add((unknown 0x8009, 0, 15));
    }",
    "flow4 { dst 172.20.0.0/15; } { bgp_ext_community.add((unknown 0x8006, 0, 0)); }",
  ])
  .await?;

  print_nft_chain(Ipv4, &name, &name).await?;
  print_ip_rule(false).await?;
  print_ip_route(false, table_id).await?;

  let nft_stmts = get_nft_stmts(Ipv4, &name, &name).await?;
  assert_eq!(nft_stmts.len(), 3);
  check_redirect(&name, &nft_stmts[0], "172.20.0.0/16", Some(table_id), ACCEPT).await?;
  check_redirect(&name, &nft_stmts[1], "172.21.0.0/16", Some(table_id), DROP).await?;
  assert_eq!(nft_stmts[2], [
    prefix_stmt("daddr", "172.20.0.0/15".parse()?).unwrap(),
    DROP
  ]);
  let ip_rules = get_ip_rule(&handle, IpVersion::V4).await?;
  let ip_routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  close_cli(chans).await;
  drop(bird);
  remove_link(&handle, dummy_id).await?;

  let ip_rule_exp = make_ip_rule_mark(IpVersion::V4, 100, table_id, table_id);
  println!("> ip rule = {ip_rules:?}");
  println!("> exp = {ip_rule_exp:?}");
  assert!(ip_rules.contains(&ip_rule_exp));

  let mut ip_routes_exp = [
    RouteMessageBuilder::<Ipv4Addr>::new()
      .table_id(table_id)
      .destination_prefix("172.20.0.0".parse()?, 16)
      .output_interface(dummy_id)
      .gateway("10.128.128.1".parse()?)
      .build(),
    RouteMessageBuilder::<Ipv4Addr>::new()
      .table_id(table_id)
      .destination_prefix("172.21.0.0".parse()?, 16)
      .output_interface(dummy_id)
      .gateway("10.128.128.1".parse()?)
      .build(),
  ];
  ip_routes_exp.iter_mut().for_each(route_msg_normalize);
  assert_eq!(ip_routes, ip_routes_exp);

  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_to_ipv6() -> anyhow::Result<()> {
  let (conn, handle, _) = rtnetlink::new_connection()?;
  tokio::spawn(conn);

  let table_id = 0xffff0002;
  let dummy_id = create_dummy_link(&handle, "fc64::1/64".parse()?).await?;
  let (name, (_g1, exabgp, chans, _g2)) = run_kernel_test_exabgp(table_id, [
    "match { destination fc00::/16; } then { redirect-to-nexthop-ietf fc64::ffff; }",
    "match { destination fc65:6565::/32; } then { redirect-to-nexthop-ietf fc64::2333; }",
  ])
  .await?;

  print_nft_chain(Ipv6, &name, &name).await?;
  print_ip_rule(true).await?;
  print_ip_route(true, table_id).await?;

  let nft_stmts = get_nft_stmts(Ipv6, &name, &name).await?;
  assert_eq!(nft_stmts.len(), 2);
  check_redirect(&name, &nft_stmts[0], "fc00::/16", Some(table_id), ACCEPT).await?;
  check_redirect(&name, &nft_stmts[1], "fc65:6565::/32", Some(table_id), ACCEPT).await?;
  let ip_rules = get_ip_rule(&handle, IpVersion::V6).await?;
  let ip_routes = get_ip_route(&handle, IpVersion::V6, table_id).await?;
  close_cli(chans).await;
  drop(exabgp);
  remove_link(&handle, dummy_id).await?;

  let ip_rule_exp = make_ip_rule_mark(IpVersion::V6, 100, table_id, table_id);
  println!("> ip rule = {ip_rules:?}");
  println!("> exp = {ip_rule_exp:?}");
  assert!(ip_rules.contains(&ip_rule_exp));

  let mut ip_routes_exp = [
    RouteMessageBuilder::<Ipv6Addr>::new()
      .table_id(table_id)
      .destination_prefix("fc00::".parse()?, 16)
      .output_interface(dummy_id)
      .gateway("fc64::ffff".parse()?)
      .build(),
    RouteMessageBuilder::<Ipv6Addr>::new()
      .table_id(table_id)
      .destination_prefix("fc65:6565::".parse()?, 32)
      .output_interface(dummy_id)
      .gateway("fc64::2333".parse()?)
      .build(),
  ];
  ip_routes_exp.iter_mut().for_each(route_msg_normalize);
  assert_eq!(ip_routes, ip_routes_exp);

  Ok(())
}

#[apply(test_local!)]
async fn test_ipv4_redirect_to_ipv6() -> anyhow::Result<()> {
  let (conn, handle, _) = rtnetlink::new_connection()?;
  tokio::spawn(conn);

  let table_id = 0xffff0003;
  let dummy_id = create_dummy_link(&handle, "fc65::1/64".parse()?).await?;
  let (name, (_g1, exabgp, chans, _g2)) = run_kernel_test_exabgp(table_id, [
    "match { destination 172.17.254.192/26; } then { redirect-to-nexthop-ietf fc65::ffff; }",
    "match { destination 192.0.2.0/27; } then { redirect-to-nexthop-ietf fc65::2333; }",
  ])
  .await?;

  print_nft_chain(Ipv4, &name, &name).await?;
  print_ip_rule(false).await?;
  print_ip_route(false, table_id).await?;

  let nft_stmts = get_nft_stmts(Ipv4, &name, &name).await?;
  assert_eq!(nft_stmts.len(), 2);
  check_redirect(&name, &nft_stmts[0], "172.17.254.192/26", Some(table_id), ACCEPT).await?;
  check_redirect(&name, &nft_stmts[1], "192.0.2.0/27", Some(table_id), ACCEPT).await?;
  let ip_rules = get_ip_rule(&handle, IpVersion::V4).await?;
  let ip_routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  close_cli(chans).await;
  drop(exabgp);
  remove_link(&handle, dummy_id).await?;

  let ip_rule_exp = make_ip_rule_mark(IpVersion::V4, 100, table_id, table_id);
  println!("> ip rule = {ip_rules:?}");
  println!("> exp = {ip_rule_exp:?}");
  assert!(ip_rules.contains(&ip_rule_exp));

  let mut ip_routes_exp = [
    RouteMessageBuilder::<Ipv4Addr>::new()
      .table_id(table_id)
      .destination_prefix("172.17.254.192".parse()?, 26)
      .output_interface(dummy_id)
      .via("fc65::ffff".parse()?)
      .build(),
    RouteMessageBuilder::<Ipv4Addr>::new()
      .table_id(table_id)
      .destination_prefix("192.0.2.0".parse()?, 27)
      .output_interface(dummy_id)
      .via("fc65::2333".parse()?)
      .build(),
  ];
  ip_routes_exp.iter_mut().for_each(route_msg_normalize);
  assert_eq!(ip_routes, ip_routes_exp);

  Ok(())
}

#[apply(test_local!)]
async fn test_ignored_routes() -> anyhow::Result<()> {
  let (conn, handle, _) = rtnetlink::new_connection()?;
  tokio::spawn(conn);

  let table_id = 0xffff0004;
  let unreach_prefixes = [
    ("192.0.2.0/24", RouteType::BlackHole),
    ("fc99::2333/128", RouteType::Prohibit),
    ("fc99::6666/128", RouteType::Unreachable),
  ];
  let unreach_msgs: Vec<_> = unreach_prefixes
    .into_iter()
    .map(|(p, kind)| {
      let p = p.parse::<IpPrefix>().unwrap();
      RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(p.prefix(), p.len())
        .unwrap()
        .kind(kind)
        .build()
    })
    .collect();
  for msg in unreach_msgs.iter().cloned() {
    handle.route().add(msg).execute().await?;
  }

  let (name, (_g1, exabgp, chans, _g2)) = run_kernel_test_exabgp(table_id, [
    "match { destination 172.17.254.192/26; } then { redirect-to-nexthop-ietf 192.0.2.128; }",
    "match { destination 192.0.2.0/27; } then { redirect-to-nexthop-ietf fc99::2333; }",
    "match { destination fc42::/32; } then { redirect-to-nexthop-ietf fc99::6666; }",
  ])
  .await?;

  print_nft_chain(Ipv4, &name, &name).await?;
  print_nft_chain(Ipv6, &name, &name).await?;
  print_ip_rule(false).await?;
  print_ip_rule(true).await?;
  print_ip_route(false, 254).await?;
  print_ip_route(true, 254).await?;

  let nft_stmts = get_nft_stmts(Ipv4, &name, &name).await?;
  let nft6 = get_nft_stmts(Ipv6, &name, &name).await?;
  assert_eq!(nft_stmts.len(), 2);
  assert_eq!(nft6.len(), 1);
  check_redirect(&name, &nft_stmts[0], "172.17.254.192/26", None, ACCEPT).await?;
  check_redirect(&name, &nft_stmts[1], "192.0.2.0/27", None, ACCEPT).await?;
  check_redirect(&name, &nft6[0], "fc42::/32", None, ACCEPT).await?;
  assert_no_redirect_resources(&handle, table_id).await?;
  close_cli(chans).await;
  drop(exabgp);
  for msg in unreach_msgs {
    handle.route().del(msg).execute().await?;
  }

  Ok(())
}

#[apply(test_local!)]
async fn test_ipv6_offset_bird_2_16() -> anyhow::Result<()> {
  ensure_bird_2_16();
  let (name, (_g1, _g2, chans, _g3)) = run_kernel_test_bird(0xffff0000, [
    "flow6 { dst ::1:1234:5678:0:0/96 offset 60; } { bgp_ext_community.add((unknown 0x8006, 0, 0)); }",
    "flow6 { src ab:cdef:1234:5600::/56 offset 8; } { bgp_ext_community.add((unknown 0x8006, 0, 0)); }",
  ])
  .await?;
  let rules = get_nft_stmts(Ipv6, &name, &name).await?;
  close_cli(chans).await;

  let chunk = |offset, len, value| {
    make_match(
      nftables::stmt::Operator::EQ,
      make_payload_raw(expr::PayloadBase::NH, offset, len),
      Number(value),
    )
  };
  assert_eq!(rules.len(), 2);
  // nft may render the leading four bits as a masked byte.
  assert!(rules[0].ends_with(&[chunk(256, 32, 0x12345678), DROP]));
  assert!(rules[1].ends_with(&[chunk(72, 24, 0xabcdef), chunk(96, 24, 0x123456), DROP]));
  Ok(())
}

async fn redirect_kernel(table_id: u32) -> anyhow::Result<(Linux, rtnetlink::Handle, String)> {
  ensure_root();
  ensure_loopback_up().await?;
  let (conn, handle, _) = rtnetlink::new_connection()?;
  tokio::spawn(conn);
  let (name, _, cli) = prepare_kernel_test(table_id).await?;
  let Command::Run(args) = cli.command else {
    unreachable!()
  };
  Ok((Linux::new(args.kernel).await?, handle, name))
}

async fn assert_no_redirect_resources(handle: &rtnetlink::Handle, table_id: u32) -> anyhow::Result<()> {
  for family in [IpVersion::V4, IpVersion::V6] {
    assert!(get_ip_route(handle, family.clone(), table_id).await?.is_empty());
    let rule = make_ip_rule_mark(family.clone(), 100, table_id, table_id);
    assert!(!get_ip_rule(handle, family).await?.contains(&rule));
  }
  Ok(())
}

fn redirect_to(ip: Ipv6Addr) -> RouteInfo<'static> {
  RouteInfo {
    ipv6_ext_comm: [Ipv6ExtCommunity::new(true, 0x0c, ip, 0)].into(),
    ..Default::default()
  }
}

// Include empty chains and handles so snapshots also detect leaked chains
// and inadvertent replacement of stateful rules.
async fn table_rules(afi: Afi, name: &str) -> anyhow::Result<BTreeMap<String, Vec<Rule<'static>>>> {
  let table =
    get_current_ruleset_with_args_async(DEFAULT_NFT, ["-ans", "list", "table", family_name(afi), name]).await?;
  let mut chains = BTreeMap::<String, Vec<_>>::new();
  for item in table.objects.into_owned() {
    match item {
      NfObject::ListObject(NfListObject::Chain(chain)) => {
        chains.entry(chain.name.into_owned()).or_default();
      }
      NfObject::ListObject(NfListObject::Rule(rule)) => {
        chains.entry(rule.chain.to_string()).or_default().push(rule);
      }
      _ => {}
    }
  }
  Ok(chains)
}

async fn process_until(kernel: &mut Linux, expected: KernelEvent) -> anyhow::Result<()> {
  let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
  loop {
    let event = tokio::time::timeout_at(deadline, kernel.next_event()).await?;
    kernel.process(event).await?;
    if event == expected {
      return Ok(());
    }
  }
}

async fn hooked_kernel(table_id: u32) -> anyhow::Result<(Linux, String)> {
  ensure_root();
  ensure_loopback_up().await?;
  let (name, _, cli) = prepare_kernel_test(table_id).await?;
  let Command::Run(mut args) = cli.command else {
    unreachable!()
  };
  args.kernel.hooked = true;
  Ok((Linux::new(args.kernel).await?, name))
}

#[apply(test_local!)]
async fn test_hooked_prerouting() -> anyhow::Result<()> {
  let (kernel, name) = hooked_kernel(0xffff0100).await?;
  for afi in [Ipv4, Ipv6] {
    let args = ["-n", "list", "chain", family_name(afi), &name, &name];
    let result = get_current_ruleset_with_args_async(DEFAULT_NFT, args).await?;
    let chain = result.objects.iter().find_map(|item| match item {
      NfObject::ListObject(NfListObject::Chain(chain)) => Some(chain),
      _ => None,
    });
    let chain = chain.expect("missing Flow chain");
    assert_eq!(chain.hook, Some(nftables::types::NfHook::Prerouting));
    assert_eq!(chain.prio, Some(-150));
  }
  kernel.terminate().await;
  Ok(())
}

async fn output_kernel(table_id: u32, afi: Afi, filter: &str) -> anyhow::Result<(Linux, String)> {
  let (kernel, _, name) = redirect_kernel(table_id).await?;
  let family = family_name(afi);
  // Check each fragment before connection tracking can reassemble it.
  // A drop at the output hook returns EPERM to the sending socket.
  let status = tokio::process::Command::new("nft")
    .arg(format!(
      "add chain {family} {name} out {{ type filter hook output priority -450; }}; \
       add rule {family} {name} out {filter} jump {name}"
    ))
    .status()
    .await?;
  assert!(status.success());
  Ok((kernel, name))
}

async fn close_output_kernel(kernel: Linux, afi: Afi, name: &str) -> anyhow::Result<()> {
  assert!(
    tokio::process::Command::new("nft")
      .arg(format!("delete chain {} {name} out", family_name(afi)))
      .status()
      .await?
      .success()
  );
  kernel.terminate().await;
  Ok(())
}

#[apply(test_local!)]
async fn test_restart_clears_stale_marks() -> anyhow::Result<()> {
  ensure_root();
  let (name, _, cli) = prepare_kernel_test(0xffff01b0).await?;
  let Command::Run(args) = cli.command else {
    unreachable!()
  };
  let old = Linux::new(args.kernel.clone()).await?;
  for family in ["ip", "ip6"] {
    let status = tokio::process::Command::new("nft")
      .arg(format!(
        "add chain {family} {name} entry; add rule {family} {name} entry jump {name}; \
         add chain {family} {name} flow_123_0; add rule {family} {name} flow_123_0 meta mark set 0xffff01b0 accept; \
         add rule {family} {name} {name} tcp dport 80 jump flow_123_0; \
         add rule {family} {name} {name} udp dport 80 jump flow_123_0"
      ))
      .status()
      .await?;
    assert!(status.success());
  }
  drop(old); // Simulate a restart without terminate().
  let kernel = Linux::new(args.kernel).await?;
  for afi in [Ipv4, Ipv6] {
    let chains = table_rules(afi, &name).await?;
    assert_eq!(chains.len(), 2);
    assert!(chains[&name].is_empty());
    assert_eq!(action_chain(&chains["entry"][0].expr), name);
    let status = tokio::process::Command::new("nft")
      .arg(format!("delete chain {} {name} entry", family_name(afi)))
      .status()
      .await?;
    assert!(status.success());
  }
  kernel.terminate().await;
  Ok(())
}

#[apply(test_local!)]
async fn test_shutdown_with_external_jump() -> anyhow::Result<()> {
  use crate::bgp::nlri::Nlri;
  use crate::bgp::route::Routes;

  let (kernel, name) = output_kernel(0xffff0150, Ipv4, "ip daddr 127.0.0.80").await?;
  let original = table_rules(Ipv4, &name).await?;
  let mut routes = Routes::new(Kernel::Linux(Box::new(kernel)));
  let spec = Flowspec::try_from_components(Ipv4, [Component::DstPort(Op::eq(1234).into())])?;
  let nlri = Nlri::new_flow(Ipv4, smallvec::smallvec![spec])?;
  let info = with_actions([TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0. }]);
  routes.commit(nlri, Rc::new(info)).await;
  assert_eq!(table_rules(Ipv4, &name).await?[&name][0].expr.last(), Some(&DROP));

  // The external jump keeps the chain alive, but Flow's drop rule must go.
  routes.terminate().await;
  let remaining = table_rules(Ipv4, &name).await?;
  let status = tokio::process::Command::new("nft")
    .arg(format!("delete table ip {name}"))
    .status()
    .await?;
  assert!(status.success());
  assert_eq!(remaining, original);
  Ok(())
}

#[apply(test_local!)]
async fn test_ipv4_fragment_matching() -> anyhow::Result<()> {
  use nix::errno::Errno;
  use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, sendto, socket};
  use std::os::fd::AsRawFd;

  let dst = Ipv4Addr::new(127, 0, 0, 77);
  let (mut kernel, name) = output_kernel(0xffff0110, Ipv4, &format!("ip daddr {dst}")).await?;
  let sock = socket(AddressFamily::Inet, SockType::Raw, SockFlag::empty(), SockProtocol::Raw)?;
  let addr = SockaddrIn::from(std::net::SocketAddrV4::new(dst, 0));
  let mut packet = [0u8; 28]; // IPv4 header and eight bytes of payload
  packet[0] = 0x45;
  packet[8] = 64;
  packet[9] = 253;
  packet[16..20].copy_from_slice(&dst.octets());
  let drop = with_actions([TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0. }]);

  // Plain, DF, first, middle, last.
  let headers = [0u16, 0x4000, 0x2000, 0x2001, 0x0002];
  for (ops, expected) in [
    (Op::any(Op::DONT_FRAG).into(), [false, true, false, false, false]),
    (Op::not_any(Op::DONT_FRAG).into(), [true, false, true, true, true]),
    (Op::any(Op::FIRST_FRAG).into(), [false, false, true, false, false]),
    (Op::any(Op::IS_FRAG).into(), [false, false, false, true, true]),
    (Op::any(Op::LAST_FRAG).into(), [false, false, false, false, true]),
    (Op::any(Op::IS_FRAG).and(Op::not_any(Op::LAST_FRAG)), [
      false, false, false, true, false,
    ]),
  ] {
    let spec = Flowspec::try_from_components(Ipv4, [Component::Fragment(ops)])?;
    let id = kernel.apply(&spec, None, &drop).await?;
    for (header, matched) in headers.into_iter().zip(expected) {
      packet[6..8].copy_from_slice(&header.to_be_bytes());
      let result = sendto(sock.as_raw_fd(), &packet, &addr, MsgFlags::empty());
      let expected = if matched { Err(Errno::EPERM) } else { Ok(packet.len()) };
      assert_eq!(result, expected, "{spec}, flags and offset {header:#06x}");
    }
    kernel.remove(&id).await;
  }
  close_output_kernel(kernel, Ipv4, &name).await
}

#[apply(test_local!)]
async fn test_ipv6_fragment_matching() -> anyhow::Result<()> {
  use Component::{Fragment, TcpFlags};
  use nix::errno::Errno;
  use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn6, sendto, socket};
  use std::os::fd::AsRawFd;

  let (mut kernel, name) = output_kernel(0xffff0140, Ipv6, "ip6 daddr ::1 ip6 flowlabel 0x12345").await?;
  let sock = socket(
    AddressFamily::Inet6,
    SockType::Raw,
    SockFlag::empty(),
    SockProtocol::Raw,
  )?;
  let addr = SockaddrIn6::from(std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
  let mut packet = [0u8; 72]; // IPv6 header, optional Fragment header and 24 bytes of TCP data
  packet[..4].copy_from_slice(&0x60012345u32.to_be_bytes());
  packet[7] = 64;
  packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
  packet[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
  let drop = with_actions([TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0. }]);

  // No Fragment header, atomic, first, middle, last.
  let headers = [None, Some(0u16), Some(1), Some(9), Some(16)];
  for (component, expected) in [
    (Fragment(Op::any(Op::FIRST_FRAG).into()), [
      false, false, true, false, false,
    ]),
    (Fragment(Op::any(Op::IS_FRAG).into()), [false, false, false, true, true]),
    (Fragment(Op::any(Op::LAST_FRAG).into()), [
      false, false, false, false, true,
    ]),
    (Fragment(Op::not_any(Op::FIRST_FRAG).into()), [
      true, true, false, true, true,
    ]),
    (Fragment(Op::not_any(Op::IS_FRAG).into()), [
      true, true, true, false, false,
    ]),
    (Fragment(Op::any(Op::IS_FRAG).and(Op::not_any(Op::LAST_FRAG))), [
      false, false, false, true, false,
    ]),
    (TcpFlags(Op::all(0).into()), [true, true, true, false, false]),
  ] {
    let spec = Flowspec::try_from_components(Ipv6, [component])?;
    let id = kernel.apply(&spec, None, &drop).await?;
    for (header, matched) in headers.into_iter().zip(expected) {
      packet[40..].fill(0);
      let tcp = if let Some(header) = header {
        packet[5] = 32;
        packet[6] = 44;
        packet[40] = 6;
        packet[42..44].copy_from_slice(&header.to_be_bytes());
        48
      } else {
        packet[5] = 24;
        packet[6] = 6;
        40
      };
      packet[tcp + 12] = 0x50; // TCP data offset
      let bytes = &packet[..tcp + 24];
      let result = sendto(sock.as_raw_fd(), bytes, &addr, MsgFlags::empty());
      let expected = if matched { Err(Errno::EPERM) } else { Ok(bytes.len()) };
      assert_eq!(result, expected, "{spec}, fragment header {header:?}");
    }
    kernel.remove(&id).await;
  }
  close_output_kernel(kernel, Ipv6, &name).await
}

#[apply(test_local!)]
async fn test_transport_protocols() -> anyhow::Result<()> {
  use nix::errno::Errno;
  use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, sendto, socket};
  use std::os::fd::AsRawFd;

  let dst = Ipv4Addr::new(127, 0, 0, 78);
  let (mut kernel, name) = output_kernel(0xffff0120, Ipv4, &format!("ip daddr {dst}")).await?;
  let sock = socket(AddressFamily::Inet, SockType::Raw, SockFlag::empty(), SockProtocol::Raw)?;
  let addr = SockaddrIn::from(std::net::SocketAddrV4::new(dst, 0));
  let mut packet = [0u8; 40];
  packet[0] = 0x45;
  packet[8] = 64;
  packet[16..20].copy_from_slice(&dst.octets());
  // ICMP echo request type/code and checksum occupy the same bytes as
  // TCP/UDP source port 2048 and destination port 63487.
  packet[20..24].copy_from_slice(&[8, 0, 0xf7, 0xff]);
  packet[32] = 0x50; // TCP data offset of five words, with all flags clear.
  let drop = with_actions([TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0. }]);
  let tcp_udp: &[u8] = &[6, 17];
  for (component, protocols) in [
    (Component::SrcPort(Op::eq(2048).into()), tcp_udp),
    (Component::DstPort(Op::eq(63487).into()), tcp_udp),
    (Component::Port(Op::eq(2048).into()), tcp_udp),
    (Component::Port(Op::eq(63487).into()), tcp_udp),
    (Component::IcmpType(Op::ge(0).into()), &[1]),
    (Component::IcmpCode(Op::ge(0).into()), &[1]),
    (Component::IcmpType(Op::eq(3).into()), &[]),
    (Component::TcpFlags(Op::all(0).into()), &[6]),
    (Component::TcpFlags(Op::not_any(Op::SYN).into()), &[6]),
    (Component::TcpFlags(Op::any(Op::SYN).into()), &[]),
    (Component::TcpFlags(Op::not_any(0x800).into()), &[6]),
    (Component::TcpFlags(Op::any(0x800 | Op::ACK).into()), &[]),
  ] {
    let spec = Flowspec::try_from_components(Ipv4, [component])?;
    let id = kernel.apply(&spec, None, &drop).await?;
    for protocol in [1, 6, 17, 132] {
      packet[9] = protocol;
      let result = sendto(sock.as_raw_fd(), &packet, &addr, MsgFlags::empty());
      let expected = if protocols.contains(&protocol) {
        Err(Errno::EPERM)
      } else {
        Ok(packet.len())
      };
      assert_eq!(result, expected, "{spec}, protocol {protocol}");
    }
    kernel.remove(&id).await;
  }

  // Match both octets while keeping the TCP data offset at five words.
  let ops = Op::all(0x100 | Op::SYN).and(Op::not_any(Op::ACK));
  let spec = Flowspec::try_from_components(Ipv4, [Component::TcpFlags(ops)])?;
  let id = kernel.apply(&spec, None, &drop).await?;
  packet[9] = 6;
  for (flags, offset, matched) in [
    (0x0002u16, 0u16, false),
    (0x0100, 0, false),
    (0x0102, 0, true),
    (0x0102, 1, false),
    (0x0112, 0, false),
  ] {
    packet[6..8].copy_from_slice(&offset.to_be_bytes());
    packet[32..34].copy_from_slice(&(0x5000 | flags).to_be_bytes());
    let result = sendto(sock.as_raw_fd(), &packet, &addr, MsgFlags::empty());
    let expected = if matched { Err(Errno::EPERM) } else { Ok(packet.len()) };
    assert_eq!(result, expected, "{spec}, flags {flags:#x}, offset {offset}");
  }
  kernel.remove(&id).await;

  // The data offset is treated as zero, so this matches every readable
  // flags byte. A non-initial fragment still has protocol 6 but no TCP header.
  let flags = Op::not_all(0x1000 | Op::SYN);
  let spec = Flowspec::try_from_components(Ipv4, [Component::TcpFlags(flags.into())])?;
  let id = kernel.apply(&spec, None, &drop).await?;
  packet[6..8].fill(0);
  packet[32..34].copy_from_slice(&[0x50, Op::SYN as u8]);
  let send = |bytes: &[u8]| sendto(sock.as_raw_fd(), bytes, &addr, MsgFlags::empty());
  assert_eq!(send(&packet), Err(Errno::EPERM));
  assert_eq!(send(&packet[..33]), Ok(33)); // Ends just before the flags byte.
  packet[6..8].copy_from_slice(&1u16.to_be_bytes());
  assert_eq!(send(&packet), Ok(packet.len()));
  kernel.remove(&id).await;
  close_output_kernel(kernel, Ipv4, &name).await
}

#[apply(test_local!)]
async fn test_dscp_not_equal_zero() -> anyhow::Result<()> {
  let dst = Ipv4Addr::new(127, 0, 0, 79);
  let (mut kernel, name) = output_kernel(0xffff0130, Ipv4, &format!("ip daddr {dst}")).await?;
  let socket = tokio::net::UdpSocket::bind((dst, 0)).await?;
  let addr = socket.local_addr()?;
  let spec = Flowspec::try_from_components(Ipv4, [Component::Dscp(Op::ne(0).into())])?;
  let drop = with_actions([TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0. }]);
  kernel.apply(&spec, None, &drop).await?;

  assert_eq!(socket.send_to(b"plain", addr).await?, 5);
  for dscp in [1, 63] {
    socket.set_tos_v4(dscp << 2)?;
    let error = socket.send_to(b"marked", addr).await.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
  }
  close_output_kernel(kernel, Ipv4, &name).await
}

#[apply(test_local!)]
async fn test_withdraw_with_missing_rule() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  let table_id = 0xffff0465;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let other = Flowspec::try_from_components(Ipv4, [Component::DstPort(Op::eq(80).into())])?;
  kernel.apply(&other, None, &RouteInfo::default()).await?;
  let original = table_rules(Ipv4, &name).await?;

  // A port match installs separate source and destination rules. Losing one
  // must not prevent withdrawal of the other or its optional action chain.
  let spec = Flowspec::try_from_components(Ipv4, [Component::Port(Op::eq(443).into())])?;
  for action in [
    TrafficRateBytes { desc: 0, rate: 0. },
    TrafficRateBytes { desc: 0, rate: 100. },
    RedirectToIp { ip: "192.0.2.1".parse()?, copy: false },
  ] {
    let id = kernel.apply(&spec, None, &with_actions([action])).await?;
    assert_eq!(id.rules.len(), 2);
    let missing = id.rules.first().unwrap();
    let status = tokio::process::Command::new("nft")
      .arg(format!("delete rule ip {name} {name} handle {missing}"))
      .status()
      .await?;
    assert!(status.success());
    kernel.remove(&id).await;
    assert_eq!(table_rules(Ipv4, &name).await?, original);
  }
  assert!(get_ip_route(&handle, IpVersion::V4, table_id).await?.is_empty());
  kernel.terminate().await;
  Ok(())
}

async fn pin_action_chain(name: &str, chain: &str) -> anyhow::Result<()> {
  // An external reference keeps the action chain busy and rolls back
  // the entire withdrawal, including deletion of the original jump.
  let status = tokio::process::Command::new("nft")
    .arg(format!(
      "add chain ip6 {name} pin; add rule ip6 {name} pin jump {chain}"
    ))
    .status()
    .await?;
  assert!(status.success());
  Ok(())
}

async fn unpin_action_chain(name: &str) -> anyhow::Result<()> {
  let status = tokio::process::Command::new("nft")
    .arg(format!("delete chain ip6 {name} pin"))
    .status()
    .await?;
  assert!(status.success());
  Ok(())
}

#[apply(test_local!)]
async fn test_retry_withdrawal_after_disconnect() -> anyhow::Result<()> {
  use crate::bgp::msg::{Message, MessageSend, OpenMessage};
  use crate::bgp::{Error, Session, SessionEvent, State};
  use tokio::io::{AsyncWriteExt, duplex};

  ensure_root();
  ensure_loopback_up().await?;
  let (name, _, cli) = prepare_kernel_test(0xffff01d0).await?;
  let Command::Run(mut args) = cli.command else {
    unreachable!()
  };
  args.kernel.rtnl.route_scan_time = 1;
  let (tx, _rx) = tokio::sync::mpsc::channel(1);
  let mut session = Session::new(args, tx).await?;
  let (stream, mut peer) = duplex(1024);
  session.accept(stream, "[::1]:179".parse()?).await?;
  OpenMessage::with_caps(65000, 0, 1).send(&mut peer).await?;
  Message::Keepalive.send(&mut peer).await?;

  // A shared limit creates an action chain without starting netlink monitoring.
  let mut update = vec![0xff; 16];
  update.extend([0, 53, 2, 0, 0, 0, 30]);
  update.extend([0x80, 14, 9, 0, 2, 133, 0, 0, 3, 4, 0x81, 80]); // IPv6 port 80
  update.extend([0x40, 1, 1, 0, 0x40, 2, 0]); // ORIGIN and AS_PATH
  update.extend([0xc0, 16, 8, 0x80, 6, 0, 0, 0x3f, 0x80, 0, 0]); // 1 byte/s
  peer.write_all(&update).await?;
  for _ in 0..3 {
    let event = session.next_event().await;
    session.handle_event(event).await?;
  }
  let rules = table_rules(Ipv6, &name).await?;
  pin_action_chain(&name, action_chain(&rules[&name][0].expr)).await?;
  drop(peer);
  let event = session.next_event().await;
  assert!(matches!(session.handle_event(event).await, Err(Error::Io(_))));
  assert!(matches!(session.state(), State::Active));
  assert_eq!(table_rules(Ipv6, &name).await?[&name], rules[&name]);

  unpin_action_chain(&name).await?;
  let event = tokio::time::timeout(Duration::from_secs(3), session.next_event()).await??;
  assert!(matches!(event, SessionEvent::Kernel(KernelEvent::Rescan)));
  session.handle_event(Ok(event)).await?;
  assert_eq!(table_rules(Ipv6, &name).await?, BTreeMap::from([(name, vec![])]));
  session.terminate().await;
  Ok(())
}

#[apply(test_local!)]
async fn test_failed_withdrawal_reserves_mark_until_retry() -> anyhow::Result<()> {
  let table = 0xffff01c0;
  let (mut kernel, handle, name) = redirect_kernel(table).await?;
  let link = create_dummy_link(&handle, "fd29::1/64".parse()?).await?;
  let first = Flowspec::try_from_components(Ipv6, [Component::DstPort(Op::eq(80).into())])?;
  let second = Flowspec::try_from_components(Ipv6, [Component::DstPort(Op::eq(443).into())])?;
  let old = kernel.apply(&first, None, &redirect_to("fd29::2".parse()?)).await?;
  let rules = table_rules(Ipv6, &name).await?;
  let chain = action_chain(&rules[&name][0].expr);
  assert_eq!(*rules[chain][0].expr, redirect_rule(table));

  pin_action_chain(&name, chain).await?;
  kernel.remove(&old).await;
  assert_eq!(table_rules(Ipv6, &name).await?[&name], rules[&name]);
  assert!(get_ip_route(&handle, IpVersion::V6, table).await?.is_empty());

  let new = kernel.apply(&second, None, &redirect_to("fd29::3".parse()?)).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert!(get_ip_route(&handle, IpVersion::V6, table).await?.is_empty());
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table + 1).await?.len(), 1);
  kernel.remove(&new).await;

  // Cleanup must still run with no active forwarding entries left.
  unpin_action_chain(&name).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(table_rules(Ipv6, &name).await?, BTreeMap::from([(name, vec![])]));
  let rule = make_ip_rule_mark(IpVersion::V6, 100, table, table);
  assert!(!get_ip_rule(&handle, IpVersion::V6).await?.contains(&rule));
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_rule_handles_are_scoped_to_family() -> anyhow::Result<()> {
  let (mut kernel, _, name) = redirect_kernel(0xffff00d0).await?;
  let v4 = Flowspec::try_from_components(Ipv4, [Component::DstPrefix("192.0.2.0/24".parse()?, 0)])?;
  let v6 = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8::/32".parse()?, 0)])?;
  let info = redirect_to(Ipv6Addr::UNSPECIFIED);
  let first = kernel.apply(&v6, None, &info).await?;
  let second = kernel.apply(&v4, Some(&first), &info).await?;
  assert_eq!(first.rules, second.rules);
  assert_ne!(first, second);
  let original = table_rules(Ipv6, &name).await?;
  let replacement = kernel.apply(&v4, Some(&second), &info).await?;
  kernel.remove(&second).await;
  assert_eq!(table_rules(Ipv4, &name).await?.len(), 2);
  kernel.remove(&replacement).await;
  assert_eq!(table_rules(Ipv4, &name).await?.len(), 1);
  assert_eq!(table_rules(Ipv6, &name).await?, original);
  kernel.terminate().await;
  for afi in [Ipv4, Ipv6] {
    assert!(table_rules(afi, &name).await?.is_empty());
  }
  Ok(())
}

fn with_actions(actions: impl IntoIterator<Item = TrafficFilterAction>) -> RouteInfo<'static> {
  let mut info = RouteInfo::default();
  for action in actions {
    match action.into_ext_comm() {
      either::Either::Left(comm) => info.ext_comm.insert(comm),
      either::Either::Right(comm) => info.ipv6_ext_comm.insert(comm),
    };
  }
  info
}

#[apply(test_local!)]
async fn test_copy_packets() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  use nix::sys::socket::{AddressFamily, LinkAddr, SockFlag, SockProtocol, SockType, bind, recvfrom, socket};
  use std::os::fd::AsRawFd;
  use tokio::net::UdpSocket;

  let table_id = 0xffff00e0;
  let (mut kernel, name) = hooked_kernel(table_id).await?;
  let (conn, handle, _) = rtnetlink::new_connection()?;
  tokio::spawn(conn);
  for (afi, local, network, target) in [
    (Ipv4, "127.0.0.71", "198.18.14.1/24", "198.18.14.2"),
    (Ipv6, "::1", "fd1e::1/64", "fd1e::2"),
  ] {
    let target = target.parse()?;
    let link = create_dummy_link(&handle, network.parse()?).await?;
    handle
      .neighbours()
      .add(link, target)
      .link_local_address(&[2, 0, 0, 0, 0, 2])
      .execute()
      .await?;
    let tap = socket(
      AddressFamily::Packet,
      SockType::Raw,
      SockFlag::SOCK_NONBLOCK,
      SockProtocol::EthAll,
    )?;
    // Exclude loopback traffic from concurrent packet tests.
    let link_addr = nix::ifaddrs::getifaddrs()?
      .filter_map(|iface| iface.address?.as_link_addr().copied())
      .find(|addr| addr.ifindex() == link as usize)
      .expect("missing dummy link address");
    bind(tap.as_raw_fd(), &link_addr)?;
    let udp = UdpSocket::bind((local.parse::<IpAddr>()?, 0)).await?;
    let addr = udp.local_addr()?;
    // Both source and destination match the port. Only one copy should leave.
    let spec = Flowspec::try_from_components(afi, [
      Component::DstPrefix(addr.ip().into(), 0),
      Component::Protocol(Op::eq(17).into()),
      Component::Port(Op::eq(addr.port().into()).into()),
    ])?;
    let copy = RedirectToIp { ip: target, copy: true };
    let drop = TrafficRatePackets { desc: 0, rate: 0. };
    let pass = kernel.apply(&spec, None, &with_actions([copy])).await?;
    udp.send_to(b"copy-accept", addr).await?;
    kernel.remove(&pass).await;
    let blocked = kernel.apply(&spec, None, &with_actions([copy, drop])).await?;
    udp.send_to(b"copy-drop", addr).await?;
    kernel.remove(&blocked).await;
    let next = kernel.apply(&spec, None, &with_actions([drop])).await?;
    let info = with_actions([copy, TrafficAction { terminal: false, sample: false }]);
    let continuing = kernel.apply(&spec, Some(&next), &info).await?;
    udp.send_to(b"copy-continue", addr).await?;
    assert_no_redirect_resources(&handle, table_id).await?;
    kernel.remove(&continuing).await;
    kernel.remove(&next).await;
    assert_eq!(table_rules(afi, &name).await?.len(), 1);

    // A marker sent after withdrawal bounds the receive check without sleeps.
    udp.send_to(b"marker", addr).await?;
    for expected in [b"copy-accept".as_slice(), b"marker"] {
      let mut buf = [0; 64];
      let len = tokio::time::timeout(Duration::from_secs(1), udp.recv(&mut buf)).await??;
      assert_eq!(&buf[..len], expected);
    }

    let payloads = [b"copy-accept".as_slice(), b"copy-drop", b"copy-continue", b"marker"];
    let mut copies = Vec::new();
    let mut frame = [0; 2048];
    loop {
      match recvfrom::<LinkAddr>(tap.as_raw_fd(), &mut frame) {
        Ok((n, Some(src))) if src.ifindex() == link as usize && src.pkttype() == libc::PACKET_OUTGOING => {
          if let Some(payload) = payloads.iter().find(|p| frame[..n].ends_with(p)) {
            copies.push(*payload);
          }
        }
        Ok(_) => {}
        Err(nix::errno::Errno::EAGAIN) => break,
        Err(error) => return Err(error.into()),
      }
    }
    assert_eq!(copies, payloads[..3], "{afi}");
    remove_link(&handle, link).await?;
  }
  kernel.terminate().await;
  Ok(())
}

fn copy_rule(ip: IpAddr) -> Vec<Statement<'static>> {
  vec![Statement::Dup(nftables::stmt::Dup {
    addr: expr::Expression::String(ip.to_string().into()),
    dev: None,
  })]
}

#[apply(test_local!)]
async fn test_copy_target_failover() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  let table_id = 0xffff00f0;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let dst = "172.30.0.0/16";
  let spec = Flowspec::try_from_components(Ipv4, [Component::DstPrefix(dst.parse()?, 0)])?;
  let redirect = "198.18.15.2".parse()?;
  let backup = "198.18.16.2".parse()?;
  let preferred = "198.18.17.2".parse()?;
  let info = with_actions([
    RedirectToIp { ip: preferred, copy: true },
    RedirectToIp { ip: backup, copy: true },
    RedirectToIp { ip: "224.0.0.1".parse()?, copy: true },
    RedirectToIp { ip: redirect, copy: false },
    TrafficRateBytes { desc: 0, rate: 1000. },
  ]);
  let link = create_dummy_link(&handle, "198.18.15.1/24".parse()?).await?;
  let id = kernel.apply(&spec, None, &info).await?;
  // Consume the first timer tick so it can't mask a missed link event.
  process_until(&mut kernel, KernelEvent::Rescan).await?;
  let initial = table_rules(Ipv4, &name).await?;
  let chain = action_chain(&initial[&name][0].expr);
  let check = async |head: Vec<Statement<'static>>| -> anyhow::Result<()> {
    let current = table_rules(Ipv4, &name).await?;
    assert_eq!(current[&name], initial[&name]);
    assert_eq!(*current[chain][0].expr, head);
    assert_eq!(current[chain][1..], initial[chain][1..]);
    Ok(())
  };
  check(redirect_rule(table_id)).await?;

  // A copy becoming reachable displaces a working redirect.
  let low = create_dummy_link(&handle, "198.18.16.1/24".parse()?).await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged("198.18.16.0/24".parse()?)).await?;
  check(copy_rule(backup)).await?;
  assert_no_redirect_resources(&handle, table_id).await?;

  // Policy changes matter even while no redirect table is allocated.
  let high = RouteMessageBuilder::<Ipv4Addr>::new()
    .destination_prefix("198.18.17.2".parse()?, 32)
    .scope(RouteScope::Link)
    .output_interface(low)
    .build();
  handle.route().add(high.clone()).execute().await?;
  kernel.process(KernelEvent::TargetsChanged(IpPrefix::V4_ALL)).await?;
  check(copy_rule(preferred)).await?;
  let active = table_rules(Ipv4, &name).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(table_rules(Ipv4, &name).await?, active);
  handle.route().del(high).execute().await?;
  process_until(&mut kernel, KernelEvent::RouteDeleted {
    table_id: RouteHeader::RT_TABLE_MAIN.into(),
    prefix: preferred.into(),
  })
  .await?;
  check(copy_rule(backup)).await?;

  // Link down can remove the connected route without RTM_DELROUTE.
  let link_msg = || LinkMessageBuilder::<LinkUnspec>::new().index(low);
  handle.link().set(link_msg().down().build()).execute().await?;
  process_until(&mut kernel, KernelEvent::Rescan).await?;
  check(redirect_rule(table_id)).await?;
  handle.link().set(link_msg().up().build()).execute().await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged("198.18.16.0/24".parse()?)).await?;
  check(copy_rule(backup)).await?;

  remove_link(&handle, low).await?;
  process_until(&mut kernel, KernelEvent::Rescan).await?;
  check(redirect_rule(table_id)).await?;
  let routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  assert_eq!(routes.len(), 1);
  assert!(routes[0].attributes.contains(&RouteAttribute::Gateway(redirect.into())));

  remove_link(&handle, link).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(table_rules(Ipv4, &name).await?[chain], initial[chain][1..]);
  let low = create_dummy_link(&handle, "198.18.16.1/24".parse()?).await?;
  kernel.process(KernelEvent::Rescan).await?;
  check(copy_rule(backup)).await?;
  kernel.remove(&id).await;
  assert!(get_ip_route(&handle, IpVersion::V4, table_id).await?.is_empty());
  assert_eq!(table_rules(Ipv4, &name).await?.len(), 1);
  kernel.terminate().await;
  remove_link(&handle, low).await?;
  Ok(())
}

async fn rename_chain(name: &str, from: &str, to: &str) -> anyhow::Result<()> {
  let status = tokio::process::Command::new("nft")
    .args(["rename", "chain", "ip6", name, from, to])
    .status()
    .await?;
  anyhow::ensure!(status.success());
  Ok(())
}

#[apply(test_local!)]
async fn test_copy_activation_failure_keeps_fallback() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  let table_id = 0xffff0100;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:10::/48".parse()?, 0)])?;
  let target = "fd20::2".parse()?;
  let info = with_actions([
    RedirectToIp { ip: target, copy: true },
    RedirectToIp { ip: "fd20::3".parse()?, copy: false },
    TrafficRatePackets { desc: 0, rate: 0. },
  ]);
  let id = kernel.apply(&spec, None, &info).await?;
  let initial = table_rules(Ipv6, &name).await?;
  let chain = action_chain(&initial[&name][0].expr);
  assert_eq!(*initial[chain][0].expr, [DROP]);

  // Both targets now resolve, but nft cannot install the copy.
  let link = create_dummy_link(&handle, "fd20::1/64".parse()?).await?;
  rename_chain(&name, chain, "hidden").await?;
  assert!(matches!(
    kernel.process(KernelEvent::Rescan).await,
    Err(KernelError::Nftables(_))
  ));
  rename_chain(&name, "hidden", chain).await?;
  assert_eq!(table_rules(Ipv6, &name).await?, initial);
  assert_no_redirect_resources(&handle, table_id).await?;
  kernel.process(KernelEvent::Rescan).await?;
  let active = table_rules(Ipv6, &name).await?;
  assert_eq!(*active[chain][0].expr, copy_rule(target));
  assert_eq!(active[chain][1..], initial[chain]);
  kernel.remove(&id).await;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
#[test_case(81, TrafficFilterAction::TrafficRateBytes { desc: 0, rate: 1. }; "bytes")]
#[test_case(82, TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0.1 }; "packets")]
async fn test_port_alternatives_share_rate_limit(host: u8, rate: TrafficFilterAction) -> anyhow::Result<()> {
  use tokio::net::UdpSocket;

  let ip = Ipv4Addr::new(127, 0, 0, host);
  let matching = UdpSocket::bind((ip, 0)).await?;
  let other = UdpSocket::bind((ip, 0)).await?;
  let dst = matching.local_addr()?;
  let (mut kernel, name) = output_kernel(0xffff0160, Ipv4, &format!("ip daddr {ip}")).await?;
  let initial = table_rules(Ipv4, &name).await?;
  let spec = Flowspec::try_from_components(Ipv4, [Component::Port(Op::eq(dst.port().into()).into())])?;
  let id = kernel.apply(&spec, None, &with_actions([rate])).await?;

  // Drain the bucket through the destination port, allowing for the initial
  // burst.
  let packet = [0u8; 1500 - 20 - 8];
  other.send_to(&packet, dst).await?;
  let mut sent = 1;
  loop {
    match other.send_to(&packet, dst).await {
      Err(error) if error.raw_os_error() == Some(libc::EPERM) => break,
      Err(error) => return Err(error.into()),
      Ok(_) => sent += 1,
    }
    assert!(sent < 16, "rate limit did not take effect");
  }
  // The same port now matches on the source side.
  let result = matching.send_to(&packet, other.local_addr()?).await;
  assert_eq!(
    result.expect_err("source port got a separate bucket").raw_os_error(),
    Some(libc::EPERM)
  );

  kernel.remove(&id).await;
  assert_eq!(table_rules(Ipv4, &name).await?, initial);
  close_output_kernel(kernel, Ipv4, &name).await
}

#[apply(test_local!)]
async fn test_ipv6_fragment_rate_limits() -> anyhow::Result<()> {
  use TrafficFilterAction::*;

  let (mut kernel, _, name) = redirect_kernel(0xffff0170).await?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::Fragment(Op::not_any(Op::IS_FRAG).into())])?;
  let info = with_actions([TrafficRateBytes { desc: 0, rate: 1500. }, TrafficRatePackets {
    desc: 0,
    rate: 10.,
  }]);
  kernel.apply(&spec, None, &info).await?;
  let rules = table_rules(Ipv6, &name).await?;
  let parent = &rules[&name];
  // Packets without a fragment header and those with offset zero share both
  // limits.
  assert_eq!(parent.len(), 2);
  let chain = action_chain(&parent[0].expr);
  assert_eq!(action_chain(&parent[1].expr), chain);
  let actions = &rules[chain];
  assert_eq!(actions.len(), 3);
  for (rule, rate) in [(&actions[0], 1500), (&actions[1], 10)] {
    let [Statement::Limit(limit), DROP] = rule.expr.as_ref() else {
      panic!("expected rate limit and drop: {rule:?}");
    };
    assert_eq!(limit.rate, rate);
    assert_eq!(limit.inv, Some(true));
  }
  assert_eq!(*actions[2].expr, [ACCEPT]);
  kernel.terminate().await;
  assert!(table_rules(Ipv6, &name).await?.is_empty());
  Ok(())
}

#[apply(test_local!)]
async fn test_port_fallback_runs_once() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  use nftables::stmt::Counter;
  use tokio::net::UdpSocket;

  let (mut kernel, name) = hooked_kernel(0xffff0070).await?;
  let ip = Ipv4Addr::new(127, 0, 0, 70);
  let matching = UdpSocket::bind((ip, 0)).await?;
  let other = UdpSocket::bind((ip, 0)).await?;
  let port = matching.local_addr()?.port();
  let spec = Flowspec::try_from_components(Ipv4, [
    Component::DstPrefix(IpAddr::V4(ip).into(), 0),
    Component::Port(Op::eq(port.into()).into()),
  ])?;
  let info = RouteInfo {
    ext_comm: [
      RedirectToIp { ip: Ipv4Addr::UNSPECIFIED.into(), copy: false },
      TrafficRateBytes { desc: 0, rate: 100000. },
      TrafficAction { terminal: false, sample: false },
    ]
    .into_iter()
    .map(|a| a.into_ext_comm().left().unwrap())
    .collect(),
    ..Default::default()
  };
  kernel.apply(&spec, None, &info).await?;
  let rules = table_rules(Ipv4, &name).await?;
  let chain = action_chain(&rules[&name][0].expr);
  // Count visits to the fallback and to the next rule in the parent chain.
  let status = tokio::process::Command::new("nft")
    .arg(format!(
      "insert rule ip {name} {chain} counter; add rule ip {name} {name} ip daddr {ip} counter"
    ))
    .status()
    .await?;
  assert!(status.success());
  for src in [&matching, &other] {
    for dst in [&matching, &other] {
      src.send_to(&[1], dst.local_addr()?).await?;
      tokio::time::timeout(Duration::from_secs(1), dst.recv(&mut [0])).await??;
    }
  }
  let table = get_current_ruleset_with_args_async(DEFAULT_NFT, ["-n", "list", "table", "ip", &name]).await?;
  let mut counts = BTreeMap::new();
  for item in table.objects.iter() {
    if let NfObject::ListObject(NfListObject::Rule(rule)) = item
      && let Some(Statement::Counter(Counter::Anonymous(Some(counter)))) = rule.expr.last()
    {
      counts.insert(rule.chain.as_ref(), counter.packets.unwrap());
    }
  }
  kernel.terminate().await;
  assert_eq!(counts[chain], 3); // source, destination, or both
  assert_eq!(counts[name.as_str()], 4);
  Ok(())
}

#[apply(test_local!)]
async fn test_byte_rate_fallback_bucket() -> anyhow::Result<()> {
  use tokio::net::UdpSocket;

  let (mut kernel, _) = hooked_kernel(0xffff0090).await?;
  let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await?;
  let addr = socket.local_addr()?;
  let spec = Flowspec::try_from_components(Ipv6, [
    Component::DstPrefix(addr.ip().into(), 0),
    Component::Protocol(Op::eq(17).into()),
    Component::DstPort(Op::eq(addr.port().into()).into()),
  ])?;
  for rate in [0.01, 1000.125] {
    let mut info = redirect_to(Ipv6Addr::UNSPECIFIED);
    let action = TrafficFilterAction::TrafficRateBytes { desc: 0, rate };
    info.ext_comm.insert(action.into_ext_comm().left().unwrap());
    let id = kernel.apply(&spec, None, &info).await?;

    // The first 1500-byte IPv6 packet should drain the bucket. A marker
    // after withdrawal lets us check that only the second packet was dropped.
    socket.send_to(&[1; 1500 - 40 - 8], addr).await?;
    socket.send_to(&[2; 1500 - 40 - 8], addr).await?;
    kernel.remove(&id).await;
    socket.send_to(&[3], addr).await?;
    for expected in [1, 3] {
      let mut buf = [0];
      tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut buf)).await??;
      assert_eq!(buf, [expected], "rate {rate} bytes/s");
    }
  }
  kernel.terminate().await;
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_fractional_fallback_rates() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  let table_id = 0xffff0080;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "fd18::1/64".parse()?).await?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:8::/48".parse()?, 0)])?;
  let mut info = redirect_to("fd18::2".parse()?);
  for action in [TrafficRateBytes { desc: 0, rate: 0.01 }, TrafficRatePackets {
    desc: 0,
    rate: 0.25,
  }] {
    info.ext_comm.insert(action.into_ext_comm().left().unwrap());
  }
  kernel.apply(&spec, None, &info).await?;
  let active = table_rules(Ipv6, &name).await?;
  let chain = action_chain(&active[&name][0].expr);
  assert_eq!(*active[chain][0].expr, redirect_rule(table_id));
  let fallback = &active[chain][1..];
  for (rule, rate, per) in [(&fallback[0], 36, "hour"), (&fallback[1], 15, "minute")] {
    let [Statement::Limit(limit), DROP] = rule.expr.as_ref() else {
      panic!("expected rate limit and drop: {rule:?}");
    };
    assert_eq!(limit.rate, rate);
    assert_eq!(limit.per.as_deref(), Some(per));
    assert_eq!(limit.inv, Some(true));
  }
  remove_link(&handle, link).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(table_rules(Ipv6, &name).await?[chain], fallback);
  kernel.terminate().await;
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_activation_retry() -> anyhow::Result<()> {
  let table_id = 0xffff0060;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let prefix: IpPrefix = "2001:db8:7::/48".parse()?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix(prefix, 0)])?;
  kernel.apply(&spec, None, &redirect_to("fd14::2".parse()?)).await?;
  let initial = table_rules(Ipv6, &name).await?;
  let chain = action_chain(&initial[&name][0].expr);

  // Hide the action chain so marking fails after the forwarding route succeeds.
  let link = create_dummy_link(&handle, "fd14::1/64".parse()?).await?;
  rename_chain(&name, chain, "hidden").await?;
  assert!(matches!(
    kernel.process(KernelEvent::Rescan).await,
    Err(KernelError::Nftables(_))
  ));
  rename_chain(&name, "hidden", chain).await?;
  assert_eq!(table_rules(Ipv6, &name).await?, initial);
  let installed = get_ip_route(&handle, IpVersion::V6, table_id).await?;
  assert_eq!(installed[0].header.kind, RouteType::Unicast);
  let forwarding = RouteMessageBuilder::<IpAddr>::new()
    .table_id(table_id)
    .destination_prefix(prefix.prefix(), prefix.len())?
    .build();
  handle.route().del(forwarding).execute().await?;

  // A target notification can arrive before either a rescan or the
  // deletion event. Reinstall the route before enabling the mark.
  kernel.fail_next_route_install();
  assert!(matches!(
    kernel.process(KernelEvent::TargetsChanged("fd14::/64".parse()?)).await,
    Err(KernelError::RtNetlink(NetlinkError(_)))
  ));
  assert_eq!(table_rules(Ipv6, &name).await?, initial);
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table_id).await?, installed);
  assert_eq!(*table_rules(Ipv6, &name).await?[chain][0].expr, redirect_rule(table_id));
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_reachability() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  let table_id = 0xffff0030;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "203.0.113.254/24".parse()?).await?;
  let target: Ipv4Addr = "198.51.100.7".parse()?;
  let target_prefix = IpPrefix::from(IpAddr::V4(target));
  let spec = Flowspec::try_from_components(Ipv4, [
    Component::DstPrefix("172.29.0.0/16".parse()?, 0),
    Component::Port(Op::eq(443).into()),
  ])?;
  let info = RouteInfo {
    ext_comm: [
      RedirectToIp { ip: target.into(), copy: false },
      TrafficRateBytes { desc: 0, rate: 1000. },
      TrafficAction { terminal: false, sample: false },
    ]
    .into_iter()
    .map(|a| a.into_ext_comm().left().unwrap())
    .collect(),
    ..Default::default()
  };
  let id = kernel.apply(&spec, None, &info).await?;
  let initial = table_rules(Ipv4, &name).await?;
  assert_eq!(initial.len(), 2);
  let parent = &initial[&name];
  assert_eq!(parent.len(), 2);
  assert_eq!(id.afi, Ipv4);
  assert_eq!(id.rules, parent.iter().map(|rule| rule.handle.unwrap()).collect());
  let chain = action_chain(&parent[0].expr);
  assert_eq!(chain, action_chain(&parent[1].expr));
  let fallback = &initial[chain];
  assert_eq!(fallback.len(), 1);
  assert_eq!(*fallback[0].expr, [make_limit(true, 1000, "bytes", "second"), DROP]);
  let route = |gateway| {
    RouteMessageBuilder::<Ipv4Addr>::new()
      .destination_prefix(target, 32)
      .output_interface(link)
      .gateway(gateway)
      .build()
  };
  handle.route().add(route("203.0.113.1".parse()?)).execute().await?;
  // Failed activation must leave the fallback intact and the route retryable.
  kernel.fail_next_route_install();
  assert!(matches!(
    kernel.process(KernelEvent::Rescan).await,
    Err(KernelError::RtNetlink(NetlinkError(_)))
  ));
  assert_eq!(table_rules(Ipv4, &name).await?, initial);

  process_until(&mut kernel, KernelEvent::TargetsChanged(target_prefix)).await?;
  let installed = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  assert_eq!(installed[0].header.kind, RouteType::Unicast);
  let active = table_rules(Ipv4, &name).await?;
  assert_eq!(active[&name], *parent);
  assert_eq!(*active[chain][0].expr, redirect_rule(table_id));
  assert_eq!(active[chain][1..], *fallback);

  // Changing only the gateway must leave every nftables handle intact.
  let gw = "203.0.113.2".parse::<Ipv4Addr>()?;
  handle.route().add(route(gw)).replace().execute().await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged(target_prefix)).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(table_rules(Ipv4, &name).await?, active);
  let routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  assert!(routes[0].attributes.contains(&RouteAttribute::Gateway(gw.into())));

  // A deleted forwarding route must be repaired even if the next hop is
  // unchanged.
  let forwarding = RouteMessageBuilder::<Ipv4Addr>::new()
    .table_id(table_id)
    .destination_prefix("172.29.0.0".parse()?, 16)
    .build();
  handle.route().del(forwarding.clone()).execute().await?;
  let deleted = KernelEvent::RouteDeleted { table_id, prefix: spec.dst_prefix() };
  process_until(&mut kernel, deleted).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V4, table_id).await?, routes);
  assert_eq!(table_rules(Ipv4, &name).await?, active);

  // Leave the deletion notification queued. A scan alone must repair the route.
  handle.route().del(forwarding.clone()).execute().await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V4, table_id).await?, routes);
  assert_eq!(table_rules(Ipv4, &name).await?, active);

  // If the gateway changes back after a failed update, the cached attributes
  // match again, but the forwarding route may no longer exist.
  handle.route().del(forwarding).execute().await?;
  handle.route().add(route("203.0.113.1".parse()?)).replace().execute().await?;
  kernel.fail_next_route_install();
  assert!(kernel.process(KernelEvent::Rescan).await.is_err());
  assert_eq!(table_rules(Ipv4, &name).await?, initial);
  handle.route().add(route(gw)).replace().execute().await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V4, table_id).await?, routes);
  assert_eq!(*table_rules(Ipv4, &name).await?[chain][0].expr, redirect_rule(table_id));

  handle.route().del(route(gw)).execute().await?;
  let deleted = KernelEvent::RouteDeleted { table_id: RouteHeader::RT_TABLE_MAIN.into(), prefix: target_prefix };
  process_until(&mut kernel, deleted).await?;
  assert_eq!(table_rules(Ipv4, &name).await?, initial);
  assert_no_redirect_resources(&handle, table_id).await?;

  // Replacement installs the new jumps before withdrawing the old ones.
  let replacement = kernel.apply(&spec, Some(&id), &info).await?;
  kernel.remove(&id).await;
  let replaced = table_rules(Ipv4, &name).await?;
  assert_eq!(replaced.len(), 2);
  assert!(!replaced.contains_key(chain));
  assert_eq!(
    replacement.rules,
    replaced[&name].iter().map(|r| r.handle.unwrap()).collect()
  );
  kernel.terminate().await;
  assert!(table_rules(Ipv4, &name).await?.is_empty());
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_target_failover() -> anyhow::Result<()> {
  use TrafficFilterAction::*;
  let table_id = 0xffff00b0;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "198.18.10.1/24".parse()?).await?;
  let dst = "172.30.0.0/16";
  let spec = Flowspec::try_from_components(Ipv4, [Component::DstPrefix(dst.parse()?, 0)])?;
  let mut info = RouteInfo::default();
  let backup = "198.18.10.2".parse::<Ipv4Addr>()?;
  let preferred = "198.18.11.2".parse::<Ipv4Addr>()?;
  for ip in [preferred, "224.0.0.1".parse()?, backup] {
    let action = RedirectToIp { ip: ip.into(), copy: false };
    info.ext_comm.insert(action.into_ext_comm().left().unwrap());
  }
  let drop = TrafficRateBytes { desc: 0, rate: 0. };
  info.ext_comm.insert(drop.into_ext_comm().left().unwrap());
  let id = kernel.apply(&spec, None, &info).await?;
  let parent = get_nft_stmts(Ipv4, &name, &name).await?;
  check_redirect(&name, &parent[0], dst, Some(table_id), DROP).await?;
  let active = table_rules(Ipv4, &name).await?;
  let check_gateway = async |ip: Ipv4Addr| -> anyhow::Result<()> {
    let routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
    assert_eq!(routes.len(), 1);
    assert!(
      routes[0].attributes.contains(&RouteAttribute::Gateway(ip.into())),
      "expected {ip}, got {routes:?}"
    );
    Ok(())
  };
  check_gateway(backup).await?;

  // A change to an unselected target can change the preferred route.
  let route = RouteMessageBuilder::<Ipv4Addr>::new()
    .destination_prefix(preferred, 32)
    .scope(RouteScope::Link)
    .output_interface(link)
    .build();
  let prefix = IpPrefix::from(IpAddr::V4(preferred));
  handle.route().add(route.clone()).execute().await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged(prefix)).await?;
  check_gateway(preferred).await?;
  handle.route().del(route).execute().await?;
  process_until(&mut kernel, KernelEvent::RouteDeleted {
    table_id: RouteHeader::RT_TABLE_MAIN.into(),
    prefix,
  })
  .await?;
  check_gateway(backup).await?;
  assert_eq!(table_rules(Ipv4, &name).await?, active);

  remove_link(&handle, link).await?;
  kernel.process(KernelEvent::Rescan).await?;
  check_redirect(&name, &parent[0], dst, None, DROP).await?;
  assert_no_redirect_resources(&handle, table_id).await?;

  // An inverted mark can change unmarked lookups even when the mark,
  // priority and table look like a redirect rule for a higher table ID.
  let policy_table = table_id + 1;
  let link = create_dummy_link(&handle, "198.18.13.1/24".parse()?).await?;
  let gateway = "198.18.13.2".parse()?;
  let route = RouteMessageBuilder::<Ipv4Addr>::new()
    .destination_prefix(backup, 32)
    .table_id(policy_table)
    .output_interface(link)
    .gateway(gateway)
    .build();
  handle.route().add(route).execute().await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged(IpAddr::V4(backup).into())).await?;
  assert_no_redirect_resources(&handle, table_id).await?;
  let mut policy = make_ip_rule_mark(IpVersion::V4, 100, policy_table, policy_table);
  policy.header.flags = rtnetlink::packet_route::rule::RuleFlags::Invert;
  let mut rule = handle.rule().add().v4();
  *rule.message_mut() = policy.clone();
  rule.execute().await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged(IpPrefix::V4_ALL)).await?;
  check_gateway(gateway).await?;
  check_redirect(&name, &parent[0], dst, Some(table_id), DROP).await?;
  handle.rule().del(policy).execute().await?;
  process_until(&mut kernel, KernelEvent::TargetsChanged(IpPrefix::V4_ALL)).await?;
  check_redirect(&name, &parent[0], dst, None, DROP).await?;
  assert_no_redirect_resources(&handle, table_id).await?;
  kernel.remove(&id).await;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_failed_preferred_target_preserves_default_route() -> anyhow::Result<()> {
  use futures::StreamExt;
  use rtnetlink::packet_core::NetlinkPayload::InnerMessage;
  use rtnetlink::packet_route::RouteNetlinkMessage::{DelRoute, NewRoute};

  let table_id = 0xffff01a0;
  let (mut kernel, handle, _) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "fd26::1/64".parse()?).await?;
  let backup = "fd26::2".parse::<Ipv6Addr>()?;
  let preferred = "fd27::2".parse::<Ipv6Addr>()?;
  let info =
    with_actions([backup, preferred].map(|ip| TrafficFilterAction::RedirectToIp { ip: ip.into(), copy: false }));
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPort(Op::eq(80).into())])?;
  kernel.apply(&spec, None, &info).await?;
  let routes = get_ip_route(&handle, IpVersion::V6, table_id).await?;
  assert_eq!(routes.len(), 1);
  assert!(routes[0].attributes.contains(&RouteAttribute::Gateway(backup.into())));

  // The preferred target resolves, but its off-link gateway cannot be
  // installed on the redirect route without the onlink flag.
  let route = RouteMessageBuilder::<Ipv6Addr>::new()
    .destination_prefix(preferred, 128)
    .output_interface(link)
    .gateway("fd28::2".parse()?)
    .onlink()
    .build();
  handle.route().add(route.clone()).execute().await?;
  let (monitor, _, mut events) = rtnetlink::new_multicast_connection(&[rtnetlink::MulticastGroup::Ipv6Route])?;
  tokio::spawn(monitor);
  kernel.process(KernelEvent::TargetsChanged(IpPrefix::V6_ALL)).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table_id).await?, routes);

  // Use deletion of the target as a barrier on the same notification stream.
  // Replacing the working default would trigger another refresh indefinitely.
  handle.route().del(route).execute().await?;
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let (msg, _) = events.next().await.unwrap();
      match msg.payload {
        InnerMessage(NewRoute(route)) => assert!(!route.attributes.contains(&RouteAttribute::Table(table_id))),
        InnerMessage(DelRoute(route)) if route.attributes.contains(&RouteAttribute::Destination(preferred.into())) => {
          break;
        }
        _ => {}
      }
    }
  })
  .await?;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_target_mixed_families() -> anyhow::Result<()> {
  let table_id = 0xffff00c0;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link4 = create_dummy_link(&handle, "198.18.12.1/24".parse()?).await?;
  let dst = "172.31.0.0/16";
  let spec = Flowspec::try_from_components(Ipv4, [Component::DstPrefix(dst.parse()?, 0)])?;
  let v4: Ipv4Addr = "198.18.12.2".parse()?;
  let v6: Ipv6Addr = "fd19::2".parse()?;
  let info = with_actions([
    TrafficFilterAction::RedirectToIp { ip: v4.into(), copy: false },
    TrafficFilterAction::RedirectToIp { ip: v6.into(), copy: false },
    TrafficFilterAction::RedirectToIp { ip: v6.into(), copy: true },
  ]);
  kernel.apply(&spec, None, &info).await?;
  let active = table_rules(Ipv4, &name).await?;
  let routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  assert_eq!(routes.len(), 1);
  assert!(routes[0].attributes.contains(&RouteAttribute::Gateway(v4.into())));

  // The preferred IPv6 target now resolves. A failed installation must
  // leave the usable IPv4 redirect active, with a retry on the next scan.
  let link6 = create_dummy_link(&handle, "fd19::1/64".parse()?).await?;
  kernel.fail_next_route_install();
  kernel.process(KernelEvent::TargetsChanged(IpPrefix::V6_ALL)).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V4, table_id).await?, routes);
  assert_eq!(table_rules(Ipv4, &name).await?, active);
  kernel.process(KernelEvent::Rescan).await?;
  let preferred = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  assert_eq!(preferred.len(), 1);
  assert!(preferred[0].attributes.contains(&RouteAttribute::Via(RouteVia::Inet6(v6))));

  remove_link(&handle, link6).await?;
  kernel.process(KernelEvent::TargetsChanged("fd19::/64".parse()?)).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V4, table_id).await?, routes);
  assert_eq!(table_rules(Ipv4, &name).await?, active);
  kernel.terminate().await;
  remove_link(&handle, link4).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_ipv4_redirect_via_ipv6_gateway() -> anyhow::Result<()> {
  let table_id = 0xffff0180;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "fd21::1/64".parse()?).await?;
  let gateway: Ipv6Addr = "fd21::2".parse()?;
  let target: Ipv6Addr = "fd22::2".parse()?;
  let route = RouteMessageBuilder::<Ipv6Addr>::new()
    .destination_prefix(target, 128)
    .output_interface(link)
    .gateway(gateway)
    .build();
  handle.route().add(route).execute().await?;

  let spec = Flowspec::try_from_components(Ipv4, [Component::DstPrefix("192.0.2.0/24".parse()?, 0)])?;
  kernel.apply(&spec, None, &redirect_to(target)).await?;
  let routes = get_ip_route(&handle, IpVersion::V4, table_id).await?;
  assert_eq!(routes.len(), 1);
  assert!(routes[0].attributes.contains(&RouteAttribute::Via(RouteVia::Inet6(gateway))));
  assert!(routes[0].attributes.contains(&RouteAttribute::Oif(link)));
  let rules = table_rules(Ipv4, &name).await?;
  let chain = action_chain(&rules[&name][0].expr);
  assert_eq!(*rules[chain][0].expr, redirect_rule(table_id));

  // The policy rule belongs to the packet family, even when the target is IPv6.
  process_until(&mut kernel, KernelEvent::Rescan).await?;
  let rule = make_ip_rule_mark(IpVersion::V4, 100, table_id, table_id);
  handle.rule().del(rule.clone()).execute().await?;

  process_until(&mut kernel, KernelEvent::ManagedRuleDeleted { afi: Ipv4, table_id }).await?;
  assert!(get_ip_rule(&handle, IpVersion::V4).await?.contains(&rule));
  assert_eq!(get_ip_route(&handle, IpVersion::V4, table_id).await?, routes);
  assert_eq!(table_rules(Ipv4, &name).await?, rules);

  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_redirect_refresh_failure() -> anyhow::Result<()> {
  let table_id = 0xffff0050;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let old_link = create_dummy_link(&handle, "fd13::1/64".parse()?).await?;
  let first = "2001:db8:5::/48";
  let second = "2001:db8:6::/48";
  for (prefix, target) in [(first, "fd13::2"), (second, "fd13::102")] {
    let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix(prefix.parse()?, 0)])?;
    let mut info = redirect_to(target.parse()?);
    let drop = TrafficFilterAction::TrafficRateBytes { desc: 0, rate: 0. };
    info.ext_comm.insert(drop.into_ext_comm().left().unwrap());
    kernel.apply(&spec, None, &info).await?;
  }
  let parent = get_nft_stmts(Ipv6, &name, &name).await?;
  check_redirect(&name, &parent[0], first, Some(table_id), DROP).await?;
  check_redirect(&name, &parent[1], second, Some(table_id), DROP).await?;

  // Linux removes both forwarding routes. Only the first target is still
  // reachable.
  remove_link(&handle, old_link).await?;
  let link = create_dummy_link(&handle, "fd13::1/120".parse()?).await?;
  kernel.fail_next_route_install();
  let event = KernelEvent::TargetsChanged("fd13::/64".parse()?);
  assert!(matches!(
    kernel.process(event).await,
    Err(KernelError::RtNetlink(NetlinkError(_)))
  ));
  check_redirect(&name, &parent[0], first, None, DROP).await?;
  check_redirect(&name, &parent[1], second, None, DROP).await?;
  assert!(get_ip_route(&handle, IpVersion::V6, table_id).await?.is_empty());

  kernel.process(KernelEvent::Rescan).await?;
  check_redirect(&name, &parent[0], first, Some(table_id), DROP).await?;
  check_redirect(&name, &parent[1], second, None, DROP).await?;
  let routes = get_ip_route(&handle, IpVersion::V6, table_id).await?;
  assert_eq!(routes.len(), 1);
  assert!(routes[0].attributes.contains(&RouteAttribute::Oif(link)));
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_invalid_redirect_keeps_drop() -> anyhow::Result<()> {
  let (mut kernel, handle, name) = redirect_kernel(0xffff0040).await?;
  let link = create_dummy_link(&handle, "fd11::1/64".parse()?).await?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:4::/48".parse()?, 0)])?;
  for (target, copy) in ["::", "::1", "ff02::1", "fd11::1", "fd12::1"]
    .into_iter()
    .cartesian_product([false, true])
  {
    let info = with_actions([
      TrafficFilterAction::RedirectToIp { ip: target.parse()?, copy },
      TrafficFilterAction::TrafficRateBytes { desc: 0, rate: 0. },
    ]);
    let id = kernel.apply(&spec, None, &info).await?;
    let rules = get_nft_stmts(Ipv6, &name, &name).await?;
    check_redirect(&name, &rules[0], "2001:db8:4::/48", None, DROP).await?;
    assert_no_redirect_resources(&handle, 0xffff0040).await?;
    kernel.remove(&id).await;
    assert_eq!(
      table_rules(Ipv6, &name).await?,
      BTreeMap::from([(name.clone(), vec![])])
    );
  }
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_failed_route_preserves_table_reuse() -> anyhow::Result<()> {
  let table_id = 0xffff0010;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "fd10::1/64".parse()?).await?;
  let first = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:1::/48".parse()?, 0)])?;
  let second = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:2::/48".parse()?, 0)])?;
  let mut valid = redirect_to("fd10::2".parse()?);
  let drop = TrafficFilterAction::TrafficRateBytes { desc: 0, rate: 0. };
  valid.ext_comm.insert(drop.into_ext_comm().left().unwrap());
  let first_id = kernel.apply(&first, None, &valid).await?;
  kernel.fail_next_route_install();
  let second_id = kernel.apply(&second, None, &valid).await?;
  let parent = get_nft_stmts(Ipv6, &name, &name).await?;
  check_redirect(&name, &parent[0], "2001:db8:1::/48", Some(table_id), DROP).await?;
  check_redirect(&name, &parent[1], "2001:db8:2::/48", None, DROP).await?;
  let after_failure = get_ip_route(&handle, IpVersion::V6, table_id).await?;
  kernel.process(KernelEvent::TargetsChanged("fd10::/64".parse()?)).await?;
  assert_eq!(get_nft_stmts(Ipv6, &name, &name).await?, parent);
  check_redirect(&name, &parent[1], "2001:db8:2::/48", Some(table_id), DROP).await?;
  let after_retry = get_ip_route(&handle, IpVersion::V6, table_id).await?;

  // A scan must repair a missed policy deletion once for the shared table.
  // A rule with a different priority belongs to someone else.
  let rule = make_ip_rule_mark(IpVersion::V6, 100, table_id, table_id);
  let other = make_ip_rule_mark(IpVersion::V6, 101, table_id, table_id);
  let mut add = handle.rule().add().v6();
  *add.message_mut() = other.clone();
  add.execute().await?;
  handle.rule().del(rule.clone()).execute().await?;
  kernel.process(KernelEvent::Rescan).await?;
  kernel.process(KernelEvent::Rescan).await?;
  let rules = get_ip_rule(&handle, IpVersion::V6).await?;
  assert_eq!(rules.iter().filter(|&r| r == &rule).count(), 1);
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table_id).await?, after_retry);

  kernel.remove(&first_id).await;
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table_id).await?.len(), 1);
  assert!(get_ip_rule(&handle, IpVersion::V6).await?.contains(&rule));
  kernel.remove(&second_id).await;
  assert_no_redirect_resources(&handle, table_id).await?;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  assert_eq!(after_failure.len(), 1);
  assert_eq!(after_retry.len(), 2);
  assert!(get_ip_rule(&handle, IpVersion::V6).await?.contains(&other));
  handle.rule().del(other).execute().await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_reset_existing_redirect_table() -> anyhow::Result<()> {
  let table_id = 0xffff0190;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let link = create_dummy_link(&handle, "fd23::1/64".parse()?).await?;
  // An exclusive add can report EEXIST even for inverted or restricted
  // rules. Neither is sufficient for forwarding all marked packets.
  let v4 = make_ip_rule_mark(IpVersion::V4, 100, table_id, table_id);
  let v6 = make_ip_rule_mark(IpVersion::V6, 100, table_id, table_id);
  let mut inverted = v4.clone();
  inverted.header.flags = rtnetlink::packet_route::rule::RuleFlags::Invert;
  let mut add = handle.rule().add().v4();
  *add.message_mut() = inverted.clone();
  add.execute().await?;
  let mut add = handle.rule().add().v6();
  *add.message_mut() = v6.clone();
  add.destination_prefix("2001:db8:99::".parse()?, 48).execute().await?;
  let other = make_ip_rule_mark(IpVersion::V6, 101, table_id, table_id);
  let mut add = handle.rule().add().v6();
  *add.message_mut() = other.clone();
  add.execute().await?;

  // An unclean shutdown can leave more-specific routes in both families.
  let stale = RouteMessageBuilder::<Ipv6Addr>::new()
    .table_id(table_id)
    .destination_prefix("2001:db8:23:1::".parse()?, 64)
    .output_interface(link)
    .gateway("fd23::3".parse()?)
    .build();
  handle.route().add(stale).execute().await?;
  let stale = RouteMessageBuilder::<Ipv4Addr>::new()
    .table_id(table_id)
    .destination_prefix("192.0.2.0".parse()?, 24)
    .kind(RouteType::Throw)
    .build();
  handle.route().add(stale).execute().await?;

  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:23::/48".parse()?, 0)])?;
  let info = redirect_to("fd23::2".parse()?);
  let id = kernel.apply(&spec, None, &info).await?;
  let parent = get_nft_stmts(Ipv6, &name, &name).await?;
  check_redirect(&name, &parent[0], "2001:db8:23::/48", Some(table_id), ACCEPT).await?;
  let routes = get_ip_route(&handle, IpVersion::V6, table_id).await?;
  assert_eq!(routes.len(), 1);
  assert_eq!(routes[0].header.destination_prefix_length, 48);
  assert!(get_ip_route(&handle, IpVersion::V4, table_id).await?.is_empty());
  let rules = get_ip_rule(&handle, IpVersion::V4).await?;
  assert!(rules.contains(&v4));
  assert!(!rules.contains(&inverted));
  let rules = get_ip_rule(&handle, IpVersion::V6).await?;
  assert!(rules.contains(&v6));
  assert!(rules.contains(&other));
  assert_eq!(
    rules
      .iter()
      .filter(|rule| rule
        .attributes
        .contains(&rtnetlink::packet_route::rule::RuleAttribute::FwMark(table_id)))
      .count(),
    2
  );
  kernel.remove(&id).await;
  assert!(!get_ip_rule(&handle, IpVersion::V6).await?.contains(&v6));
  handle.rule().del(other).execute().await?;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_partial_policy_rule_failure() -> anyhow::Result<()> {
  let table_id = 0xffff0020;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  kernel.fail_next_ipv6_rule_install()?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:3::/48".parse()?, 0)])?;
  let link = create_dummy_link(&handle, "fd12:3::1/64".parse()?).await?;
  // An unreachable copy candidate still needs to observe rule changes.
  let info = with_actions([
    TrafficFilterAction::RedirectToIp { ip: "fd12:3::2".parse()?, copy: false },
    TrafficFilterAction::RedirectToIp { ip: "fd12:4::2".parse()?, copy: true },
    TrafficFilterAction::TrafficRatePackets { desc: 0, rate: 0. },
  ]);
  let id = kernel.apply(&spec, None, &info).await?;
  let parent = get_nft_stmts(Ipv6, &name, &name).await?;
  check_redirect(&name, &parent[0], "2001:db8:3::/48", None, DROP).await?;
  // The notification from rolling back IPv4 must not trigger another install.
  kernel.process(KernelEvent::ManagedRuleDeleted { afi: Ipv4, table_id }).await?;
  assert_no_redirect_resources(&handle, table_id).await?;
  kernel.fail_next_ipv6_rule_install()?;
  assert!(matches!(
    kernel.process(KernelEvent::Rescan).await,
    Err(KernelError::RtNetlink(NetlinkError(e))) if e.raw_code() == -libc::EINVAL
  ));
  check_redirect(&name, &parent[0], "2001:db8:3::/48", None, DROP).await?;
  kernel.process(KernelEvent::Rescan).await?;
  check_redirect(&name, &parent[0], "2001:db8:3::/48", Some(table_id), DROP).await?;
  kernel.remove(&id).await;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_withdraw_pending_redirect() -> anyhow::Result<()> {
  let table_id = 0xffff00a0;
  let (mut kernel, handle, name) = redirect_kernel(table_id).await?;
  let spec = Flowspec::try_from_components(Ipv6, [Component::DstPrefix("2001:db8:9::/48".parse()?, 0)])?;
  let mut info = redirect_to("fd24::2".parse()?);
  let drop = TrafficFilterAction::TrafficRateBytes { desc: 0, rate: 0. };
  info.ext_comm.insert(drop.into_ext_comm().left().unwrap());
  let id = kernel.apply(&spec, None, &info).await?;
  let parent = get_nft_stmts(Ipv6, &name, &name).await?;
  check_redirect(&name, &parent[0], "2001:db8:9::/48", None, DROP).await?;

  assert_no_redirect_resources(&handle, table_id).await?;
  kernel.remove(&id).await;
  let link = create_dummy_link(&handle, "fd24::1/64".parse()?).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(table_rules(Ipv6, &name).await?, BTreeMap::from([(name, vec![])]));
  assert_no_redirect_resources(&handle, table_id).await?;
  kernel.terminate().await;
  remove_link(&handle, link).await?;
  Ok(())
}

#[apply(test_local!)]
async fn test_rescan_overlapping_redirects() -> anyhow::Result<()> {
  let table = 251;
  let (mut kernel, handle, name) = redirect_kernel(table).await?;
  let link = create_dummy_link(&handle, "fd25::1/64".parse()?).await?;
  let other = create_dummy_link(&handle, "fd2a::1/64".parse()?).await?;
  // Both redirects need a default route, so they must use different tables.
  for (port, target) in [(80, "fd25::2"), (443, "fd2a::2")] {
    let spec = Flowspec::try_from_components(Ipv6, [Component::DstPort(Op::eq(port).into())])?;
    kernel.apply(&spec, None, &redirect_to(target.parse()?)).await?;
  }
  let first = get_ip_route(&handle, IpVersion::V6, table).await?;
  let second = get_ip_route(&handle, IpVersion::V6, table + 1).await?;
  assert_eq!(first.len(), 1);
  assert_eq!(second.len(), 1);
  let active = table_rules(Ipv6, &name).await?;

  let route = RouteMessageBuilder::<Ipv6Addr>::new().table_id(table + 1).build();
  handle.route().del(route).execute().await?;
  assert!(get_ip_route(&handle, IpVersion::V6, table + 1).await?.is_empty());
  kernel.process(KernelEvent::Rescan).await?;
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table).await?, first);
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table + 1).await?, second);
  assert_eq!(table_rules(Ipv6, &name).await?, active);

  // Losing the first target frees 251. Recovery must reuse it while 252
  // stays active, even though the next higher table is reserved.
  remove_link(&handle, link).await?;
  kernel.process(KernelEvent::Rescan).await?;
  assert!(get_ip_route(&handle, IpVersion::V6, table).await?.is_empty());
  let link = create_dummy_link(&handle, "fd25::1/64".parse()?).await?;
  kernel.process(KernelEvent::Rescan).await?;
  let recovered = get_ip_route(&handle, IpVersion::V6, table).await?;
  assert_eq!(recovered.len(), 1);
  assert!(recovered[0].attributes.contains(&RouteAttribute::Oif(link)));
  assert_eq!(get_ip_route(&handle, IpVersion::V6, table + 1).await?, second);
  let rules = table_rules(Ipv6, &name).await?;
  let chain = action_chain(&rules[&name][0].expr);
  assert_eq!(*rules[chain][0].expr, redirect_rule(table));

  kernel.terminate().await;
  remove_link(&handle, link).await?;
  remove_link(&handle, other).await?;
  Ok(())
}

async fn run_kernel_test_bird(
  init_table_id: u32,
  flows: impl IntoIterator<Item = &str>,
) -> anyhow::Result<(String, CliGuard)> {
  run_kernel_test_bird_inner(init_table_id, flows, false).await
}

async fn run_kernel_test_bird_with_ipc_polling(
  init_table_id: u32,
  flows: impl IntoIterator<Item = &str>,
) -> anyhow::Result<(String, CliGuard)> {
  run_kernel_test_bird_inner(init_table_id, flows, true).await
}

async fn run_kernel_test_bird_inner(
  init_table_id: u32,
  flows: impl IntoIterator<Item = &str>,
  poll_ipc: bool,
) -> anyhow::Result<(String, CliGuard)> {
  ensure_bird_2();
  ensure_root();
  ensure_loopback_up().await?;

  let (flow4, flow6) = flows.into_iter().fold((String::new(), String::new()), |(v4, v6), str| {
    if str.starts_with("flow4") {
      (v4 + "route " + str + ";", v6)
    } else {
      (v4, v6 + "route " + str + ";")
    }
  });

  let (table_name, flow_port, cli) = prepare_kernel_test(init_table_id).await?;
  let bird = BIRD_CONFIG_1
    .replace("@@BIRD_PORT@@", &pick_port().await?.to_string())
    .replace("@@FLOW_PORT@@", &flow_port.to_string())
    .replace("@@FLOW4@@", &flow4)
    .replace("@@FLOW6@@", &flow6);

  let guard = run_kernel_test_common(run_cli_with_bird(cli, &bird).await?, poll_ipc).await?;
  Ok((table_name, guard))
}

async fn run_kernel_test_exabgp(
  init_table_id: u32,
  flows: impl IntoIterator<Item = &str>,
) -> anyhow::Result<(String, CliGuard)> {
  // ensure_exabgp();
  ensure_root();
  ensure_loopback_up().await?;

  let flows = flows.into_iter().map(|x| format!("route {{ {x} }}")).join("\n");

  let (table_name, port, cli) = prepare_kernel_test(init_table_id).await?;
  let daemon = EXABGP_CONFIG_1.replace("@@FLOWS@@", &flows);

  let guard = run_kernel_test_common(run_cli_with_exabgp(cli, &daemon, port).await?, false).await?;
  Ok((table_name, guard))
}

async fn prepare_kernel_test(init_table_id: u32) -> anyhow::Result<(String, u16, Cli)> {
  let table_name: String = "flow_test_"
    .chars()
    .chain(rand::rng().sample_iter(&Alphanumeric).take(8).map(char::from))
    .collect();
  let port = pick_port().await?;
  let cli = Cli::try_parse_from([
    "flow",
    "run",
    "-v",
    &format!("--bind=[::1]:{port}"),
    "--local-as=65000",
    "--remote-as=65000",
    "--table",
    &table_name,
    "--chain",
    &table_name,
    "--init-table-id",
    &init_table_id.to_string(),
  ])?;
  Ok((table_name, port, cli))
}

async fn run_kernel_test_common(g: CliGuard, poll_ipc: bool) -> anyhow::Result<CliGuard> {
  let (mut cli, mut daemon, (mut events, close), (g, sock_dir)) = g;

  // Stress test event loop by requesting IPC
  let polls = Rc::new(Cell::new(0usize));
  let stop_polling = Rc::new(Cell::new(false));
  let poll_task = poll_ipc.then(|| {
    let socket = get_sock_path(&sock_dir).unwrap();
    let polls = polls.clone();
    let stop_polling = stop_polling.clone();
    tokio::task::spawn_local(async move {
      while !stop_polling.get() {
        let mut buf = Vec::new();
        if get_states(&socket, &mut buf).await.is_ok() {
          polls.set(polls.get() + 1);
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
  });

  let mut end_of_rib_count = 0;
  loop {
    select! {
      Some(event) = events.recv(), if !events.is_closed() => match event {
        TestEvent::EndOfRib(..) => {
          end_of_rib_count += 1;
          if end_of_rib_count >= 2 {
            break;
          }
        }
        TestEvent::Update(_) => {},
        TestEvent::Exit(_) => panic!("unexpected CLI exit event"),
      },
      _ = sleep(Duration::from_secs(10)) => panic!("timed out"),
      code = &mut cli => panic!("CLI exited early with code {}", code??),
      status = daemon.wait() => panic!("BIRD exited early with {}", status?),
    }
  }
  if let Some(task) = poll_task {
    stop_polling.set(true);
    task.await?;
    assert!(polls.get() > 0, "IPC poller never received a Flow state");
  }
  Ok((cli, daemon, (events, close), (g, sock_dir)))
}
