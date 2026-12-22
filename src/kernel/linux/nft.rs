use super::Forwarding;
use crate::bgp::flow::{Bitmask, Component, ComponentKind, Flowspec, Numeric, NumericFlags, Op, Ops};
use crate::bgp::route::{ExtCommunity, Ipv6ExtCommunity, RouteInfo, TrafficFilterAction};
use crate::kernel::{Error, Result};
use crate::net::{Afi, IpPrefix};
use crate::util::{Intersect, grace};
use nftables::batch::Batch;
use nftables::expr::Expression::{Number, String as Str};
use nftables::helper::{
  DEFAULT_ARGS, DEFAULT_NFT, NftablesError, apply_ruleset_async, apply_ruleset_raw_async,
  get_current_ruleset_with_args_async,
};
use nftables::schema::{FlushObject, NfCmd, NfListObject, NfObject};
use nftables::{expr, schema, stmt, types};
use smallvec::{SmallVec, smallvec, smallvec_inline};
use std::borrow::Cow;
use std::cmp::{Ordering, min};
use std::collections::BTreeSet;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

#[derive(Debug)]
pub struct Nftables {
  family: types::NfFamily,
  table: Cow<'static, str>,
  chain: Cow<'static, str>,
}

impl Nftables {
  pub(super) async fn new_pair(
    table: Cow<'static, str>,
    chain: Cow<'static, str>,
    hooked: bool,
    priority: i32,
  ) -> Result<(Self, Self)> {
    let mut batch = Batch::new();
    let mut add = |family| {
      batch.add(NfListObject::Table(schema::Table {
        family,
        name: table.clone(),
        ..Default::default()
      }));
      batch.add(NfListObject::Chain(schema::Chain {
        family,
        table: table.clone(),
        name: chain.clone(),
        _type: hooked.then_some(types::NfChainType::Filter),
        hook: hooked.then_some(types::NfHook::Prerouting),
        prio: hooked.then_some(priority),
        ..Default::default()
      }));
      Self { family, table: table.clone(), chain: chain.clone() }
    };
    let pair = (add(types::NfFamily::IP), add(types::NfFamily::IP6));
    apply_ruleset_async(&batch.to_nftables()).await?;

    // Detach old marks in both families before any table ID can be reused.
    // Keep the main chains themselves so external jumps remain valid.
    let mut flush = Batch::new();
    let mut obsolete = Vec::new();
    for (nft, family) in [(&pair.0, "ip"), (&pair.1, "ip6")] {
      let args = ["-ns", "list", "chain", family, &table, &chain];
      let rules = get_current_ruleset_with_args_async(DEFAULT_NFT, args).await?;
      let mut targets = BTreeSet::new();
      for object in rules.objects.iter() {
        if let NfObject::ListObject(NfListObject::Rule(rule)) = object
          && let Some(stmt::Statement::Jump(jump)) = rule.expr.last()
          && Self::is_action_chain(&jump.target)
        {
          targets.insert(jump.target.clone());
        }
      }
      flush.add_cmd(NfCmd::Flush(FlushObject::Chain(nft.chain_spec())));
      for target in targets {
        let actions = Self { family: nft.family, table: table.clone(), chain: target };
        flush.add_cmd(NfCmd::Flush(FlushObject::Chain(actions.chain_spec())));
        obsolete.push(actions.chain_object());
      }
    }
    apply_ruleset_async(&flush.to_nftables()).await?;
    // A busy auxiliary chain must not roll back the flush.
    if !obsolete.is_empty() {
      grace(Self::destroy(obsolete).await, "failed to delete stale action chains");
    }
    Ok(pair)
  }

  fn is_action_chain(name: &str) -> bool {
    let Some((pid, id)) = name.strip_prefix("flow_").and_then(|s| s.split_once('_')) else {
      return false;
    };
    pid.parse::<u32>().is_ok() && id.parse::<u64>().is_ok()
  }

  fn chain_object(&self) -> NfListObject<'static> {
    NfListObject::Chain(self.chain_spec())
  }

  fn chain_spec(&self) -> schema::Chain<'static> {
    schema::Chain {
      family: self.family,
      table: self.table.clone(),
      name: self.chain.clone(),
      ..Default::default()
    }
  }

  pub(super) fn action_chain(&self, batch: &mut Batch<'static>) -> Self {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, AtomicOrdering::Relaxed);
    let chain = format!("flow_{}_{}", std::process::id(), id);
    let actions = Self { family: self.family, table: self.table.clone(), chain: chain.into() };
    batch.add_cmd(NfCmd::Create(actions.chain_object()));
    actions
  }

  pub(super) fn jump(&self) -> StatementBlock<'static> {
    smallvec_inline![stmt::Statement::Jump(stmt::JumpTarget { target: self.chain.clone() })]
  }

  pub(super) fn rule(&self, expr: Vec<stmt::Statement<'static>>, handle: Option<u32>) -> NfListObject<'static> {
    NfListObject::Rule(schema::Rule {
      family: self.family,
      table: self.table.clone(),
      chain: self.chain.clone(),
      expr: expr.into(),
      handle,
      ..Default::default()
    })
  }

  // A batch may also create rules in an auxiliary chain. Only the caller's
  // own rule handles can be used to order and withdraw its flowspecs.
  pub(super) async fn install(&self, batch: Batch<'static>) -> Result<BTreeSet<u32>> {
    // nft may echo a chain handle alongside the chain object, which the
    // crate's command deserializer rejects. Read just the echoed rule IDs.
    let payload = serde_json::to_string(&batch.to_nftables()).map_err(NftablesError::NftInvalidJson)?;
    let output = apply_ruleset_raw_async(&payload, DEFAULT_NFT, ["--echo"]).await?;
    let result: serde_json::Value = serde_json::from_str(&output).map_err(NftablesError::NftInvalidJson)?;
    let objects = result["nftables"].as_array().ok_or(Error::MissingRuleHandle)?;
    Ok(
      objects
        .iter()
        .filter_map(|object| {
          let rule = &object.get("add").or_else(|| object.get("insert"))?["rule"];
          (rule["chain"] == self.chain.as_ref()).then_some(())?;
          rule["handle"].as_u64()?.try_into().ok()
        })
        .collect(),
    )
  }

  pub(super) async fn set_forwarding(&self, action: Forwarding, sample: bool, previous: Option<u32>) -> Result<u32> {
    let mut batch = Batch::new();
    // Only the first rule changes. The fallback buckets keep their state.
    if let Some(handle) = previous {
      batch.delete(self.rule(Vec::new(), Some(handle)));
    }
    batch.add_cmd(NfCmd::Insert(self.rule(forwarding_stmts(action, sample), None)));
    self.install(batch).await?.pop_first().ok_or(Error::MissingRuleHandle)
  }

  fn collect_rules(
    &self,
    objects: &mut Vec<NfListObject<'static>>,
    handles: impl IntoIterator<Item = u32>,
    actions: Option<&Self>,
  ) {
    objects.extend(handles.into_iter().map(|handle| self.rule(Vec::new(), Some(handle))));
    if let Some(chain) = actions {
      objects.push(chain.chain_object());
    }
  }

  // A missing handle must not roll back the rest of a withdrawal. The
  // nftables crate lacks NfCmd::Destroy, so wrap its typed objects ourselves.
  async fn destroy(objects: Vec<NfListObject<'static>>) -> Result<()> {
    let commands: Vec<_> = objects.iter().map(|object| serde_json::json!({"destroy": object})).collect();
    let payload = serde_json::json!({"nftables": commands}).to_string();
    match apply_ruleset_raw_async(&payload, DEFAULT_NFT, DEFAULT_ARGS).await {
      Ok(_) => Ok(()),
      // Older nft or kernel versions may reject destroy. Preserve ordinary
      // withdrawals on those systems.
      Err(NftablesError::NftFailed { .. }) => {
        let mut batch = Batch::new();
        for object in objects {
          batch.delete(object);
        }
        Ok(apply_ruleset_async(&batch.to_nftables()).await?)
      }
      Err(error) => Err(error.into()),
    }
  }

  pub(super) async fn remove_rules(
    &self,
    handles: impl IntoIterator<Item = u32>,
    actions: Option<&Self>,
  ) -> Result<()> {
    let mut objects = Vec::new();
    self.collect_rules(&mut objects, handles, actions);
    Self::destroy(objects).await
  }

  pub async fn terminate(self, actions: impl ExactSizeIterator<Item = (BTreeSet<u32>, Self)>) {
    // An external jump may keep the main chain busy. Its deletion must
    // not roll back the removal of our redirects.
    if actions.len() != 0 {
      let mut objects = Vec::new();
      for (handles, chain) in actions {
        self.collect_rules(&mut objects, handles, Some(&chain));
      }
      grace(Self::destroy(objects).await, "failed to delete action chains");
    }
    let mut batch = Batch::new();
    batch.delete(self.chain_object());
    grace(
      apply_ruleset_async(&batch.to_nftables()).await,
      "failed to delete main chain",
    );
  }
}

/// Makes sure transport protocol is consistent across components inside a
/// flowspec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
  Tcp,
  Icmp,
  Unknown,
}

type StatementBlock<'a> = SmallVec<[stmt::Statement<'a>; 1]>;
type StatementBranch<'a> = SmallVec<[StatementBlock<'a>; 1]>;

impl Flowspec {
  pub(super) fn to_nft_stmts(&self) -> Result<impl Iterator<Item = Result<StatementBranch<'static>>> + '_> {
    use ComponentKind as CK;

    let has = |kind| self.get(kind).is_some();
    let tcp_flags = has(CK::TcpFlags);
    let icmp = has(CK::IcmpType) || has(CK::IcmpCode);
    let ports = has(CK::Port) || has(CK::DstPort) || has(CK::SrcPort);
    let (transport, protocols): (_, &[u64]) = match (tcp_flags, icmp, ports) {
      (false, false, false) => (Transport::Unknown, &[]),
      (false, false, true) => (Transport::Unknown, &[6, 17]),
      (true, false, _) => (Transport::Tcp, &[6]),
      (false, true, false) if self.is_ipv4() => (Transport::Icmp, &[1]),
      (false, true, false) => (Transport::Icmp, &[58]),
      _ => return Err(Error::MatchNothing),
    };

    // Preserve the implied protocol even when a transport field matches every
    // value (RFC 8955 Sections 4.2.2.4 to 4.2.2.9, RFC 8956 Sections 3.4 and
    // 3.5).
    let protocol_guard = if !protocols.is_empty() {
      let protocol = self.get(CK::Protocol);
      let allowed = protocols
        .iter()
        .copied()
        .filter(|&code| match protocol {
          Some(Component::Protocol(ops)) => ops.op(code),
          _ => true,
        })
        .map(|code| code..=code)
        .collect();
      let guard = make_match(
        stmt::Operator::EQ,
        make_meta(expr::MetaKey::L4proto),
        ranges_to_expr(allowed, 0xff)?,
      );
      Some(smallvec_inline![smallvec_inline![guard]])
    } else {
      None
    };
    // Some kernels read transport fields from the payload of non-initial
    // fragments. Only inspect TCP flags when the fragment offset is zero.
    let fragment_guard = if tcp_flags {
      Some(match self.afi() {
        Afi::Ipv4 => {
          let offset = expr::Expression::BinaryOperation(Box::new(expr::BinaryOperation::AND(
            make_payload_field("ip", "frag-off"),
            Number(0x1fff),
          )));
          smallvec_inline![smallvec_inline![make_match(stmt::Operator::EQ, offset, Number(0))]]
        }
        Afi::Ipv6 => ipv6_fragment_stmts(&Op::not_any(Op::IS_FRAG).into())?,
      })
    } else {
      None
    };
    let guarded = protocol_guard.is_some();
    let result = self
      .components()
      .filter(move |c| !guarded || !matches!(c, Component::Protocol(_)))
      .map(move |x| x.to_nft_stmts(self.afi(), transport))
      .filter(|x| x.is_err() || x.as_ref().is_ok_and(|y| !y.is_empty()));
    Ok(protocol_guard.into_iter().chain(fragment_guard).map(Ok).chain(result))
  }
}

impl Component {
  fn to_nft_stmts(&self, afi: Afi, tp: Transport) -> Result<StatementBranch<'static>> {
    use Component::*;
    use Transport::*;

    let ip_ver = if afi == Afi::Ipv4 { "ip" } else { "ip6" };
    let th = match tp {
      Tcp => "tcp",
      Icmp if afi == Afi::Ipv4 => "icmp",
      Icmp => "icmpv6",
      Unknown => "th",
    };
    let result: StatementBranch = match self {
      &DstPrefix(prefix, 0) => prefix_stmt("daddr", prefix).into_iter().map(|x| smallvec_inline![x]).collect(),
      &SrcPrefix(prefix, 0) => prefix_stmt("saddr", prefix).into_iter().map(|x| smallvec_inline![x]).collect(),
      &DstPrefix(pattern, offset) => pattern_stmt(false, pattern, offset).into_iter().collect(),
      &SrcPrefix(pattern, offset) => pattern_stmt(true, pattern, offset).into_iter().collect(),

      Protocol(ops) => range_stmt_branch(make_meta(expr::MetaKey::L4proto), ops, 0xff)?,

      Port(ops) => {
        let Some(ports) = range_expr(ops, 0xffff)? else {
          return Ok(StatementBranch::new());
        };
        // A nonterminal action returns to the next alternative. Only take
        // the source-port branch if the destination did not already match.
        let dst = make_payload_field(th, "dport");
        smallvec![
          smallvec_inline![make_match(stmt::Operator::EQ, dst.clone(), ports.clone())],
          smallvec![
            make_match(stmt::Operator::EQ, make_payload_field(th, "sport"), ports.clone()),
            make_match(stmt::Operator::NEQ, dst, ports),
          ],
        ]
      }
      DstPort(ops) => range_stmt_branch(make_payload_field(th, "dport"), ops, 0xffff)?,
      SrcPort(ops) => range_stmt_branch(make_payload_field(th, "sport"), ops, 0xffff)?,
      IcmpType(ops) if tp == Icmp => range_stmt_branch(make_payload_field(th, "type"), ops, 0xff)?,
      IcmpCode(ops) if tp == Icmp => range_stmt_branch(make_payload_field(th, "code"), ops, 0xff)?,
      IcmpType(_) | IcmpCode(_) => return Err(Error::MatchNothing),
      TcpFlags(ops) => tcp_flag_stmts(ops)?,
      PacketLen(ops) => {
        let ops = if afi == Afi::Ipv4 {
          Cow::Borrowed(ops)
        } else {
          Cow::Owned(ops.with_offset(-40))
        };
        range_stmt_branch(make_payload_field(ip_ver, "length"), &ops, 0xffff)?
      }
      Dscp(ops) => range_stmt_branch(make_payload_field(ip_ver, "dscp"), ops, 0x3f)?,
      Fragment(ops) if afi == Afi::Ipv4 => ipv4_fragment_stmts(ops)?,
      Fragment(ops) => ipv6_fragment_stmts(ops)?,
      FlowLabel(ops) => range_stmt_branch(make_payload_field("ip6", "flowlabel"), ops, 0xfffff)?,
    };
    Ok(result)
  }
}

fn tcp_flag_stmts(ops: &Ops<Bitmask>) -> Result<StatementBranch<'static>> {
  // RFC 8955 Section 4.2.2.9 treats the data offset as zero. Keep the
  // original operands so a comparison requiring a data offset bit fails.
  let mask = ops.0.iter().fold(0, |mask, op| mask | op.value) & 0x0fff;
  // Enumerate the submasks in descending order, including zero.
  let flags = std::iter::successors(Some(mask), |bits| bits.checked_sub(1).map(|n| n & mask));
  let (allowed, excluded): (Vec<_>, Vec<_>) = flags.partition(|&bits| ops.op(bits));
  if allowed.is_empty() {
    return Err(Error::MatchNothing);
  }
  if excluded.is_empty() {
    // Even an unrestricted match requires a readable flags byte.
    let readable = make_match(stmt::Operator::GEQ, make_payload_field("tcp", "flags"), Number(0));
    return Ok(smallvec_inline![smallvec_inline![readable]]);
  }

  let field = if mask <= 0xff {
    make_payload_field("tcp", "flags")
  } else {
    make_payload_raw(expr::PayloadBase::TH, 96, 16)
  };
  let left = expr::Expression::BinaryOperation(Box::new(expr::BinaryOperation::AND(field, Number(mask as u32))));
  let (op, values) = if allowed.len() <= excluded.len() {
    (stmt::Operator::EQ, allowed)
  } else {
    (stmt::Operator::NEQ, excluded)
  };
  let items = values.into_iter().rev().map(|x| expr::SetItem::Element(Number(x as u32)));
  let right = expr::Expression::Named(expr::NamedExpression::Set(items.collect()));
  Ok(smallvec_inline![smallvec_inline![make_match(op, left, right)]])
}

fn ipv4_fragment_stmts(ops: &Ops<Bitmask>) -> Result<StatementBranch<'static>> {
  // nftables exposes the flags and 13-bit offset together as ip frag-off.
  // Ignore the reserved bit and evaluate the flowspec expression once for
  // each possible combination of DF, MF and zero/nonzero offset (RFC 8955
  // Section 4.2.2.12). One match keeps all alternatives in the same rule.
  const DF: u64 = 0x4000;
  const MF: u64 = 0x2000;
  const OFFSET: u64 = 0x1fff;
  const MASK: u64 = DF | MF | OFFSET;

  let mut ranges: Vec<RangeInclusive<u64>> = Vec::new();
  for (df, flag) in [(0, 0), (DF, Op::DONT_FRAG)] {
    for (start, end, fragment) in [
      (0, 0, 0),
      (1, OFFSET, Op::IS_FRAG | Op::LAST_FRAG),
      (MF, MF, Op::FIRST_FRAG),
      (MF + 1, MF | OFFSET, Op::IS_FRAG),
    ] {
      if !ops.op(flag | fragment) {
        continue;
      }
      let (start, end) = (df | start, df | end);
      if let Some(prev) = ranges.last_mut()
        && *prev.end() + 1 == start
      {
        *prev = *prev.start()..=end;
      } else {
        ranges.push(start..=end);
      }
    }
  }
  if ranges.len() == 1 && ranges[0] == (0..=MASK) {
    return Ok(StatementBranch::new());
  }
  let left = expr::Expression::BinaryOperation(Box::new(expr::BinaryOperation::AND(
    make_payload_field("ip", "frag-off"),
    Number(MASK as u32),
  )));
  let right = ranges_to_expr(ranges, MASK)?;
  Ok(smallvec_inline![smallvec_inline![make_match(
    stmt::Operator::EQ,
    left,
    right
  )]])
}

fn ipv6_fragment_stmts(ops: &Ops<Bitmask>) -> Result<StatementBranch<'static>> {
  use stmt::Operator::{EQ, NEQ};

  // RFC 8956 Section 3.6. An atomic fragment (offset 0, M=0) and a
  // packet without a Fragment header both have all fragment bits clear.
  let plain = ops.op(0);
  let first = ops.op(Op::FIRST_FRAG);
  let middle = ops.op(Op::IS_FRAG);
  let last = ops.op(Op::IS_FRAG | Op::LAST_FRAG);
  if !plain && !first && !middle && !last {
    return Err(Error::MatchNothing);
  } else if plain && first && middle && last {
    return Ok(StatementBranch::new());
  }

  let mut branch = StatementBranch::new();
  if plain {
    let frag = expr::Expression::Named(expr::NamedExpression::Exthdr(expr::Exthdr::default()));
    branch.push(smallvec_inline![make_match(EQ, frag, expr::Expression::Boolean(false))]);
  }
  // For each offset class only test M if it changes the result.
  for (offset_op, m_clear, m_set) in [(EQ, plain, first), (NEQ, last, middle)] {
    if !m_clear && !m_set {
      continue;
    }
    let mut block = StatementBlock::new();
    block.push(make_match(offset_op, make_exthdr("frag", "frag-off", 0), Number(0)));
    if m_clear != m_set {
      block.push(make_match(
        EQ,
        make_exthdr("frag", "more-fragments", 0),
        Number(m_set.into()),
      ));
    }
    branch.push(block);
  }
  Ok(branch)
}

#[derive(Debug, PartialEq)]
pub(super) struct ForwardingTargets {
  pub redirects: Vec<IpAddr>,
  pub copies: Vec<IpAddr>,
  pub sample: bool,
}

// draft-ietf-idr-flowspec-redirect-ip-16 Section 2.2.2: only a redirect
// terminates. After dup the original packet continues through the ordinary
// actions.
fn forwarding_stmts(action: Forwarding, sample: bool) -> Vec<stmt::Statement<'static>> {
  match action {
    Forwarding::Copy(ip) => vec![stmt::Statement::Dup(stmt::Dup {
      addr: Str(ip.to_string().into()),
      dev: None,
    })],
    Forwarding::Redirect(table) => {
      let mut block = Vec::new();
      if sample {
        block.push(stmt::Statement::Log(Some(stmt::Log::new(None))));
      }
      block.push(mangle_stmt(make_meta(expr::MetaKey::Mark), Number(table)));
      block.push(ACCEPT);
      block
    }
  }
}

impl RouteInfo<'_> {
  pub(super) fn to_nft_stmts(&self, afi: Afi) -> (StatementBranch<'static>, Option<ForwardingTargets>) {
    use TrafficFilterAction::*;

    let mut redirects = Vec::new();
    let mut copies = Vec::new();
    let mut byte_rate = None;
    let mut packet_rate = None;
    let mut marking = None;
    let (mut terminal, mut sample) = (true, false);
    let actions = self
      .ext_comm
      .iter()
      .copied()
      .filter_map(ExtCommunity::action)
      .chain(self.ipv6_ext_comm.iter().copied().filter_map(Ipv6ExtCommunity::action));
    for action in actions {
      match action {
        RedirectToIp { ip, copy: false } => redirects.push(ip),
        RedirectToIp { ip, copy: true } => {
          // The dup expression belongs to the packet's address family.
          if ip.is_ipv4() == (afi == Afi::Ipv4) {
            copies.push(ip);
          }
        }
        TrafficRateBytes { rate, .. } => byte_rate = Some(rate),
        TrafficRatePackets { rate, .. } => packet_rate = Some(rate),
        TrafficMarking { dscp } => marking = Some(dscp),
        TrafficAction { terminal: t, sample: s } => (terminal, sample) = (t, s),
        RtRedirect { .. } | RtRedirectIpv6 { .. } => {} // VRF redirection is unsupported.
      }
    }

    let mut rules = StatementBranch::new();
    let mut block = StatementBlock::new();
    let log = sample.then(|| stmt::Statement::Log(Some(stmt::Log::new(None))));

    // Community sets are ordered by family and address. Reserved bits can
    // give the same target multiple wire representations within each mode.
    redirects.dedup();
    copies.dedup();
    let target =
      (!redirects.is_empty() || !copies.is_empty()).then_some(ForwardingTargets { redirects, copies, sample });

    for (rate, unit) in [(byte_rate, "bytes"), (packet_rate, "packets")] {
      let Some(rate) = rate else { continue };
      if rate <= 0. || rate.is_nan() {
        block.push(DROP);
        rules.push(block);
        return (rules, target);
      }
      // Only excess traffic hits this drop. Under-limit packets continue in the
      // next rule.
      let (count, per) = normalize_rate(rate, unit);
      block.push(make_limit(true, count, unit, per));
      block.push(DROP);
      rules.push(std::mem::take(&mut block));
    }

    block.extend(log);
    if let Some(dscp) = marking {
      let protocol = if afi == Afi::Ipv4 { "ip" } else { "ip6" };
      block.push(mangle_stmt(make_payload_field(protocol, "dscp"), Number(dscp.into())));
    }
    if terminal {
      block.push(ACCEPT);
    }
    if !block.is_empty() {
      rules.push(block);
    }
    (rules, target)
  }
}

pub(crate) const ACCEPT: stmt::Statement = stmt::Statement::Accept(None);
pub(crate) const DROP: stmt::Statement = stmt::Statement::Drop(None);

pub(crate) fn make_match<'a>(
  op: stmt::Operator,
  left: expr::Expression<'a>,
  right: expr::Expression<'a>,
) -> stmt::Statement<'a> {
  stmt::Statement::Match(stmt::Match { left, right, op })
}

// Linux byte buckets start full and hold count + burst bytes. Allow one
// standard Ethernet MTU or one second of traffic, whichever is larger.
const MIN_BYTE_BUCKET: u32 = 1500;

// nft accepts integer counts. Choose the closest positive rate that fits
// the bucket, breaking ties in favor of shorter periods.
fn normalize_rate(rate: f32, unit: &str) -> (u32, &'static str) {
  let rate = f64::from(rate);
  let mut best = ((rate.round() as u32).max(1), "second");
  // Longer periods can only use the spare capacity in a minimum-size
  // bucket. Even a week in nanoseconds times this capacity fits in u64.
  let max_count = if unit == "bytes" { MIN_BYTE_BUCKET } else { u32::MAX };
  let mut error = (f64::from(best.0) - rate).abs();
  for (seconds, per) in [(60, "minute"), (3600, "hour"), (86_400, "day"), (604_800, "week")] {
    if error == 0. {
      break;
    }
    let count = (rate * seconds as f64).round().max(1.);
    if count > f64::from(max_count) {
      break;
    }
    let count = count as u32;
    let candidate_error = (f64::from(count) / seconds as f64 - rate).abs();
    if candidate_error < error {
      best = (count, per);
      error = candidate_error;
    }
  }
  best
}

pub(crate) fn make_limit<'a>(over: bool, rate: u32, unit: &'a str, per: &'a str) -> stmt::Statement<'a> {
  let burst = if unit == "bytes" {
    MIN_BYTE_BUCKET.saturating_sub(rate)
  } else {
    0
  };
  stmt::Statement::Limit(stmt::Limit {
    rate,
    rate_unit: Some(unit.into()),
    per: Some(per.into()),
    burst: Some(burst),
    burst_unit: Some("bytes".into()),
    inv: Some(over),
  })
}

pub(crate) fn make_payload_raw(base: expr::PayloadBase, offset: u32, len: u32) -> expr::Expression<'static> {
  expr::Expression::Named(expr::NamedExpression::Payload(expr::Payload::PayloadRaw(
    expr::PayloadRaw { base, offset, len },
  )))
}

pub(crate) fn make_payload_field<'a>(protocol: &'a str, field: &'a str) -> expr::Expression<'a> {
  expr::Expression::Named(expr::NamedExpression::Payload(expr::Payload::PayloadField(
    expr::PayloadField { protocol: protocol.into(), field: field.into() },
  )))
}

pub(crate) fn make_meta(key: expr::MetaKey) -> expr::Expression<'static> {
  expr::Expression::Named(expr::NamedExpression::Meta(expr::Meta { key }))
}

pub(crate) fn make_exthdr<'a>(name: &'a str, field: &'a str, offset: u32) -> expr::Expression<'a> {
  expr::Expression::Named(expr::NamedExpression::Exthdr(expr::Exthdr {
    name: name.into(),
    field: Some(field.into()),
    offset: Some(offset),
  }))
}

pub(crate) fn prefix_stmt(field: &'static str, prefix: IpPrefix) -> Option<stmt::Statement<'static>> {
  (prefix.len() != 0).then(|| {
    make_match(
      stmt::Operator::EQ,
      make_payload_field(if prefix.afi() == Afi::Ipv4 { "ip" } else { "ip6" }, field),
      if prefix.is_single() {
        Str(format!("{}", prefix.prefix()).into())
      } else {
        expr::Expression::Named(expr::NamedExpression::Prefix(expr::Prefix {
          addr: Box::new(Str(format!("{}", prefix.prefix()).into())),
          len: prefix.len().into(),
        }))
      },
    )
  })
}

pub(crate) fn pattern_stmt(src: bool, pattern: IpPrefix, offset: u8) -> Option<StatementBlock<'static>> {
  if pattern.len() == 0 {
    return None;
  }

  let mut buf = SmallVec::new_const();

  let addr_offset = if src { 64 } else { 192 };
  let IpAddr::V6(ip) = pattern.prefix() else {
    unreachable!();
  };

  // Split at 32-bit boundaries so every nftables comparison fits in a u32.
  // IPv6 offsets count from the most significant bit of the full address.
  let mut start = offset;
  while start < pattern.len() {
    let len = min(32 - start % 32, pattern.len() - start);
    let value = ((ip.to_bits() << start) >> (128 - len)) as u32;
    buf.push(make_match(
      stmt::Operator::EQ,
      make_payload_raw(expr::PayloadBase::NH, addr_offset + u32::from(start), len.into()),
      Number(value),
    ));
    start += len;
  }

  Some(buf)
}

pub(crate) fn range_stmt<'a>(
  left: expr::Expression<'a>,
  ops: &Ops<Numeric>,
  max: u64,
) -> Result<Option<stmt::Statement<'a>>> {
  Ok(range_expr(ops, max)?.map(|right| make_match(stmt::Operator::EQ, left, right)))
}

fn range_expr(ops: &Ops<Numeric>, max: u64) -> Result<Option<expr::Expression<'static>>> {
  let ranges = ops.to_ranges();
  if is_sorted_ranges_always_true(&ranges) {
    return Ok(None);
  }
  ranges_to_expr(ranges, max).map(Some)
}

fn ranges_to_expr(ranges: Vec<RangeInclusive<u64>>, max: u64) -> Result<expr::Expression<'static>> {
  if ranges.is_empty() {
    return Err(Error::MatchNothing);
  }
  let right = if ranges.len() == 1 {
    let (start, end) = ranges.into_iter().next().unwrap().into_inner();
    if start == end {
      Number(start as u32)
    } else {
      expr::Expression::Range(Box::new(expr::Range {
        range: [Number(start as u32), Number(min(end, max) as u32)],
      }))
    }
  } else {
    let allowed = ranges
      .into_iter()
      .map(RangeInclusive::into_inner)
      .filter_map(|(a, b)| (a <= max).then_some(if b <= max { a..=b } else { a..=max }))
      .map(|x| {
        let (start, end) = x.into_inner();
        // HACK: Does nftables itself support 64-bit integers? We shrink it for
        // now. But most of the matching expressions is smaller than 32 bits
        // anyway.
        let expr = if start == end {
          Number(start as u32)
        } else {
          expr::Expression::Range(Box::new(expr::Range {
            range: [Number(start as u32), Number(end as u32)],
          }))
        };
        expr::SetItem::Element(expr)
      })
      .collect();
    expr::Expression::Named(expr::NamedExpression::Set(allowed))
  };
  Ok(right)
}

pub(crate) fn range_stmt_branch<'a>(
  left: expr::Expression<'a>,
  ops: &Ops<Numeric>,
  max: u64,
) -> Result<StatementBranch<'a>> {
  range_stmt(left, ops, max).map(|x| x.into_iter().map(|x| smallvec_inline![x]).collect())
}

pub(crate) fn mangle_stmt<'a>(key: expr::Expression<'a>, value: expr::Expression<'a>) -> stmt::Statement<'a> {
  stmt::Statement::Mangle(stmt::Mangle { key, value })
}

impl Ops<Numeric> {
  fn to_ranges(&self) -> Vec<RangeInclusive<u64>> {
    let mut buf = Vec::new();
    let mut cur = SmallVec::<[_; 4]>::new();
    cur.extend(self.0[0].to_range_iter());

    for op in &self.0[1..] {
      if op.is_and() {
        if cur.is_empty() {
          continue;
        }
        let Some((r1, r2)) = op.to_ranges() else {
          cur.clear();
          continue;
        };

        let mut addition = SmallVec::<[_; 4]>::new();
        cur.retain(|x| {
          if let Some(y) = x.clone().intersect(r1.clone()) {
            if let Some(r2) = &r2 {
              addition.extend(x.clone().intersect(r2.clone()));
            }
            *x = y;
            return true;
          } else if let Some(r2) = &r2
            && let Some(y) = x.clone().intersect(r2.clone())
          {
            *x = y;
            return true;
          }
          false
        });
        cur.extend(addition);
      } else {
        buf.extend(cur.drain(..));
        cur.extend(op.to_range_iter());
      }
    }
    buf.extend(cur);
    buf.sort_unstable_by_key(|x| x.clone().into_inner());
    buf
  }

  pub fn offset(&mut self, offset: i64) {
    self.0.iter_mut().for_each(|x| *x = x.offset(offset));
  }

  pub fn with_offset(&self, offset: i64) -> Self {
    let mut ops = self.clone();
    ops.offset(offset);
    ops
  }
}

impl Op<Numeric> {
  fn to_ranges(self) -> Option<(RangeInclusive<u64>, Option<RangeInclusive<u64>>)> {
    use NumericFlags::*;
    match NumericFlags::from_repr(self.flags & 0b111).unwrap() {
      False => None,
      Lt if self.value == 0 => None,
      Gt if self.value == u64::MAX => None,
      Lt => Some((0..=self.value - 1, None)),
      Gt => Some((self.value + 1..=u64::MAX, None)),
      Eq => Some((self.value..=self.value, None)),
      Le => Some((0..=self.value, None)),
      Ge => Some((self.value..=u64::MAX, None)),
      Ne if self.value == 0 => Some((1..=u64::MAX, None)),
      Ne if self.value == u64::MAX => Some((0..=u64::MAX - 1, None)),
      Ne => Some((0..=self.value - 1, Some(self.value + 1..=u64::MAX))),
      True => Some((0..=u64::MAX, None)),
    }
  }

  fn to_range_iter(self) -> impl Iterator<Item = RangeInclusive<u64>> + Clone {
    self
      .to_ranges()
      .map(|(a, b)| [Some(a), b].into_iter().flatten())
      .into_iter()
      .flatten()
  }

  /// Offset the operator by adding n (no overflow) to every value compared.
  fn offset(self, n: i64) -> Self {
    use NumericFlags::*;
    use Ordering::*;

    let diff = n.unsigned_abs();
    let f = NumericFlags::from_repr(self.flags & 0b111).unwrap();

    let (flags, value) = match (f, n.cmp(&0)) {
      (_, Equal) => return self,
      (False | True, _) => (f, 0),
      (Lt | Le | Eq, Less) => self.value.checked_sub(diff).map(|v| (f, v)).unwrap_or((False, 0)),
      (Lt | Le | Ne, Greater) => self.value.checked_add(diff).map(|v| (f, v)).unwrap_or((True, 0)),
      (Gt | Ge | Eq, Greater) => self.value.checked_add(diff).map(|v| (f, v)).unwrap_or((False, 0)),
      (Gt | Ge | Ne, Less) => self.value.checked_sub(diff).map(|v| (f, v)).unwrap_or((True, 0)),
    };

    let flags = self.flags & Self::AND | flags as u8;
    Self { flags, value, _k: PhantomData }
  }
}

/// This assumes the ranges are sorted as (range.start, range.end).
fn is_sorted_ranges_always_true<'a>(ranges: impl IntoIterator<Item = &'a RangeInclusive<u64>>) -> bool {
  let mut iter = ranges.into_iter();
  let Some(mut buf) = iter.next().cloned() else {
    return false;
  };
  for r in iter {
    if buf.end() >= r.start() {
      buf = *buf.start()..=*r.end();
    } else {
      return false;
    }
  }
  buf == (0..=u64::MAX)
}

#[cfg(test)]
mod tests {
  use super::*;
  use TrafficFilterAction::*;
  use stmt::Operator::{EQ, NEQ};
  use test_case::test_case;

  #[test_case(None, &[6, 17]; "all protocols")]
  #[test_case(Some(Component::Protocol(Op::lt(10).into())), &[6]; "TCP only")]
  #[test_case(Some(Component::Protocol(Op::eq(17).or(Op::eq(58)))), &[17]; "UDP or ICMPv6")]
  #[test_case(Some(Component::TcpFlags(Op::all(0).into())), &[6]; "unrestricted TCP flags")]
  fn test_port_protocol(component: Option<Component>, expected: &[u64]) -> anyhow::Result<()> {
    // Full port ranges simplify away, but the protocol restriction must remain.
    let tcp_flags = matches!(component, Some(Component::TcpFlags(_)));
    let ports = [
      Component::Port(Op::ge(0).into()),
      Component::DstPort(Op::ge(0).into()),
      Component::SrcPort(Op::ge(0).into()),
    ];
    let spec = Flowspec::try_from_components(Afi::Ipv6, ports.into_iter().chain(component))?;
    let branches = spec.to_nft_stmts()?.collect::<Result<Vec<_>>>()?;
    let protocols = ranges_to_expr(expected.iter().map(|&p| p..=p).collect(), 0xff)?;
    let guard = make_match(stmt::Operator::EQ, make_meta(expr::MetaKey::L4proto), protocols);
    assert_eq!(branches.len(), if tcp_flags { 3 } else { 1 });
    assert_eq!(branches[0].len(), 1);
    assert_eq!(branches[0][0].as_slice(), [guard]);
    Ok(())
  }

  #[test_case(Component::TcpFlags(Op::all(0).into()), None, 6; "implicit TCP")]
  #[test_case(Component::TcpFlags(Op::all(0).into()), Some(Op::eq(6).into()), 6; "explicit TCP")]
  #[test_case(Component::TcpFlags(Op::all(0).into()), Some(Op::eq(6).or(Op::eq(17))), 6; "TCP or UDP")]
  #[test_case(Component::IcmpType(Op::ge(0).into()), None, 58; "implicit ICMPv6")]
  #[test_case(Component::IcmpCode(Op::ge(0).into()), Some(Op::eq(17).or(Op::eq(58))), 58; "UDP or ICMPv6")]
  fn test_unrestricted_transport(
    component: Component,
    protocol: Option<Ops<Numeric>>,
    expected: u32,
  ) -> anyhow::Result<()> {
    let tcp_flags = matches!(component, Component::TcpFlags(_));
    let components = std::iter::once(component).chain(protocol.map(Component::Protocol));
    let spec = Flowspec::try_from_components(Afi::Ipv6, components)?;
    let branches = spec.to_nft_stmts()?.collect::<Result<Vec<_>>>()?;
    let guard = make_match(stmt::Operator::EQ, make_meta(expr::MetaKey::L4proto), Number(expected));
    assert_eq!(branches.len(), if tcp_flags { 3 } else { 1 });
    assert_eq!(branches[0].len(), 1);
    assert_eq!(branches[0][0].as_slice(), [guard]);
    Ok(())
  }

  #[test_case(Component::TcpFlags(Op::all(0).into()), 6; "TCP flags")]
  #[test_case(Component::IcmpCode(Op::ge(0).into()), 1; "ICMP code")]
  fn test_excluded_transport(component: Component, excluded: u64) -> anyhow::Result<()> {
    let spec = Flowspec::try_from_components(Afi::Ipv4, [Component::Protocol(Op::ne(excluded).into()), component])?;
    assert!(matches!(spec.to_nft_stmts(), Err(Error::MatchNothing)));
    Ok(())
  }

  #[test_case(Component::Protocol(Op::eq(132).into()); "SCTP")]
  #[test_case(Component::IcmpType(Op::eq(8).into()); "ICMP type")]
  fn test_incompatible_port_protocol(component: Component) -> anyhow::Result<()> {
    let spec = Flowspec::try_from_components(Afi::Ipv4, [component, Component::DstPort(Op::eq(80).into())])?;
    assert!(matches!(spec.to_nft_stmts(), Err(Error::MatchNothing)));
    Ok(())
  }

  #[test_case(Op::any(Op::SYN).into(), 0x02, EQ; "single flag")]
  #[test_case(Op::not_all(Op::SYN | Op::ACK).into(), 0x12, NEQ; "complement")]
  #[test_case(Op::all(3).and(Op::not_any(12)).and(Op::any(255)).or(Op::all(51)), 0xff, EQ; "compound")]
  #[test_case(Op::any(0x800).and(Op::not_any(Op::ACK)), 0x810, EQ; "sparse wide mask")]
  #[test_case(Op::any(0x0fff).into(), 0xfff, NEQ; "all twelve bits")]
  #[test_case(Op::any(0xf000 | Op::ACK).into(), 0x10, EQ; "data offset ignored")]
  fn test_tcp_flags(ops: Ops<Bitmask>, mask: u32, op: stmt::Operator) -> anyhow::Result<()> {
    let rules = tcp_flag_stmts(&ops)?;
    let [stmt::Statement::Match(m)] = rules[0].as_slice() else {
      panic!("expected a single TCP flag match");
    };
    let field = if mask <= 0xff {
      make_payload_field("tcp", "flags")
    } else {
      make_payload_raw(expr::PayloadBase::TH, 96, 16)
    };
    let left = expr::Expression::BinaryOperation(Box::new(expr::BinaryOperation::AND(field, Number(mask))));
    assert_eq!(m.left, left);
    assert_eq!(m.op, op);
    let expr::Expression::Named(expr::NamedExpression::Set(values)) = &m.right else {
      panic!("expected a set of masked flags");
    };
    assert!(values.len() <= (1 << mask.count_ones()) / 2);
    for flags in 0..=0xfff {
      let listed = values.contains(&expr::SetItem::Element(Number(flags & mask)));
      let matched = if op == EQ { listed } else { !listed };
      assert_eq!(matched, ops.op(flags.into()), "{ops}, flags {flags:#x}");
    }
    Ok(())
  }

  #[test]
  fn test_tcp_flag_constant_conditions() {
    for op in [Op::any(0), Op::any(0xf000), Op::all(0x1000 | Op::SYN)] {
      assert!(matches!(tcp_flag_stmts(&op.into()), Err(Error::MatchNothing)));
    }
    let readable = make_match(stmt::Operator::GEQ, make_payload_field("tcp", "flags"), Number(0));
    for op in [Op::all(0), Op::not_any(0xf000), Op::not_all(0x1000 | Op::SYN)] {
      let rules = tcp_flag_stmts(&op.into()).unwrap();
      assert_eq!(rules[0].as_slice(), std::slice::from_ref(&readable));
    }
  }

  #[test_case(Op::any(Op::DONT_FRAG), &[(0x4000, 0x7fff)]; "DF")]
  #[test_case(Op::not_any(Op::DONT_FRAG), &[(0, 0x3fff)]; "no DF")]
  #[test_case(Op::any(Op::FIRST_FRAG), &[(0x2000, 0x2000), (0x6000, 0x6000)]; "first")]
  #[test_case(Op::all(Op::IS_FRAG | Op::LAST_FRAG), &[(1, 0x1fff), (0x4001, 0x5fff)]; "last")]
  #[test_case(Op::any(Op::DONT_FRAG | Op::IS_FRAG | Op::LAST_FRAG), &[(1, 0x1fff), (0x2001, 0x7fff)]; "overlap")]
  fn test_ipv4_fragment_ranges(op: Op<Bitmask>, ranges: &[(u64, u64)]) -> anyhow::Result<()> {
    let rules = ipv4_fragment_stmts(&op.into())?;
    let field = expr::Expression::BinaryOperation(Box::new(expr::BinaryOperation::AND(
      make_payload_field("ip", "frag-off"),
      Number(0x7fff),
    )));
    let ranges = ranges.iter().map(|&(start, end)| start..=end).collect();
    let expected = make_match(stmt::Operator::EQ, field, ranges_to_expr(ranges, 0x7fff)?);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].as_slice(), [expected]);
    Ok(())
  }

  #[test]
  fn test_ipv4_fragment_constant_conditions() {
    let impossible = Op::all(Op::FIRST_FRAG | Op::LAST_FRAG);
    assert!(matches!(
      ipv4_fragment_stmts(&impossible.into()),
      Err(Error::MatchNothing)
    ));
    let always = Op::not_any(Op::FIRST_FRAG).or(Op::not_any(Op::IS_FRAG));
    assert!(ipv4_fragment_stmts(&always).unwrap().is_empty());
  }

  #[test]
  fn test_ipv6_fragment_constant_conditions() {
    for other in [Op::IS_FRAG, Op::LAST_FRAG] {
      let impossible = Op::all(Op::FIRST_FRAG | other);
      assert!(matches!(
        ipv6_fragment_stmts(&impossible.into()),
        Err(Error::MatchNothing)
      ));
    }
    let always = Op::not_any(Op::FIRST_FRAG).or(Op::not_any(Op::IS_FRAG));
    assert!(ipv6_fragment_stmts(&always).unwrap().is_empty());
  }

  #[test]
  fn test_ipv6_middle_fragment() -> anyhow::Result<()> {
    let middle = Component::Fragment(Op::any(Op::IS_FRAG).and(Op::not_any(Op::LAST_FRAG)));
    let rules = middle.to_nft_stmts(Afi::Ipv6, Transport::Unknown)?;
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].as_slice(), [
      make_match(stmt::Operator::NEQ, make_exthdr("frag", "frag-off", 0), Number(0)),
      make_match(stmt::Operator::EQ, make_exthdr("frag", "more-fragments", 0), Number(1)),
    ]);
    Ok(())
  }

  fn action_rules(actions: &[TrafficFilterAction]) -> (StatementBranch<'static>, Option<ForwardingTargets>) {
    let mut info = RouteInfo::default();
    for action in actions {
      match action.into_ext_comm() {
        either::Either::Left(comm) => info.ext_comm.insert(comm),
        either::Either::Right(comm) => info.ipv6_ext_comm.insert(comm),
      };
    }
    info.to_nft_stmts(Afi::Ipv4)
  }

  #[test_case(100., "packets", 100, "second", 0)]
  #[test_case(0.25, "packets", 15, "minute", 0)]
  #[test_case(1. / 86_400., "packets", 1, "day", 0)]
  #[test_case(2000.125, "packets", 7_200_450, "hour", 0)]
  #[test_case(f32::MIN_POSITIVE, "bytes", 1, "week", 1499)]
  #[test_case(0.01, "bytes", 36, "hour", 1464)]
  #[test_case(0.5, "bytes", 30, "minute", 1470)]
  #[test_case(24.5, "bytes", 1470, "minute", 30)]
  #[test_case(25.5, "bytes", 26, "second", 1474)]
  #[test_case(1000.125, "bytes", 1000, "second", 500)]
  #[test_case(2000.125, "bytes", 2000, "second", 0)]
  fn normalized_rate(rate: f32, unit: &str, count: u32, per: &str, burst: u32) {
    assert_eq!(normalize_rate(rate, unit), (count, per));
    let stmt::Statement::Limit(limit) = make_limit(true, count, unit, per) else {
      unreachable!()
    };
    assert_eq!(limit.burst, Some(burst));
  }

  #[test_case(true, 0.)]
  #[test_case(false, 100.)]
  fn redirect_terminates_before_policing_and_marking(terminal: bool, rate: f32) {
    let ip = "192.0.2.1".parse().unwrap();
    let (rules, route) = action_rules(&[
      RedirectToIp { ip, copy: false },
      TrafficAction { terminal, sample: true },
      TrafficRateBytes { desc: 0, rate },
      TrafficRatePackets { desc: 0, rate },
      TrafficMarking { dscp: 15 },
    ]);
    assert_eq!(
      route,
      Some(ForwardingTargets { redirects: vec![ip], copies: vec![], sample: true })
    );
    if rate == 0. {
      assert_eq!(rules[0].as_slice(), [DROP]);
    } else {
      let rate = rate as u32;
      assert_eq!(rules[0].as_slice(), [make_limit(true, rate, "bytes", "second"), DROP]);
      assert_eq!(rules[1].as_slice(), [make_limit(true, rate, "packets", "second"), DROP]);
      assert_eq!(
        rules[2].last(),
        Some(&mangle_stmt(make_payload_field("ip", "dscp"), Number(15)))
      );
    }
    assert_eq!(forwarding_stmts(Forwarding::Redirect(234), true), [
      stmt::Statement::Log(Some(stmt::Log::new(None))),
      mangle_stmt(make_meta(expr::MetaKey::Mark), Number(234)),
      ACCEPT,
    ]);
  }

  #[test]
  fn redirect_candidates_ignore_reserved_bits_and_keep_fallback() {
    let mut info = RouteInfo::default();
    for flags in [0, 1, 0xfe, 0xff] {
      info
        .ext_comm
        .insert(ExtCommunity::from_bytes([0x01, 0x0c, 192, 0, 2, 1, 0, flags]));
    }
    let v6 = "2001:db8::1".parse().unwrap();
    info.ipv6_ext_comm.insert(Ipv6ExtCommunity::new(true, 0x0c, v6, 0));
    info.ipv6_ext_comm.insert(Ipv6ExtCommunity::new(true, 0x0c, v6, 0x8000));
    let drop = TrafficRateBytes { desc: 0, rate: 0. };
    info.ext_comm.insert(drop.into_ext_comm().left().unwrap());
    let (rules, targets) = info.to_nft_stmts(Afi::Ipv4);
    let v4: IpAddr = "192.0.2.1".parse().unwrap();
    let targets = targets.unwrap();
    assert_eq!(targets.redirects, [v4, IpAddr::V6(v6)]);
    assert_eq!(targets.copies, [v4]);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].as_slice(), [DROP]);
  }

  #[test]
  fn cross_family_copy_does_not_displace_forwarding_target() {
    let ip = "192.0.2.1".parse().unwrap();
    let (rules, targets) = action_rules(&[
      RedirectToIp { ip, copy: false },
      RedirectToIp { ip: "2001:db8::1".parse().unwrap(), copy: true },
      TrafficRatePackets { desc: 0, rate: 0. },
    ]);
    assert_eq!(targets.unwrap(), ForwardingTargets {
      redirects: vec![ip],
      copies: vec![],
      sample: false
    });
    assert_eq!(rules[0].as_slice(), [DROP]);
  }

  #[test_case(false)]
  #[test_case(true)]
  fn copy_precedes_original_actions_and_respects_terminal(terminal: bool) {
    let ip = "192.0.2.1".parse().unwrap();
    let (rules, route) = action_rules(&[
      RedirectToIp { ip, copy: true },
      TrafficRateBytes { desc: 0, rate: 1000. },
      TrafficRatePackets { desc: 0, rate: 100. },
      TrafficMarking { dscp: 15 },
      TrafficAction { terminal, sample: true },
    ]);
    assert_eq!(route.unwrap().copies, [ip]);
    assert_eq!(forwarding_stmts(Forwarding::Copy(ip), true), [stmt::Statement::Dup(
      stmt::Dup { addr: Str("192.0.2.1".into()), dev: None }
    )]);
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].as_slice(), [make_limit(true, 1000, "bytes", "second"), DROP]);
    assert_eq!(rules[1].as_slice(), [make_limit(true, 100, "packets", "second"), DROP]);
    let mut expected = vec![
      stmt::Statement::Log(Some(stmt::Log::new(None))),
      mangle_stmt(make_payload_field("ip", "dscp"), Number(15)),
    ];
    if terminal {
      expected.push(ACCEPT);
    }
    assert_eq!(rules[2].as_slice(), expected);
  }

  #[test]
  fn copy_before_unconditional_drop() {
    let ip = "192.0.2.1".parse().unwrap();
    let (rules, route) = action_rules(&[RedirectToIp { ip, copy: true }, TrafficRatePackets {
      desc: 0,
      rate: 0.,
    }]);
    assert_eq!(route.unwrap().copies, [ip]);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].as_slice(), [DROP]);
  }

  #[test_case(false, "::1:1234:5678:0:0/96", 60, &[(252, 4, 1), (256, 32, 0x12345678)])]
  #[test_case(true, "ab:cdef:1234:5600::/56", 8, &[(72, 24, 0xabcdef), (96, 24, 0x123456)])]
  #[test_case(false, "::abc:def0:1234:5678:a000:0/99", 36, &[(228, 28, 0xabcdef0), (256, 32, 0x12345678), (288, 3, 5)])]
  #[test_case(true, "::ffff:ffff/128", 96, &[(160, 32, u32::MAX)])]
  #[test_case(false, "::1/128", 127, &[(319, 1, 1)])]
  fn ipv6_pattern(src: bool, prefix: &str, offset: u8, chunks: &[(u32, u32, u32)]) -> anyhow::Result<()> {
    let stmts = pattern_stmt(src, prefix.parse()?, offset).unwrap();
    let expected: Vec<_> = chunks
      .iter()
      .map(|&(start, len, value)| {
        make_match(
          stmt::Operator::EQ,
          make_payload_raw(expr::PayloadBase::NH, start, len),
          Number(value),
        )
      })
      .collect();
    assert_eq!(stmts.as_slice(), expected);
    Ok(())
  }

  #[test_case(0, 1..=u64::MAX; "zero")]
  #[test_case(u64::MAX, 0..=u64::MAX - 1; "maximum")]
  fn test_numeric_ne_boundary(value: u64, expected: RangeInclusive<u64>) {
    assert_eq!(Op::ne(value).to_ranges(), Some((expected, None)));
    assert!(Op::eq(value).and(Op::ne(value)).to_ranges().is_empty());
  }

  #[test_case(39, -40; "below zero after IPv6 length adjustment")]
  #[test_case(u64::MAX, 1; "above maximum")]
  fn test_numeric_ne_offset_out_of_range(value: u64, offset: i64) {
    let op = Op::ne(value).make_and().offset(offset);
    assert!(op.is_and());
    assert_eq!(op.to_ranges(), Some((0..=u64::MAX, None)));
  }

  #[test_case(&[0x03, 114, 0x54, 2, 2, 0x81, 1], &[1..=1, 114..=513])]
  #[test_case(&[0x06, 114, 0x56, 2, 2, 0xd6, 7, 127], &[0..=113, 115..=513, 515..=1918, 1920..=u64::MAX])]
  fn test_ops_to_range(mut seq: &[u8], result: &[RangeInclusive<u64>]) -> anyhow::Result<()> {
    let ops = Ops::<Numeric>::read(&mut seq)?;
    let ranges = ops.to_ranges();
    println!("{ranges:?}");
    assert_eq!(ranges, result);
    Ok(())
  }
}
