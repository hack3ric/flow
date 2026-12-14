pub mod flow;
pub mod msg;
pub mod nlri;
pub mod route;

use crate::args::RunArgs;
use crate::kernel::{self, KernelAdapter};
use crate::net::{Afi, IpPrefixError, IpPrefixErrorKind};
use State::*;
use either::Either;
use flow::FlowError;
use itertools::Itertools;
use log::{debug, error, info, warn};
use msg::HeaderError::*;
use msg::OpenError::*;
use msg::{Message, MessageReader, MessageSend, Notification, OpenMessage, SendAndReturn, UpdateError};
use nlri::{Nlri, NlriContent, NlriError, NlriKind};
use replace_with::replace_with_or_abort;
use route::{RouteTable, Routes};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::min;
use std::fmt::Display;
use std::future::{Future, pending};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use strum::EnumDiscriminants;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpStream;
use tokio::select;
use tokio::time::{Duration, Instant, sleep_until};

#[cfg(test)]
use {crate::integration_tests::TestEvent, tokio::sync::mpsc};

// RFC 4271 Sections 8.2.2 and 10. The negotiated hold time only applies
// after receiving the peer's OPEN.
const OPEN_TIMEOUT: Duration = Duration::from_secs(240);

/// A (currently passive only) BGP session.
///
/// Implemented RFCs:
/// - RFC 4271: A Border Gateway Protocol 4 (BGP-4) \[partial\]
/// - RFC 6793: BGP Support for Four-Octet Autonomous System (AS) Number Space
/// - RFC 4760: Multiprotocol Extensions for BGP
/// - RFC 2545: Use of BGP-4 Multiprotocol Extensions for IPv6 Inter-Domain
///   Routing (?)
/// - RFC 1997: BGP Communities Attribute
/// - RFC 4360: BGP Extended Communities Attribute
/// - RFC 5065: Autonomous System Confederations for BGP
/// - RFC 5668: 4-Octet AS Specific BGP Extended Community
/// - RFC 5701: IPv6 Address Specific BGP Extended Community Attribute
/// - RFC 7606: Revised Error Handling for BGP UPDATE Messages
/// - RFC 8092: BGP Large Communities Attribute
/// - RFC 8955: Dissemination of Flow Specification Rules
/// - RFC 8956: Dissemination of Flow Specification Rules for IPv6
#[derive(Debug)]
pub struct Session<S: AsyncRead + AsyncWrite + Unpin> {
  config: RunArgs,
  state: State<S>,
  routes: Routes,
  reader: MessageReader,
  #[cfg(test)]
  event_tx: mpsc::Sender<TestEvent>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
  pub async fn new(config: RunArgs, #[cfg(test)] event_tx: mpsc::Sender<TestEvent>) -> Result<Self> {
    let kernel = if config.dry_run {
      KernelAdapter::Noop
    } else {
      #[cfg(linux)]
      let result = KernelAdapter::linux(config.kernel.clone()).await?;
      #[cfg(not(kernel_supported))]
      let result = KernelAdapter::Noop;
      result
    };
    Ok(Self {
      config,
      state: Active,
      routes: Routes::new(kernel),
      reader: MessageReader::default(),
      #[cfg(test)]
      event_tx,
    })
  }

  pub fn start(&mut self) {
    self.state = Active;
  }

  pub async fn stop(&mut self) -> Result<()> {
    match &mut self.state {
      Idle | Connect | Active => {}
      OpenSent { stream, .. } | OpenConfirm { stream, .. } | Established { stream, .. } => {
        Notification::Cease.send(stream).await?;
      }
    }
    self.state = Idle;
    Ok(())
  }

  pub fn config(&self) -> &RunArgs {
    &self.config
  }
  pub fn state(&self) -> &State<S> {
    &self.state
  }
  pub fn route_table(&self) -> &RouteTable {
    &self.routes.table
  }

  pub async fn accept(&mut self, mut stream: S, addr: SocketAddr) -> Result<()> {
    let ip = addr.ip();
    if !self.config.allowed_ips.iter().any(|x| x.contains(ip)) {
      return Err(Error::UnacceptableAddr(ip));
    } else if !matches!(self.state, Active) {
      return Err(Error::AlreadyRunning);
    }
    let open = OpenMessage::with_caps(
      self.config.local_as,
      self.config.hold_time,
      self.config.router_id.to_bits(),
    );
    open.send(&mut stream).await?;
    self.reader.clear();
    self.state = OpenSent { stream, deadline: Instant::now() + OPEN_TIMEOUT };
    info!("accepting BGP connection from {addr}");
    Ok(())
  }

  pub async fn next_event(&mut self) -> Result<SessionEvent> {
    let peer = async {
      match &mut self.state {
        Idle | Connect | Active => pending().await,
        OpenSent { stream, deadline } => select! {
          biased;
          _ = sleep_until(*deadline) => Ok(SessionEvent::Tick(Instant::now())),
          frame = self.reader.read_frame(stream) => Ok(SessionEvent::Message(frame?)),
        },
        OpenConfirm { stream, timers, .. } | Established { stream, timers, .. } => select! {
          frame = self.reader.read_frame(stream) => Ok(SessionEvent::Message(frame?)),
          inst = Timers::next_tick(timers) => Ok(SessionEvent::Tick(inst)),
        },
      }
    };
    // Failed withdrawals can still need retries after a peer disconnects.
    select! {
      event = peer => event,
      event = self.routes.next_event() => Ok(SessionEvent::Kernel(event)),
    }
  }

  pub async fn handle_event(&mut self, event: Result<SessionEvent>) -> Result<()> {
    let result = match event {
      Ok(event) => self.handle_event_inner(event).await,
      Err(error) => Err(error),
    };
    // A failed kernel refresh can be retried on the next notification or
    // scan. Keep the session and its route state intact for that retry.
    if result.is_err() && !matches!(result, Err(Error::Kernel(_))) {
      self.state = Active;
      self.reader.clear();
      self.routes.withdraw_all().await;
    }
    result
  }

  async fn handle_event_inner(&mut self, event: SessionEvent) -> Result<()> {
    fn bad_type<'a>(msg: Message, stream: &'a mut (impl AsyncWrite + Unpin)) -> impl Future<Output = Result<()>> + 'a {
      BadType(msg.kind() as u8).send_and_return(stream)
    }

    match event {
      SessionEvent::Message(frame) => match &mut self.state {
        OpenSent { stream, .. } => match Message::parse_and_notify(&frame, stream).await? {
          Message::Open(remote_open) => {
            if !remote_open.bgp_mp.contains(&(Afi::Ipv4 as _, NlriKind::Flow as _))
              && !remote_open.bgp_mp.contains(&(Afi::Ipv6 as _, NlriKind::Flow as _))
            {
              warn!("remote does not seem to support flowspec, is it enabled?");
            }
            if !remote_open.supports_4b_asn {
              error!("remote does not support 4-octet AS number");
              Unspecific.send_and_return(stream).await?;
            } else if self.config.remote_as.is_some_and(|x| remote_open.my_as != x) {
              BadPeerAs.send_and_return(stream).await?;
            } else if remote_open.hold_time == 1 || remote_open.hold_time == 2 {
              UnacceptableHoldTime.send_and_return(stream).await?;
            } else {
              Message::Keepalive.send(stream).await?;
              replace_with_or_abort(&mut self.state, |this| {
                let OpenSent { stream, .. } = this else { unreachable!() };
                let hold_time = min(self.config.hold_time, remote_open.hold_time);
                let timers = Timers::new(hold_time);
                OpenConfirm { stream, remote_open, timers }
              });
            }
          }
          other => bad_type(other, stream).await?,
        },
        OpenConfirm { stream, .. } => match Message::parse_and_notify(&frame, stream).await? {
          Message::Keepalive => {
            replace_with_or_abort(&mut self.state, |this| {
              let OpenConfirm { stream, remote_open, mut timers } = this else {
                unreachable!()
              };
              timers.as_mut().map(Timers::update_hold);
              Established { stream, remote_open, timers }
            });
            info!("established");
          }
          other => bad_type(other, stream).await?,
        },
        Established { stream, timers, .. } => match Message::parse_and_notify(&frame, stream).await {
          Ok(Message::Update(msg)) => {
            if let Some(timers) = timers {
              timers.update_hold();
            }
            if let Some((afi, safi)) = msg.is_end_of_rib() {
              debug!("received End-of-RIB of ({afi}, {safi:?})");
              #[cfg(test)]
              let _ = self.event_tx.send(TestEvent::EndOfRib(afi, safi)).await;
            } else {
              debug!("received update: {msg:?}");
              #[cfg(test)]
              let _ = self.event_tx.send(TestEvent::Update(msg.clone())).await;

              // here `msg` is partially moved
              if msg.nlri.is_some() || msg.old_nlri.is_some() {
                let route_info = Rc::new(msg.route_info);
                for n in msg.nlri.into_iter().chain(msg.old_nlri) {
                  self.routes.commit(n, route_info.clone()).await;
                }
              }
              if msg.withdrawn.is_some() || msg.old_withdrawn.is_some() {
                for n in msg.withdrawn.into_iter().chain(msg.old_withdrawn) {
                  self.routes.withdraw(n).await;
                }
              }
            }
          }
          Err(Error::Withdraw(error, nlris)) => {
            error!("{error}");
            for n in nlris {
              self.routes.withdraw(n).await;
            }
          }
          Ok(Message::Keepalive) => timers.as_mut().map(Timers::update_hold).unwrap_or(()),
          other => bad_type(other?, stream).await?,
        },
        Idle | Connect | Active => unreachable!("message received while session is inactive"),
      },
      SessionEvent::Tick(inst) => match &mut self.state {
        OpenSent { stream, .. } => Notification::HoldTimerExpired.send_and_return(stream).await?,
        OpenConfirm { stream, timers, .. } | Established { stream, timers, .. } => {
          if let Some(timers) = timers {
            timers.process_tick(inst, stream).await?;
          }
        }
        Idle | Connect | Active => unreachable!("timer event in state without timers"),
      },
      SessionEvent::Kernel(event) => self.routes.process(event).await?,
    }
    Ok(())
  }

  pub async fn terminate(&mut self) {
    self.routes.terminate().await;
  }
}

#[derive(Debug)]
pub enum SessionEvent {
  Message(Vec<u8>),
  Tick(Instant),
  Kernel(kernel::KernelEvent),
}

#[derive(Debug)]
pub enum State<S: AsyncRead + AsyncWrite + Unpin> {
  Idle,
  Connect, // never used in passive mode
  Active,
  OpenSent { stream: S, deadline: Instant },
  OpenConfirm { stream: S, remote_open: OpenMessage<'static>, timers: Option<Timers> },
  Established { stream: S, remote_open: OpenMessage<'static>, timers: Option<Timers> },
}

impl<S: AsyncRead + AsyncWrite + Unpin> State<S> {
  pub fn kind(&self) -> StateKind {
    match self {
      Idle => StateKind::Idle,
      Connect => StateKind::Connect,
      Active => StateKind::Active,
      OpenSent { .. } => StateKind::OpenSent,
      OpenConfirm { .. } => StateKind::OpenConfirm,
      Established { .. } => StateKind::Established,
    }
  }
}

impl State<BufReader<TcpStream>> {
  pub fn view(&self) -> StateView<'_> {
    match self {
      Idle => StateView::Idle,
      Connect => StateView::Connect,
      Active => StateView::Active,
      OpenSent { .. } => StateView::OpenSent,
      OpenConfirm { stream, remote_open, .. } => StateView::OpenConfirm {
        remote_open: Cow::Borrowed(remote_open),
        local_addr: stream.get_ref().local_addr().ok(),
        remote_addr: stream.get_ref().peer_addr().ok(),
      },
      Established { stream, remote_open, .. } => StateView::Established {
        remote_open: Cow::Borrowed(remote_open),
        local_addr: stream.get_ref().local_addr().ok(),
        remote_addr: stream.get_ref().peer_addr().ok(),
      },
    }
  }
}

#[derive(Debug)]
pub struct Timers {
  hold_time: Duration,
  hold_deadline: Instant,
  keepalive_interval: Duration,
  keepalive_deadline: Instant,
}

impl Timers {
  pub fn new(hold_time: u16) -> Option<Self> {
    (hold_time != 0).then(|| {
      let now = Instant::now();
      let keepalive_interval = Duration::from_secs((hold_time / 3).max(1).into());
      let hold_time = Duration::from_secs(hold_time.into());
      Self {
        hold_time,
        hold_deadline: now + hold_time,
        keepalive_interval,
        keepalive_deadline: now + keepalive_interval,
      }
    })
  }

  pub fn update_hold(&mut self) {
    self.hold_deadline = Instant::now() + self.hold_time;
  }

  async fn next_tick(timers: &Option<Self>) -> Instant {
    let Some(timers) = timers else {
      return pending().await;
    };
    sleep_until(min(timers.hold_deadline, timers.keepalive_deadline)).await;
    Instant::now()
  }

  pub async fn process_tick(&mut self, inst: Instant, stream: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
    if self.hold_deadline <= inst {
      Notification::HoldTimerExpired.send_and_return(stream).await?;
    }
    if self.keepalive_deadline <= inst {
      Message::Keepalive.send(stream).await?;
      self.keepalive_deadline = Instant::now() + self.keepalive_interval;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, EnumDiscriminants, Serialize, Deserialize)]
#[strum_discriminants(name(StateKind))]
pub enum StateView<'a> {
  Idle,
  Connect,
  Active,
  OpenSent,
  OpenConfirm {
    remote_open: Cow<'a, OpenMessage<'a>>,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
  },
  Established {
    remote_open: Cow<'a, OpenMessage<'a>>,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
  },
}

impl StateView<'_> {
  pub fn kind(&self) -> StateKind {
    self.into()
  }
}

// Utilities

fn take_bytes<'a>(input: &mut &'a [u8], len: usize) -> io::Result<&'a [u8]> {
  let (bytes, rest) = input.split_at_checked(len).ok_or(io::ErrorKind::UnexpectedEof)?;
  *input = rest;
  Ok(bytes)
}

fn read_array<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
  let (bytes, rest) = input.split_first_chunk().ok_or(io::ErrorKind::UnexpectedEof)?;
  *input = rest;
  Ok(*bytes)
}

#[inline]
fn extend_with_u8_len<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, extend: F) {
  let len_pos = buf.len();
  buf.push(0);
  extend(buf);
  let len = buf.len() - len_pos - 1;
  buf[len_pos] = len.try_into().expect("length should fit in u8");
}

#[inline]
fn extend_with_u16_len<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, extend: F) {
  let len_pos = buf.len();
  buf.extend([0; 2]);
  extend(buf);
  let len = u16::try_from(buf.len() - len_pos - 2).expect("");
  buf[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes())
}

#[derive(Debug, Error)]
pub enum Error {
  #[error("address {0} not acceptable")]
  UnacceptableAddr(IpAddr),
  #[error("session is already running")]
  AlreadyRunning,

  #[error(transparent)]
  Notification(#[from] Notification<'static>),
  #[error("remote said: {0}")]
  Remote(Notification<'static>),
  #[error("withdraw {}: {}", print_withdraw(.1.iter()), .0)]
  Withdraw(UpdateError<'static>, Vec<Nlri>),

  #[error(transparent)]
  Io(#[from] io::Error),
  #[error(transparent)]
  IpPrefix(IpPrefixError),
  #[error(transparent)]
  Flow(#[from] FlowError),
  #[error(transparent)]
  Nlri(#[from] NlriError),

  #[error(transparent)]
  Kernel(#[from] kernel::Error),
}

impl From<IpPrefixError> for Error {
  fn from(e: IpPrefixError) -> Self {
    match e.kind {
      IpPrefixErrorKind::Io(e) => Self::Io(e),
      _ => Self::IpPrefix(e),
    }
  }
}

fn print_withdraw<'a>(nlris: impl Iterator<Item = &'a Nlri> + 'a) -> impl Display + 'a {
  use Either::*;
  use NlriContent::*;
  nlris
    .flat_map(|x| match &x.content {
      Unicast { prefixes, .. } => Left(prefixes.iter().map(|y| Box::new(y) as Box<dyn Display>)),
      Flow { specs } => Right(specs.iter().map(|y| Box::new(y) as Box<dyn Display>)),
    })
    .format(", ")
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
  use super::*;
  use clap::Parser;
  use test_case::test_case;
  use tokio::io::{AsyncWriteExt, duplex};
  use tokio::time::{advance, timeout};

  #[tokio::test(start_paused = true)]
  async fn open_sent_timeout_allows_reconnect() -> anyhow::Result<()> {
    let config = RunArgs::try_parse_from(["run", "--dry-run", "--hold-time", "0"])?;
    let (tx, _rx) = mpsc::channel(1);
    let mut session = Session::new(config, tx).await?;
    let addr = "[::1]:179".parse()?;
    let (stream, mut peer) = duplex(1024);
    session.accept(stream, addr).await?;
    let mut reader = MessageReader::default();
    assert!(matches!(
      Message::parse(&reader.read_frame(&mut peer).await?)?,
      Message::Open(_)
    ));

    // Neither a partial OPEN nor cancellation by the daemon's select loop
    // should restart the four-minute deadline.
    assert!(timeout(Duration::from_secs(239), session.next_event()).await.is_err());
    peer.write_all(&[0xff; 8]).await?;
    let event = timeout(Duration::from_secs(2), session.next_event()).await?;
    assert!(matches!(
      session.handle_event(event).await,
      Err(Error::Notification(Notification::HoldTimerExpired))
    ));
    assert!(matches!(
      Message::parse(&reader.read_frame(&mut peer).await?)?,
      Message::Notification(Notification::HoldTimerExpired)
    ));
    assert!(matches!(session.state(), Active));

    let (stream, mut peer) = duplex(1024);
    session.accept(stream, addr).await?;
    OpenMessage::with_caps(65000, 90, 1).send(&mut peer).await?;
    let event = session.next_event().await;
    session.handle_event(event).await?;
    assert!(matches!(session.state(), OpenConfirm { timers: None, .. }));
    Ok(())
  }

  #[test_case(&[]; "end of rib")]
  #[test_case(&[24, 192, 0, 2]; "prefix withdrawal")]
  #[tokio::test(start_paused = true)]
  async fn update_restarts_hold_timer(withdrawn: &[u8]) -> anyhow::Result<()> {
    let config = RunArgs::try_parse_from(["run", "--dry-run"])?;
    let (tx, _rx) = mpsc::channel(1);
    let mut session = Session::new(config, tx).await?;
    let (stream, mut peer) = duplex(1024);
    session.state = Established {
      stream,
      remote_open: OpenMessage::with_caps(65000, 12, 1),
      timers: Timers::new(12),
    };

    // An UPDATE with no path attributes or announced prefixes.
    let mut frame = vec![0xff; 16];
    frame.extend([0, 23 + withdrawn.len() as u8, msg::MessageKind::Update as u8]);
    extend_with_u16_len(&mut frame, |buf| buf.extend_from_slice(withdrawn));
    frame.extend([0, 0]);

    advance(Duration::from_secs(3)).await;
    peer.write_all(&frame).await?;
    let event = session.next_event().await;
    session.handle_event(event).await?;

    // At the original deadline (t=12), the UPDATE still keeps the session
    // alive.
    advance(Duration::from_secs(9)).await;
    let event = session.next_event().await;
    session.handle_event(event).await?;
    assert!(matches!(session.state(), Established { .. }));
    let mut reader = MessageReader::default();
    assert!(matches!(
      Message::parse(&reader.read_frame(&mut peer).await?)?,
      Message::Keepalive
    ));

    // The refreshed hold deadline (t=15) comes before the next keepalive
    // (t=16).
    let event = session.next_event().await;
    let result = session.handle_event(event).await;
    assert!(matches!(
      result,
      Err(Error::Notification(Notification::HoldTimerExpired))
    ));
    assert!(matches!(session.state(), Active));
    Ok(())
  }

  #[tokio::test(start_paused = true)]
  async fn keepalive_restarts_after_send() -> anyhow::Result<()> {
    let mut timers = Timers::new(12).unwrap();
    let mut sent = Vec::new();
    let mut keepalive = Vec::new();
    Message::Keepalive.write_msg(&mut keepalive);

    // The first send runs one second late. The next one is due at t=9.
    advance(Duration::from_secs(5)).await;
    timers.process_tick(Instant::now(), &mut sent).await?;
    assert_eq!(sent, keepalive);
    sent.clear();
    advance(Duration::from_secs(3)).await;
    timers.process_tick(Instant::now(), &mut sent).await?;
    assert!(sent.is_empty());
    advance(Duration::from_secs(1)).await;
    timers.process_tick(Instant::now(), &mut sent).await?;
    assert_eq!(sent, keepalive);
    Ok(())
  }

  #[test_case(0, 240; "disabled locally")]
  #[test_case(240, 0; "disabled by peer")]
  #[tokio::test]
  async fn zero_hold_time(local: u16, remote: u16) -> anyhow::Result<()> {
    let mut config = RunArgs::try_parse_from(["run", "--dry-run"])?;
    config.hold_time = local;
    let (tx, _rx) = mpsc::channel(1);
    let mut session = Session::new(config, tx).await?;
    let (stream, mut peer) = duplex(1024);
    session.accept(stream, "[::1]:179".parse()?).await?;

    OpenMessage::with_caps(65000, remote, 1).send(&mut peer).await?;
    let event = session.next_event().await;
    session.handle_event(event).await?;
    assert!(matches!(session.state(), OpenConfirm { timers: None, .. }));

    // Read a KEEPALIVE in both OpenConfirm and Established without a timer.
    for _ in 0..2 {
      Message::Keepalive.send(&mut peer).await?;
      let event = session.next_event().await;
      session.handle_event(event).await?;
      assert!(matches!(session.state(), Established { timers: None, .. }));
    }
    Ok(())
  }

  #[tokio::test]
  async fn valid_nonzero_hold_times_enable_timers() {
    for hold_time in 3..=u16::MAX {
      assert!(Timers::new(hold_time).is_some());
    }
  }
}
