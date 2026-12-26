//! One authenticated, bundled ICE transport per signaling socket.
//! Only the trusted server may supply the media destination.
use crate::{
    gate::worker::Context,
    tokens::ClaimsView,
    ws::{StreamChecker, TOKEN_CHECK_MAX_TIME},
};
use futures::{SinkExt as _, StreamExt as _};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::Value;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use stun::{
    attributes::{ATTR_FINGERPRINT, ATTR_MESSAGE_INTEGRITY, ATTR_USERNAME},
    integrity::MessageIntegrity,
    message::{BINDING_REQUEST, Message as Stun},
};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::Instant,
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    #[zeroize(skip)]
    pub bind: Ipv4Addr,
    #[zeroize(skip)]
    pub public: Ipv4Addr,
    pub ports: [u16; 2],
}

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub path: String,
    #[zeroize(skip)]
    pub backend: Ipv4Addr,
    pub backend_ports: [u16; 2],
    pub bytes_per_second: u32,
}

fn invalid() -> io::Error {
    io::Error::other("invalid WebRTC signaling or relay policy")
}

fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

fn valid_ports([lo, hi]: [u16; 2]) -> bool {
    lo >= 1024 && lo <= hi
}

impl Pool {
    pub fn valid(&self) -> bool {
        (self.bind.is_unspecified() || unicast(self.bind))
            && unicast(self.public)
            && valid_ports(self.ports)
            && self.ports[1] - self.ports[0] < 1024
    }
}

impl Config {
    pub fn valid(&self) -> bool {
        self.path.starts_with('/')
            && !self.path.contains(['?', '#', '%'])
            && unicast(self.backend)
            && valid_ports(self.backend_ports)
            && self.bytes_per_second > 0
    }
}

struct Relay {
    socket: UdpSocket,
    config: Config,
    public: Ipv4Addr,
    local: Ipv4Addr,
    port: u16,
    client_ip: IpAddr,
    client: Option<SocketAddr>,
    server: Option<SocketAddr>,
    ufrag: [String; 2],
    password: Zeroizing<String>,
    budget: u32,
    start: Instant,
}

impl Relay {
    async fn bind(pool: &Pool, config: Config, client_ip: IpAddr) -> io::Result<Self> {
        if !pool.valid() || !config.valid() || !client_ip.is_ipv4() {
            return Err(invalid());
        }
        // A wildcard listener needs a concrete ICE address on the backend route.
        let local = if pool.bind.is_unspecified() {
            let route = UdpSocket::bind((pool.bind, 0)).await?;
            route
                .connect((config.backend, config.backend_ports[0]))
                .await?;
            let IpAddr::V4(ip) = route.local_addr()?.ip() else {
                return Err(invalid());
            };
            ip
        } else {
            pool.bind
        };
        let [lo, hi] = pool.ports;
        for port in lo..=hi {
            if let Ok(socket) = UdpSocket::bind((pool.bind, port)).await {
                return Ok(Self {
                    socket,
                    public: pool.public,
                    local,
                    port,
                    client_ip,
                    client: None,
                    server: None,
                    ufrag: Default::default(),
                    password: Zeroizing::default(),
                    budget: config.bytes_per_second,
                    start: Instant::now(),
                    config,
                });
            }
        }
        Err(io::Error::other("WebRTC relay ports exhausted"))
    }

    fn candidate(&mut self, line: &str, server: bool) -> Option<String> {
        let mut fields = line.split_ascii_whitespace();
        let foundation = fields.next()?;
        if !foundation.starts_with("candidate:")
            || fields.next()? != "1"
            || !fields.next()?.eq_ignore_ascii_case("udp")
        {
            return None;
        }
        let priority = fields.next()?.parse::<u32>().ok()?;
        let host = fields.next()?;
        let port = fields.next()?.parse::<u16>().ok()?;
        let ip = if server {
            let [lo, hi] = self.config.backend_ports;
            if host.parse::<Ipv4Addr>().ok()? != self.config.backend || !(lo..=hi).contains(&port) {
                return None;
            }
            let peer = SocketAddr::from((self.config.backend, port));
            if self.server.is_some_and(|p| p != peer) {
                return None;
            }
            self.server = Some(peer);
            self.public
        } else {
            self.local
        };
        Some(format!(
            "candidate:1 1 udp {priority} {ip} {} typ host",
            self.port
        ))
    }

    fn sdp(&mut self, s: &str, server: bool) -> io::Result<String> {
        let mut out = String::new();
        for l in s.lines() {
            if l.contains(['\r', '\0']) || l.trim_start() != l {
                return Err(invalid());
            }
            if let Some(c) = l.strip_prefix("a=candidate:") {
                if let Some(v) = self.candidate(&format!("candidate:{c}"), server) {
                    out.push_str(&format!("a={v}\r\n"));
                }
                continue;
            }
            if l.starts_with("a=remote-candidates:") {
                continue;
            }
            if let Some(u) = l.strip_prefix("a=ice-ufrag:") {
                let prev = &mut self.ufrag[usize::from(server)];
                if u.is_empty() || (!prev.is_empty() && prev != u) {
                    return Err(invalid());
                }
                u.clone_into(prev);
            }
            if server && let Some(p) = l.strip_prefix("a=ice-pwd:") {
                if !(22..=256).contains(&p.len())
                    || (!self.password.is_empty() && self.password.as_str() != p)
                {
                    return Err(invalid());
                }
                p.clone_into(&mut self.password);
            }
            out.push_str(l);
            out.push_str("\r\n");
        }
        Ok(out)
    }

    // JSON RTCSessionDescription/RTCIceCandidateInit or Janus JSEP + trickle.
    fn rewrite(&mut self, msg: &mut Message, server: bool) -> io::Result<bool> {
        let Message::Text(text) = msg else {
            return if msg.is_binary() {
                Err(invalid())
            } else {
                Ok(true)
            };
        };
        if text.len() > 131072 {
            return Err(invalid());
        }
        let mut obj: Value = serde_json::from_str(text).map_err(|_| invalid())?;
        if !obj.is_object() || obj.get("candidates").is_some() {
            return Err(invalid());
        }
        for key in ["/sdp", "/jsep/sdp"] {
            if let Some(s) = obj.pointer_mut(key) {
                *s = Value::String(self.sdp(s.as_str().ok_or_else(invalid)?, server)?);
            }
        }
        if let Some(c) = obj.get_mut("candidate") {
            let field = if c.is_object() {
                if c["completed"] == true && c.get("candidate").is_none() {
                    *text = obj.to_string().into();
                    return Ok(true);
                }
                c.get_mut("candidate").ok_or_else(invalid)?
            } else {
                c
            };
            let raw = field.as_str().ok_or_else(invalid)?;
            if !raw.is_empty() {
                let Some(v) = self.candidate(raw, server) else {
                    return Ok(false);
                };
                *field = Value::String(v);
            }
        }
        *text = obj.to_string().into();
        Ok(true)
    }

    fn authenticated(&self, data: &[u8]) -> bool {
        if self.password.is_empty()
            || self.ufrag.iter().any(String::is_empty)
            || !(20..=1500).contains(&data.len())
            || usize::from(u16::from_be_bytes([data[2], data[3]])) + 20 != data.len()
        {
            return false;
        }
        let mut m = Stun::default();
        if m.unmarshal_binary(data).is_err() || m.typ != BINDING_REQUEST {
            return false;
        }
        let mut user = false;
        let mut integrity = false;
        for a in &m.attributes.0 {
            if integrity && a.typ != ATTR_FINGERPRINT {
                return false;
            }
            if a.typ == ATTR_USERNAME {
                if user || a.value != format!("{}:{}", self.ufrag[1], self.ufrag[0]).as_bytes() {
                    return false;
                }
                user = true;
            }
            if a.typ == ATTR_MESSAGE_INTEGRITY {
                if !user || a.length != 20 {
                    return false;
                }
                integrity = true;
            }
        }
        integrity
            && MessageIntegrity(self.password.as_bytes().to_vec())
                .check(&mut m)
                .is_ok()
    }

    fn forward(&mut self, data: &[u8], from: SocketAddr) {
        let Some(server) = self.server else { return };
        if self.start.elapsed() >= Duration::from_secs(1) {
            self.start = Instant::now();
            self.budget = self.config.bytes_per_second;
        }
        let Ok(cost) = u32::try_from(data.len().max(64)) else {
            return;
        };
        if cost > self.budget {
            return;
        }
        let dest = if from == server {
            let Some(peer) = self.client else { return };
            peer
        } else {
            if from.ip() != self.client_ip {
                return;
            }
            if self.client.is_none() && self.authenticated(data) {
                self.client = Some(from)
            }
            if self.client != Some(from) {
                return;
            }
            server
        };
        self.budget -= cost;
        let _ = self.socket.try_send_to(data, dest);
    }
}

pub(crate) async fn proxy(
    config: Config,
    mut client_ws: WebSocketStream<TokioIo<Upgraded>>,
    mut server_ws: WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    claims: Option<ClaimsView>,
    remote_ip: IpAddr,
    context: Context,
    timeout: Duration,
) -> tokio::io::Result<()> {
    let pool = context
        .webrtc
        .as_ref()
        .ok_or_else(|| std::io::Error::other("Missing global WebRTC pool"))?;
    let mut relay = Relay::bind(pool, config, remote_ip).await?;
    let checker = StreamChecker::new("webrtc", remote_ip, claims, context);
    let watch = async {
        let mut tick = tokio::time::interval(TOKEN_CHECK_MAX_TIME);
        loop {
            tick.tick().await;
            if !matches!(
                tokio::time::timeout(Duration::from_secs(2), checker.check_now()).await,
                Ok(true)
            ) {
                return;
            }
        }
    };
    let proxy = async {
        let mut packet = vec![0; 65536];
        loop {
            let (msg, server) = tokio::select! {
                m = client_ws.next() => (m, false),
                m = server_ws.next() => (m, true),
                result = relay.socket.recv_from(&mut packet) => {
                    let (len, peer) = result?;
                    relay.forward(&packet[..len], peer);
                    continue;
                }
            };
            let Some(Ok(mut m)) = msg else { break };
            if !relay.rewrite(&mut m, server)? {
                continue;
            }
            let sent = if server {
                tokio::time::timeout(timeout, client_ws.send(m)).await
            } else {
                tokio::time::timeout(timeout, server_ws.send(m)).await
            };
            if !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::select! {biased; ()=watch=>{},result=proxy=>result?}
    Ok(())
}
