//! One authenticated, bundled ICE transport per signaling socket.
//! Only the trusted server may supply the media destination.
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
use tokio::{net::UdpSocket, time::Instant};
use tokio_tungstenite::tungstenite::Message;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// Keep the TOML IPv4 syntax but store octets that implement Zeroize.
fn ipv4<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 4], D::Error> {
    Ok(Ipv4Addr::deserialize(d)?.octets())
}

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    #[serde(deserialize_with = "ipv4")]
    pub bind: [u8; 4],
    #[serde(deserialize_with = "ipv4")]
    pub public: [u8; 4],
    pub ports: [u16; 2],
}

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub path: String,
    #[serde(deserialize_with = "ipv4")]
    pub backend: [u8; 4],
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
        (self.bind == [0; 4] || unicast(self.bind.into()))
            && unicast(self.public.into())
            && valid_ports(self.ports)
            && self.ports[1] - self.ports[0] < 1024
    }
}

impl Config {
    pub fn valid(&self) -> bool {
        self.path.starts_with('/')
            && !self.path.contains(['?', '#', '%'])
            && unicast(self.backend.into())
            && valid_ports(self.backend_ports)
            && self.bytes_per_second > 0
    }
}

pub struct Relay {
    pub socket: UdpSocket,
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
    pub async fn bind(pool: &Pool, config: Config, client_ip: IpAddr) -> io::Result<Self> {
        if !pool.valid() || !config.valid() || !client_ip.is_ipv4() {
            return Err(invalid());
        }
        let bind = Ipv4Addr::from(pool.bind);
        // A wildcard listener needs a concrete ICE address on the backend route.
        let local = if bind.is_unspecified() {
            let route = UdpSocket::bind((bind, 0)).await?;
            route
                .connect((Ipv4Addr::from(config.backend), config.backend_ports[0]))
                .await?;
            let IpAddr::V4(ip) = route.local_addr()?.ip() else {
                return Err(invalid());
            };
            ip
        } else {
            bind
        };
        let [lo, hi] = pool.ports;
        for port in lo..=hi {
            if let Ok(socket) = UdpSocket::bind((bind, port)).await {
                return Ok(Self {
                    socket,
                    public: pool.public.into(),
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
            if host.parse::<Ipv4Addr>().ok()? != Ipv4Addr::from(self.config.backend)
                || !(lo..=hi).contains(&port)
            {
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
    pub fn rewrite(&mut self, msg: &mut Message, server: bool) -> io::Result<bool> {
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

    pub fn forward(&mut self, data: &[u8], from: SocketAddr) {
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
