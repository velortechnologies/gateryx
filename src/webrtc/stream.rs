//! UDP allocation, STUN authentication and packet forwarding.
use super::{Config, Pool, Relay, invalid};
use std::time::Duration;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use stun::{
    attributes::{ATTR_FINGERPRINT, ATTR_MESSAGE_INTEGRITY, ATTR_USERNAME},
    integrity::MessageIntegrity,
    message::{BINDING_REQUEST, Message as Stun},
};
use tokio::{net::UdpSocket, time::Instant};
use zeroize::Zeroizing;

impl Relay {
    pub(super) async fn bind(pool: &Pool, config: Config, client_ip: IpAddr) -> io::Result<Self> {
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

    pub(super) fn forward(&mut self, data: &[u8], from: SocketAddr) {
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
