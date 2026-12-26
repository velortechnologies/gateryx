//! One authenticated, bundled ICE transport per signaling socket.
//! Only the trusted server may supply the media destination.
mod signaling;
mod stream;

use crate::{
    gate::worker::Context,
    tokens::ClaimsView,
    ws::{StreamChecker, TOKEN_CHECK_MAX_TIME},
};
use futures::{SinkExt as _, StreamExt as _};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::Instant,
};
use tokio_tungstenite::WebSocketStream;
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
