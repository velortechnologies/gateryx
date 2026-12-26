//! WebSocket signaling: SDP and trickle ICE for JSON and Janus.
use super::{Relay, invalid};
use serde_json::Value;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};
use tokio_tungstenite::tungstenite::Message;

impl Relay {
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
    pub(super) fn rewrite(&mut self, msg: &mut Message, server: bool) -> io::Result<bool> {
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
}
