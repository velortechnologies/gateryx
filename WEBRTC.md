# WebRTC relay (experimental)

Build with `cargo build --locked --features full,webrtc`. Disabled by default.
One authenticated WSS connection owns one IPv4 UDP socket for one bundled
ICE session. Media remains DTLS-SRTP/SCTP between endpoints. No transcoding,
TURN service, TLS interception or media parsing.

Example app (use your own addresses and a trusted upstream certificate):
```toml
hosts = ["console.example.org"]
remote = "https://device.internal/"
use_auth = true
allow_tokens = false

[webrtc]
path = "/janus/ws"
other_ws_paths = ["/api/ws"]
bind = "192.0.2.10"
public = "198.51.100.10"
ports = [49000, 49031]
backend = "192.0.2.20"
backend_ports = [20000, 40000]
bytes_per_second = 8000000
```

- Direct HTTPS listener, same-origin WebSocket with authenticated claims.
  Use SQLite or PostgreSQL. Do not trust client-supplied real-IP headers.
  Signaling and ICE must arrive from the same IPv4 address. Configure
  port-preserving forwarding to the bind IP, reachable by the media server.
  Reserve a dedicated port pool (at most 1024 ports). Each connection
  consumes one port; the byte limit is aggregate per connection per second.
- **Network isolation is mandatory.** Firewall backend signaling and media
  so clients cannot reach them directly. Do not expose alternate signaling
  endpoints. Only list non-signaling sockets in other_ws_paths. Use a
  trusted fixed media endpoint, not peer-to-peer or user-controlled upstream
  signaling. Permit only that host and its dedicated UDP range on egress.
  ICE rewriting is not a firewall. Other SDP metadata can reveal addresses.
- JSON RTCSessionDescription / RTCIceCandidateInit or Janus JSEP and single
  trickle candidates. No arbitrary signaling translation, batched candidates,
  multiple transports, ICE restart, roaming, IPv6 or TURN fallback. Reconnect
  to renegotiate. Configure Janus to advertise the pinned backend IP.
- The first allowed upstream UDP candidate pins the destination. Client
  candidates do not choose a destination. A STUN Binding request with both
  ICE fragments and valid MESSAGE-INTEGRITY pins the client source port.
  Thereafter the relay filters endpoint tuples; endpoints authenticate media.
- Dropping signaling drops the socket. Authenticated WS sessions including
  idle sessions recheck revocation every 5 s with a 2 s RPC timeout (fail
  closed), not synchronous logout. Existing WS behavior changes even without
  the feature. Cookie logout persists the current jti until expiry in the
  logged_out table on SQL storage. Invalidation remains user-wide.
  Roll out to all gateway instances; old versions ignore this table.
  Dummy storage does not provide persistent logout.
