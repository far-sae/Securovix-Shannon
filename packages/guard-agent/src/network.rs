//! Passive snapshots of established remote administration and file sharing connections.
//! No packet contents, DNS lookups, probes or connections to other machines.
use crate::{event::Event, shared::Shared};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};

fn watched(peer: &SocketAddr) -> bool {
    let ip = peer.ip();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && matches!(peer.port(), 22 | 445 | 3389 | 5985 | 5986)
}

#[cfg(any(windows, test))]
fn windows_peer(line: &str) -> Option<SocketAddr> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "TCP" {
        return None;
    }
    let local = fields.next()?.parse::<SocketAddr>().ok()?;
    let remote = fields.next()?.parse::<SocketAddr>().ok()?;
    (fields.next()? == "ESTABLISHED" && local.port() >= 1024 && watched(&remote)).then_some(remote)
}

#[cfg(any(target_os = "linux", test))]
fn linux_peer(line: &str) -> Option<SocketAddr> {
    use std::net::IpAddr;
    let mut fields = line.split_whitespace().skip(1);
    let (_, local) = fields.next()?.split_once(':')?;
    let (addr, port) = fields.next()?.split_once(':')?;
    if fields.next()? != "01" || u16::from_str_radix(local, 16).ok()? < 1024 {
        return None;
    }
    // /proc/net/tcp{,6} stores each 32-bit word in host byte order.
    let bytes: Vec<u8> = addr
        .as_bytes()
        .chunks_exact(8)
        .map(|word| {
            u32::from_str_radix(std::str::from_utf8(word).ok()?, 16)
                .ok()
                .map(u32::to_ne_bytes)
        })
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    let ip = match addr.len() {
        8 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        32 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?).to_canonical(),
        _ => return None,
    };
    let remote = SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?);
    watched(&remote).then_some(remote)
}

#[cfg(windows)]
fn snapshot() -> Option<BTreeSet<SocketAddr>> {
    let (ok, output) = crate::util::run("netstat.exe", &["-ano"]);
    if !ok {
        return None;
    }
    // De-duplicate before limiting, so many sockets to one peer cannot hide other peers.
    let peers: BTreeSet<SocketAddr> = output.lines().filter_map(windows_peer).collect();
    Some(peers.into_iter().take(1024).collect())
}

#[cfg(target_os = "linux")]
fn snapshot() -> Option<BTreeSet<SocketAddr>> {
    let tcp = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let tcp6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    // De-duplicate before limiting, so many IPv4 sockets to one peer cannot hide IPv6 peers.
    let peers: BTreeSet<SocketAddr> = tcp.lines().chain(tcp6.lines()).filter_map(linux_peer).collect();
    Some(peers.into_iter().take(1024).collect())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn snapshot() -> Option<BTreeSet<SocketAddr>> {
    None
}

pub fn run(shared: Arc<Shared>) {
    let mut previous = BTreeSet::new();
    let mut refresh = Instant::now();
    while !shared.stopping() {
        let peers = if shared.policy().watch_network {
            snapshot()
        } else {
            None
        };
        shared.network.store(peers.is_some(), Ordering::Relaxed);
        if let Some(current) = peers {
            if refresh.elapsed() >= Duration::from_secs(3600) {
                previous.clear();
                refresh = Instant::now();
            }
            for peer in current.difference(&previous) {
                let mut e = Event::new("net.connect");
                e.detail = Some(serde_json::json!({"ip":peer.ip().to_string(),"port":peer.port()}));
                shared.emit(e);
            }
            previous = current;
        } else {
            previous.clear();
        }
        for _ in 0..10 {
            if shared.stopping() {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_established_remote_services() {
        let peer = Some("10.0.0.2:445".parse().unwrap());
        assert_eq!(
            windows_peer(" TCP 10.0.0.1:50123 10.0.0.2:445 ESTABLISHED 12"),
            peer
        );
        assert_eq!(linux_peer("3: 0100000A:CC88 0200000A:01BD 01"), peer);
        assert!(linux_peer("3: 0100000A:CC88 0200000A:01BD 02").is_none());
        assert!(windows_peer(" TCP 10.0.0.1:50123 10.0.0.2:445 TIME_WAIT 12").is_none());
        assert!(windows_peer(" TCP 10.0.0.1:50123 10.0.0.2:443 ESTABLISHED 12").is_none());
        assert!(windows_peer(" TCP [::1]:50123 [::1]:22 ESTABLISHED 12").is_none());
    }
}
