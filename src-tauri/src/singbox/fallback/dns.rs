use super::{health::Health, Arc, IpNet, Mutex, LOOPBACK};
use simple_dns::{
    rdata::RData, Packet, PacketFlag as Flag, Question, CLASS, QCLASS, QTYPE, RCODE, TYPE,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{net::UdpSocket, sync::Semaphore, time::timeout};

const LIMIT: usize = 4096;

pub(super) fn public(ip: IpAddr, excluded: &[IpNet]) -> bool {
    let global = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    (a, b, c),
                    (0 | 224..=255, _, _) | (100, 64..=127, _) | (198, 18..=19, _) | (192, 0, 0)
                )
        }
        IpAddr::V6(v) => {
            matches!(v.segments(), [0x2000..=0x3fff, ..])
                && !matches!(v.segments(), [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..])
        }
    };
    global && !excluded.iter().any(|n| n.contains(&ip))
}

// Preserve native DNS for IPv6-only names, split DNS, local answers and
// indeterminate results. Never synthesize NXDOMAIN for an existing name.
pub(super) fn addresses(packet: &Packet<'_>, kind: TYPE, excluded: &[IpNet]) -> Vec<IpAddr> {
    if packet.rcode() != RCODE::NoError || packet.has_flags(Flag::TRUNCATION) {
        return vec![];
    }
    let mut found = vec![];
    for rr in &packet.answers {
        let ip = match &rr.rdata {
            RData::AAAA(v) if kind == TYPE::AAAA => IpAddr::V6(Ipv6Addr::from(v.address)),
            RData::A(v) if kind == TYPE::A => IpAddr::V4(Ipv4Addr::from(v.address)),
            _ => continue,
        };
        if !public(ip, excluded) {
            return vec![];
        }
        found.push(ip);
    }
    found
}

pub(super) async fn lookup(port: u16, q: Question<'_>, wait: Duration) -> Option<Vec<u8>> {
    let mut packet = Packet::new_query(uuid::Uuid::new_v4().as_u128() as u16);
    packet.set_flags(Flag::RECURSION_DESIRED);
    packet.questions.push(q);
    let wire = packet.build_bytes_vec().ok()?;
    exchange(port, &packet, &wire, wait).await
}

async fn exchange(port: u16, packet: &Packet<'_>, wire: &[u8], wait: Duration) -> Option<Vec<u8>> {
    let mut data = vec![0; LIMIT];
    let sock = UdpSocket::bind((LOOPBACK, 0)).await.ok()?;
    sock.connect((LOOPBACK, port)).await.ok()?;
    sock.send(wire).await.ok()?;
    let n = timeout(wait, sock.recv(&mut data)).await.ok()?.ok()?;
    data.truncate(n);
    let reply = Packet::parse(&data).ok()?;
    let [answer] = reply.questions.as_slice() else {
        return None;
    };
    if !reply.has_flags(Flag::RESPONSE)
        || reply.id() != packet.id()
        || answer.qname != packet.questions[0].qname
        || answer.qtype != packet.questions[0].qtype
        || answer.qclass != packet.questions[0].qclass
    {
        return None;
    }
    Some(data)
}

fn response(query: &Packet<'_>, code: RCODE) -> Option<Vec<u8>> {
    let mut reply = Packet::new_reply(query.id());
    reply.questions = query.questions.clone();
    reply.set_flags(Flag::RECURSION_AVAILABLE);
    if query.has_flags(Flag::RECURSION_DESIRED) {
        reply.set_flags(Flag::RECURSION_DESIRED)
    }
    *reply.rcode_mut() = code;
    reply.build_bytes_vec().ok()
}

async fn filter(input: &[u8], upstream: u16, active: bool, excluded: &[IpNet]) -> Option<Vec<u8>> {
    let query = Packet::parse(input).ok()?;
    let [q] = query.questions.as_slice() else {
        return None;
    };
    if query.has_flags(Flag::RESPONSE)
        || q.qclass != QCLASS::CLASS(CLASS::IN)
        || q.qtype != QTYPE::TYPE(TYPE::AAAA)
    {
        return None;
    }
    // Preserve the original query's flags and EDNS options even when the
    // filter is inactive. Only the verification lookup is a new question.
    let Some(original) = exchange(upstream, &query, input, Duration::from_secs(4)).await else {
        return response(&query, RCODE::ServerFailure);
    };
    if active
        && q.qname.get_labels().len() > 1
        && !addresses(&Packet::parse(&original).ok()?, TYPE::AAAA, excluded).is_empty()
    {
        let mut v4 = q.clone();
        v4.qtype = QTYPE::TYPE(TYPE::A);
        if let Some(data) = lookup(upstream, v4, Duration::from_millis(950)).await {
            if Packet::parse(&data).is_ok_and(|r| !addresses(&r, TYPE::A, excluded).is_empty()) {
                return response(&query, RCODE::NoError);
            }
        }
    }
    Some(original)
}

pub(super) async fn serve(
    socket: UdpSocket,
    upstream: u16,
    state: Arc<Mutex<Health>>,
    excluded: Arc<Vec<IpNet>>,
) {
    let socket = Arc::new(socket);
    let permits = Arc::new(Semaphore::new(128));
    let mut buf = [0u8; LIMIT];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        if !peer.ip().is_loopback() || n >= LIMIT {
            continue;
        }
        let Ok(slot) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let input = buf[..n].to_vec();
        let socket = socket.clone();
        let excluded = excluded.clone();
        let active = state.lock().unwrap_or_else(|e| e.into_inner()).fallback;
        tokio::spawn(async move {
            let _slot = slot;
            if let Some(reply) = filter(&input, upstream, active, &excluded).await {
                let _ = socket.send_to(&reply, peer).await;
            }
        });
    }
}
