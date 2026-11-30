//! Scoped DNS answers for proxy handshakes that require the original TLS name.
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    sync::{Arc, RwLock},
    thread::{self, JoinHandle},
    time::Duration,
};

pub(crate) type Endpoints = BTreeMap<String, Vec<IpAddr>>;

pub(crate) struct EndpointDns {
    port: u16,
    endpoints: Arc<RwLock<Option<Endpoints>>>,
    worker: Option<JoinHandle<()>>,
}

impl EndpointDns {
    pub(crate) fn bind() -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let port = socket.local_addr()?.port();
        let endpoints = Arc::new(RwLock::new(Some(BTreeMap::new())));
        let records = Arc::clone(&endpoints);
        let worker = thread::Builder::new()
            .name("kernel-endpoint-dns".into())
            .spawn(move || {
                let mut buffer = [0; 512];
                loop {
                    let packet = socket.recv_from(&mut buffer);
                    let guard = records.read().unwrap();
                    let Some(records) = guard.as_ref() else { break };
                    if let Ok((size, peer)) = packet {
                        if let Ok(reply) = answer(&buffer[..size], records) {
                            let _ = socket.send_to(&reply, peer);
                        }
                    }
                }
            })?;
        Ok(Self {
            port,
            endpoints,
            worker: Some(worker),
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn publish(&self, mut records: Endpoints, newest: Option<&serde_json::Value>) {
        let mut guard = self.endpoints.write().unwrap();
        if let Some(current) = guard.as_ref() {
            // Removing an idle listener must not resurrect an older DNS answer
            // for a different port that still uses the same server name.
            for (name, addresses) in &mut records {
                if let Some(existing) = current.get(name) {
                    *addresses = existing.clone();
                }
            }
        }
        if let Some((name, addresses)) = newest.and_then(tls_endpoint) {
            records.insert(name, addresses);
        }
        *guard = Some(records);
    }
}

impl Drop for EndpointDns {
    fn drop(&mut self) {
        self.endpoints.write().unwrap().take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) fn tls_endpoint(listener: &serde_json::Value) -> Option<(String, Vec<IpAddr>)> {
    let proxy = listener
        .as_array()
        .and_then(|hops| hops.first())
        .unwrap_or(listener);
    let name = proxy["server"]
        .as_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let addresses = proxy["_lemonvpn_tls_addresses"]
        .as_array()?
        .iter()
        .filter_map(|address| address.as_str()?.parse().ok())
        .collect();
    Some((name, addresses))
}

fn answer(query: &[u8], records: &Endpoints) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "无效内核 DNS 查询");
    if query.len() < 17 || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
        return Err(invalid());
    }
    let (name, end) = crate::dns::read_name(query, 12)?;
    let question = query.get(end..end + 4).ok_or_else(invalid)?;
    let addresses = records.get(&name.trim_end_matches('.').to_ascii_lowercase());
    let mut reply = crate::dns::empty_reply(query, if addresses.is_some() { 0 } else { 3 })?;
    if question[2..] != [0, 1] {
        return Ok(reply);
    }
    let mut count = 0u16;
    for address in addresses.into_iter().flatten() {
        let data = match (&question[..2], address) {
            ([0, 1], IpAddr::V4(ip)) => ip.octets().to_vec(),
            ([0, 28], IpAddr::V6(ip)) => ip.octets().to_vec(),
            _ => continue,
        };
        if reply.len() + 12 + data.len() > 512 {
            break;
        }
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(question);
        reply.extend_from_slice(&[0, 0, 0, 1]); // one second, independent of the upstream cache
        reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
        reply.extend_from_slice(&data);
        count += 1;
    }
    reply[6..8].copy_from_slice(&count.to_be_bytes());
    Ok(reply)
}
