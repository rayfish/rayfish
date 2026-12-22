//! In-daemon DNS resolver reached via the magic IP (no host :53 socket).
//! Answers names held in the hostname tables and forwards everything else to
//! the captured system upstreams.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, RCODE, TYPE};
use smol_str::SmolStr;

use std::borrow::Cow;

use crate::dns::packet::MAX_DNS_PAYLOAD;
use crate::dns::{HostnameTable, MAGIC_DNS_V4, MAGIC_DNS_V6, ReverseLookupTable};

/// Whether `ip` is this resolver's own address, so forwarding to it is a loop
/// with no second party: the query comes straight back in through
/// `handle_tun_query`. Dropped from the upstream set outright, since neither is
/// a place another resolver lives.
///
/// The two magic addresses and nothing else. **Not** the whole `200::/7`: the
/// intercept is `dst_ip == MAGIC_DNS_V6` alone (`forward::is_magic_dns`), so a
/// query aimed at any other overlay address is routed out to the peer that owns
/// it, which is a real second party. A resolver a user runs on a mesh peer is a
/// legitimate upstream, and under a full tunnel it is the *best* one, being
/// reachable only through the tunnel by construction. `MAGIC_DNS_V4` is here
/// only because an older build may have left it in a file we then captured.
pub(crate) fn is_own_resolver(ip: IpAddr) -> bool {
    ip == IpAddr::V6(MAGIC_DNS_V6) || ip == IpAddr::V4(MAGIC_DNS_V4)
}

/// Whether forwarding to `ip` could loop back into this resolver *via somebody
/// else*: a co-resident VPN's resolver lives in the CGNAT range, and if it
/// forwards back to us (as Tailscale does, since it only filters out its own
/// service IPs) the two resolvers point at each other.
///
/// Loopback counts for the same reason. Mullvad runs its resolver on a
/// `127.0.0.0/8` address and makes it the host's only nameserver, so the capture
/// finds it and we forward there; point Mullvad's own custom-DNS setting back at
/// us, which is what makes `.ray` resolve while its tunnel is up, and the two
/// forward to each other with the host's whole DNS in the cycle.
///
/// Rate-limited rather than dropped, unlike [`is_own_resolver`]: it is a real
/// resolver that really answers, and on a host where the capture found nothing
/// else, dropping it leaves the forwarder with nothing to ask at all. That is
/// not hypothetical for the loopback case: with that VPN on its default DNS
/// settings its resolver is the only upstream the capture can see, and it
/// forwards into the tunnel perfectly well.
fn is_loopable_upstream(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => crate::membership::is_cgnat_range(v4) || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub struct Resolver {
    table: HostnameTable,
    reverse: ReverseLookupTable,
    upstreams: ArcSwap<Vec<SocketAddr>>,
    /// Upstreams to use instead of `upstreams` while a full tunnel is up, so
    /// lookups leave by the exit node rather than around it. See
    /// [`set_tunnel_upstreams`](Resolver::set_tunnel_upstreams).
    tunnel_upstreams: ArcSwapOption<Vec<SocketAddr>>,
    /// How many forwards of each question to another mesh's resolver are waiting
    /// for a reply. See [`Resolver::enter_loop_guard`].
    overlay_in_flight: DashMap<QuestionKey, u32>,
    /// Whether the stub has another nameserver listed after ours, so a name
    /// outside `.ray` can be declined instead of forwarded. See
    /// [`Resolver::set_defer_off_mesh`].
    defer_off_mesh: AtomicBool,
    /// Network names that are public suffixes, or are not. See
    /// [`Resolver::public_suffix`].
    public_suffixes: DashMap<SmolStr, PublicSuffix>,
    /// Whether a `<host>.<network>` name outside `.ray` may be claimed. Off
    /// until [`Resolver::set_short_names`] turns it on, so a resolver nobody
    /// configured answers `.ray` names only.
    short_names: AtomicBool,
}

/// How many forwards of one question to another mesh's resolver may be waiting
/// for a reply before we stop sending it there.
///
/// A resolver we share `/etc/resolv.conf` with can be pointed straight back at
/// us, and then a name neither mesh owns bounces between the two until
/// something gives. Tailscale reads the live file for its own upstreams and
/// drops only its *own* service IPs from what it finds (`GetBaseConfig` in
/// `net/dns/direct.go`, added for tailscale/tailscale#7816, which is this same
/// loop with systemd-resolved on the other end), so a daemon that starts while
/// our file is in place adopts our magic IP as its upstream and neither side's
/// filter catches it.
///
/// In a loop every hop is still waiting when the query comes back, so the count
/// climbs. Lookups that follow each other do not add up, however many there are.
/// The transaction id cannot identify a loop: we pass it on unchanged, but the
/// other forwarder may give each hop a new one. The limit stays well under the
/// number of DNS queries the TUN path holds at once, so a loop cannot use up
/// every slot before it is cut.
const LOOP_DEPTH_LIMIT: u32 = 32;

/// Whether the public DNS holds a network's name as a suffix.
#[derive(Clone, Copy)]
enum PublicSuffix {
    Yes,
    No,
    /// No upstream could tell when it was asked, at this time.
    Unknown(Instant),
}

/// How long to go without asking again after no upstream could tell. Each
/// question can cost the caller a full timeout per upstream.
const SUFFIX_RETRY: Duration = Duration::from_secs(30);

/// How long a public name has to resolve before the peer is the answer, while
/// it is unknown whether the network's name is a public suffix.
const UNKNOWN_SUFFIX_WAIT: Duration = Duration::from_secs(1);

/// A lowercased name and a query type.
type QuestionKey = (SmolStr, u16);

/// One forward that is waiting for a reply, uncounted again when dropped.
struct InFlight<'a> {
    resolver: &'a Resolver,
    question: QuestionKey,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Entry::Occupied(mut entry) =
            self.resolver.overlay_in_flight.entry(self.question.clone())
        {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

impl Resolver {
    pub fn new(table: HostnameTable, reverse: ReverseLookupTable) -> Self {
        Self {
            table,
            reverse,
            upstreams: ArcSwap::from_pointee(Vec::new()),
            tunnel_upstreams: ArcSwapOption::empty(),
            overlay_in_flight: DashMap::new(),
            public_suffixes: DashMap::new(),
            defer_off_mesh: AtomicBool::new(false),
            short_names: AtomicBool::new(false),
        }
    }

    /// Override captured resolvers while an exit is selected. Remove our own
    /// resolver addresses to avoid recursion. Clearing this restores normal DNS.
    pub fn set_tunnel_upstreams(&self, addrs: Option<Vec<SocketAddr>>) {
        // An override that filters down to nothing becomes no override: `forward`
        // reads an empty list as "no upstream configured" and refuses.
        // `exit_node::tunnel_upstreams` drops our own addresses itself, so an
        // exit tunnel never reaches this and never falls back to the captured set.
        let addrs = addrs
            .map(|v| {
                v.into_iter()
                    .filter(|a| !is_own_resolver(a.ip()))
                    .collect::<Vec<_>>()
            })
            .filter(|v: &Vec<SocketAddr>| !v.is_empty());
        self.tunnel_upstreams.store(addrs.map(Arc::new));
    }

    /// Whether to decline names outside `.ray` instead of forwarding them.
    ///
    /// Only true while `/etc/resolv.conf` lists a live resolver after ours,
    /// which is what sharing the file with another mesh leaves behind. The stub
    /// then does the work the forwarder would have: glibc treats REFUSED as a
    /// failed server and asks the next `nameserver` line, so the query reaches
    /// the other resolver directly instead of being relayed by us. Off by
    /// default, because on an ordinary host ours is the only line in the file
    /// and declining would take the machine's DNS down.
    pub fn set_defer_off_mesh(&self, on: bool) {
        self.defer_off_mesh.store(on, Ordering::Relaxed);
    }

    /// Whether a name outside `.ray` may be claimed. See [`Self::set_short_names`].
    pub fn short_names(&self) -> bool {
        self.short_names.load(Ordering::Relaxed)
    }

    /// Allow or refuse names outside `.ray`. Only [`crate::config::DnsMode::On`],
    /// which installs the matching search domains, turns this on.
    pub fn set_short_names(&self, enabled: bool) {
        self.short_names.store(enabled, Ordering::Relaxed);
    }

    /// Replace the upstream set (bare IPv4 on port 53), dropping the magic IP to
    /// avoid a forwarding loop. The desktop capture holds IPv6 servers too and
    /// goes through [`Self::set_upstream_addrs`] instead.
    pub fn set_upstreams(&self, servers: Vec<Ipv4Addr>) {
        self.set_upstream_addrs(servers.into_iter().map(|ip| SocketAddr::from((ip, 53u16))));
    }

    /// Replace the upstream set with explicit socket addresses (ip:port). Lets a
    /// caller point the resolver at a loopback proxy on a non-53 port: Android
    /// runs a local `DnsResolver.rawQuery` proxy so non-`.ray` lookups honor the
    /// system Private DNS (DoT/DoH) instead of being downgraded to cleartext :53.
    pub fn set_upstream_addrs(&self, addrs: impl IntoIterator<Item = SocketAddr>) {
        let v: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|a| !is_own_resolver(a.ip()))
            .collect();
        self.upstreams.store(Arc::new(v));
        // Another network's resolver may know other local suffixes.
        self.public_suffixes.clear();
    }

    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.load().as_ref().clone()
    }

    /// The tunnel override in force, if any. `None` means queries go to the
    /// captured upstreams.
    pub fn tunnel_upstreams(&self) -> Option<Vec<SocketAddr>> {
        self.tunnel_upstreams
            .load_full()
            .map(|v| v.as_ref().clone())
    }

    /// Answer from the roster, and fall back to the system resolver for
    /// everything the roster does not hold.
    ///
    /// The fallback is what makes a name that looks like a mesh name but isn't
    /// work: with a network called `dev` joined, `zed.dev` misses the roster and
    /// goes upstream to the real internet instead of failing. It does not apply
    /// inside `.ray`, where [`crate::dns::handle_query_with_short_names`] answers a miss itself.
    pub async fn resolve(&self, query: &[u8]) -> Option<Vec<u8>> {
        if let Some(local) = crate::dns::handle_query_with_short_names(
            query,
            &self.table,
            &self.reverse,
            self.short_names.load(Ordering::Relaxed),
        )
        .await
        {
            // A bare `<host>.<network>` name can be a public one too, and the
            // coordinator picks both labels. Public names come first.
            let Some(label) = bare_network_label(query) else {
                return Some(local);
            };
            return match self.public_suffix(&label).await {
                PublicSuffix::Yes => {
                    let public = self.forward(query).await?;
                    match rcode(&public) {
                        Some(RCODE::NameError) => Some(local),
                        _ => Some(public),
                    }
                }
                PublicSuffix::No => Some(local),
                // One lost packet must not hand a public name to a peer, so the
                // name itself is asked for too. The wait is short: without
                // internet every short name pays for it.
                PublicSuffix::Unknown(_) => {
                    let public = tokio::time::timeout(UNKNOWN_SUFFIX_WAIT, self.forward(query));
                    match public.await {
                        Ok(Some(public)) if rcode(&public) == Some(RCODE::NoError) => Some(public),
                        _ => Some(local),
                    }
                }
            };
        }
        // Sharing resolv.conf means the stub has another nameserver listed
        // after ours, and it will ask that one the moment we decline. Doing
        // that instead of forwarding is not a shortcut: relaying the host's
        // general DNS through us puts a userspace hop in front of every name,
        // flattens whatever the other resolver does natively (its own split
        // DNS, its own encrypted upstreams) into one plain UDP query, and is
        // the only reason two resolvers pointed at each other can loop.
        if self.defer_off_mesh.load(Ordering::Relaxed) && self.tunnel_upstreams.load().is_none() {
            // `.ray` is ours to answer, misses included: passing those on would
            // hand a mesh name to the other resolver for the same failure.
            return crate::dns::nxdomain_if_in_zone(query).or_else(|| refused(query));
        }
        if let Some(forwarded) = self.forward(query).await {
            return Some(forwarded);
        }
        // Nobody to ask. A `.ray` name is still ours to fail.
        crate::dns::nxdomain_if_in_zone(query)
    }

    /// Whether the public DNS has `label` as a suffix, asked of the upstream
    /// so that no list of top-level domains has to be kept here. Only the
    /// network name leaves the host for this.
    ///
    /// Unknown while no upstream can tell, as on a network without internet.
    /// The peer is then the answer unless the public name resolves: mesh names
    /// must work there. It is asked again after [`SUFFIX_RETRY`].
    async fn public_suffix(&self, label: &SmolStr) -> PublicSuffix {
        if self.upstreams.load().is_empty() && self.tunnel_upstreams.load().is_none() {
            return PublicSuffix::No;
        }
        let known = self.public_suffixes.get(label).map(|known| *known);
        match known {
            Some(PublicSuffix::Unknown(since)) if since.elapsed() >= SUFFIX_RETRY => {}
            Some(known) => return known,
            None => {}
        }
        let reply = match soa_query(label) {
            Some(query) => self.forward(&query).await,
            None => None,
        };
        let public = match reply.as_deref().and_then(rcode) {
            Some(RCODE::NameError) => PublicSuffix::No,
            Some(RCODE::NoError) => PublicSuffix::Yes,
            _ => PublicSuffix::Unknown(Instant::now()),
        };
        self.public_suffixes.insert(label.clone(), public);
        public
    }

    /// Answer a DNS query that arrived addressed to the magic IP via the TUN.
    /// UDP only. TCP is refused with a reset: answering it would need a TCP
    /// stack in the packet path, and a dropped SYN hangs the client for its
    /// whole connect timeout.
    pub async fn handle_tun_query(
        &self,
        pkt: &[u8],
        info: &crate::firewall::PacketInfo,
        tun_tx: &tokio::sync::mpsc::Sender<bytes::Bytes>,
    ) {
        if info.protocol == 6 {
            if let Some(rst) = crate::reject::build_tcp_rst(pkt, info) {
                let _ = tun_tx.send(rst).await;
            }
            return;
        }
        if info.protocol != 17 {
            return; // other protocols: drop cleanly.
        }
        // UDP payload begins after the UDP header, which starts where the parser
        // found it (past IPv4 options or any IPv6 extension headers).
        let payload_start = info.transport_offset + 8;
        let Some(dns_query) = pkt.get(payload_start..) else {
            return;
        };
        let resp = match self.resolve(dns_query).await {
            Some(resp) => resp,
            // No upstream answered. Reply SERVFAIL instead of dropping: a dropped
            // query looks like packet loss, so the client retries until its own
            // timeout and the box appears to hang. SERVFAIL fails it immediately
            // and lets a resolver with a second nameserver move on to it.
            None => match servfail(dns_query) {
                Some(resp) => resp,
                None => return,
            },
        };
        // A reply past the MTU cannot be injected. Answer TC=1 instead of
        // dropping it, so the client gives up at once rather than timing out.
        let resp = if resp.len() > MAX_DNS_PAYLOAD {
            tracing::debug!(len = resp.len(), "DNS reply too large for UDP, truncating");
            match truncated(dns_query, &resp) {
                Some(resp) => resp,
                None => return,
            }
        } else {
            resp
        };
        if let Some(reply) = crate::dns::packet::build_udp_reply(info, &resp) {
            let _ = tun_tx.send(reply).await;
        }
    }

    async fn forward(&self, query: &[u8]) -> Option<Vec<u8>> {
        let upstreams = self
            .tunnel_upstreams
            .load_full()
            .unwrap_or_else(|| self.upstreams.load_full());
        if upstreams.is_empty() {
            tracing::warn!("no DNS upstream configured; cannot forward off-mesh queries");
            return None;
        }
        let query = clamp_edns(query);
        // The question is only needed to catch loops, so it is parsed only when
        // an upstream could loop. A host with ordinary resolvers pays nothing.
        // A query we cannot parse is forwarded: a loop does not have that shape.
        let question = upstreams
            .iter()
            .any(|a| is_loopable_upstream(a.ip()))
            .then(|| parse_question(&query))
            .flatten();
        // Held until this function returns, which is how long the hops of a
        // loop stay nested.
        let guard = question.map(|q| self.enter_loop_guard(q));
        let looping = matches!(guard, Some(None));
        for up in upstreams.iter() {
            // Skip another mesh's resolver once it is bouncing this question
            // back, and fall through to the next upstream (a real server, if the
            // capture found one) rather than feeding the loop another hop.
            if looping && is_loopable_upstream(up.ip()) {
                continue;
            }
            match forward_once(&query, *up, FORWARD_TIMEOUT).await {
                Ok(resp) => return Some(resp),
                Err(e) => tracing::debug!(upstream = %up, error = %e, "upstream DNS query failed"),
            }
        }
        tracing::warn!(upstreams = ?upstreams.as_ref(), "no DNS upstream answered");
        None
    }

    /// Count a forward of this question to another mesh's resolver, or say
    /// with `None` that [`LOOP_DEPTH_LIMIT`] of them are already waiting.
    fn enter_loop_guard(&self, question: QuestionKey) -> Option<InFlight<'_>> {
        let mut count = self.overlay_in_flight.entry(question.clone()).or_insert(0);
        if *count >= LOOP_DEPTH_LIMIT {
            tracing::warn!(
                name = %question.0,
                "another mesh's resolver is forwarding this name back to us; \
                 not sending it there"
            );
            return None;
        }
        *count += 1;
        drop(count);
        Some(InFlight {
            resolver: self,
            question,
        })
    }
}

/// The network label of an A or AAAA query outside `.ray`, which is what the
/// roster can claim as a `<host>.<network>` name.
fn bare_network_label(query: &[u8]) -> Option<SmolStr> {
    let (name, qtype) = parse_question(query)?;
    if ![TYPE::A, TYPE::AAAA].map(u16::from).contains(&qtype) {
        return None;
    }
    let (_, label) = name.trim_end_matches('.').rsplit_once('.')?;
    (label != crate::DNS_DOMAIN).then(|| SmolStr::new(label))
}

fn soa_query(name: &str) -> Option<Vec<u8>> {
    let mut packet = Packet::new_query(rand::random());
    packet.set_flags(PacketFlag::RECURSION_DESIRED);
    packet.questions.push(Question::new(
        Name::new(name).ok()?,
        QTYPE::TYPE(TYPE::SOA),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    packet.build_bytes_vec().ok()
}

fn rcode(reply: &[u8]) -> Option<RCODE> {
    Packet::parse(reply).ok().map(|packet| packet.rcode())
}

/// The first question of a DNS query, its name lowercased for comparison.
fn parse_question(query: &[u8]) -> Option<QuestionKey> {
    let packet = Packet::parse(query).ok()?;
    let question = packet.questions.first()?;
    let name = question.qname.to_string().to_ascii_lowercase();
    Some((SmolStr::new(name), question.qtype.into()))
}

/// How long to wait for an upstream to answer a forwarded query.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(3);

/// How long to wait for an upstream to answer the liveness probe. Shorter than
/// [`FORWARD_TIMEOUT`]: this runs on the `ray up` path, once per candidate.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

async fn forward_once(query: &[u8], up: SocketAddr, wait: Duration) -> std::io::Result<Vec<u8>> {
    // Bind the upstream's own family: a `0.0.0.0` socket cannot reach an IPv6
    // resolver, which is the only kind a full tunnel can forward to.
    let bind: SocketAddr = match up {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect(up).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(wait, sock.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream DNS timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

/// `. NS`: a caching resolver can answer from its knowledge of the root
/// without touching the network, which keeps the probe cheap on healthy hosts.
const ROOT_NS_QUERY: [u8; 17] = [
    0x2b, 0x1d, // id (arbitrary, fixed: we only compare against the reply)
    0x01, 0x00, // flags: standard query, recursion desired
    0x00, 0x01, // qdcount 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // an/ns/ar count 0
    0x00, // qname: root
    0x00, 0x02, // qtype NS
    0x00, 0x01, // qclass IN
];

/// `example.com A`: a forwardable dotted question. Some consumer routers'
/// forwarders go silent for root-zone queries while forwarding dotted names
/// fine, so on those hosts the root probe alone reads a healthy resolver as
/// dead — and the takeover then refuses to run, leaving the host without
/// Magic DNS at all.
const DOTTED_A_QUERY: [u8; 29] = [
    0x5f, 0x3a, // id (arbitrary, fixed)
    0x01, 0x00, // flags: standard query, recursion desired
    0x00, 0x01, // qdcount 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // an/ns/ar count 0
    7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0x00, 0x00,
    0x01, // qtype A
    0x00, 0x01, // qclass IN
];

/// True if `up` answers a DNS query at all.
///
/// Captured upstreams are only ever a *claim* about where DNS lives: on a box
/// whose resolv.conf is rendered by another manager the entry can be stale, and
/// forwarding to it silently blackholes every non-`.ray` name (see #111). Any
/// well-formed reply counts, including SERVFAIL: this asks "is something
/// listening", not "is it a good resolver", and a dead upstream answers nothing.
///
/// Two questions are asked, because resolvers disagree on what they will
/// answer. `. NS` settles it on every well-behaved resolver; if it draws
/// silence, `example.com A` decides, since silence for the root zone does not
/// mean silence for the names a forwarder will actually be asked to resolve.
pub async fn probe_upstream(up: SocketAddr) -> bool {
    if probe_query(up, &ROOT_NS_QUERY).await {
        return true;
    }
    probe_query(up, &DOTTED_A_QUERY).await
}

/// Send `query` to `up` and wait [`PROBE_TIMEOUT`] for a well-formed reply.
async fn probe_query(up: SocketAddr, query: &[u8]) -> bool {
    match forward_once(query, up, PROBE_TIMEOUT).await {
        // Match the transaction id so a stray datagram can't pass as an answer.
        Ok(resp) => resp.len() >= 12 && resp[..2] == query[..2],
        Err(_) => false,
    }
}

/// Filter `candidates` down to the ones that actually answer, probing them
/// concurrently. A dead entry now costs two [`PROBE_TIMEOUT`]s (the root
/// question times out, then the dotted fallback), but the whole set pays that
/// once, not per entry. Order is preserved: callers treat the first as
/// preferred.
pub async fn live_upstreams<A>(candidates: &[A]) -> Vec<A>
where
    A: Into<IpAddr> + Copy,
{
    let probes = candidates
        .iter()
        .map(|ip| async move { probe_upstream(SocketAddr::from(((*ip).into(), 53u16))).await });
    let alive = futures::future::join_all(probes).await;
    candidates
        .iter()
        .zip(alive)
        .filter_map(|(ip, ok)| ok.then_some(*ip))
        .collect()
}

/// Lower an EDNS UDP size the reply could not fit back into the TUN to
/// [`MAX_DNS_PAYLOAD`], so the upstream trims or truncates its answer itself
/// instead of sending one we would have to drop. A query without EDNS (512
/// bytes) or one we cannot walk goes out unchanged.
///
/// The size is the OPT record's CLASS field, patched in place. Re-encoding the
/// query would drop what the encoder does not model (the EDNS version) and
/// change the bytes a TSIG or SIG(0) signature covers.
fn clamp_edns(query: &[u8]) -> Cow<'_, [u8]> {
    let max = u16::try_from(MAX_DNS_PAYLOAD).unwrap_or(u16::MAX);
    let Some(at) = opt_size_offset(query) else {
        return Cow::Borrowed(query);
    };
    let size = u16::from_be_bytes([query[at], query[at + 1]]);
    if size <= max {
        return Cow::Borrowed(query);
    }
    let mut out = query.to_vec();
    out[at..at + 2].copy_from_slice(&max.to_be_bytes());
    Cow::Owned(out)
}

/// The offset of the OPT record's CLASS (UDP payload size) in a raw query, or
/// `None` if there is no OPT record or the message does not parse that far.
fn opt_size_offset(msg: &[u8]) -> Option<usize> {
    const OPT: u16 = 41;
    let count = |at: usize| -> Option<usize> {
        Some(usize::from(u16::from_be_bytes([
            *msg.get(at)?,
            *msg.get(at + 1)?,
        ])))
    };
    let questions = count(4)?;
    let additional_from = count(6)? + count(8)?;
    let records = additional_from + count(10)?;
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(msg, at)?.checked_add(4)?;
    }
    for index in 0..records {
        let owner = at;
        at = skip_name(msg, at)?;
        let rtype = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
        let rdlen = usize::from(u16::from_be_bytes([*msg.get(at + 8)?, *msg.get(at + 9)?]));
        // OPT is only valid in the additional section, owned by the root.
        if rtype == OPT && index >= additional_from && msg.get(owner) == Some(&0) {
            return Some(at + 2);
        }
        at = at.checked_add(10 + rdlen)?;
        if at > msg.len() {
            return None;
        }
    }
    None
}

/// The offset just past the name at `at`: labels up to the root, or up to and
/// including a two-byte compression pointer.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)?;
        match len & 0xc0 {
            0x00 if len == 0 => return Some(at + 1),
            0x00 => at += 1 + usize::from(len),
            0xc0 => {
                msg.get(at + 1)?;
                return Some(at + 2);
            }
            // 0x40 and 0x80 are reserved label types.
            _ => return None,
        }
    }
}

/// An empty response with TC set, for an answer too large to send over UDP.
/// Built from the query like [`servfail`], keeping its id, question and OPT,
/// with the rcode the real answer carried.
fn truncated(query: &[u8], resp: &[u8]) -> Option<Vec<u8>> {
    let rcode = resp.get(3)? & 0x0f;
    let mut reply = rcode_reply(query, rcode)?;
    reply[2] |= 0x02; // TC: truncated
    Some(reply)
}

/// Turn a query into a SERVFAIL response by flipping the header in place,
/// keeping the id, question, and any EDNS OPT so the client matches it to its
/// outstanding query. Editing the header beats decoding and re-encoding: it
/// can't drop a section we failed to model.
fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    rcode_reply(query, 2) // server failure
}

/// "Not mine, ask somebody else."
///
/// REFUSED rather than SERVFAIL because it is the true statement (we are
/// declining, not failing) and rather than silence because silence costs the
/// stub its whole timeout: glibc waits `timeout:5` twice before moving on,
/// while any of REFUSED/SERVFAIL/NOTIMP makes it try the next nameserver at
/// once. musl asks every server at once and discards the refusal.
fn refused(query: &[u8]) -> Option<Vec<u8>> {
    rcode_reply(query, 5) // refused
}

/// Turn a query into a response carrying `rcode` by editing the header in
/// place. `None` for a packet too short to hold a DNS header.
fn rcode_reply(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    resp[2] |= 0x80; // QR: this is a response
    resp[3] = 0x80 | rcode; // RA=1, Z=0, RCODE
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question};

    fn build_a_query(name: &str) -> Vec<u8> {
        let mut pkt = Packet::new_query(1);
        pkt.set_flags(PacketFlag::RECURSION_DESIRED);
        pkt.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(simple_dns::TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        pkt.build_bytes_vec().expect("build query")
    }

    /// Off-mesh names are declined, not forwarded, so the stub asks the next
    /// nameserver itself. `.ray` stays ours to answer either way, including the
    /// misses: sending those on would leak a mesh name to the other resolver
    /// and get the same failure back a round trip later.
    #[tokio::test]
    async fn declining_leaves_off_mesh_names_to_the_next_nameserver() {
        let upstream_answer = Ipv4Addr::new(93, 184, 216, 34);
        let up = fake_upstream(upstream_answer).await;

        let r = Resolver::new(HostnameTable::default(), ReverseLookupTable::default());
        r.set_upstream_addrs([up]);
        r.set_defer_off_mesh(true);

        let resp = r
            .resolve(&build_a_query("example.com"))
            .await
            .expect("a reply, not silence: a dropped query costs the stub its timeout");
        assert_eq!(
            Packet::parse(&resp).expect("parse").rcode(),
            simple_dns::RCODE::Refused,
            "declined, so glibc moves to the next nameserver at once"
        );
        assert!(
            !response_has_a(&resp, upstream_answer),
            "the upstream must not have been asked at all"
        );

        // A `.ray` name nobody holds is still ours to fail authoritatively.
        let resp = r
            .resolve(&build_a_query("nobody.homelab.ray"))
            .await
            .expect("local NXDOMAIN");
        assert_eq!(
            Packet::parse(&resp).expect("parse").rcode(),
            simple_dns::RCODE::NameError
        );
    }

    /// A loopback upstream is what Android always has. Asking for one name
    /// again and again is normal there and must keep working.
    #[tokio::test]
    async fn repeat_lookups_through_a_loopback_upstream_keep_resolving() {
        let up = fake_upstream(Ipv4Addr::new(93, 184, 216, 34)).await;
        let r = Resolver::new(HostnameTable::default(), ReverseLookupTable::default());
        r.set_upstream_addrs([up]);
        for i in 0..100 {
            assert!(
                r.resolve(&build_a_query("example.com")).await.is_some(),
                "lookup {i}"
            );
        }
    }

    /// Another forwarder that sends the query back with an id of its own, as
    /// dnsmasq does, is still cut off.
    #[tokio::test]
    async fn a_forwarding_loop_is_cut_off() {
        let sock = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
        let r = Arc::new(Resolver::new(
            HostnameTable::default(),
            ReverseLookupTable::default(),
        ));
        r.set_upstream_addrs([sock.local_addr().unwrap()]);
        let hops = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let other = {
            let (r, hops) = (r.clone(), hops.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    let (r, sock) = (r.clone(), sock.clone());
                    let mut query = buf[..n].to_vec();
                    let hop = hops.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        let id = [query[0], query[1]];
                        query[..2].copy_from_slice(&hop.to_be_bytes());
                        let mut reply = match r.resolve(&query).await {
                            Some(reply) => reply,
                            None => servfail(&query).expect("servfail"),
                        };
                        reply[..2].copy_from_slice(&id);
                        let _ = sock.send_to(&reply, from).await;
                    });
                }
            })
        };

        let query = build_a_query("bounced.example.com");
        r.resolve(&query).await;
        assert_eq!(hops.load(Ordering::Relaxed), 32);
        // The loop's count unwinds with it, so the next lookup starts clean.
        assert!(r.overlay_in_flight.is_empty());
        other.abort();
    }

    /// The guard is per question, so one looping lookup cannot take the host's
    /// other DNS down with it, and names differing only in case are one name.
    #[test]
    fn loop_guard_counts_one_question_alone() {
        let r = Resolver::new(HostnameTable::default(), ReverseLookupTable::default());
        let enter = |name: &str| {
            r.enter_loop_guard(parse_question(&build_a_query(name)).expect("question"))
        };
        let held: Vec<_> = (0..LOOP_DEPTH_LIMIT)
            .map(|_| enter("Mixed.Example.Com").expect("under the limit"))
            .collect();
        assert!(enter("mixed.example.com").is_none());
        assert!(enter("fine.example.com").is_some());
        drop(held);
        assert!(enter("mixed.example.com").is_some());
        assert!(r.overlay_in_flight.is_empty());
    }

    /// An A record in a response. Still meaningful for *upstream* answers: the
    /// mesh has no IPv4, but the public names we forward do.
    fn response_has_a(bytes: &[u8], ip: Ipv4Addr) -> bool {
        let pkt = Packet::parse(bytes).expect("parse response");
        pkt.answers.iter().any(|rr| {
            if let simple_dns::rdata::RData::A(a) = &rr.rdata {
                Ipv4Addr::from(a.address) == ip
            } else {
                false
            }
        })
    }

    fn build_aaaa_query(name: &str) -> Vec<u8> {
        let mut pkt = Packet::new_query(1);
        pkt.set_flags(PacketFlag::RECURSION_DESIRED);
        pkt.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(simple_dns::TYPE::AAAA),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        pkt.build_bytes_vec().expect("build query")
    }

    fn response_has_aaaa(bytes: &[u8], ip: std::net::Ipv6Addr) -> bool {
        let pkt = Packet::parse(bytes).expect("parse response");
        pkt.answers.iter().any(|rr| {
            if let simple_dns::rdata::RData::AAAA(a) = &rr.rdata {
                std::net::Ipv6Addr::from(a.address) == ip
            } else {
                false
            }
        })
    }

    #[tokio::test]
    async fn handle_tun_query_injects_reply_for_ray_name() {
        use std::net::IpAddr;
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        crate::dns::update_hostname(
            &table,
            &reverse,
            "homelab",
            "laptop",
            "200::7".parse().unwrap(),
        )
        .await;
        let r = Resolver::new(table, reverse);

        // Build a full IPv6/UDP query packet to MAGIC_IP:53 (use build_udp_reply
        // in reverse: synthesize a query with src=app, dst=magic).
        let dns_query = build_aaaa_query("laptop.homelab.ray");
        let app = crate::firewall::PacketInfo {
            src_ip: IpAddr::V6("200::5".parse().unwrap()),
            dst_ip: IpAddr::V6(crate::dns::MAGIC_DNS_V6),
            protocol: 17,
            src_port: 50000,
            dst_port: 53,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 40,
        };
        let query_pkt = crate::dns::packet::build_udp_reply(
            &crate::firewall::PacketInfo {
                // reuse builder: swap so the produced packet is app->magic
                src_ip: app.dst_ip,
                dst_ip: app.src_ip,
                src_port: app.dst_port,
                dst_port: app.src_port,
                ..app
            },
            &dns_query,
        )
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let info = crate::firewall::parse_packet_info(&query_pkt).unwrap();
        r.handle_tun_query(&query_pkt, &info, &tx).await;

        let reply = rx.try_recv().expect("a reply was injected");
        let rinfo = crate::firewall::parse_packet_info(&reply).unwrap();
        assert_eq!(rinfo.src_ip, IpAddr::V6(crate::dns::MAGIC_DNS_V6));
        assert_eq!(rinfo.dst_port, 50000);
        assert!(response_has_aaaa(&reply[48..], "200::7".parse().unwrap()));
    }

    #[tokio::test]
    async fn handle_tun_query_drops_tcp() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let info = crate::firewall::PacketInfo {
            src_ip: "100.64.0.5".parse().unwrap(),
            dst_ip: std::net::IpAddr::V6(crate::dns::MAGIC_DNS_V6),
            protocol: 6,
            src_port: 50000,
            dst_port: 53,
            tcp_flags: 0x02,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 20,
        };
        // An IPv4 segment cannot be reset from the v6-only resolver, so it gets
        // nothing (an IPv6 SYN gets a reset, see `reject::build_tcp_rst`).
        r.handle_tun_query(&[0u8; 40], &info, &tx).await;
        assert!(rx.try_recv().is_err(), "no reply to an IPv4 TCP segment");
    }

    #[tokio::test]
    async fn ray_name_answered_locally_not_forwarded() {
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        crate::dns::update_hostname(
            &table,
            &reverse,
            "homelab",
            "laptop",
            "200::7".parse().unwrap(),
        )
        .await;
        let r = Resolver::new(table, reverse);
        // No upstreams set; a .ray name must still resolve locally.
        let query = build_aaaa_query("laptop.homelab.ray");
        let resp = r.resolve(&query).await.expect("local answer");
        assert!(response_has_aaaa(&resp, "200::7".parse().unwrap()));
    }

    /// With short names off, the default, `box.dev` is not ours even though the
    /// roster holds it: only `.ray` names are answered locally.
    #[tokio::test]
    async fn bare_network_names_are_not_answered_by_default() {
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        crate::dns::update_hostname(&table, &reverse, "dev", "box", "200::7".parse().unwrap())
            .await;

        let upstream_answer = Ipv4Addr::new(93, 184, 216, 34);
        let up = fake_upstream(upstream_answer).await;
        let r = Resolver::new(table, reverse);
        r.set_upstream_addrs([up]);

        let peer_ip: std::net::Ipv6Addr = "200::7".parse().unwrap();
        let resp = r
            .resolve(&build_aaaa_query("box.dev"))
            .await
            .expect("forwarded, not claimed");
        assert!(!response_has_aaaa(&resp, peer_ip));
        for name in ["box.ray", "box.dev.ray"] {
            let resp = r
                .resolve(&build_aaaa_query(name))
                .await
                .expect("local answer");
            assert!(
                response_has_aaaa(&resp, peer_ip),
                "{name} must resolve locally"
            );
        }
    }

    /// `On` is the only mode that answers short names, and it must still do so.
    #[tokio::test]
    async fn short_names_resolve_only_when_enabled() {
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        crate::dns::update_hostname(&table, &reverse, "dev", "box", "200::7".parse().unwrap())
            .await;
        let r = Resolver::new(table, reverse);
        r.set_short_names(true);
        let peer_ip: std::net::Ipv6Addr = "200::7".parse().unwrap();
        let resp = r
            .resolve(&build_aaaa_query("box.dev"))
            .await
            .expect("claimed under On");
        assert!(response_has_aaaa(&resp, peer_ip));
    }

    /// A public resolver that answers `suffix` with `code`, holding `name` only.
    async fn public_upstream(
        suffix: &'static str,
        code: simple_dns::RCODE,
        name: &'static str,
        address: Ipv4Addr,
    ) -> SocketAddr {
        use simple_dns::{RCODE, ResourceRecord, rdata::A, rdata::RData};

        let sock = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let query = Packet::parse(&buf[..n]).expect("parse query");
                let mut reply = Packet::new_reply(query.id());
                let qname = query.questions[0].qname.clone();
                reply.questions.push(query.questions[0].clone());
                let asked = qname.to_string();
                if asked == name {
                    reply.answers.push(ResourceRecord::new(
                        qname,
                        simple_dns::CLASS::IN,
                        60,
                        RData::A(A {
                            address: address.into(),
                        }),
                    ));
                } else {
                    *reply.rcode_mut() = if asked == suffix {
                        code
                    } else {
                        RCODE::NameError
                    };
                }
                let _ = sock.send_to(&reply.build_bytes_vec().unwrap(), from).await;
            }
        });
        addr
    }

    /// The coordinator picks both the network name and member hostnames, so
    /// neither may take a public name over.
    #[tokio::test]
    async fn a_network_named_like_a_tld_does_not_shadow_public_names() {
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        let peer = |n: u16| std::net::Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, n);
        for (network, host, n) in [
            ("com", "google", 1),
            ("com", "nas", 2),
            ("homelab", "box", 3),
        ] {
            crate::dns::update_hostname(&table, &reverse, network, host, peer(n)).await;
        }
        let public = Ipv4Addr::new(93, 184, 216, 34);
        let r = Resolver::new(table, reverse);
        r.set_short_names(true);
        // Also when the upstream fails to tell whether `com` is a suffix.
        for code in [RCODE::NoError, RCODE::ServerFailure] {
            r.set_upstream_addrs([public_upstream("com", code, "google.com", public).await]);

            let resp = r.resolve(&build_aaaa_query("google.com")).await.unwrap();
            assert!(!response_has_aaaa(&resp, peer(1)), "public name taken over");
            let resp = r.resolve(&build_a_query("google.com")).await.unwrap();
            assert!(response_has_a(&resp, public));

            // A name the public DNS does not hold still finds the peer, and so
            // does a network whose name is no public suffix.
            for (name, n) in [("nas.com", 2), ("box.homelab", 3)] {
                let resp = r.resolve(&build_aaaa_query(name)).await.unwrap();
                assert!(response_has_aaaa(&resp, peer(n)), "{name}");
            }
        }
    }

    /// Without internet the upstream answers nothing, and a peer must still be
    /// found by its short name.
    #[tokio::test]
    async fn short_names_work_while_no_upstream_answers() {
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        let peer = "200::7".parse().unwrap();
        crate::dns::update_hostname(&table, &reverse, "home", "nas", peer).await;
        let r = Resolver::new(table, reverse);
        r.set_short_names(true);
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        r.set_upstream_addrs([closed.local_addr().unwrap()]);
        drop(closed);

        let resp = r.resolve(&build_aaaa_query("nas.home")).await.unwrap();
        assert!(response_has_aaaa(&resp, peer));
    }

    #[test]
    fn a_resolver_starts_with_short_names_off() {
        let r = Resolver::new(HostnameTable::default(), ReverseLookupTable::default());
        assert!(!r.short_names());
        r.set_short_names(true);
        assert!(r.short_names());
        r.set_short_names(false);
        assert!(!r.short_names());
    }

    /// A network named `dev` must not swallow `zed.dev`: with short names on, a
    /// name the roster does not hold still falls through to the real DNS.
    #[tokio::test]
    async fn unknown_bare_network_name_falls_back_upstream() {
        let table = crate::dns::new_hostname_table();
        let reverse = crate::dns::new_reverse_table();
        crate::dns::update_hostname(&table, &reverse, "dev", "box", "200::7".parse().unwrap())
            .await;

        let upstream_answer = Ipv4Addr::new(93, 184, 216, 34);
        let up = public_upstream(
            "dev",
            simple_dns::RCODE::NoError,
            "zed.dev",
            upstream_answer,
        )
        .await;
        let r = Resolver::new(table, reverse);
        r.set_upstream_addrs([up]);
        r.set_short_names(true);

        let resp = r
            .resolve(&build_a_query("zed.dev"))
            .await
            .expect("forwarded answer");
        assert!(
            response_has_a(&resp, upstream_answer),
            "a name no peer holds must come from the real DNS"
        );

        // The peer that does exist keeps resolving to the mesh, suffix or not.
        // AAAA, because the overlay has no IPv4 to put in an A record.
        let peer_ip: std::net::Ipv6Addr = "200::7".parse().unwrap();
        for name in ["box.dev", "box.dev.ray", "box.ray"] {
            let resp = r
                .resolve(&build_aaaa_query(name))
                .await
                .expect("local answer");
            assert!(
                response_has_aaaa(&resp, peer_ip),
                "{name} must resolve locally"
            );
        }
    }

    /// A `.ray` name nobody holds is failed here, never forwarded. The zone is
    /// ours, so even an upstream that would gladly answer must not be asked: its
    /// NXDOMAIN carries the public root's 86400 negative TTL, which would cache
    /// the name dead for a day once the roster does hold it.
    #[tokio::test]
    async fn unknown_ray_name_nxdomains_without_asking_upstream() {
        let upstream_answer = Ipv4Addr::new(93, 184, 216, 34);
        let up = fake_upstream(upstream_answer).await;
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        r.set_upstream_addrs([up]);

        let resp = r
            .resolve(&build_a_query("nobody.ray"))
            .await
            .expect("local NXDOMAIN");
        assert!(
            !response_has_a(&resp, upstream_answer),
            "a `.ray` name must not be answered by the upstream"
        );
        let pkt = Packet::parse(&resp).expect("parse NXDOMAIN");
        assert_eq!(pkt.rcode(), simple_dns::RCODE::NameError);
    }

    /// Minimal upstream that answers every A query with `ip`. Returns its addr.
    async fn fake_upstream(ip: Ipv4Addr) -> SocketAddr {
        use simple_dns::{ResourceRecord, rdata::A, rdata::RData};

        let sock = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let query = Packet::parse(&buf[..n]).expect("parse query");
                let mut reply = Packet::new_reply(query.id());
                let qname = query.questions[0].qname.clone();
                reply.questions.push(query.questions[0].clone());
                reply.answers.push(ResourceRecord::new(
                    qname,
                    simple_dns::CLASS::IN,
                    60,
                    RData::A(A { address: ip.into() }),
                ));
                let bytes = reply.build_bytes_vec().expect("build reply");
                let _ = sock.send_to(&bytes, from).await;
            }
        });
        addr
    }

    /// The reporter path in #111: a non-`.ray` name must be forwarded to the
    /// captured upstream and the answer injected back into the TUN. Without
    /// this the host loses all DNS the moment Magic DNS takes over resolv.conf.
    #[tokio::test]
    async fn non_ray_name_is_forwarded_and_reply_injected() {
        use std::net::IpAddr;

        let upstream_answer = Ipv4Addr::new(93, 184, 216, 34);
        let up = fake_upstream(upstream_answer).await;

        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        r.set_upstream_addrs([up]);

        let dns_query = build_a_query("example.com");
        let app = crate::firewall::PacketInfo {
            src_ip: IpAddr::V6("200::9".parse().unwrap()),
            dst_ip: IpAddr::V6(crate::dns::MAGIC_DNS_V6),
            protocol: 17,
            src_port: 50000,
            dst_port: 53,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 40,
        };
        let query_pkt = crate::dns::packet::build_udp_reply(
            &crate::firewall::PacketInfo {
                src_ip: app.dst_ip,
                dst_ip: app.src_ip,
                src_port: app.dst_port,
                dst_port: app.src_port,
                ..app
            },
            &dns_query,
        )
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let info = crate::firewall::parse_packet_info(&query_pkt).unwrap();
        r.handle_tun_query(&query_pkt, &info, &tx).await;

        let reply = rx.try_recv().expect("forwarded answer injected into TUN");
        let rinfo = crate::firewall::parse_packet_info(&reply).unwrap();
        assert_eq!(rinfo.src_ip, IpAddr::V6(crate::dns::MAGIC_DNS_V6));
        assert_eq!(rinfo.dst_port, 50000);
        assert!(response_has_a(&reply[48..], upstream_answer));
    }

    /// A dead address: bind a socket to claim a port, then drop it, so nothing
    /// is listening there. Sending to it fails fast (loopback ICMP port
    /// unreachable) instead of waiting out the probe timeout.
    async fn dead_upstream() -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        sock.local_addr().unwrap()
    }

    #[tokio::test]
    async fn probe_accepts_a_live_upstream_and_rejects_a_dead_one() {
        let live = fake_upstream(Ipv4Addr::new(1, 2, 3, 4)).await;
        assert!(probe_upstream(live).await, "a listening resolver is live");
        assert!(
            !probe_upstream(dead_upstream().await).await,
            "nothing listening must not pass as a working upstream"
        );
    }

    #[tokio::test]
    async fn live_upstreams_preserves_order_of_survivors() {
        // No listener on the loopback addresses, so both are filtered out and
        // the caller is left with the empty set it needs to refuse on.
        assert!(
            live_upstreams(&[Ipv4Addr::new(127, 0, 0, 2)])
                .await
                .is_empty()
        );
        assert!(live_upstreams::<Ipv4Addr>(&[]).await.is_empty());
    }

    /// #111: with no upstream that answers, a forwarded query must come back
    /// SERVFAIL rather than vanish. A dropped query is indistinguishable from
    /// packet loss, so the client retries until its own timeout and the box
    /// looks hung; SERVFAIL fails it immediately.
    #[tokio::test]
    async fn servfail_returned_when_no_upstream_answers() {
        use std::net::IpAddr;

        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        r.set_upstream_addrs([dead_upstream().await]);

        let dns_query = build_a_query("example.com");
        let app = crate::firewall::PacketInfo {
            src_ip: IpAddr::V6("200::9".parse().unwrap()),
            dst_ip: IpAddr::V6(crate::dns::MAGIC_DNS_V6),
            protocol: 17,
            src_port: 50000,
            dst_port: 53,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 40,
        };
        let query_pkt = crate::dns::packet::build_udp_reply(
            &crate::firewall::PacketInfo {
                src_ip: app.dst_ip,
                dst_ip: app.src_ip,
                src_port: app.dst_port,
                dst_port: app.src_port,
                ..app
            },
            &dns_query,
        )
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let info = crate::firewall::parse_packet_info(&query_pkt).unwrap();
        r.handle_tun_query(&query_pkt, &info, &tx).await;

        let reply = rx
            .try_recv()
            .expect("SERVFAIL injected, not a dropped query");
        let pkt = Packet::parse(&reply[48..]).expect("parse SERVFAIL");
        assert_eq!(pkt.rcode(), simple_dns::RCODE::ServerFailure);
        // The id and question have to survive or the client can't match the
        // response to its outstanding query and will ignore it.
        assert_eq!(pkt.id(), Packet::parse(&dns_query).unwrap().id());
        assert_eq!(pkt.questions.len(), 1);
    }

    /// Upstream that answers every query with `count` A records, far past what
    /// fits in one IPv6 packet, and reports the EDNS size each query asked for.
    async fn bulky_upstream(
        count: u8,
    ) -> (
        SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<Option<u16>>,
    ) {
        use simple_dns::{ResourceRecord, rdata::A, rdata::RData};

        let sock = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let query = Packet::parse(&buf[..n]).expect("parse query");
                let _ = seen_tx.send(query.opt().map(|o| o.udp_packet_size));
                let mut reply = Packet::new_reply(query.id());
                reply.questions.push(query.questions[0].clone());
                for i in 0..count {
                    reply.answers.push(ResourceRecord::new(
                        query.questions[0].qname.clone(),
                        simple_dns::CLASS::IN,
                        60,
                        RData::A(A {
                            address: Ipv4Addr::new(10, 0, 0, i).into(),
                        }),
                    ));
                }
                let bytes = reply.build_bytes_vec().expect("build reply");
                let _ = sock.send_to(&bytes, from).await;
            }
        });
        (addr, seen_rx)
    }

    #[tokio::test]
    async fn oversize_forwarded_reply_is_truncated_not_dropped() {
        use std::net::IpAddr;

        let (up, mut seen) = bulky_upstream(100).await;
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        r.set_upstream_addrs([up]);

        let plain = build_a_query("example.com");
        let mut query = Packet::parse(&plain).unwrap();
        *query.opt_mut() = Some(simple_dns::rdata::OPT {
            opt_codes: Vec::new(),
            udp_packet_size: 4096,
            version: 0,
        });
        let dns_query = query.build_bytes_vec().unwrap();
        let app = crate::firewall::PacketInfo {
            src_ip: IpAddr::V6("200::9".parse().unwrap()),
            dst_ip: IpAddr::V6(crate::dns::MAGIC_DNS_V6),
            protocol: 17,
            src_port: 50000,
            dst_port: 53,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 40,
        };
        let query_pkt = crate::dns::packet::build_udp_reply(
            &crate::firewall::PacketInfo {
                src_ip: app.dst_ip,
                dst_ip: app.src_ip,
                src_port: app.dst_port,
                dst_port: app.src_port,
                ..app
            },
            &dns_query,
        )
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let info = crate::firewall::parse_packet_info(&query_pkt).unwrap();
        r.handle_tun_query(&query_pkt, &info, &tx).await;

        let asked = seen.recv().await.expect("upstream saw the query");
        assert_eq!(asked, Some(MAX_DNS_PAYLOAD as u16));
        let reply = rx.try_recv().expect("a truncated reply, not silence");
        let pkt = Packet::parse(&reply[48..]).expect("parse truncated reply");
        assert!(pkt.has_flags(PacketFlag::TRUNCATION));
        assert_eq!(pkt.id(), query.id());
        assert_eq!(pkt.questions.len(), 1);
        assert!(pkt.answers.is_empty());
    }

    /// Only the OPT record's UDP size changes. Re-encoding the query dropped
    /// the EDNS version and would alter a signed (TSIG/SIG(0)) query, so every
    /// other byte, the DO bit and a record after the OPT included, must be the
    /// client's own.
    #[test]
    fn clamp_edns_rewrites_only_the_udp_size() {
        #[rustfmt::skip]
        let query: Vec<u8> = [
            // Header: id, RD, one question, two additional records.
            &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 2][..],
            // example.com A IN
            &[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1],
            // OPT: root owner, size 4096, ext-rcode 0, version 1, DO, one option.
            &[0, 0, 41, 0x10, 0x00, 0, 1, 0x80, 0, 0, 6, 0, 10, 0, 2, 0xab, 0xcd],
            // A TSIG-shaped record after it, owner compressed to the qname.
            &[0xc0, 12, 0, 250, 0, 255, 0, 0, 0, 0, 0, 4, 0xde, 0xad, 0xbe, 0xef],
        ]
        .concat();
        let size_at = 12 + 17 + 3;

        let clamped = clamp_edns(&query);
        let mut want = query.clone();
        let max = u16::try_from(MAX_DNS_PAYLOAD).expect("the payload fits a u16");
        want[size_at..size_at + 2].copy_from_slice(&max.to_be_bytes());
        assert_eq!(clamped.as_ref(), want.as_slice());

        // At or under the limit, and without EDNS, the query is not touched.
        assert!(matches!(clamp_edns(&want), Cow::Borrowed(_)));
        let mut plain = query[..12 + 17].to_vec();
        plain[11] = 0;
        assert!(matches!(clamp_edns(&plain), Cow::Borrowed(_)));
        // Truncated inside the OPT record: left alone, not patched blindly.
        assert!(matches!(
            clamp_edns(&query[..size_at + 1]),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn servfail_rejects_a_runt_packet() {
        // Shorter than a DNS header: there is nothing to turn into a response.
        assert!(servfail(&[0u8; 11]).is_none());
    }

    /// The fallback question parses and asks what it claims: example.com, A,
    /// IN. A hand-rolled query with a byte-count mistake would otherwise only
    /// show up as a resolver that never answers it.
    #[test]
    fn dotted_probe_query_is_well_formed() {
        let pkt = Packet::parse(&DOTTED_A_QUERY).expect("parse the example.com A probe");
        assert_eq!(pkt.questions.len(), 1);
        assert_eq!(pkt.questions[0].qname.to_string(), "example.com");
        assert_eq!(&DOTTED_A_QUERY[25..27], &[0x00, 0x01]); // qtype A
        assert_eq!(&DOTTED_A_QUERY[27..29], &[0x00, 0x01]); // qclass IN
    }

    /// A consumer-router resolver: answers every dotted question, goes silent
    /// for root-zone ones. The root probe alone must not read it as dead —
    /// that verdict used to make the takeover refuse to run and left the host
    /// without Magic DNS.
    #[tokio::test]
    async fn probe_survives_resolvers_that_drop_root_zone_queries() {
        let server = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = server.recv_from(&mut buf).await.unwrap();
                let q = &buf[..n];
                // A root question's qname is the single zero byte after the
                // header. Stay silent for those, echo the rest as answers.
                if q.len() >= 13 && q[12] == 0 {
                    continue;
                }
                let mut resp = q.to_vec();
                resp[2] |= 0x80; // QR: this is a response
                let _ = server.send_to(&resp, peer).await;
            }
        });

        assert!(
            !probe_query(addr, &ROOT_NS_QUERY).await,
            "the mock answers nothing for the root probe, by construction"
        );
        assert!(
            probe_upstream(addr).await,
            "the dotted fallback is what keeps this upstream alive"
        );
    }

    #[tokio::test]
    async fn upstream_dropped_when_equal_to_magic_ip() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        r.set_upstreams(vec![crate::dns::MAGIC_DNS_V4, Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(
            r.upstreams(),
            vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn set_upstream_addrs_keeps_custom_port_and_drops_magic() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        // A loopback rawQuery proxy on a non-53 port survives; the magic IP is
        // still filtered regardless of the port it carries.
        r.set_upstream_addrs([
            "127.0.0.1:5353".parse::<SocketAddr>().unwrap(),
            SocketAddr::from((crate::dns::MAGIC_DNS_V4, 5353)),
        ]);
        assert_eq!(
            r.upstreams(),
            vec!["127.0.0.1:5353".parse::<SocketAddr>().unwrap()]
        );
    }

    /// The tunnel override wins while it is set, and `None` puts the captured
    /// upstreams back without re-detecting the OS DNS backend.
    #[tokio::test]
    async fn tunnel_override_wins_and_clears() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        let captured = "192.168.1.1:53".parse::<SocketAddr>().unwrap();
        let v6 = "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap();
        r.set_upstream_addrs([captured]);
        assert_eq!(r.tunnel_upstreams(), None);

        r.set_tunnel_upstreams(Some(vec![v6]));
        assert_eq!(r.tunnel_upstreams(), Some(vec![v6]));
        // Layered, not written through: teardown has to find these unchanged.
        assert_eq!(r.upstreams(), vec![captured]);

        r.set_tunnel_upstreams(None);
        assert_eq!(r.tunnel_upstreams(), None);
        assert_eq!(r.upstreams(), vec![captured]);
    }

    /// The override takes the same magic-IP filter as the capture path, because
    /// `dns_upstreams` now accepts any `IpAddr` and `200::53` is a loop back into
    /// our own responder. Filtering to empty means no override at all, not an
    /// override with nowhere to send.
    #[tokio::test]
    async fn tunnel_override_drops_the_magic_ips() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        let v6 = "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap();
        r.set_tunnel_upstreams(Some(vec![
            SocketAddr::from((crate::dns::MAGIC_DNS_V6, 53)),
            v6,
        ]));
        assert_eq!(r.tunnel_upstreams(), Some(vec![v6]));

        r.set_tunnel_upstreams(Some(vec![
            SocketAddr::from((crate::dns::MAGIC_DNS_V6, 53)),
            SocketAddr::from((crate::dns::MAGIC_DNS_V4, 53)),
        ]));
        assert_eq!(r.tunnel_upstreams(), None);

        // Another mesh's resolver is not one of ours and is not dropped here
        // either, for the same reason the capture path keeps it. It reaches the
        // loop guard in `forward` instead.
        let foreign = SocketAddr::from((Ipv4Addr::new(100, 100, 100, 100), 53));
        r.set_tunnel_upstreams(Some(vec![foreign]));
        assert_eq!(r.tunnel_upstreams(), Some(vec![foreign]));
    }

    /// A resolver running on a mesh peer is an upstream, not a loop. `200::53`
    /// is the only overlay address that comes back to us; every other one is
    /// routed to the peer that owns it, so filtering the whole `200::/7` would
    /// throw away the one upstream a full tunnel is guaranteed to reach and
    /// leave the override empty, which is no override at all.
    #[tokio::test]
    async fn a_resolver_on_a_mesh_peer_is_a_usable_upstream() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        let peer = SocketAddr::from((Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9), 53));
        let magic = SocketAddr::from((crate::dns::MAGIC_DNS_V6, 53));

        // The capture/override path a `dns_upstreams` setting takes.
        r.set_upstream_addrs([magic, peer]);
        assert_eq!(r.upstreams(), vec![peer]);

        // And the tunnel override, where dropping it is worst: an empty result
        // becomes `None`, and the forwarder falls back to the captured
        // servers, which leave around the exit.
        r.set_tunnel_upstreams(Some(vec![peer]));
        assert_eq!(r.tunnel_upstreams(), Some(vec![peer]));

        // It is nobody's loop either: only `200::53` is intercepted.
        assert!(!is_own_resolver(peer.ip()));
        assert!(is_own_resolver(magic.ip()));
    }

    /// Another mesh's resolver is kept, not filtered. It is a real server that
    /// really answers, and on a host where it is the only nameserver the capture
    /// found, dropping it would leave off-mesh names with nowhere to go. The
    /// loop it can form is bounded by `enter_loop_guard` instead, and that
    /// guard is dead code the moment such an upstream cannot reach the list.
    #[tokio::test]
    async fn a_foreign_mesh_resolver_survives_the_filter() {
        let r = Resolver::new(
            crate::dns::new_hostname_table(),
            crate::dns::new_reverse_table(),
        );
        let foreign = Ipv4Addr::new(100, 100, 100, 100);
        r.set_upstreams(vec![crate::dns::MAGIC_DNS_V4, foreign]);
        assert_eq!(r.upstreams(), vec![SocketAddr::from((foreign, 53))]);
        assert!(is_loopable_upstream(IpAddr::V4(foreign)));
        assert!(!is_own_resolver(IpAddr::V4(foreign)));
    }

    /// A resolver on loopback is kept on the same terms. It is what another VPN
    /// leaves as the host's only nameserver, so the capture has nothing else to
    /// offer, and it forwards into that VPN's tunnel perfectly well. The cycle
    /// it can form, when that VPN is pointed back at us, is the guard's job.
    #[test]
    fn a_loopback_resolver_is_rate_limited_rather_than_dropped() {
        assert!(is_loopable_upstream(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_loopable_upstream(IpAddr::V4(Ipv4Addr::new(
            127, 0, 0, 53
        ))));
        assert!(is_loopable_upstream(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_own_resolver(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        // An ordinary upstream is neither, so the guard stays off its path.
        assert!(!is_loopable_upstream(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
