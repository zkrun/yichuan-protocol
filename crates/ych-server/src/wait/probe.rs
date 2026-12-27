//! Probes of `wait` (spec §19): `tcp`, `http`, `file`, `job` and `pid`.
//! Network probes enforce their own time limit inside their task (the
//! connection is dropped when it fires); local probes run on blocking threads
//! and are bounded by the round loop.

use std::io::ErrorKind;
use std::net::{Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use ych_proto::interact::{CondNote, CondResult, CondState, LineHit};
use ych_proto::{ErrorBody, ErrorCode, JobLinesArgs};
use ych_text::lines::Pattern;

use super::{JobCache, ProbeCond, not_met, not_met_note, result};
use crate::jobs::JobStore;

/// A validated `http` URL (spec §19): `http://` or `https://`, no user info.
#[derive(Debug, Clone)]
pub(super) struct HttpTarget {
    pub(super) tls: bool,
    /// Host name or address without brackets, for DNS and SNI.
    pub(super) host: String,
    /// Authority as given, for the `Host` header.
    pub(super) host_header: String,
    pub(super) port: u16,
    /// Request target (`/path?query`).
    pub(super) path: String,
    pub(super) statuses: Option<Vec<u16>>,
}

pub(super) fn parse_http_url(url: &str) -> Result<HttpTarget, ()> {
    if url.is_empty() || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(());
    }
    let (scheme, rest) = url.split_once("://").ok_or(())?;
    let (tls, default_port) = if scheme.eq_ignore_ascii_case("http") {
        (false, 80u16)
    } else if scheme.eq_ignore_ascii_case("https") {
        (true, 443u16)
    } else {
        return Err(());
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(());
    }
    let (host, port) = parse_authority(authority, default_port)?;
    let tail = rest[auth_end..].split('#').next().unwrap_or("");
    let path = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('/') {
        tail.to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        "/".to_owned()
    };
    Ok(HttpTarget { tls, host, host_header: authority.to_owned(), port, path, statuses: None })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), ()> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(())?;
        if inside.parse::<Ipv6Addr>().is_err() {
            return Err(());
        }
        let port = if after.is_empty() {
            default_port
        } else {
            let port = after.strip_prefix(':').ok_or(())?;
            parse_port(port)?
        };
        Ok((inside.to_owned(), port))
    } else {
        if authority.contains(['[', ']']) {
            return Err(());
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if host.is_empty() || host.contains(':') {
                    return Err(());
                }
                Ok((host.to_owned(), parse_port(port)?))
            }
            None => Ok((authority.to_owned(), default_port)),
        }
    }
}

fn parse_port(port: &str) -> Result<u16, ()> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let port: u16 = port.parse().map_err(|_| ())?;
    if port == 0 {
        return Err(());
    }
    Ok(port)
}

pub(super) fn is_async(cond: &ProbeCond) -> bool {
    matches!(cond, ProbeCond::Tcp { .. } | ProbeCond::Http(_))
}

// ---------------------------------------------------------------- dns

/// Resolver injectable for tests (spec §19: probes must not leave DNS
/// resolutions running again and again across rounds).
pub(super) trait Resolver: Send + Sync {
    fn resolve(&self, query: &str) -> std::io::Result<Vec<SocketAddr>>;
}

pub(super) struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, query: &str) -> std::io::Result<Vec<SocketAddr>> {
        query.to_socket_addrs().map(|it| it.collect())
    }
}

/// Whether a blocking DNS lookup for a condition is still running. It stays
/// active until the blocking closure actually returns, even when the async
/// probe awaiting it is timed out or aborted.
#[derive(Clone)]
pub(super) struct DnsActivity(Arc<AtomicBool>);

impl DnsActivity {
    pub(super) fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn begin(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn finish(&self) {
        self.0.store(false, Ordering::SeqCst);
    }

    pub(super) fn is_active(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct ClearOnDrop(DnsActivity);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Resolve on its own blocking thread. Dropping the returned future (outer
/// timeout/abort) detaches the blocking task but does not clear `dns`; the
/// guard clears it only when the lookup really returns (or panics).
async fn resolve_blocking(
    resolver: Arc<dyn Resolver>,
    query: String,
    dns: DnsActivity,
) -> std::io::Result<Vec<SocketAddr>> {
    dns.begin();
    tokio::task::spawn_blocking(move || {
        let _clear = ClearOnDrop(dns);
        resolver.resolve(&query)
    })
    .await
    .map_err(|_| std::io::Error::other("DNS resolution task failed"))?
}

async fn resolve_addrs(
    resolver: Arc<dyn Resolver>,
    query: String,
    dns: DnsActivity,
) -> Result<Vec<SocketAddr>, CondNote> {
    match resolve_blocking(resolver, query, dns).await {
        Ok(addrs) if !addrs.is_empty() => Ok(addrs),
        Ok(_) => Err(CondNote::Dns),
        Err(e) => Err(if e.kind() == ErrorKind::TimedOut { CondNote::Timeout } else { CondNote::Dns }),
    }
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

pub(super) async fn run_async(cond: ProbeCond, resolver: Arc<dyn Resolver>, dns: DnsActivity) -> CondResult {
    match cond {
        ProbeCond::Tcp { addr } => probe_tcp(&addr, resolver, dns).await,
        ProbeCond::Http(target) => probe_http(&target, resolver, dns).await,
        _ => result(CondState::NotMet),
    }
}

pub(super) fn run_local(cond: ProbeCond) -> CondResult {
    match cond {
        ProbeCond::File { abs, state_dir, host_key, exists, grep } => {
            probe_file(&abs, &state_dir, &host_key, exists, grep.as_ref())
        }
        ProbeCond::Job { jobs, id, grep, cache } => probe_job(&jobs, &id, grep.as_deref(), &cache),
        ProbeCond::Pid(pid) => probe_pid(pid),
        _ => result(CondState::NotMet),
    }
}

// ---------------------------------------------------------------- tcp

async fn probe_tcp(addr: &str, resolver: Arc<dyn Resolver>, dns: DnsActivity) -> CondResult {
    let addrs = match resolve_addrs(resolver, addr.to_owned(), dns).await {
        Ok(addrs) => addrs,
        Err(note) => return not_met(note),
    };
    let mut refused = false;
    let mut timed_out = false;
    for sa in addrs {
        match TcpStream::connect(sa).await {
            Ok(stream) => {
                drop(stream);
                return result(CondState::Met);
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => refused = true,
            Err(e) if e.kind() == ErrorKind::TimedOut => timed_out = true,
            Err(_) => {}
        }
    }
    if refused {
        not_met(CondNote::Refused)
    } else if timed_out {
        not_met(CondNote::Timeout)
    } else {
        not_met(CondNote::Refused)
    }
}

// ---------------------------------------------------------------- http

enum HttpOutcome {
    Status(u16),
    Error(CondNote),
}

async fn probe_http(t: &HttpTarget, resolver: Arc<dyn Resolver>, dns: DnsActivity) -> CondResult {
    let addrs = match resolve_addrs(resolver, host_port(&t.host, t.port), dns).await {
        Ok(addrs) => addrs,
        Err(note) => return not_met(note),
    };
    let mut tcp = None;
    let mut refused = false;
    let mut timed_out = false;
    for sa in addrs {
        match TcpStream::connect(sa).await {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => refused = true,
            Err(e) if e.kind() == ErrorKind::TimedOut => timed_out = true,
            Err(_) => {}
        }
    }
    let Some(tcp) = tcp else {
        return not_met(if refused {
            CondNote::Refused
        } else if timed_out {
            CondNote::Timeout
        } else {
            CondNote::Refused
        });
    };
    let request =
        format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: ych\r\n\r\n", t.path, t.host_header);
    let outcome = if t.tls {
        match tls_connect(tcp, &t.host).await {
            Ok(stream) => exchange(stream, request.as_bytes()).await,
            Err(note) => HttpOutcome::Error(note),
        }
    } else {
        exchange(tcp, request.as_bytes()).await
    };
    match outcome {
        HttpOutcome::Error(note) => not_met(note),
        HttpOutcome::Status(code) => {
            let wanted = match &t.statuses {
                Some(list) => list.contains(&code),
                None => (200..=299).contains(&code),
            };
            CondResult {
                state: if wanted { CondState::Met } else { CondState::NotMet },
                note: None,
                status: Some(code),
                line: None,
                job_state: None,
            }
        }
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, request: &[u8]) -> HttpOutcome {
    if let Err(e) = stream.write_all(request).await {
        return HttpOutcome::Error(io_note(&e));
    }
    if let Err(e) = stream.flush().await {
        return HttpOutcome::Error(io_note(&e));
    }
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => return HttpOutcome::Error(CondNote::Http),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line = &buf[..pos];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    return match parse_status_line(line) {
                        Some(code) => HttpOutcome::Status(code),
                        None => HttpOutcome::Error(CondNote::Http),
                    };
                }
                if buf.len() > 8192 {
                    return HttpOutcome::Error(CondNote::Http);
                }
            }
            Err(e) => return HttpOutcome::Error(io_note(&e)),
        }
    }
}

fn io_note(e: &std::io::Error) -> CondNote {
    match e.kind() {
        ErrorKind::TimedOut => CondNote::Timeout,
        ErrorKind::ConnectionRefused => CondNote::Refused,
        _ => CondNote::Http,
    }
}

/// Strict status line (spec §19): `HTTP/1.0` or `HTTP/1.1`, one space,
/// three digits in 100–599, then a space or the line end.
fn parse_status_line(line: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(line).ok()?;
    let rest = s.strip_prefix("HTTP/1.0 ").or_else(|| s.strip_prefix("HTTP/1.1 "))?;
    let code = rest.get(..3)?;
    if !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after = &rest[3..];
    if !after.is_empty() && !after.starts_with(' ') {
        return None;
    }
    let code: u16 = code.parse().ok()?;
    (100..=599).contains(&code).then_some(code)
}

/// `https` probes do not verify the server certificate: the probe sends no
/// secrets and reads only the status line, so a match only says that
/// something answered on that address, not which service it is (spec §19).
/// It accepts TLS 1.2 and 1.3 (spec §19); ych's own transport stays 1.3.
#[derive(Debug)]
struct NoVerify {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn insecure_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = ych_auth::provider();
            let verifier = NoVerify { algs: provider.signature_verification_algorithms };
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
                .expect("TLS versions are supported")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

async fn tls_connect(tcp: TcpStream, host: &str) -> Result<tokio_rustls::client::TlsStream<TcpStream>, CondNote> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| CondNote::Tls)?;
    let connector = tokio_rustls::TlsConnector::from(insecure_client_config());
    connector.connect(name, tcp).await.map_err(|_| CondNote::Tls)
}

// ---------------------------------------------------------------- file

fn probe_file(abs: &Path, state_dir: &Path, host_key: &[u8; 32], exists: bool, grep: Option<&Pattern>) -> CondResult {
    #[cfg(debug_assertions)]
    if let Ok(slow) = std::env::var("YCH_TEST_SLOW_FILE")
        && !slow.is_empty()
        && abs == Path::new(&slow)
    {
        use std::io::Write as _;
        if let Ok(mut starts) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{slow}.starts")) {
            let _ = writeln!(starts, "start");
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    match grep {
        None => match std::fs::metadata(abs) {
            Ok(_) => result(if exists { CondState::Met } else { CondState::NotMet }),
            Err(e) if absent(&e) => result(if exists { CondState::NotMet } else { CondState::Met }),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => not_met(CondNote::Permission),
            Err(_) => not_met_note(None),
        },
        Some(pattern) => match crate::fs::read::read_full(abs, state_dir, host_key, None, true, None) {
            Ok(full) => match full.lines().find(|(_, text)| pattern.is_match(text)) {
                Some((n, text)) => CondResult {
                    state: CondState::Met,
                    note: None,
                    status: None,
                    line: Some(LineHit { n, text: shorten_line(text) }),
                    job_state: None,
                },
                None => result(CondState::NotMet),
            },
            Err(e) => not_met_note(error_note(&e)),
        },
    }
}

fn absent(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn error_note(e: &ErrorBody) -> Option<CondNote> {
    match e.error.code {
        ErrorCode::NotFound => Some(CondNote::NotFound),
        ErrorCode::Forbidden => Some(CondNote::Permission),
        ErrorCode::TooLarge => Some(CondNote::TooLarge),
        ErrorCode::EncodingMismatch => Some(CondNote::Encoding),
        ErrorCode::BadRequest => {
            let reason = e.error.detail.as_ref().and_then(|d| d.get("reason")).and_then(|v| v.as_str());
            matches!(reason, Some("not_file" | "is_directory")).then_some(CondNote::NotFile)
        }
        _ => None,
    }
}

/// `conditions[].line.text` is shortened to 200 characters with `…`.
fn shorten_line(text: &str) -> String {
    const MAX_CHARS: usize = 200;
    if text.chars().count() <= MAX_CHARS {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(MAX_CHARS).collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------- job

fn probe_job(jobs: &JobStore, id: &str, grep: Option<&str>, cache: &Mutex<Option<JobCache>>) -> CondResult {
    let (state, cursor) = match jobs.status(id) {
        Ok(v) => v,
        Err(e) => return not_met_note(error_note(&e)),
    };
    let Some(pattern) = grep else {
        let mut res = result(if state.is_final() { CondState::Met } else { CondState::NotMet });
        res.job_state = Some(state);
        return res;
    };
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.state == state
            && cached.cursor == cursor
        {
            return cached.result.clone();
        }
    }
    let args = JobLinesArgs {
        job: id.to_owned(),
        grep: Some(pattern.to_owned()),
        context: Some(0),
        max_matches: Some(1),
        ..Default::default()
    };
    let lines = match jobs.lines(&args) {
        Ok(l) => l,
        Err(e) => {
            let mut res = not_met_note(error_note(&e));
            res.job_state = Some(state);
            return res;
        }
    };
    let mut res = match lines.lines.iter().find(|l| l.hit == Some(true)) {
        Some(line) => {
            let mut r = result(CondState::Met);
            r.line = Some(LineHit { n: line.n, text: shorten_line(&line.text) });
            r
        }
        None if state.is_final() => result(CondState::Failed),
        None => result(CondState::NotMet),
    };
    res.job_state = Some(state);
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(JobCache { state, cursor, result: res.clone() });
    res
}

// ---------------------------------------------------------------- pid

fn probe_pid(pid: u32) -> CondResult {
    #[cfg(target_os = "linux")]
    {
        match std::fs::read(format!("/proc/{pid}/stat")) {
            Ok(bytes) => {
                // The state is the first field after "(comm) "; comm may
                // contain spaces, parentheses and non-UTF-8 bytes.
                let Some(close) = bytes.iter().rposition(|&b| b == b')') else {
                    return result(CondState::NotMet);
                };
                let state = bytes[close + 1..].iter().find(|b| !b.is_ascii_whitespace()).copied();
                if state == Some(b'Z') { result(CondState::Met) } else { result(CondState::NotMet) }
            }
            Err(e) if absent(&e) => result(CondState::Met),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => not_met(CondNote::Permission),
            Err(_) => not_met_note(None),
        }
    }
    #[cfg(target_os = "macos")]
    {
        // `None` for a process that has gone and for a zombie.
        result(if ych_platform::proc::start_time(pid).is_none() { CondState::Met } else { CondState::NotMet })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        not_met(CondNote::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_line_is_strict() {
        assert_eq!(parse_status_line(b"HTTP/1.1 200 OK"), Some(200));
        assert_eq!(parse_status_line(b"HTTP/1.0 404"), Some(404));
        assert_eq!(parse_status_line(b"HTTP/1.1 599 "), Some(599));
        for bad in [
            &b"HTTP/9.9 200 OK"[..],
            b"HTTP/2 200 OK",
            b"HTTP/1.1  200 OK",
            b"HTTP/1.1 20 OK",
            b"HTTP/1.1 200x",
            b"HTTP/1.1\t200 OK",
            b"HTTP/1.1 099 OK",
            b"HTTP/1.1 600 OK",
            b"http/1.1 200 OK",
        ] {
            assert_eq!(parse_status_line(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
