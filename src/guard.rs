//! OAuth endpoint, timer, and output checks.
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpListener, ToSocketAddrs},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use io_oauth::client::Oauth20ClientStd;
use pimalaya_stream::{std::stream::StreamStd, tls::Tls};
use url::{Host, Url};

const TMO: Duration = Duration::from_secs(20);
const CAP: usize = 1 << 20;
const RESERVED: &[&str] = &[
    "client_id", "code", "code_challenge", "code_challenge_method", "grant_type", "redirect_uri",
    "response_type", "scope", "state",
];

pub(crate) fn is_reserved_auth_param(k: &str) -> bool {
    RESERVED.iter().any(|n| k.eq_ignore_ascii_case(n))
}

pub(crate) fn strip_reserved_query(url: &Url) -> Url {
    let keep: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| !is_reserved_auth_param(k))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut out = url.clone();
    if keep.is_empty() {
        out.set_query(None);
    } else {
        out.query_pairs_mut()
            .clear()
            .extend_pairs(keep.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
    out
}

pub(crate) fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub(crate) fn is_http_loopback(url: &Url) -> bool {
    url.scheme().eq_ignore_ascii_case("http") && is_loopback_host(url)
}

pub(crate) fn ensure_oauth_endpoint(url: &Url) -> Result<()> {
    if url.scheme().eq_ignore_ascii_case("https") || is_http_loopback(url) {
        return Ok(());
    }
    bail!("OAuth endpoint must use HTTPS; plain HTTP is only allowed on loopback: {url}")
}

pub(crate) fn browser_url_allowed(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|u| u.scheme().eq_ignore_ascii_case("https") || is_http_loopback(&u))
}

pub(crate) fn clamp_device_timing(expires_in: usize, interval: usize) -> (u64, u64) {
    (
        (expires_in as u64).clamp(1, 86_400),
        if interval == 0 { 5 } else { (interval as u64).clamp(1, 3_600) },
    )
}

pub(crate) fn bump_poll_interval(cur: Duration) -> Duration {
    Duration::from_secs(cur.as_secs().saturating_add(5).clamp(1, 3_600))
}

fn host_eq(a: &Url, b: &Url) -> bool {
    match (a.host(), b.host()) {
        (Some(Host::Domain(x)), Some(Host::Domain(y))) => x.eq_ignore_ascii_case(y),
        (Some(Host::Ipv4(x)), Some(Host::Ipv4(y))) => x == y,
        (Some(Host::Ipv6(x)), Some(Host::Ipv6(y))) => x == y,
        _ => false,
    }
}

fn path_eq(a: &str, b: &str) -> bool {
    fn n(p: &str) -> &str { if p.is_empty() { "/" } else { p } }
    n(a) == n(b)
}

pub(crate) fn callback_matches_redirect(reg: &Url, cb: &Url) -> bool {
    reg.scheme().eq_ignore_ascii_case(cb.scheme())
        && host_eq(reg, cb)
        && path_eq(reg.path(), cb.path())
        && ((is_loopback_host(reg) && is_loopback_host(cb))
            || reg.port_or_known_default() == cb.port_or_known_default())
}

pub(crate) fn token_request_redirect(reg: Option<&Url>, cb: &Url) -> Result<String> {
    let src = if let Some(reg) = reg {
        if !callback_matches_redirect(reg, cb) {
            bail!("Redirected URI does not match the registered redirection endpoint");
        }
        reg
    } else if is_http_loopback(cb) {
        cb
    } else {
        bail!("Redirected URI must be an HTTP loopback URL when no redirection endpoint is configured")
    };
    let mut clean = src.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    Ok(clean.to_string())
}

pub(crate) fn issuer_host_may_be_probed(host: &str) -> bool {
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || "/\\@".contains(c)) {
        return false;
    }
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h == "metadata.google.internal" {
        return false;
    }
    host.parse::<IpAddr>().map(ip_public).unwrap_or(true)
}

pub(crate) fn registration_endpoint_allowed(ep: &Url, issuer: &str) -> bool {
    ep.scheme().eq_ignore_ascii_case("https")
        && ep.username().is_empty()
        && ep.password().is_none()
        && ep.host_str().is_some_and(|h| h.eq_ignore_ascii_case(issuer) && issuer_host_may_be_probed(h))
}

fn ip_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_broadcast()
                || v.is_multicast() || v.is_unspecified() || v.is_documentation()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] == 0 || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return ip_public(IpAddr::V4(m));
            }
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || v.is_unique_local()
                || v.is_unicast_link_local()
                || (v.segments()[0] == 0x2001 && v.segments()[1] == 0x0db8))
        }
    }
}

pub(crate) fn registration_resolves_public(ep: &Url) -> Result<()> {
    if !ep.scheme().eq_ignore_ascii_case("https") {
        bail!("Dynamic client registration requires HTTPS");
    }
    let host = ep.host_str().ok_or_else(|| anyhow!("registration endpoint has no host"))?.to_string();
    let port = ep.port_or_known_default().unwrap_or(443);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send((host.as_str(), port).to_socket_addrs()); });
    let addrs = match rx.recv_timeout(TMO) {
        Ok(Ok(it)) => it.collect::<Vec<_>>(),
        Ok(Err(err)) => bail!("registration endpoint DNS failed: {err}"),
        Err(_) => bail!("registration endpoint DNS timed out"),
    };
    if addrs.is_empty() || addrs.iter().any(|a| !ip_public(a.ip())) {
        bail!("registration endpoint resolves to a non-public address");
    }
    Ok(())
}

pub(crate) fn connect_oauth(endpoint: &Url, tls: &Tls, client_id: String) -> Result<Oauth20ClientStd> {
    ensure_oauth_endpoint(endpoint)?;
    let host = endpoint.host_str().ok_or_else(|| anyhow!("OAuth endpoint is missing a host"))?.to_string();
    let port = endpoint.port_or_known_default().ok_or_else(|| anyhow!("OAuth endpoint is missing a port"))?;
    let https = endpoint.scheme().eq_ignore_ascii_case("https");
    let tls = tls.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = if https { StreamStd::connect_tls(host, port, &tls) } else { StreamStd::connect_tcp(host, port) };
        let _ = tx.send(result);
    });
    let stream = match rx.recv_timeout(TMO) {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => return Err(anyhow!(err).context("OAuth connection failed")),
        Err(_) => bail!("OAuth connection timed out"),
    };
    stream.set_read_timeout(Some(TMO)).context("Set OAuth read timeout")?;
    Ok(Oauth20ClientStd::new(CapStream { inner: stream, left: CAP }, endpoint.clone(), client_id))
}

struct CapStream<S> { inner: S, left: usize }

impl<S: Read> Read for CapStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "OAuth HTTP response exceeded 1 MiB"));
        }
        let max = buf.len().min(self.left);
        let n = self.inner.read(&mut buf[..max])?;
        self.left -= n;
        Ok(n)
    }
}

impl<S: Write> Write for CapStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { self.inner.write(buf) }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}

pub(crate) fn accept_loopback_redirect(listener: TcpListener, redirect_uri: &Url) -> Result<Url> {
    listener.set_nonblocking(true).context("Set redirect listener nonblocking")?;
    let started = Instant::now();
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if started.elapsed() >= Duration::from_secs(300) {
                    bail!("Timed out waiting for the browser redirection");
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err).context("Accept redirection"),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(15))).context("Set redirect read timeout")?;
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    loop {
        let available = reader.fill_buf().context("Read redirection request")?;
        if available.is_empty() { break; }
        let take = available.iter().position(|b| *b == b'\n').map(|p| p + 1).unwrap_or(available.len());
        if line.len().saturating_add(take) > 8192 { bail!("Redirection request was too large"); }
        line.push_str(&String::from_utf8_lossy(&available[..take]));
        reader.consume(take);
        if line.ends_with('\n') { break; }
    }
    if !line.ends_with('\n') { bail!("Redirection request was too large"); }
    let req = line.trim_end_matches(['\r', '\n']);
    let mut parts = req.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("GET") || !target.starts_with('/') || target.starts_with("//") || target.contains('\\') {
        bail!("Rejected malformed redirection request");
    }
    let url = redirect_uri.join(target).map_err(|_| anyhow!("Rejected malformed redirection request"))?;
    if url.host() != redirect_uri.host() || !path_eq(redirect_uri.path(), url.path()) {
        bail!("Redirection path does not match the registered endpoint");
    }
    let body = b"Authorization succeeded!";
    let header = format!("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(url)
}

pub(crate) fn safe_storage_segment(account: &str) -> Result<&str> {
    if account.is_empty() || account == "." || account == ".."
        || account.chars().any(|c| c.is_control() || c == '/' || c == '\\')
    {
        bail!("Account name cannot be used as a storage path (empty, traversal, slash, or control character)");
    }
    Ok(account)
}

pub(crate) fn shell_single_quote(value: &str) -> String {
    let mut out = String::from("'");
    for ch in value.chars() {
        if ch == '\'' { out.push_str("'\\''"); } else { out.push(ch); }
    }
    out.push('\'');
    out
}

pub(crate) fn toml_basic_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_control() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

pub(crate) fn toml_key(name: &str) -> std::borrow::Cow<'_, str> {
    let bare = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if bare { std::borrow::Cow::Borrowed(name) } else { std::borrow::Cow::Owned(toml_basic_string(name)) }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpStream};
    use super::*;

    #[test]
    fn timers_endpoints_and_output_are_bounded() {
        let (exp, iv) = clamp_device_timing(usize::MAX, 0);
        assert_eq!((exp, iv), (86_400, 5));
        let _ = Instant::now() + Duration::from_secs(exp);
        assert_eq!(bump_poll_interval(Duration::from_secs(3_600)).as_secs(), 3_600);
        let remote: Url = "http://accounts.example/token".parse().unwrap();
        assert!(ensure_oauth_endpoint(&remote).unwrap_err().to_string().contains("HTTPS"));
        assert!(ensure_oauth_endpoint(&"http://127.0.0.1:9/t".parse().unwrap()).is_ok());
        assert!(!is_http_loopback(&"https://127.0.0.1/cb".parse().unwrap()));
        let reg: Url = "http://127.0.0.1/cb".parse().unwrap();
        assert!(callback_matches_redirect(&reg, &"http://127.0.0.1:9/cb?code=1".parse().unwrap()));
        assert!(!callback_matches_redirect(&reg, &"http://evil.example/cb?code=1".parse().unwrap()));
        let err = token_request_redirect(Some(&reg), &"http://evil.example/cb?code=1".parse().unwrap()).unwrap_err();
        assert!(!err.to_string().contains("code="));
        let stripped = strip_reserved_query(&"https://as.example/a?redirect_uri=https://e/x&audience=api".parse().unwrap());
        assert!(stripped.query_pairs().any(|(k, v)| k == "audience" && v == "api"));
        assert!(!stripped.query_pairs().any(|(k, _)| k == "redirect_uri"));
        assert!(!issuer_host_may_be_probed("169.254.169.254"));
        assert!(!issuer_host_may_be_probed("10.1.2.3"));
        assert!(issuer_host_may_be_probed("accounts.example"));
        assert!(!registration_endpoint_allowed(&"http://accounts.example/r".parse().unwrap(), "accounts.example"));
        assert!(registration_endpoint_allowed(&"https://accounts.example/r".parse().unwrap(), "accounts.example"));
        assert_eq!(shell_single_quote("a;b"), "'a;b'");
        assert!(safe_storage_segment("../x").is_err());
        assert_eq!(toml_basic_string("a\"\nb"), "\"a\\\"\\nb\"");
        assert!(!browser_url_allowed("file:///etc/passwd"));
        assert!(browser_url_allowed("https://login.example/d"));
        assert!(!browser_url_allowed("http://login.example/d"));
    }

    #[test]
    fn accept_redirect_keeps_host_and_rejects_absolute_form() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let redirect: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(b"GET /cb?code=abc&state=s HTTP/1.1\r\n\r\n").unwrap();
            let _ = c.read(&mut [0u8; 32]);
        });
        let got = accept_loopback_redirect(listener, &redirect).unwrap();
        assert_eq!(got.host_str(), Some("127.0.0.1"));
        assert!(got.query().unwrap_or("").contains("code=abc"));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let redirect: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let _ = c.write_all(b"GET http://evil.example/cb?code=nope HTTP/1.1\r\n\r\n");
        });
        let text = accept_loopback_redirect(listener, &redirect).unwrap_err().to_string();
        assert!(!text.contains("nope"), "{text}");
    }
}
