//! Client for the dtn7-rs daemon (`dtnd`), carrying self-auth bundles and
//! bulletins as BP7 payloads.
//!
//! dtnd has no BPSec extension point for a new security context, so, as with
//! uD3TN, the whole self-auth bundle ([`crate::wire::encode_bundle`]) or
//! bulletin travels as the payload of an ordinary BP7 bundle. dtnd routes it;
//! this crate verifies it at the receiving application.
//!
//! The client uses dtnd's HTTP application API (default port 3000) over a
//! plain TCP socket, with std only:
//!
//! - `GET /status/nodeid`: the node's EID as text
//! - `GET /register?<endpoint>`, `GET /unregister?<endpoint>`: a local name,
//!   or a whole EID (a group, or a self-certifying source the node hosts)
//! - `POST /send?dst=<EID>&lifetime=<LIFETIME>`: the payload is the body
//! - `GET /endpoint?<endpoint>`: the next received *bundle*, as raw BP7
//!   CBOR, or the text "Nothing to receive". [`bp7_payload`] extracts the
//!   source EID and the payload block.
//!
//! Tested here against a fake HTTP server and hand-built BP7 bundles, and
//! against two running dtnd nodes by `integrations/dtn7/run-local.sh`.

use crate::alloc_prelude::*;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Why a BP7 bundle could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bp7Error {
    /// Not well-formed CBOR, or not a bundle (RFC 9171 section 4.1).
    Malformed,
    /// A well-formed bundle without a payload block.
    NoPayload,
}

/// A bundle received through dtnd: who sent it, and its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    /// The source node ID, rendered as `ipn:N.S` or `dtn:...`.
    pub source: String,
    pub payload: Vec<u8>,
}

/// A dtnd instance's HTTP application API.
#[derive(Clone, Debug)]
pub struct Dtn7Client {
    host: String,
    port: u16,
    timeout: Duration,
}

impl Dtn7Client {
    /// The API at `host:port` (dtnd listens on 127.0.0.1:3000 by default;
    /// the send and receive calls are accepted from localhost only).
    pub fn new(host: &str, port: u16) -> Self {
        Dtn7Client {
            host: host.to_string(),
            port,
            timeout: Duration::from_secs(10),
        }
    }

    /// The local node's EID, e.g. `dtn://node1/` or `ipn:23.0`.
    pub fn node_id(&self) -> io::Result<String> {
        let body = self.request("GET", "/status/nodeid", &[])?;
        Ok(String::from_utf8_lossy(&body).trim().to_string())
    }

    /// Register an application endpoint (`incoming`, or `dtn://grp/~news`).
    pub fn register(&self, endpoint: &str) -> io::Result<()> {
        self.request("GET", &format!("/register?{}", query(endpoint)), &[])
            .map(|_| ())
    }

    pub fn unregister(&self, endpoint: &str) -> io::Result<()> {
        self.request("GET", &format!("/unregister?{}", query(endpoint)), &[])
            .map(|_| ())
    }

    /// Send `payload` to `destination` (an EID such as `ipn:23.42`) with a
    /// lifetime in seconds.
    pub fn send(&self, destination: &str, lifetime_secs: u64, payload: &[u8]) -> io::Result<()> {
        let path = format!(
            "/send?dst={}&lifetime={}s",
            query(destination),
            lifetime_secs
        );
        self.request("POST", &path, payload).map(|_| ())
    }

    /// Insert a complete, locally built RFC 9171 bundle (`POST /insert`, the
    /// CBOR bundle as the body): the path for bundles secured with the
    /// self-auth BPSec context ([`crate::bpsec::encode`]).
    pub fn insert(&self, bundle: &[u8]) -> io::Result<()> {
        self.request("POST", "/insert", bundle).map(|_| ())
    }

    /// The next whole bundle received on `endpoint` as dtnd hands it out
    /// (RFC 9171 CBOR), or `None` if there is none.
    pub fn receive_raw(&self, endpoint: &str) -> io::Result<Option<Vec<u8>>> {
        let body = self.request("GET", &format!("/endpoint?{}", query(endpoint)), &[])?;
        if body.starts_with(b"Nothing to receive") {
            return Ok(None);
        }
        Ok(Some(body))
    }

    /// The next bundle received on `endpoint`, or `None` if there is none.
    pub fn receive(&self, endpoint: &str) -> io::Result<Option<Received>> {
        let body = match self.receive_raw(endpoint)? {
            Some(b) => b,
            None => return Ok(None),
        };
        match bp7_payload(&body) {
            Ok((source, payload)) => Ok(Some(Received { source, payload })),
            Err(e) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("dtnd returned a bundle this client cannot read: {:?}", e),
            )),
        }
    }

    /// One HTTP/1.1 request with `Connection: close`; returns the body of a
    /// 2xx response.
    fn request(&self, method: &str, path: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        let mut s = TcpStream::connect((self.host.as_str(), self.port))?;
        s.set_read_timeout(Some(self.timeout))?;
        s.set_write_timeout(Some(self.timeout))?;
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: self-auth-dtn\r\n",
            method, path, self.host, self.port
        );
        if method == "POST" {
            req.push_str(&format!(
                "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes())?;
        s.write_all(body)?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp)?;
        parse_response(&resp)
    }
}

/// Percent-encode the characters that would break a query string.
fn query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b' ' | b'&' | b'#' | b'%' | b'+' | b'?' | b'=' => out.push_str(&format!("%{:02X}", b)),
            0..=0x1f | 0x7f..=0xff => out.push_str(&format!("%{:02X}", b)),
            _ => out.push(b as char),
        }
    }
    out
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Split an HTTP/1.1 response, check for 2xx, and return the body (with
/// Content-Length or chunked transfer encoding, or up to the close).
fn parse_response(resp: &[u8]) -> io::Result<Vec<u8>> {
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("no end of HTTP headers"))?;
    let head = String::from_utf8_lossy(&resp[..split]).to_string();
    let rest = &resp[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| bad("no HTTP status"))?;
    let mut length = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = v.parse::<usize>().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(n) = length {
        rest.get(..n)
            .ok_or_else(|| bad("body shorter than Content-Length"))?
            .to_vec()
    } else {
        rest.to_vec()
    };
    if !(200..300).contains(&code) {
        return Err(io::Error::other(format!(
            "dtnd answered {}: {}",
            code,
            String::from_utf8_lossy(&body).trim()
        )));
    }
    Ok(body)
}

fn dechunk(mut d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = d
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| bad("bad chunk"))?;
        let size_s = String::from_utf8_lossy(&d[..eol]).to_string();
        let size = usize::from_str_radix(size_s.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| bad("bad chunk size"))?;
        d = &d[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        let chunk = d.get(..size).ok_or_else(|| bad("short chunk"))?;
        out.extend_from_slice(chunk);
        d = d.get(size + 2..).ok_or_else(|| bad("short chunk"))?;
    }
}

// ---------------------------------------------------------------------------
// BP7 (RFC 9171): just enough to find the source and the payload.
// ---------------------------------------------------------------------------

/// A CBOR reader for BP7 bundles: definite and indefinite lengths, tags,
/// and skipping any item.
struct Cbor<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Cbor<'a> {
    fn byte(&mut self) -> Result<u8, Bp7Error> {
        let b = *self.d.get(self.p).ok_or(Bp7Error::Malformed)?;
        self.p += 1;
        Ok(b)
    }

    fn peek(&self) -> Result<u8, Bp7Error> {
        self.d.get(self.p).copied().ok_or(Bp7Error::Malformed)
    }

    /// (major type, argument); the argument is None for indefinite length.
    fn head(&mut self) -> Result<(u8, Option<u64>), Bp7Error> {
        let b = self.byte()?;
        let (major, info) = (b >> 5, b & 0x1f);
        let arg = match info {
            0..=23 => Some(info as u64),
            24..=27 => {
                let n = 1usize << (info - 24);
                let mut v = 0u64;
                for _ in 0..n {
                    v = (v << 8) | self.byte()? as u64;
                }
                Some(v)
            }
            31 if (2..=5).contains(&major) => None,
            _ => return Err(Bp7Error::Malformed),
        };
        Ok((major, arg))
    }

    fn uint(&mut self) -> Result<u64, Bp7Error> {
        match self.head()? {
            (0, Some(v)) => Ok(v),
            _ => Err(Bp7Error::Malformed),
        }
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], Bp7Error> {
        let n = usize::try_from(n).map_err(|_| Bp7Error::Malformed)?;
        if n > self.d.len() - self.p {
            return Err(Bp7Error::Malformed);
        }
        let s = &self.d[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }

    /// A byte or text string, definite or indefinite (chunks concatenated).
    fn string(&mut self, major: u8) -> Result<Vec<u8>, Bp7Error> {
        match self.head()? {
            (m, Some(n)) if m == major => Ok(self.take(n)?.to_vec()),
            (m, None) if m == major => {
                let mut out = Vec::new();
                while self.peek()? != 0xff {
                    out.extend_from_slice(&self.string(major)?);
                }
                self.p += 1;
                Ok(out)
            }
            _ => Err(Bp7Error::Malformed),
        }
    }

    /// An array head: Some(len), or None for indefinite.
    fn array(&mut self) -> Result<Option<u64>, Bp7Error> {
        match self.head()? {
            (4, n) => Ok(n),
            _ => Err(Bp7Error::Malformed),
        }
    }

    fn skip(&mut self, depth: usize) -> Result<(), Bp7Error> {
        if depth > 32 {
            return Err(Bp7Error::Malformed);
        }
        let (major, arg) = self.head()?;
        match (major, arg) {
            (0 | 1 | 7, _) => Ok(()),
            (2 | 3, Some(n)) => self.take(n).map(|_| ()),
            (6, _) => self.skip(depth + 1),
            (4, Some(n)) => {
                for _ in 0..n {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            (5, Some(n)) => {
                for _ in 0..n.saturating_mul(2) {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            (2..=5, None) => {
                while self.peek()? != 0xff {
                    self.skip(depth + 1)?;
                }
                self.p += 1;
                Ok(())
            }
            _ => Err(Bp7Error::Malformed),
        }
    }

    /// An endpoint ID: [1, ssp] for `dtn`, [2, [node, service]] for `ipn`.
    fn eid(&mut self) -> Result<String, Bp7Error> {
        if self.array()? != Some(2) {
            return Err(Bp7Error::Malformed);
        }
        match self.uint()? {
            1 => match self.peek()? >> 5 {
                0 => {
                    self.uint()?;
                    Ok("dtn:none".to_string())
                }
                3 => {
                    let ssp = self.string(3)?;
                    Ok(format!("dtn:{}", String::from_utf8_lossy(&ssp)))
                }
                _ => Err(Bp7Error::Malformed),
            },
            2 => match self.array()? {
                Some(2) => {
                    let node = self.uint()?;
                    let service = self.uint()?;
                    Ok(format!("ipn:{}.{}", node, service))
                }
                Some(3) => {
                    let auth = self.uint()?;
                    let node = self.uint()?;
                    let service = self.uint()?;
                    Ok(format!("ipn:{}.{}.{}", auth, node, service))
                }
                _ => Err(Bp7Error::Malformed),
            },
            _ => Err(Bp7Error::Malformed),
        }
    }
}

/// The source node ID and the payload of a BP7 bundle (RFC 9171): an
/// indefinite-length array of the primary block and canonical blocks; the
/// payload block is block type 1.
pub fn bp7_payload(bundle: &[u8]) -> Result<(String, Vec<u8>), Bp7Error> {
    let mut c = Cbor { d: bundle, p: 0 };
    if c.array()?.is_some() {
        return Err(Bp7Error::Malformed); // a bundle is an indefinite array
    }
    // Primary block: [version, flags, crc type, destination, source, ...].
    let n = c.array()?.ok_or(Bp7Error::Malformed)?;
    if !(8..=11).contains(&n) || c.uint()? != 7 {
        return Err(Bp7Error::Malformed);
    }
    c.uint()?; // processing control flags
    c.uint()?; // CRC type
    c.skip(0)?; // destination
    let source = c.eid()?;
    for _ in 5..n {
        c.skip(0)?;
    }
    // Canonical blocks: [type, number, flags, crc type, data, (crc)].
    let mut payload = None;
    while c.peek()? != 0xff {
        let n = c.array()?.ok_or(Bp7Error::Malformed)?;
        if !(5..=6).contains(&n) {
            return Err(Bp7Error::Malformed);
        }
        let block_type = c.uint()?;
        c.uint()?;
        c.uint()?;
        c.uint()?;
        let data = c.string(2)?;
        if n == 6 {
            c.skip(0)?;
        }
        if block_type == 1 && payload.is_none() {
            payload = Some(data);
        }
    }
    c.p += 1;
    if c.p != bundle.len() {
        return Err(Bp7Error::Malformed);
    }
    payload.map(|p| (source, p)).ok_or(Bp7Error::NoPayload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// A BP7 bundle from `ipn:src.1` to `ipn:dst.2` carrying `payload`, with
    /// a hop-count block before the payload and CRC-16 on the payload block.
    fn bundle(src: u64, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0x9f]; // indefinite array
                                // primary block: 8 elements, version 7, flags 0, crc 0
        b.extend_from_slice(&[0x88, 0x07, 0x00, 0x00]);
        b.extend_from_slice(&[0x82, 0x02, 0x82, 0x05, 0x02]); // dst ipn:5.2
        b.extend_from_slice(&[0x82, 0x02, 0x82]); // src ipn:src.1
        assert!(src < 24);
        b.push(src as u8);
        b.push(0x01);
        b.extend_from_slice(&[0x82, 0x01, 0x00]); // report-to dtn:none
        b.extend_from_slice(&[0x82, 0x1a, 0x2a, 0x00, 0x00, 0x00, 0x03]); // creation [t, 3]
        b.extend_from_slice(&[0x1a, 0x00, 0x36, 0xee, 0x80]); // lifetime
                                                              // hop-count block: type 10, number 2, flags 0, crc 0, data [30, 0]
        b.extend_from_slice(&[0x85, 0x0a, 0x02, 0x00, 0x00, 0x43, 0x82, 0x18, 0x1e]);
        b.pop();
        b.push(0x1e);
        // payload block: type 1, number 1, flags 0, crc 1 (CRC-16), data, crc
        b.extend_from_slice(&[0x86, 0x01, 0x01, 0x00, 0x01]);
        assert!(payload.len() < 24);
        b.push(0x40 | payload.len() as u8);
        b.extend_from_slice(payload);
        b.extend_from_slice(&[0x42, 0xab, 0xcd]);
        b.push(0xff);
        b
    }

    #[test]
    fn reads_source_and_payload() {
        let (src, p) = bp7_payload(&bundle(9, b"hello")).unwrap();
        assert_eq!(src, "ipn:9.1");
        assert_eq!(p, b"hello");
    }

    #[test]
    fn refuses_broken_bundles() {
        let good = bundle(9, b"hello");
        for cut in 0..good.len() {
            assert!(bp7_payload(&good[..cut]).is_err(), "prefix {}", cut);
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(bp7_payload(&trailing), Err(Bp7Error::Malformed));
        // A definite-length outer array is not a bundle.
        let mut definite = good.clone();
        definite[0] = 0x83;
        assert!(bp7_payload(&definite).is_err());
    }

    /// Serve one canned HTTP response; report the request it got.
    fn fake_dtnd(response: Vec<u8>) -> (u16, mpsc::Receiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&req[..i]).to_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if req.len() >= i + 4 + len {
                                break;
                            }
                        }
                    }
                }
            }
            let _ = tx.send(req);
            s.write_all(&response).unwrap();
        });
        (port, rx)
    }

    fn ok(body: &[u8]) -> Vec<u8> {
        let mut r =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        r.extend_from_slice(body);
        r
    }

    #[test]
    fn sends_the_payload_as_the_body() {
        let (port, got) = fake_dtnd(ok(b"Sent payload with 3 bytes"));
        Dtn7Client::new("127.0.0.1", port)
            .send("ipn:23.42", 3600, b"abc")
            .unwrap();
        let req = got.recv().unwrap();
        let text = String::from_utf8_lossy(&req);
        assert!(text.starts_with("POST /send?dst=ipn:23.42&lifetime=3600s HTTP/1.1\r\n"));
        assert!(text.to_lowercase().contains("content-length: 3\r\n"));
        assert!(req.ends_with(b"\r\n\r\nabc"));
    }

    #[test]
    fn receives_a_bundle_or_nothing() {
        let (port, _) = fake_dtnd(ok(&bundle(9, b"adu")));
        let r = Dtn7Client::new("127.0.0.1", port)
            .receive("incoming")
            .unwrap();
        assert_eq!(
            r,
            Some(Received {
                source: "ipn:9.1".to_string(),
                payload: b"adu".to_vec()
            })
        );
        let (port, _) = fake_dtnd(ok(b"Nothing to receive"));
        assert_eq!(
            Dtn7Client::new("127.0.0.1", port)
                .receive("incoming")
                .unwrap(),
            None
        );
    }

    #[test]
    fn chunked_responses_and_errors() {
        let (port, _) = fake_dtnd(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nipn:23\r\n2\r\n.0\r\n0\r\n\r\n"
                .to_vec(),
        );
        assert_eq!(
            Dtn7Client::new("127.0.0.1", port).node_id().unwrap(),
            "ipn:23.0"
        );
        let (port, _) =
            fake_dtnd(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope".to_vec());
        let e = Dtn7Client::new("127.0.0.1", port)
            .register("incoming")
            .unwrap_err();
        assert!(e.to_string().contains("403"));
    }

    #[test]
    fn query_values_are_escaped() {
        assert_eq!(query("dtn://grp/~news"), "dtn://grp/~news");
        assert_eq!(query("a b&c"), "a%20b%26c");
    }
}
