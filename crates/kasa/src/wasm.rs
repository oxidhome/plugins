//! The component: the `streaming-plugin` world exports (through the SDK),
//! the host imports behind [`Host`], and a [`Net`] over WASI.
//!
//! - TCP 9999 to plugs, switches, dimmers, bulbs and strips through
//!   `std::net` on `wasi:sockets`.
//! - Discovery through the host's discovery socket
//!   (`oxidhome_sdk::streaming::discovery`), which may send the
//!   `255.255.255.255` probe and subnet broadcasts; it stays open for the
//!   listening window, so replies wake the plugin early.
//! - Camera HTTPS (LINKIE2 on 10443, snapshots and the live stream on
//!   19443) through the SDK's HTTP client (`oxidhome_sdk::streaming::http`).
//!   The host trusts each camera's self-signed certificate on first use
//!   and pins it by the camera's device id and port, at any address
//!   (`HttpRequest::pinned_to`). One deadline covers a whole exchange
//!   (a call blocked inside the host is out of the watchdog's reach), and
//!   the live stream's body reader, kept between calls, wakes the plugin
//!   when data arrives.
//! - KLAP and TPAP (plain HTTP on port 80) to Matter-era switches and
//!   plugs through the same client, bodies capped like TCP 9999 frames.
//! - Randomness from `wasi:random/random` (`getrandom`), for KLAP seeds
//!   and SPAKE2+ secrets.
//! - `host-media`: the import is wired, but the host answers
//!   `unavailable` until Phase 9.
//!
//! The host checks every connect, send and request against the granted
//! network rules. The import calls only work inside a component;
//! natively this module compiles (so clippy checks it) but is never
//! called.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use oxidhome_sdk::bindings::oxidhome::plugin::devices::{Command, CommandResult, DeviceInfo};
use oxidhome_sdk::bindings::oxidhome::plugin::events::{Event, EventPayload, StateChange};
use oxidhome_sdk::bindings::oxidhome::plugin::host_media;
use oxidhome_sdk::bindings::oxidhome::plugin::logging::{self, Level};
use oxidhome_sdk::bindings::oxidhome::plugin::types::{Error, KeyValue, Value};
use oxidhome_sdk::streaming::discovery::{self, DiscoverySocket, LocalNetwork};
use oxidhome_sdk::streaming::http::{self, BodyReader, StreamingResponse};
use oxidhome_sdk::streaming::media::{MediaPipeline as WitPipeline, PipeWriter};
use oxidhome_sdk::streaming::wasi::http::types::ErrorCode;
use oxidhome_sdk::{Plugin, StreamingPlugin, host};

use crate::kasa::Kasa;
use crate::media::{self, PluginPipeConfig};
use crate::platform::{ByteStream, Host, Net, NetError, PipeSink, UdpRecv};
use crate::protocol::camera::SNAPSHOT_MAX_BYTES;
use crate::protocol::http::{HttpRequest, HttpResponse, Method};
use crate::protocol::iot::{FrameDecoder, MAX_FRAME_BYTES};
use crate::protocol::linkie;
use crate::protocol::multipart::STREAM_IDLE_TIMEOUT_MS;

// ── Host ─────────────────────────────────────────────────────────────────

/// The real host imports.
pub struct WasiHost;

impl Host for WasiHost {
    fn register_device(&mut self, info: DeviceInfo) -> Result<String, Error> {
        host::register_device(info)
    }
    fn update_device(&mut self, id: &str, info: DeviceInfo) -> Result<(), Error> {
        host::update_device(&id.to_string(), &info)
    }
    fn remove_device(&mut self, id: &str) -> Result<(), Error> {
        host::remove_device(&id.to_string())
    }
    fn publish_state(
        &mut self,
        device: &str,
        capability: &str,
        fields: Vec<KeyValue>,
        unix_ms: u64,
    ) -> Result<(), Error> {
        host::publish_event(&Event {
            device: Some(device.to_string()),
            timestamp: unix_ms,
            // Host-populated on publish.
            origin_plugin_id: String::new(),
            origin_instance_id: String::new(),
            row_id: None,
            call_id: None,
            payload: EventPayload::StateChanged(StateChange {
                capability: capability.to_string(),
                fields,
            }),
        })
    }
    fn complete_command(&mut self, id: &str, result: CommandResult) -> Result<(), Error> {
        host::complete_command(id, &result)
    }
    fn config(&mut self, key: &str) -> Option<Value> {
        host::config::get(key).ok().flatten()
    }
    fn storage_get(&mut self, key: &str) -> Result<Option<Value>, Error> {
        host::storage::get(key)
    }
    fn storage_set(&mut self, key: &str, value: Value) -> Result<(), Error> {
        host::storage::set(key, &value)
    }
    fn storage_delete(&mut self, key: &str) -> Result<(), Error> {
        host::storage::delete(key)
    }
    fn blob_write(&mut self, name: &str, data: Vec<u8>, mime: &str) -> Result<String, Error> {
        host::blobs::write(name, &data, Some(mime))
    }
    fn log(&mut self, level: Level, message: &str) {
        logging::log(level, message);
    }
    fn open_pipe(&mut self, config: PluginPipeConfig) -> Result<Box<dyn PipeSink>, Error> {
        // `unavailable` from the host until OxidHome Phase 9.
        let writer = host_media::open_pipe(media::to_wit_pipe_config(&config))?;
        Ok(Box::new(WasiPipe(Some(writer))))
    }
}

/// A `host-media` pipe writer.
struct WasiPipe(Option<PipeWriter>);

impl PipeSink for WasiPipe {
    fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let w = self
            .0
            .as_ref()
            .ok_or_else(|| Error::Unavailable("pipe closed".into()))?;
        let n = w.write(data)?;
        // A short write would hand the pipeline a truncated RTP packet.
        if usize::try_from(n).ok() == Some(data.len()) {
            Ok(())
        } else {
            Err(Error::Unavailable(format!(
                "short pipe write: {n} of {} bytes",
                data.len()
            )))
        }
    }

    fn close(&mut self) {
        if let Some(w) = self.0.take() {
            w.close();
        }
    }
}

// ── Net ──────────────────────────────────────────────────────────────────

/// The real network.
pub struct WasiNet {
    udp: Option<DiscoverySocket>,
    start: Instant,
}

impl Default for WasiNet {
    fn default() -> Self {
        Self {
            udp: None,
            start: Instant::now(),
        }
    }
}

fn not_sent(e: impl std::fmt::Display) -> NetError {
    NetError::NotSent(e.to_string())
}

fn sent(e: impl std::fmt::Display) -> NetError {
    NetError::Sent(e.to_string())
}

fn ms(d: u64) -> Duration {
    Duration::from_millis(d)
}

impl Net for WasiNet {
    fn tcp_exchange(
        &mut self,
        addr: SocketAddrV4,
        frame: &[u8],
        timeout_ms: u64,
    ) -> Result<Vec<u8>, NetError> {
        // One deadline across connect, write and read (as the TS client):
        // a reply trickling in must not stretch an inline command.
        let deadline = Instant::now() + ms(timeout_ms);
        let left = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
        };
        let mut s =
            TcpStream::connect_timeout(&SocketAddr::V4(addr), ms(timeout_ms)).map_err(not_sent)?;
        // Track what the socket accepted: an error before the first byte
        // left means nothing reached the device.
        let mut written = 0;
        let fail = |written: usize, e: &dyn std::fmt::Display| {
            if written == 0 { not_sent(e) } else { sent(e) }
        };
        while written < frame.len() {
            let Some(remaining) = left() else {
                return Err(fail(written, &"timed out while sending"));
            };
            s.set_write_timeout(Some(remaining))
                .map_err(|e| fail(written, &e))?;
            match s.write(&frame[written..]) {
                Ok(0) => return Err(fail(written, &"connection closed while sending")),
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(fail(written, &e)),
            }
        }
        let mut dec = FrameDecoder::new();
        let mut raw = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let Some(remaining) = left() else {
                return Err(sent("timed out waiting for the reply"));
            };
            s.set_read_timeout(Some(remaining)).map_err(sent)?;
            let n = s.read(&mut buf).map_err(sent)?;
            if n == 0 {
                return Err(sent("connection closed before the full reply"));
            }
            raw.extend_from_slice(&buf[..n]);
            dec.push(&buf[..n]);
            // `missing` counts from the declared length, so an oversized
            // prefix is refused as soon as the first four bytes are in.
            match dec.missing() {
                Some(0) => return Ok(raw),
                Some(m) if raw.len() >= 4 && raw.len() - 4 + m > MAX_FRAME_BYTES => {
                    return Err(sent("reply frame too large"));
                }
                _ => {}
            }
        }
    }

    fn udp_open(&mut self) -> Result<(), NetError> {
        self.udp = Some(DiscoverySocket::bind_v4(0).map_err(not_sent)?);
        Ok(())
    }

    fn udp_send(&mut self, to: SocketAddrV4, data: &[u8]) -> Result<(), NetError> {
        let s = self.udp.as_ref().ok_or_else(|| not_sent("socket closed"))?;
        s.send_to(data, SocketAddr::V4(to)).map_err(not_sent)
    }

    fn udp_try_recv(&mut self) -> UdpRecv {
        // One at a time, so nothing waits in plugin memory where the
        // host's readiness wakeup can't see it.
        let Some(socket) = self.udp.as_ref() else {
            return UdpRecv::Drained;
        };
        loop {
            match socket.recv(1) {
                Ok(datagrams) => match datagrams.into_iter().next() {
                    None => return UdpRecv::Drained,
                    Some(d) => match d.from {
                        SocketAddr::V4(from) => return UdpRecv::Datagram(*from.ip(), d.data),
                        // Not on a v4 socket; skip it.
                        SocketAddr::V6(_) => {}
                    },
                },
                // The host discarded its bound of refused datagrams
                // before an allowed one: more may be queued.
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return UdpRecv::NotYet,
                // The OS's error on this socket; the next run opens a
                // new one.
                Err(_) => return UdpRecv::Drained,
            }
        }
    }

    fn udp_close(&mut self) {
        self.udp = None;
    }

    fn local_networks(&mut self) -> Vec<LocalNetwork> {
        discovery::local_networks()
            .into_iter()
            .filter(|n| matches!(n.address, IpAddr::V4(_)))
            .collect()
    }

    fn https(&mut self, req: &HttpRequest, timeout_ms: u64) -> Result<HttpResponse, NetError> {
        buffered(
            request(req, ms(timeout_ms), true),
            timeout_ms,
            max_body(req),
        )
    }

    fn http(&mut self, req: &HttpRequest, timeout_ms: u64) -> Result<HttpResponse, NetError> {
        buffered(
            request(req, ms(timeout_ms), false),
            timeout_ms,
            MAX_FRAME_BYTES,
        )
    }

    fn https_stream(
        &mut self,
        req: &HttpRequest,
        timeout_ms: u64,
    ) -> Result<(HttpResponse, Box<dyn ByteStream>), NetError> {
        // `timeout` bounds each gap in the endless body; the total timeout
        // covers everything up to the head.
        let resp = request(req, ms(STREAM_IDLE_TIMEOUT_MS), true)
            .total_timeout(ms(timeout_ms))
            .send_streaming()
            .map_err(|e| net_error(&e))?;
        let head = head(&resp);
        Ok((head, Box::new(WasiBody(resp.into_body()))))
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    fn random(&mut self, buf: &mut [u8]) {
        // `wasi:random/random`, which the host links for every world. A
        // plugin that can't get secure randomness can't hand-shake: trap.
        getrandom::fill(buf).expect("wasi:random failed");
    }
}

/// Sends `r` and reads the whole body, within `timeout_ms` overall.
///
/// Streamed even though the body is read whole: an error status is the
/// answer (401 and 403 mean the credentials were refused, 403 that a KLAP
/// or TPAP session expired), its body isn't needed, and failing to read it
/// mustn't turn that answer into "maybe sent", as `send` would. The total
/// timeout covers the head and `read_to_end`.
fn buffered(r: http::Request, timeout_ms: u64, max: usize) -> Result<HttpResponse, NetError> {
    let mut resp = r
        .total_timeout(ms(timeout_ms))
        .send_streaming()
        .map_err(|e| net_error(&e))?;
    let mut head = head(&resp);
    if head.status < 400 {
        // The head has arrived, so a failed body reached the device.
        head.body = resp.body().read_to_end(max).map_err(sent)?;
    }
    Ok(head)
}

/// The largest body worth reading: a LINKIE2 reply or a snapshot.
fn max_body(req: &HttpRequest) -> usize {
    if req.port == linkie::LINKIE_PORT {
        linkie::MAX_REPLY_BYTES
    } else {
        SNAPSHOT_MAX_BYTES
    }
}

/// `req` for the SDK client, over HTTPS or plain HTTP. Redirects aren't
/// followed: a device doesn't send them, and a same-origin one would keep
/// the credentials. The client drops the headers `wasi:http` refuses and
/// sets `content-length`. The request's pin key, when set, goes to
/// `tls_pin_key`, so the host pins the certificate by device.
fn request(req: &HttpRequest, timeout: Duration, tls: bool) -> http::Request {
    let scheme = if tls { "https" } else { "http" };
    let url = format!("{scheme}://{}:{}{}", req.host, req.port, req.path);
    let method = match req.method {
        Method::Get => http::Method::Get,
        Method::Post => http::Method::Post,
    };
    let r = req.headers.iter().fold(
        http::Request::new(method, url)
            .body(req.body.clone())
            .timeout(timeout)
            .max_redirects(0),
        |r, (k, v)| r.header(k.as_str(), v.as_bytes()),
    );
    match &req.pin_key {
        Some(key) => r.tls_pin_key(key.as_str()),
        None => r,
    }
}

/// The response head, its body not read.
fn head(resp: &StreamingResponse) -> HttpResponse {
    HttpResponse {
        status: resp.status(),
        headers: resp
            .headers()
            .iter()
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect(),
        body: Vec::new(),
    }
}

/// An SDK client failure, split by whether it may have reached the camera.
fn net_error(e: &http::Error) -> NetError {
    let msg = match e {
        http::Error::Http(ErrorCode::TlsCertificateError) => format!(
            "{e}: the host refused the camera's certificate (not the one pinned at \
             first use, or not valid); a pin mismatch is in the host's audit log"
        ),
        _ if e.is_denied() => format!("{e}: no granted network rule allows this device port"),
        _ => e.to_string(),
    };
    if e.may_have_reached_server() {
        NetError::Sent(msg)
    } else {
        NetError::NotSent(msg)
    }
}

/// The live stream's body. Kept between calls, it wakes the plugin when
/// data (or the end) arrives.
struct WasiBody(BodyReader);

impl ByteStream for WasiBody {
    fn read_available(&mut self, max: usize) -> Result<Vec<u8>, NetError> {
        match self.0.read(max) {
            Ok(Some(data)) => Ok(data),
            Ok(None) => Err(sent("the camera ended the stream")),
            // The head has arrived, so a failed body reached the camera.
            Err(e) => Err(sent(e)),
        }
    }
}

// ── Exports ──────────────────────────────────────────────────────────────

/// The exported plugin.
pub struct KasaPlugin(Kasa<WasiHost, WasiNet>);

impl Default for KasaPlugin {
    fn default() -> Self {
        Self(Kasa::new(WasiHost, WasiNet::default()))
    }
}

impl Plugin for KasaPlugin {
    fn init(&mut self) -> Result<(), String> {
        self.0.init();
        Ok(())
    }

    fn shutdown(&mut self) {
        self.0.shutdown();
    }

    fn execute_command(&mut self, device: String, cmd: Command) -> CommandResult {
        self.0.execute_command(&device, &cmd)
    }

    fn tick(&mut self) {
        self.0.tick();
    }
}

impl StreamingPlugin for KasaPlugin {
    /// Not called by the host yet (Phase 9).
    fn setup_pipeline(&mut self, device: String) -> Result<WitPipeline, String> {
        self.0.setup_pipeline(&device).map(|p| media::to_wit(&p))
    }
}

#[cfg(target_family = "wasm")]
oxidhome_sdk::streaming_plugin!(KasaPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::camera;

    #[test]
    fn bodies_are_bounded_per_endpoint() {
        let req = linkie::build_request(
            "192.168.1.20",
            linkie::LINKIE_PORT,
            "Basic x",
            &linkie::LinkieRequest::new(),
            "uuid",
        );
        assert_eq!(max_body(&req), linkie::MAX_REPLY_BYTES);
        let snap = camera::snapshot_request("192.168.1.20", camera::STREAM_PORT, "Basic y");
        assert_eq!(max_body(&snap), SNAPSHOT_MAX_BYTES);
    }

    #[test]
    fn requests_keep_credentials_and_drop_hop_by_hop_headers() {
        let req = linkie::build_request(
            "192.168.1.20",
            linkie::LINKIE_PORT,
            "Basic x",
            &linkie::LinkieRequest::new(),
            "uuid",
        );
        assert!(req.header("connection").is_some(), "{req:?}");
        let built = format!("{:?}", request(&req, ms(1), true));
        assert!(built.contains("\"authorization\""), "{built}");
        assert!(!built.contains("\"connection\""), "{built}");
        let url = format!("\"https://192.168.1.20:10443{}\"", linkie::LINKIE_PATH);
        assert!(built.contains(&url), "{built}");
        assert!(built.contains("method: Post"), "{built}");
        assert_ne!(req.body.len(), 0);
        let body_len = format!("body_len: {}", req.body.len());
        assert!(built.contains(&body_len), "{built}");
        assert!(built.contains("max_redirects: 0"), "{built}");
        assert!(built.contains("pin_key: None"), "{built}");
        // The protocol module keeps its own copy of the SDK's limit.
        assert_eq!(
            crate::protocol::http::MAX_PIN_KEY_LEN,
            http::MAX_PIN_KEY_LEN
        );
        let pinned = format!("{:?}", request(&req.pinned_to("8006AB"), ms(1), true));
        assert!(
            pinned.contains("pin_key: Some(\"8006AB-10443\")"),
            "{pinned}"
        );
    }

    #[test]
    fn klap_and_tpap_go_over_plain_http_with_their_cookie() {
        let req = HttpRequest {
            method: Method::Post,
            host: "192.168.1.30".into(),
            port: 80,
            path: "/app/request?seq=5".into(),
            headers: vec![("Cookie".into(), "TP_SESSIONID=abc".into())],
            body: vec![1, 2, 3],
            pin_key: None,
        };
        let built = format!("{:?}", request(&req, ms(1), false));
        assert!(
            built.contains("\"http://192.168.1.30:80/app/request?seq=5\""),
            "{built}"
        );
        assert!(built.contains("\"cookie\""), "{built}");
        assert!(built.contains("pin_key: None"), "{built}");
    }

    #[test]
    fn errors_split_by_whether_the_request_went_out() {
        let http = |code| net_error(&http::Error::Http(code));
        for code in [
            ErrorCode::ConnectionRefused,
            ErrorCode::ConnectionTimeout,
            ErrorCode::TlsProtocolError,
            ErrorCode::TlsCertificateError,
            ErrorCode::HttpRequestDenied,
        ] {
            assert!(!http(code.clone()).maybe_sent(), "{code:?}");
        }
        for code in [
            ErrorCode::ConnectionReadTimeout,
            ErrorCode::ConnectionTerminated,
            ErrorCode::HttpResponseTimeout,
            ErrorCode::InternalError(None),
        ] {
            assert!(http(code.clone()).maybe_sent(), "{code:?}");
        }
        assert!(
            http(ErrorCode::TlsCertificateError)
                .message()
                .contains("pinned")
        );
        assert!(
            http(ErrorCode::HttpRequestDenied)
                .message()
                .contains("network rule")
        );
        let timeout = |dispatched| {
            net_error(&http::Error::TotalTimeout {
                limit: ms(1),
                dispatched,
            })
        };
        assert!(!timeout(false).maybe_sent());
        assert!(timeout(true).maybe_sent());
    }
}
