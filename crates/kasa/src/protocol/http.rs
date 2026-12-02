//! Transport-neutral HTTP(S) request/response shapes and the camera's HTTP
//! Basic credentials.
//!
//! Every camera endpoint is HTTPS with a **self-signed** certificate and
//! takes Basic auth with the Kasa account email and an *encoded* form of
//! the account password; the encoding differs per endpoint and each
//! endpoint rejects the other's. Credentials go on the **first** request:
//! LINKIE2 silently drops a request without them instead of answering 401.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use md5::{Digest, Md5};
use std::fmt::Write as _;

/// HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
        }
    }
}

/// One HTTP(S) request: HTTPS to a camera, plain HTTP to a KLAP or TPAP
/// device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: Method,
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The key the host pins the camera's certificate by
    /// ([`tls_pin_key`]); `None` pins it by address and port.
    pub pin_key: Option<String>,
}

impl HttpRequest {
    /// A header's value (case-insensitive name).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }

    /// Pins the certificate by the camera's identity instead of its
    /// address ([`tls_pin_key`] of `kasa_id` and this port).
    #[must_use]
    pub fn pinned_to(mut self, kasa_id: &str) -> Self {
        self.pin_key = Some(tls_pin_key(kasa_id, self.port));
        self
    }
}

/// Longest TLS pin key the host takes (the SDK's `MAX_PIN_KEY_LEN`; this
/// module stays free of the SDK).
pub const MAX_PIN_KEY_LEN: usize = 64;

/// The TLS pin key for a camera's port: `<kasa id>-<port>`, so the pin
/// follows the camera to any address (DHCP) and a device that answers
/// with its id elsewhere but another certificate is refused. One key per
/// port, because nothing documents that a camera serves the same
/// certificate on 10443 and 19443.
///
/// Keys are 1 to 64 ASCII letters, digits, `-` or `_`, and the host
/// compares them without case, while device ids here are case-sensitive.
/// So only an id of digits and uppercase letters is used as is (a Kasa
/// `deviceId` is 40 uppercase hex characters, a camera's `mic_mac` 12).
/// Any other id (one with lowercase letters, a colon-separated MAC for
/// devices adopted without a `deviceId`, other characters, or too long)
/// becomes `h_` and the
/// lowercase hex md5 of the id: the `_` keeps it apart from every id used
/// as is, and two ids that differ only in case get different keys.
#[must_use]
pub fn tls_pin_key(kasa_id: &str, port: u16) -> String {
    let suffix = format!("-{port}");
    if !kasa_id.is_empty()
        && kasa_id.len() + suffix.len() <= MAX_PIN_KEY_LEN
        && kasa_id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    {
        format!("{kasa_id}{suffix}")
    } else {
        format!("h_{}{suffix}", hex(&Md5::digest(kasa_id.as_bytes())))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A buffered HTTP(S) response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// A header's value (case-insensitive name).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn basic(username: &str, encoded_password: &str) -> String {
    format!(
        "Basic {}",
        B64.encode(format!("{username}:{encoded_password}"))
    )
}

/// Credentials for the stream port (19443: live stream, snapshot,
/// audio-only): `base64(password)` as the password.
#[must_use]
pub fn stream_auth(username: &str, password: &str) -> String {
    basic(username, &B64.encode(password.as_bytes()))
}

/// Credentials for talk (18443) and LINKIE2 (10443): lowercase hex
/// `md5(password)`. Observed on KC420WS firmware 2.3.26 from the Kasa iOS
/// app.
#[must_use]
pub fn control_auth(username: &str, password: &str) -> String {
    basic(username, &hex(&Md5::digest(password.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known answers from `docs/PROTOCOL.md` for `user@example.com` / `secret`.
    #[test]
    fn auth_encodings_match_the_protocol_doc() {
        assert_eq!(
            stream_auth("user@example.com", "secret"),
            "Basic dXNlckBleGFtcGxlLmNvbTpjMlZqY21WMA=="
        );
        assert_eq!(
            control_auth("user@example.com", "secret"),
            "Basic dXNlckBleGFtcGxlLmNvbTo1ZWJlMjI5NGVjZDBlMGYwOGVhYjc2OTBkMmE2ZWU2OQ=="
        );
    }

    #[test]
    fn pin_keys_follow_the_host_rules() {
        let valid = |k: &str| {
            (1..=MAX_PIN_KEY_LEN).contains(&k.len())
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        let device_id = "8006F2E8A6C1B4D7E9F0A1B2C3D4E5F6A7B8C9D0";
        assert_eq!(tls_pin_key(device_id, 19443), format!("{device_id}-19443"));
        // Longest id used as is: 58 characters plus `-10443`.
        let long = "A".repeat(MAX_PIN_KEY_LEN - 6);
        assert_eq!(tls_pin_key(&long, 10443), format!("{long}-10443"));
        for id in [
            "AA:BB:CC:DD:EE:FF",
            "",
            "dev-1",
            "dev_1",
            "cam1",
            "ü",
            &"A".repeat(MAX_PIN_KEY_LEN - 5),
        ] {
            let key = tls_pin_key(id, 19443);
            assert!(key.starts_with("h_") && key.ends_with("-19443"), "{key}");
            assert!(valid(&key), "{key}");
            assert_eq!(key, tls_pin_key(id, 19443), "deterministic");
        }
        assert_eq!(
            tls_pin_key("AA:BB:CC:DD:EE:FF", 10443),
            format!("h_{}-10443", hex(&Md5::digest(b"AA:BB:CC:DD:EE:FF")))
        );
        assert_ne!(tls_pin_key("dev-1", 1), tls_pin_key("dev_1", 1));
        // The host compares keys without case; device ids are
        // case-sensitive.
        assert!(!tls_pin_key("CAM1", 19443).eq_ignore_ascii_case(&tls_pin_key("cam1", 19443)));
        assert_ne!(tls_pin_key(device_id, 10443), tls_pin_key(device_id, 19443));
        let req = HttpRequest {
            method: Method::Get,
            host: "10.0.0.5".into(),
            port: 19443,
            path: "/".into(),
            headers: Vec::new(),
            body: Vec::new(),
            pin_key: None,
        }
        .pinned_to(device_id);
        assert_eq!(req.pin_key, Some(format!("{device_id}-19443")));
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let r = HttpResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "image/jpg".into())],
            body: Vec::new(),
        };
        assert_eq!(r.header("content-type"), Some("image/jpg"));
        assert_eq!(r.header("x"), None);
        assert_eq!(Method::Post.as_str(), "POST");
        assert_eq!(Method::Get.as_str(), "GET");
    }
}
