//! KLAP: the authenticated local transport of Matter-era Kasa switches and
//! plugs (KS205, KS225, EP40M on firmware 1.1.x, KS230 1.1.4), on plain
//! HTTP port 80. It carries SMART JSON ([`super::smart`]).
//!
//! 1. `POST /app/handshake1` with 16 random bytes (`local_seed`). The
//!    device answers `remote_seed ‖ server_hash` (48 bytes) and sets the
//!    cookie `TP_SESSIONID=<id>;TIMEOUT=<s>`.
//! 2. The client checks `server_hash` against each credential it knows,
//!    locally: the reply proves which account the device is bound to
//!    without sending anything secret.
//! 3. `POST /app/handshake2` with `client_hash` and the cookie activates
//!    the session.
//! 4. `POST /app/request?seq=<n>` carries `sig ‖ AES-128-CBC(json)`; the
//!    reply has the same shape, keyed by the same `seq`. HTTP 403 means
//!    the session is gone: hand-shake again.
//!
//! `v2` (`lv: 2`, every observed device) derives `auth_hash` from SHA-1s
//! and mixes both seeds into the handshake hashes; `v1` uses MD5s and
//! leaves the remote seed out. From the Scrypted plugin's `docs/PROTOCOL.md`
//! (verified against KS205, KS225, EP40M and KS230 firmware), and
//! python-kasa's `klaptransport.py`.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Handshake step 1.
pub const HANDSHAKE1_PATH: &str = "/app/handshake1";
/// Handshake step 2.
pub const HANDSHAKE2_PATH: &str = "/app/handshake2";
/// Length of either seed.
pub const SEED_LEN: usize = 16;
/// Session lifetime when the device names none.
pub const DEFAULT_TIMEOUT_S: u64 = 1_800;
/// The session is dropped this long before the device's own timeout, so a
/// request never races the expiry.
pub const EXPIRY_MARGIN_S: u64 = 60;
/// The cookie carrying the session id.
pub const SESSION_COOKIE: &str = "TP_SESSIONID";

/// Credentials a device that was never bound to a Kasa account accepts,
/// tried after the configured account: the factory default the firmware
/// seeds an empty account record with, the Kasa app's setup account, and
/// blank (python-kasa tries the same).
pub const DEFAULT_CREDENTIALS: [(&str, &str); 3] = [
    ("test@tp-link.net", "test"),
    ("kasa@tp-link.net", "kasaSetup"),
    ("", ""),
];

/// `POST /app/request?seq=<seq>`.
#[must_use]
pub fn request_path(seq: i32) -> String {
    format!("/app/request?seq={seq}")
}

/// The credential digest: v2 `SHA256(SHA1(user) ‖ SHA1(password))`
/// (32 bytes), v1 `MD5(MD5(user) ‖ MD5(password))` (16 bytes).
#[must_use]
pub fn auth_hash(v2: bool, username: &str, password: &str) -> Vec<u8> {
    if v2 {
        let mut h = Sha256::new();
        h.update(Sha1::digest(username.as_bytes()));
        h.update(Sha1::digest(password.as_bytes()));
        h.finalize().to_vec()
    } else {
        let mut h = Md5::new();
        h.update(Md5::digest(username.as_bytes()));
        h.update(Md5::digest(password.as_bytes()));
        h.finalize().to_vec()
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// What the device proves in handshake 1: v2
/// `SHA256(local ‖ remote ‖ auth)`, v1 `SHA256(local ‖ auth)`.
#[must_use]
pub fn server_hash(v2: bool, local: &[u8], remote: &[u8], auth: &[u8]) -> [u8; 32] {
    if v2 {
        sha256(&[local, remote, auth])
    } else {
        sha256(&[local, auth])
    }
}

/// What the client proves in handshake 2: v2
/// `SHA256(remote ‖ local ‖ auth)`, v1 `SHA256(remote ‖ auth)`.
#[must_use]
pub fn client_hash(v2: bool, local: &[u8], remote: &[u8], auth: &[u8]) -> [u8; 32] {
    if v2 {
        sha256(&[remote, local, auth])
    } else {
        sha256(&[remote, auth])
    }
}

/// The index of the first credential whose `auth_hash` explains
/// `server_hash`, if any. Nothing is sent: this only reads handshake 1.
#[must_use]
pub fn match_credentials(
    v2: bool,
    local: &[u8],
    remote: &[u8],
    server: &[u8],
    candidates: &[(&str, &str)],
) -> Option<(usize, Vec<u8>)> {
    candidates.iter().enumerate().find_map(|(i, (u, p))| {
        let auth = auth_hash(v2, u, p);
        (server_hash(v2, local, remote, &auth)[..] == *server).then_some((i, auth))
    })
}

/// The session id and timeout from the handshake-1 `Set-Cookie` headers
/// (`TP_SESSIONID=<id>;TIMEOUT=<seconds>`). The firmware sends both in
/// one header.
#[must_use]
pub fn parse_cookie<'a>(
    set_cookies: impl IntoIterator<Item = &'a str>,
) -> Option<(String, Option<u64>)> {
    let mut id = None;
    let mut timeout = None;
    for header in set_cookies {
        for part in header.split(';') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            if k.eq_ignore_ascii_case(SESSION_COOKIE) && !v.is_empty() {
                id = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("TIMEOUT") {
                timeout = v.parse().ok();
            }
        }
    }
    // A cookie value goes back in a header: printable ASCII only, bounded.
    let id = id.filter(|v: &String| {
        v.len() <= 128 && v.bytes().all(|b| b.is_ascii_graphic() && b != b';')
    })?;
    Some((id, timeout))
}

/// Errors decoding a KLAP reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KlapError {
    /// Shorter than its 32-byte signature plus one block.
    Short(usize),
    /// The signature doesn't match: not this session, or corrupted.
    Signature,
    /// The ciphertext doesn't decrypt to padded plaintext.
    Padding,
}

impl std::fmt::Display for KlapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KlapError::Short(n) => write!(f, "KLAP reply too short ({n} bytes)"),
            KlapError::Signature => f.write_str("KLAP reply signature mismatch"),
            KlapError::Padding => f.write_str("KLAP reply does not decrypt"),
        }
    }
}

/// An established KLAP session. Requests on it must be serialized: each
/// one takes the next `seq`.
#[derive(Clone)]
pub struct Session {
    /// `TP_SESSIONID` value.
    pub cookie: String,
    key: [u8; 16],
    iv_prefix: [u8; 12],
    sig: [u8; 28],
    seq: i32,
    /// Monotonic time after which the session is not used again.
    pub expires_ms: u64,
}

impl std::fmt::Debug for Session {
    // Keys stay out of logs and test output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("seq", &self.seq)
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Derives the session from both seeds and the matched `auth_hash`
    /// (`local_hash = local ‖ remote ‖ auth`):
    /// `key = SHA256("lsk" ‖ local_hash)[..16]`,
    /// `iv = SHA256("iv" ‖ local_hash)` (prefix `[..12]`, first `seq` the
    /// signed big-endian `[28..32]`), `sig = SHA256("ldk" ‖ local_hash)[..28]`.
    #[must_use]
    pub fn new(
        local: &[u8],
        remote: &[u8],
        auth: &[u8],
        cookie: String,
        timeout_s: Option<u64>,
        now_ms: u64,
    ) -> Self {
        let lh = |label: &[u8]| sha256(&[label, local, remote, auth]);
        let key = lh(b"lsk");
        let iv = lh(b"iv");
        let sig = lh(b"ldk");
        let mut s = Self {
            cookie,
            key: [0; 16],
            iv_prefix: [0; 12],
            sig: [0; 28],
            seq: i32::from_be_bytes([iv[28], iv[29], iv[30], iv[31]]),
            expires_ms: now_ms.saturating_add(
                timeout_s
                    .unwrap_or(DEFAULT_TIMEOUT_S)
                    .saturating_sub(EXPIRY_MARGIN_S)
                    .max(30)
                    .saturating_mul(1000),
            ),
        };
        s.key.copy_from_slice(&key[..16]);
        s.iv_prefix.copy_from_slice(&iv[..12]);
        s.sig.copy_from_slice(&sig[..28]);
        s
    }

    fn iv(&self, seq: i32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&self.iv_prefix);
        iv[12..].copy_from_slice(&seq.to_be_bytes());
        iv
    }

    fn signature(&self, seq: i32, ciphertext: &[u8]) -> [u8; 32] {
        sha256(&[&self.sig, &seq.to_be_bytes(), ciphertext])
    }

    /// Takes the next `seq` and encrypts `plain` under it:
    /// `(seq, SHA256(sig ‖ seq ‖ ct) ‖ ct)`.
    pub fn encrypt(&mut self, plain: &[u8]) -> (i32, Vec<u8>) {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        (seq, self.seal(seq, plain))
    }

    /// `sig ‖ ct` for `seq` (both directions use the same framing).
    #[must_use]
    pub fn seal(&self, seq: i32, plain: &[u8]) -> Vec<u8> {
        let ct = cbc::Encryptor::<Aes128>::new(&self.key.into(), &self.iv(seq).into())
            .encrypt_padded_vec::<Pkcs7>(plain);
        let mut out = self.signature(seq, &ct).to_vec();
        out.extend_from_slice(&ct);
        out
    }

    /// Verifies and decrypts a body framed by [`Session::seal`].
    ///
    /// # Errors
    ///
    /// A short body, a bad signature, or bad padding.
    pub fn open(&self, seq: i32, body: &[u8]) -> Result<Vec<u8>, KlapError> {
        if body.len() < 32 + 16 {
            return Err(KlapError::Short(body.len()));
        }
        let (sig, ct) = body.split_at(32);
        if !super::tpap::ct_eq(&self.signature(seq, ct), sig) {
            return Err(KlapError::Signature);
        }
        cbc::Decryptor::<Aes128>::new(&self.key.into(), &self.iv(seq).into())
            .decrypt_padded_vec::<Pkcs7>(ct)
            .map_err(|_| KlapError::Padding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        crate::protocol::tpap::hex_lower(b)
    }

    fn seeds() -> ([u8; 16], [u8; 16]) {
        let mut local = [0u8; 16];
        let mut remote = [0u8; 16];
        for i in 0..16u8 {
            local[usize::from(i)] = i;
            remote[usize::from(i)] = 0x10 + i;
        }
        (local, remote)
    }

    /// Known answers computed with Node's (OpenSSL) `crypto` from the
    /// algorithm in the Scrypted plugin's `docs/PROTOCOL.md`, for
    /// `user@example.com` / `secret`, `local_seed` = 00..0f and
    /// `remote_seed` = 10..1f.
    #[test]
    fn handshake_hashes_match_known_answers() {
        let (local, remote) = seeds();
        let a2 = auth_hash(true, "user@example.com", "secret");
        let a1 = auth_hash(false, "user@example.com", "secret");
        assert_eq!(
            hex(&a2),
            "b039216532fc844e9ae0cc8fe3ea911c9ba09c641bb96a3e1f776d93f7b5ae9b"
        );
        assert_eq!(hex(&a1), "9d6ce791ce44316e9e52fc1bc9d36496");
        assert_eq!(
            hex(&server_hash(true, &local, &remote, &a2)),
            "8ed3b905e654fbee23900d0244156a33029c025b71b03bfcc601eff33aaebb70"
        );
        assert_eq!(
            hex(&client_hash(true, &local, &remote, &a2)),
            "1e590e7a4dc128da48ed17e06fe23ddb6ec646bb6da2eb00708d590f194201d7"
        );
        assert_eq!(
            hex(&server_hash(false, &local, &remote, &a1)),
            "c2d456076f946c707000874d2e226a1c09e89a21e459272b8ec0f01cdaf774cf"
        );
        assert_eq!(
            hex(&client_hash(false, &local, &remote, &a1)),
            "50ef3325d42cd7c999aa9e47e8cb0f8a7f6f239f1d51b39d46d581a4bb75c8c5"
        );
    }

    #[test]
    fn request_matches_known_answer_and_round_trips() {
        let (local, remote) = seeds();
        let auth = auth_hash(true, "user@example.com", "secret");
        let mut s = Session::new(&local, &remote, &auth, "X".into(), None, 0);
        assert_eq!(hex(&s.key), "35dcf29cd535ce140a239c67f641d395");
        assert_eq!(hex(&s.iv_prefix), "863e09a70667472d3fa152a4");
        assert_eq!(s.seq, -903_964_344);
        let (seq, body) = s.encrypt(br#"{"method":"get_device_info"}"#);
        assert_eq!(seq, -903_964_343);
        assert_eq!(
            hex(&body),
            "81da24b0a1db4c9ec2fd895b347d416921d7f7a822457b501a52072e5f9acebf\
             1119b459358000bec16c976ef226a249c491bf18064c9319a51d85792116a683"
        );
        assert_eq!(
            s.open(seq, &body).unwrap(),
            br#"{"method":"get_device_info"}"#
        );
        assert_eq!(s.open(seq + 1, &body), Err(KlapError::Signature));
        assert_eq!(s.open(seq, &body[..40]), Err(KlapError::Short(40)));
        assert!(!format!("{s:?}").contains("35dc"), "keys stay out of Debug");
    }

    #[test]
    fn sequence_wraps_like_a_signed_int32() {
        let mut s = Session::new(&[0; 16], &[0; 16], &[0; 32], "X".into(), None, 0);
        s.seq = i32::MAX;
        assert_eq!(s.encrypt(b"{}").0, i32::MIN);
        assert_eq!(request_path(-5), "/app/request?seq=-5");
    }

    #[test]
    fn credentials_are_matched_locally() {
        let (local, remote) = seeds();
        let auth = auth_hash(true, "test@tp-link.net", "test");
        let server = server_hash(true, &local, &remote, &auth);
        let mut cands = vec![("me@example.com", "pw")];
        cands.extend(DEFAULT_CREDENTIALS);
        let (i, a) = match_credentials(true, &local, &remote, &server, &cands).unwrap();
        assert_eq!((i, a), (1, auth));
        assert_eq!(
            match_credentials(false, &local, &remote, &server, &cands),
            None
        );
    }

    #[test]
    fn session_cookie_and_expiry() {
        assert_eq!(
            parse_cookie(["TP_SESSIONID=ABC123;TIMEOUT=86400"]),
            Some(("ABC123".into(), Some(86_400)))
        );
        assert_eq!(
            parse_cookie(["foo=1", "TP_SESSIONID=Z; Path=/"]),
            Some(("Z".into(), None))
        );
        assert_eq!(parse_cookie(["TIMEOUT=5"]), None);
        assert_eq!(parse_cookie(["TP_SESSIONID=a\u{7f}b"]), None);
        let s = Session::new(&[0; 16], &[0; 16], &[0; 32], "X".into(), Some(1_440), 5);
        assert_eq!(s.expires_ms, 5 + 1_380_000);
        let short = Session::new(&[0; 16], &[0; 16], &[0; 32], "X".into(), Some(10), 0);
        assert_eq!(short.expires_ms, 30_000);
    }
}
