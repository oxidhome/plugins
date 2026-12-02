//! TPAP: the login that replaces KLAP on newer Matter-era firmware (KS205
//! and EP40M 1.4.0), on plain HTTP port 80 (`tls: 0`). It carries SMART
//! JSON ([`super::smart`]).
//!
//! 1. `POST /` `{"method":"login","params":{"sub_method":"discover"}}`:
//!    the device's MAC and which passcodes it takes (`pake`): `0` is
//!    `default_userpw`, derived from the MAC (unbound devices); `2` is
//!    `userpw`, the Kasa account (cloud-bound devices).
//! 2. `pake_register`: the device's salt, PBKDF2 iteration count, random
//!    and SPAKE2+ share.
//! 3. `pake_share`: the client's share and confirmation; the device
//!    answers its own confirmation, a session token (`stok`) and the
//!    first sequence number.
//! 4. `POST /stok=<stok>/ds`: `u32be(seq) ‖ AES-128-CCM(json) ‖ tag`,
//!    nonce `base_nonce[..8] ‖ u32be(seq)`; the reply echoes `seq`.
//!
//! The handshake is RFC 9383 SPAKE2+ over P-256 with SHA-256 (`w0`, `w1`
//! from PBKDF2-SHA256 of the passcode), with TP-Link's context
//! `SHA256("PAKE V1" ‖ user_random ‖ dev_random)`, empty identities, and
//! `w0` in the transcript as a minimal big-endian integer. **A wrong
//! passcode counts toward a 15-attempt lockout**, so callers must not
//! retry a rejected one. The plugin offers only `aes_128_ccm` and cipher
//! suite 1 (SHA-256), which every observed device picks.
//!
//! From the Scrypted plugin's `src/shared/tpap.ts` and `docs/PROTOCOL.md`
//! (observed live on KS205 and EP40M 1.4.0; python-kasa has no TPAP
//! client).

use aes::Aes128;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ccm::Ccm;
use ccm::aead::Aead;
use ccm::aead::consts::{U12, U16};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::json::{get_i64, get_str, get_u32};

/// The login endpoint.
pub const LOGIN_PATH: &str = "/";
/// Fewest PBKDF2 iterations accepted from a device. The device picks the
/// count, and a host answering as a bound device gets one transcript to
/// brute-force the account password offline at that cost.
pub const MIN_ITERATIONS: u32 = 1_000;
/// Most PBKDF2 iterations accepted from a device (each poll's handshake
/// pays for them).
pub const MAX_ITERATIONS: u32 = 100_000;
/// Session lifetime when the device names none.
pub const DEFAULT_EXPIRY_S: u64 = 3_600;
/// The only AEAD the plugin offers.
pub const CIPHER: &str = "aes_128_ccm";

/// RFC 9383 P-256 `M` (compressed SEC1).
const M_SEC1: &str = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
/// RFC 9383 P-256 `N` (compressed SEC1).
const N_SEC1: &str = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";

/// Session-level `error_code`s on `/ds`: the session expired or was
/// dropped; a new handshake fixes it.
const SESSION_ERRORS: [i64; 5] = [9999, -40401, -40413, 1002, -2203];
/// Handshake `error_code`s that mean a rejected passcode or a locked-out
/// device (as opposed to a busy or rebooting one).
const CREDENTIAL_ERRORS: [i64; 8] = [-2203, -2204, -1501, 1111, -1005, 1100, 1003, -40412];

const DEFAULT_PASSCODE_SEED: &[u8] = b"GqY5o136oa4i6VprTlMW2DpVXxmfW8";

/// `/stok=<stok>/ds`.
#[must_use]
pub fn ds_path(stok: &str) -> String {
    format!("/stok={stok}/ds")
}

/// Errors from a TPAP handshake step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpapError {
    /// A reply without a field the step needs, or with a bad value.
    Malformed(&'static str),
    /// The device answered `error_code` ≠ 0.
    Device(i64),
    /// The device wants something the plugin doesn't offer (TLS, another
    /// passcode type, cipher or suite).
    Unsupported(String),
    /// The passcode was rejected (a credential `error_code`, or the
    /// device's confirmation doesn't match). Not retried: it counts
    /// toward the device's lockout.
    Rejected(String),
}

impl std::fmt::Display for TpapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TpapError::Malformed(m) => write!(f, "malformed TPAP reply: {m}"),
            TpapError::Device(c) => write!(f, "TPAP device returned error_code {c}"),
            TpapError::Unsupported(m) => write!(f, "TPAP: {m} is not supported"),
            TpapError::Rejected(m) => write!(f, "TPAP login rejected: {m}"),
        }
    }
}

fn check(v: &Value) -> Result<&Value, TpapError> {
    match get_i64(v, "error_code") {
        Some(0) | None => Ok(v.get("result").unwrap_or(&Value::Null)),
        Some(c) if CREDENTIAL_ERRORS.contains(&c) => {
            Err(TpapError::Rejected(format!("error_code {c}")))
        }
        Some(c) => Err(TpapError::Device(c)),
    }
}

fn login(sub: &Value) -> Value {
    json!({ "method": "login", "params": sub })
}

/// What `discover` says about the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discover {
    /// MAC without separators (input of the default passcode).
    pub mac: String,
    /// Passcode types offered (`0` default, `2` account, `3` token).
    pub pake: Vec<i64>,
    /// The device wants TLS for the rest.
    pub tls: bool,
    /// `1`: the login name is SHA-256 hex, else MD5 hex.
    pub user_hash_type: i64,
}

/// Step 1.
#[must_use]
pub fn discover_request() -> Value {
    login(&json!({ "sub_method": "discover" }))
}

/// Parses step 1.
///
/// # Errors
///
/// A device error, or no `tpap` block.
pub fn parse_discover(v: &Value) -> Result<Discover, TpapError> {
    let r = check(v)?;
    let tpap = r.get("tpap").ok_or(TpapError::Malformed("tpap"))?;
    Ok(Discover {
        mac: get_str(r, "mac")
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect(),
        pake: tpap
            .get("pake")
            .and_then(Value::as_array)
            .map_or_default(|a| a.iter().filter_map(Value::as_i64).collect()),
        tls: tpap
            .get("tls")
            .is_some_and(|v| v.as_bool().unwrap_or_else(|| v.as_i64() != Some(0))),
        user_hash_type: get_i64(tpap, "user_hash_type")
            .or_else(|| get_i64(r, "user_hash_type"))
            .unwrap_or(0),
    })
}

/// The passcode types the plugin can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passcode {
    /// `default_userpw`: derived from the MAC.
    Default,
    /// `userpw`: the Kasa account.
    Account,
}

impl Passcode {
    /// Which passcode a device offering `pake` takes: the MAC default when
    /// offered (the upstream plugin prefers it), else the account.
    #[must_use]
    pub fn choose(pake: &[i64]) -> Option<Self> {
        if pake.contains(&0) {
            Some(Passcode::Default)
        } else if pake.contains(&2) {
            Some(Passcode::Account)
        } else {
            None
        }
    }

    fn wire(self) -> &'static str {
        match self {
            Passcode::Default => "default_userpw",
            Passcode::Account => "userpw",
        }
    }
}

pub(crate) fn hex_lower(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Step 2.
#[must_use]
pub fn register_request(user_random: &[u8], passcode: Passcode, user_hash_type: i64) -> Value {
    let user = if user_hash_type == 1 {
        hex_lower(&Sha256::digest(b"admin")).to_ascii_uppercase()
    } else {
        hex_lower(&Md5::digest(b"admin"))
    };
    login(&json!({
        "sub_method": "pake_register",
        "username": user,
        "user_random": B64.encode(user_random),
        "cipher_suites": [1],
        "encryption": [CIPHER],
        "passcode_type": passcode.wire(),
        "stok": null,
    }))
}

/// What `pake_register` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    pub salt: Vec<u8>,
    pub dev_random: Vec<u8>,
    /// The device's SPAKE2+ share (`shareV`), SEC1.
    pub dev_share: Vec<u8>,
    pub iterations: u32,
    /// How the account passcode is transformed (`extra_crypt`).
    pub extra_crypt: Option<Value>,
}

/// Parses step 2.
///
/// # Errors
///
/// A device error, a missing or bad field, or a cipher, suite or
/// iteration count the plugin doesn't take.
pub fn parse_register(v: &Value) -> Result<Register, TpapError> {
    let r = check(v)?;
    let b64 = |k: &'static str| {
        get_str(r, k)
            .and_then(|s| B64.decode(s).ok())
            .filter(|b| !b.is_empty())
            .ok_or(TpapError::Malformed(k))
    };
    // Defaults only for absent fields: a value that is present but not
    // what the plugin takes is refused before it costs a login attempt
    // (nothing derived from the passcode has been sent yet).
    let iterations = match r.get("iterations") {
        None => 10_000,
        Some(_) => match get_u32(r, "iterations") {
            Some(i) if (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&i) => i,
            Some(i) => {
                return Err(TpapError::Unsupported(format!(
                    "{i} PBKDF2 iterations (outside {MIN_ITERATIONS}..={MAX_ITERATIONS})"
                )));
            }
            None => return Err(TpapError::Unsupported("that iteration count".into())),
        },
    };
    let cipher_ok = r.get("encryption").is_none_or(|_| {
        get_str(r, "encryption").is_some_and(|c| c.to_ascii_lowercase().replace('-', "_") == CIPHER)
    });
    if !cipher_ok {
        return Err(TpapError::Unsupported("the device's cipher".into()));
    }
    if r.get("cipher_suites").is_some() && get_i64(r, "cipher_suites") != Some(1) {
        return Err(TpapError::Unsupported("the device's cipher suite".into()));
    }
    Ok(Register {
        salt: b64("dev_salt")?,
        dev_random: b64("dev_random")?,
        dev_share: b64("dev_share")?,
        iterations,
        extra_crypt: match r.get("extra_crypt") {
            None | Some(Value::Null) => None,
            Some(e) if e.is_object() => Some(e.clone()),
            Some(_) => return Err(TpapError::Malformed("extra_crypt")),
        },
    })
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    // Every caller asks for at most 64 bytes, far under SHA-256's limit.
    let _ = Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out);
}

/// The `default_userpw` passcode of an unbound device:
/// `HKDF-SHA256(seed ‖ mac[3..6] ‖ mac[0..3], "tp-kdf-salt-default-passcode",
/// "tp-kdf-info-default-passcode", 32)` as uppercase hex.
#[must_use]
pub fn default_passcode(mac: &str) -> Option<String> {
    let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return None;
    }
    let bytes: Vec<u8> = (0..6)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    let mut ikm = DEFAULT_PASSCODE_SEED.to_vec();
    ikm.extend_from_slice(&bytes[3..6]);
    ikm.extend_from_slice(&bytes[0..3]);
    let mut out = [0u8; 32];
    hkdf(
        &ikm,
        b"tp-kdf-salt-default-passcode",
        b"tp-kdf-info-default-passcode",
        &mut out,
    );
    Some(hex_lower(&out).to_ascii_uppercase())
}

/// The `userpw` passcode for the account, as `extra_crypt` asks:
/// `password_shadow` (`passwd_id` 2: SHA-1 hex of the password; 3: SHA-1
/// hex of `md5hex(user)_<MAC>`), `password_sha_with_salt` (SHA-256 hex
/// of `admin|user ‖ salt ‖ password`), else (no `extra_crypt`, or no
/// `type`) `user/password`.
///
/// # Errors
///
/// A transform the plugin doesn't know, or one missing its input: refused
/// before the login, since a wrong passcode counts toward the lockout.
pub fn account_passcode(
    extra: Option<&Value>,
    user: &str,
    password: &str,
    mac: &str,
) -> Result<String, TpapError> {
    let plain = || Ok(format!("{user}/{password}"));
    let Some(e) = extra else {
        return plain();
    };
    let kind = match e.get("type") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(t)) => t.to_ascii_lowercase(),
        Some(_) => return Err(TpapError::Malformed("extra_crypt")),
    };
    let p = e.get("params").unwrap_or(&Value::Null);
    match kind.as_str() {
        "" => plain(),
        "password_shadow" => match get_i64(p, "passwd_id") {
            Some(2) => Ok(hex_lower(&Sha1::digest(password.as_bytes()))),
            Some(3) => {
                let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
                if user.is_empty() || hex.len() != 12 {
                    return Err(TpapError::Malformed("mac"));
                }
                let mac = hex
                    .as_bytes()
                    .chunks(2)
                    .map(|c| String::from_utf8_lossy(c).to_ascii_uppercase())
                    .collect::<Vec<_>>()
                    .join(":");
                let md5u = hex_lower(&Md5::digest(user.as_bytes()));
                Ok(hex_lower(&Sha1::digest(format!("{md5u}_{mac}").as_bytes())))
            }
            _ => Err(TpapError::Unsupported("that password_shadow id".into())),
        },
        "password_sha_with_salt" => {
            let name = if get_i64(p, "sha_name") == Some(0) {
                "admin"
            } else {
                "user"
            };
            let salt = get_str(p, "sha_salt")
                .and_then(|s| B64.decode(s).ok())
                .ok_or(TpapError::Malformed("sha_salt"))?;
            let mut h = Sha256::new();
            h.update(name);
            h.update(salt);
            h.update(password);
            Ok(hex_lower(&h.finalize()))
        }
        _ => Err(TpapError::Unsupported("that extra_crypt type".into())),
    }
}

fn point(sec1: &[u8]) -> Result<ProjectivePoint, TpapError> {
    // RFC 9383 section 3.3: an identity share aborts the protocol.
    AffinePoint::from_sec1_bytes(sec1)
        .ok()
        .map(ProjectivePoint::from)
        .filter(|p| *p != ProjectivePoint::IDENTITY)
        .ok_or(TpapError::Malformed("dev_share"))
}

fn sec1(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_sec1_point(false).as_bytes().to_vec()
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect()
}

fn generator_m() -> ProjectivePoint {
    point(&hex_bytes(M_SEC1)).unwrap_or(ProjectivePoint::IDENTITY)
}

fn generator_n() -> ProjectivePoint {
    point(&hex_bytes(N_SEC1)).unwrap_or(ProjectivePoint::IDENTITY)
}

/// A big-endian integer of up to 40 bytes, mod the P-256 group order.
fn reduce_wide(be: &[u8]) -> Scalar {
    let (hi, lo) = be.split_at(be.len().saturating_sub(32));
    let mut lo32 = [0u8; 32];
    lo32[32 - lo.len()..].copy_from_slice(lo);
    let mut acc = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(lo32));
    let two64 = Scalar::from(u64::MAX) + Scalar::ONE;
    let mut shift = two64 * two64 * two64 * two64;
    for chunk in hi.rchunks(8) {
        let mut b = [0u8; 8];
        b[8 - chunk.len()..].copy_from_slice(chunk);
        acc += Scalar::from(u64::from_be_bytes(b)) * shift;
        shift *= two64;
    }
    acc
}

/// `(w0, w1)` from `PBKDF2-SHA256(passcode, salt, iterations, 80)`: each
/// half as an integer mod n.
pub(crate) fn derive_w(passcode: &str, salt: &[u8], iterations: u32) -> (Scalar, Scalar) {
    let mut dk = [0u8; 80];
    pbkdf2::pbkdf2_hmac::<Sha256>(passcode.as_bytes(), salt, iterations, &mut dk);
    (reduce_wide(&dk[..40]), reduce_wide(&dk[40..]))
}

/// TP-Link's transcript encoding of `w0`: minimal big-endian, with a
/// `0x00` prefix only when that has an odd length and the high bit set.
fn encode_w(w: &Scalar) -> Vec<u8> {
    let full = w.to_bytes();
    let start = full.iter().position(|b| *b != 0).unwrap_or(full.len() - 1);
    let mut out = full[start..].to_vec();
    if out.len() % 2 == 1 && out[0] & 0x80 != 0 {
        out.insert(0, 0);
    }
    out
}

/// SPAKE2+ keys from one transcript (RFC 9383, section 3.4).
pub(crate) struct Keys {
    pub confirm_p: [u8; 32],
    pub confirm_v: [u8; 32],
    pub shared: [u8; 32],
}

/// `TT` → `K_main = SHA256(TT)` → confirmation and shared keys. Each
/// field is prefixed with its length as a little-endian u64.
pub(crate) fn transcript_keys(
    context: &[u8],
    ids: (&[u8], &[u8]),
    share_p: &[u8],
    share_v: &[u8],
    z: &[u8],
    v: &[u8],
    w0: &Scalar,
) -> Keys {
    let mut h = Sha256::new();
    for part in [
        context,
        ids.0,
        ids.1,
        &sec1(&generator_m()),
        &sec1(&generator_n()),
        share_p,
        share_v,
        z,
        v,
        &encode_w(w0),
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let k_main = h.finalize();
    let zeros = [0u8; 32];
    let mut conf = [0u8; 64];
    hkdf(&k_main, &zeros, b"ConfirmationKeys", &mut conf);
    let mut shared = [0u8; 32];
    hkdf(&k_main, &zeros, b"SharedKey", &mut shared);
    let mut keys = Keys {
        confirm_p: [0; 32],
        confirm_v: [0; 32],
        shared,
    };
    keys.confirm_p.copy_from_slice(&conf[..32]);
    keys.confirm_v.copy_from_slice(&conf[32..]);
    keys
}

pub(crate) fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// The prover's half of a handshake, waiting for the device's
/// confirmation.
pub struct Proof {
    /// `shareP`, SEC1 uncompressed.
    pub share: Vec<u8>,
    /// `HMAC(K_confirmP, shareV)`.
    pub confirm: Vec<u8>,
    expected: Vec<u8>,
    shared: [u8; 32],
}

/// The prover's side of SPAKE2+ with explicit identities and context
/// (RFC 9383 test vectors use both; TP-Link uses empty identities).
fn prove_raw(
    w0: &Scalar,
    w1: &Scalar,
    x: &Scalar,
    share_v: &[u8],
    context: &[u8],
    ids: (&[u8], &[u8]),
) -> Result<(Proof, Vec<u8>, Vec<u8>), TpapError> {
    let share_p = ProjectivePoint::GENERATOR * x + generator_m() * w0;
    let y = point(share_v)?;
    let base = y - generator_n() * w0;
    if base == ProjectivePoint::IDENTITY {
        return Err(TpapError::Malformed("dev_share"));
    }
    let z = sec1(&(base * x));
    let v = sec1(&(base * w1));
    let share_p = sec1(&share_p);
    let share_v = sec1(&y);
    let keys = transcript_keys(context, ids, &share_p, &share_v, &z, &v, w0);
    Ok((
        Proof {
            confirm: hmac(&keys.confirm_p, &share_v),
            expected: hmac(&keys.confirm_v, &share_p),
            share: share_p,
            shared: keys.shared,
        },
        z,
        v,
    ))
}

/// `SHA256("PAKE V1" ‖ user_random ‖ dev_random)`.
pub(crate) fn context(user_random: &[u8], dev_random: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"PAKE V1");
    h.update(user_random);
    h.update(dev_random);
    h.finalize().to_vec()
}

/// Runs the prover with `passcode` against a `pake_register` reply. `x`
/// is 32 random bytes (the ephemeral secret).
///
/// # Errors
///
/// A bad device share, or a zero secret.
pub fn prove(
    passcode: &str,
    reg: &Register,
    user_random: &[u8],
    x: &[u8; 32],
) -> Result<Proof, TpapError> {
    let x = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*x));
    if x == Scalar::ZERO {
        return Err(TpapError::Malformed("random"));
    }
    let (w0, w1) = derive_w(passcode, &reg.salt, reg.iterations);
    let ctx = context(user_random, &reg.dev_random);
    prove_raw(&w0, &w1, &x, &reg.dev_share, &ctx, (b"", b"")).map(|(p, _, _)| p)
}

/// Step 3.
#[must_use]
pub fn share_request(proof: &Proof) -> Value {
    login(&json!({
        "sub_method": "pake_share",
        "user_share": B64.encode(&proof.share),
        "user_confirm": B64.encode(&proof.confirm),
    }))
}

/// Checks the device's confirmation in the `pake_share` reply and opens
/// the session.
///
/// # Errors
///
/// A device error, a confirmation that doesn't match (wrong passcode),
/// or no session token.
pub fn finish(proof: &Proof, v: &Value, now_ms: u64) -> Result<Session, TpapError> {
    let r = check(v)?;
    let dev_confirm = get_str(r, "dev_confirm")
        .and_then(|s| B64.decode(s).ok())
        .unwrap_or_default();
    if !ct_eq(&dev_confirm, &proof.expected) {
        return Err(TpapError::Rejected("confirmation mismatch".into()));
    }
    let stok = get_str(r, "sessionId")
        .or_else(|| get_str(r, "stok"))
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .ok_or(TpapError::Malformed("stok"))?
        .to_string();
    let mut key = [0u8; 16];
    hkdf(
        &proof.shared,
        b"tp-kdf-salt-aes128-key",
        b"tp-kdf-info-aes128-key",
        &mut key,
    );
    let mut nonce = [0u8; 12];
    hkdf(
        &proof.shared,
        b"tp-kdf-salt-aes128-iv",
        b"tp-kdf-info-aes128-iv",
        &mut nonce,
    );
    let expiry = u64::from(get_u32(r, "expired").unwrap_or(0));
    let expiry = if expiry == 0 {
        DEFAULT_EXPIRY_S
    } else {
        expiry
    };
    Ok(Session {
        stok,
        seq: get_u32(r, "start_seq").unwrap_or(1),
        key,
        nonce,
        login_iterations: None,
        expires_ms: now_ms.saturating_add(expiry.saturating_sub(60).max(60).saturating_mul(1000)),
    })
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Errors on an established session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsError {
    /// Shorter than a sequence number and a tag.
    Short(usize),
    /// The reply's sequence number isn't the request's.
    Sequence,
    /// The tag doesn't verify.
    Tag,
}

impl std::fmt::Display for DsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DsError::Short(n) => write!(f, "TPAP reply too short ({n} bytes)"),
            DsError::Sequence => f.write_str("TPAP reply sequence mismatch"),
            DsError::Tag => f.write_str("TPAP reply does not authenticate"),
        }
    }
}

/// An established TPAP session; requests must be serialized.
#[derive(Clone)]
pub struct Session {
    pub stok: String,
    seq: u32,
    key: [u8; 16],
    nonce: [u8; 12],
    /// Monotonic time after which the session is not used again.
    pub expires_ms: u64,
    /// The PBKDF2 iteration count the device asked for at this login,
    /// until the caller takes it for its log.
    pub login_iterations: Option<u32>,
}

impl std::fmt::Debug for Session {
    // Keys and the token stay out of logs and test output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("seq", &self.seq)
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

impl Session {
    fn cipher(&self) -> Ccm<Aes128, U16, U12> {
        <Ccm<Aes128, U16, U12> as KeyInit>::new(&self.key.into())
    }

    fn nonce(&self, seq: u32) -> [u8; 12] {
        let mut n = self.nonce;
        n[8..].copy_from_slice(&seq.to_be_bytes());
        n
    }

    /// Takes the current `seq` (it is never reused, even when the request
    /// fails) and encrypts `plain` under it.
    pub fn encrypt(&mut self, plain: &[u8]) -> (u32, Vec<u8>) {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        (seq, self.seal(seq, plain))
    }

    /// `u32be(seq) ‖ ct ‖ tag` (both directions use the same framing).
    #[must_use]
    pub fn seal(&self, seq: u32, plain: &[u8]) -> Vec<u8> {
        let mut out = seq.to_be_bytes().to_vec();
        // AES-CCM with a 12-byte nonce takes up to 2^24 bytes; requests
        // and replies are far smaller.
        if let Ok(ct) = self.cipher().encrypt(&self.nonce(seq).into(), plain) {
            out.extend_from_slice(&ct);
        }
        out
    }

    /// Verifies and decrypts a reply to `seq`.
    ///
    /// # Errors
    ///
    /// Short, another sequence number, or a bad tag.
    pub fn open(&self, seq: u32, body: &[u8]) -> Result<Vec<u8>, DsError> {
        if body.len() < 4 + 16 {
            return Err(DsError::Short(body.len()));
        }
        let (s, ct) = body.split_at(4);
        if s != seq.to_be_bytes() {
            return Err(DsError::Sequence);
        }
        self.cipher()
            .decrypt(&self.nonce(seq).into(), ct)
            .map_err(|_| DsError::Tag)
    }
}

/// A `/ds` reply that is a plaintext JSON refusal instead of ciphertext:
/// its `error_code`. (A ciphertext reply can start with `{` too; only a
/// body that parses with a numeric code counts.)
#[must_use]
pub fn plaintext_error(body: &[u8]) -> Option<i64> {
    if body.first() != Some(&b'{') {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    get_i64(&v, "error_code").filter(|c| *c != 0)
}

/// The session expired or was dropped: hand-shake again.
#[must_use]
pub fn is_session_error(code: i64) -> bool {
    SESSION_ERRORS.contains(&code)
}

#[cfg(test)]
pub(crate) mod verifier {
    //! The device side of the handshake, for the fake network.
    use super::*;

    /// `shareV = y·G + w0·N`.
    pub fn share(w0: &Scalar, y: &Scalar) -> Vec<u8> {
        sec1(&(ProjectivePoint::GENERATOR * y + generator_n() * w0))
    }

    /// Checks the prover's confirmation; returns the device's
    /// confirmation and the session's shared secret.
    pub fn confirm(
        w0: &Scalar,
        w1: &Scalar,
        y: &Scalar,
        share_p: &[u8],
        user_confirm: &[u8],
        ctx: &[u8],
    ) -> Option<(Vec<u8>, [u8; 32])> {
        let x = point(share_p).ok()?;
        let share_v = share(w0, y);
        let base = x - generator_m() * w0;
        let z = sec1(&(base * y));
        let v = sec1(&(ProjectivePoint::GENERATOR * w1 * y));
        let keys = transcript_keys(ctx, (b"", b""), &sec1(&x), &share_v, &z, &v, w0);
        ct_eq(&hmac(&keys.confirm_p, &share_v), user_confirm)
            .then(|| (hmac(&keys.confirm_v, &sec1(&x)), keys.shared))
    }

    /// The device's session (keys from the shared secret).
    pub fn session(shared: [u8; 32], stok: &str, start_seq: u32) -> Session {
        let proof = Proof {
            share: Vec::new(),
            confirm: Vec::new(),
            expected: Vec::new(),
            shared,
        };
        finish(
            &proof,
            &json!({"error_code":0,"result":{"dev_confirm":"","stok":stok,"start_seq":start_seq}}),
            0,
        )
        .expect("empty confirmations match")
    }

    /// A scalar from bytes.
    pub fn scalar(b: [u8; 32]) -> Scalar {
        <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        hex_bytes(&s)
    }

    fn scalar(s: &str) -> Scalar {
        let mut b = [0u8; 32];
        b.copy_from_slice(&h(s));
        verifier::scalar(b)
    }

    /// RFC 9383, Appendix C, `SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256`.
    #[test]
    fn spake2plus_matches_rfc_9383() {
        let w0 = scalar("bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3");
        let w1 = scalar("7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba");
        let x = scalar("d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539");
        let y = scalar("717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3");
        let share_v = h("04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcad
            ea75810fb5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a6843 7b048");
        assert_eq!(verifier::share(&w0, &y), share_v);
        let ctx = b"SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
        let (proof, z, v) = prove_raw(&w0, &w1, &x, &share_v, ctx, (b"client", b"server")).unwrap();
        assert_eq!(
            proof.share,
            h("04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb17330090
               42c15c0c1de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e3 41727")
        );
        assert_eq!(
            z,
            h(
                "04bbfce7dd7f277819c8da21544afb7964705569bdf12fb92aa388059408d5
               0091a0c5f1d3127f56813b5337f9e4e67e2ca633117a4fbd559946ab474356c41839"
            )
        );
        assert_eq!(
            v,
            h(
                "0458bf27c6bca011c9ce1930e8984a797a3419797b936629a5a937cf2f11c8
               b9514b82b993da8a46e664f23db7c01edc87faa530db01c2ee405230b18997f16b68"
            )
        );
        assert_eq!(
            proof.confirm,
            h("926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527")
        );
        assert_eq!(
            proof.expected,
            h("9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68")
        );
        assert_eq!(
            proof.shared.to_vec(),
            h("0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7")
        );
    }

    /// Known answers computed with Node's (OpenSSL) `crypto` from the
    /// algorithm in the Scrypted plugin's `docs/PROTOCOL.md`.
    #[test]
    fn tp_link_derivations_match_known_answers() {
        assert_eq!(
            default_passcode("AA:BB:CC:DD:EE:FF").as_deref(),
            Some("F9F270978BAA582014CFC81E2B5966D92923B7F784DD84FD75429E38CC4EEFC9")
        );
        assert_eq!(default_passcode("AA:BB"), None);
        let salt: Vec<u8> = (0..16).map(|i| 0xa0 + i).collect();
        let (w0, w1) = derive_w("user@example.com/secret", &salt, 1000);
        assert_eq!(
            w0.to_bytes().to_vec(),
            h("13f9ed571d887aa33a5a58c919019e809b304ea0f1cbf4ac1ca0da5a0ad2388a")
        );
        assert_eq!(
            w1.to_bytes().to_vec(),
            h("339b8616e2b6d47d8609a20264abe61f0548037b75ae9b25ebae92d3a2dbcbae")
        );
        assert_eq!(
            context(&[1; 32], &[2; 32]),
            h("c597cc9152238905dce4745e18c986b649f703a29e16e7894ff911464cff835f")
        );
        // Session keys from RFC 9383's K_shared, and one request at seq 7.
        let mut shared = [0u8; 32];
        shared.copy_from_slice(&h(
            "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7",
        ));
        let mut s = verifier::session(shared, "T", 7);
        assert_eq!(s.key.to_vec(), h("e61d62ff36a8af1028699f2284f9e651"));
        assert_eq!(s.nonce.to_vec(), h("432c298e52afc84d29735cca"));
        let plain = br#"{"method":"get_device_info","params":{}}"#;
        let (seq, body) = s.encrypt(plain);
        assert_eq!(seq, 7);
        assert_eq!(
            body,
            h(
                "000000073bc3789fb60d24b7c5747a64b3afcdcdd45c22838a6d9ca009819697e36eb
               ccc7a5888d3efa297e0a9e2bbbac9c22f5b9ba60c8324baf54c"
            )
        );
        assert_eq!(s.open(7, &body).unwrap(), plain);
        assert_eq!(s.open(8, &body), Err(DsError::Sequence));
        let mut bad = body.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(s.open(7, &bad), Err(DsError::Tag));
        assert_eq!(s.encrypt(b"{}").0, 8, "a sequence number is never reused");
        assert!(!format!("{s:?}").contains("e61d"), "keys stay out of Debug");
    }

    #[test]
    fn transcript_encodes_w_like_tp_link() {
        let w = scalar("0000000000000000000000000000000000000000000000000000000000000080");
        assert_eq!(encode_w(&w), vec![0, 0x80]);
        let w = scalar("0000000000000000000000000000000000000000000000000000000000001280");
        assert_eq!(encode_w(&w), vec![0x12, 0x80]);
        assert_eq!(encode_w(&Scalar::ZERO), vec![0]);
        // A 40-byte value wider than the order wraps mod n.
        let n_plus_5 =
            h("0000000000000000ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632556");
        assert_eq!(reduce_wide(&n_plus_5), Scalar::from(5u64));
    }

    #[test]
    fn handshake_messages() {
        let d = parse_discover(&json!({"error_code":0,"result":{"mac":"AA-BB-CC-DD-EE-FF",
            "tpap":{"pake":[2],"tls":0,"port":80,"dac":1,"noc":1}}}))
        .unwrap();
        assert_eq!(d.mac, "AABBCCDDEEFF");
        assert_eq!(Passcode::choose(&d.pake), Some(Passcode::Account));
        assert_eq!(Passcode::choose(&[0, 2]), Some(Passcode::Default));
        assert_eq!(Passcode::choose(&[3]), None);
        assert!(!d.tls);
        let req = register_request(&[0; 32], Passcode::Default, 0);
        assert_eq!(
            req["params"]["username"],
            json!("21232f297a57a5a743894a0e4a801fc3")
        );
        assert_eq!(req["params"]["encryption"], json!(["aes_128_ccm"]));
        assert_eq!(
            register_request(&[0; 32], Passcode::Account, 1)["params"]["username"],
            json!("8C6976E5B5410415BDE908BD4DEE15DFB167A9C873FC4BB8A81F6F2AB448A918")
        );
        let reg = json!({"error_code":0,"result":{"dev_salt":"AAEC","dev_random":"AAEC",
            "dev_share":"AAEC","iterations":1000,"encryption":"aes_128_ccm","cipher_suites":1}});
        assert!(parse_register(&reg).is_ok());
        let mut chacha = reg.clone();
        chacha["result"]["encryption"] = json!("chacha20_poly1305");
        assert!(matches!(
            parse_register(&chacha),
            Err(TpapError::Unsupported(_))
        ));
        // The device picks the PBKDF2 cost: refused outside
        // MIN_ITERATIONS..=MAX_ITERATIONS, naming the count it asked for.
        for (n, ok) in [
            (MIN_ITERATIONS - 1, false),
            (MIN_ITERATIONS, true),
            (MAX_ITERATIONS, true),
            (MAX_ITERATIONS + 1, false),
            (0, false),
        ] {
            let mut r = reg.clone();
            r["result"]["iterations"] = json!(n);
            match parse_register(&r) {
                Ok(p) => assert!(ok && p.iterations == n, "{n}"),
                Err(TpapError::Unsupported(m)) => {
                    assert!(
                        !ok && m.contains(&format!("{n} PBKDF2 iterations")),
                        "{n}: {m}"
                    );
                }
                Err(e) => panic!("{n}: {e}"),
            }
        }
        assert_eq!(MIN_ITERATIONS, 1_000);
        for (k, v) in [
            ("iterations", json!("many")),
            ("encryption", json!(["aes_128_ccm"])),
            ("cipher_suites", json!([2])),
        ] {
            let mut bad = reg.clone();
            bad["result"][k] = v;
            assert!(
                matches!(parse_register(&bad), Err(TpapError::Unsupported(_))),
                "{k}"
            );
        }
        assert!(
            parse_discover(&json!({"result":{"mac":"","tpap":{"pake":[0],"tls":true}}}))
                .unwrap()
                .tls
        );
        assert!(matches!(
            parse_register(&json!({"error_code":-1501})),
            Err(TpapError::Rejected(_))
        ));
        assert_eq!(plaintext_error(br#"{"error_code":-40401}"#), Some(-40401));
        assert_eq!(plaintext_error(b"\x00\x00\x00\x01"), None);
        assert_eq!(plaintext_error(br#"{"error_code":0}"#), None);
        assert!(is_session_error(9999) && !is_session_error(-1));
        assert_eq!(ds_path("abc"), "/stok=abc/ds");
    }

    #[test]
    fn account_passcodes_follow_extra_crypt() {
        assert_eq!(account_passcode(None, "u", "p", "").unwrap(), "u/p");
        let shadow2 = json!({"type":"password_shadow","params":{"passwd_id":2}});
        assert_eq!(
            account_passcode(Some(&shadow2), "u", "secret", "").unwrap(),
            hex_lower(&Sha1::digest(b"secret"))
        );
        let shadow3 = json!({"type":"password_shadow","params":{"passwd_id":3}});
        assert_eq!(
            account_passcode(Some(&shadow3), "u", "p", "aabbccddeeff").unwrap(),
            hex_lower(&Sha1::digest(
                format!("{}_AA:BB:CC:DD:EE:FF", hex_lower(&Md5::digest(b"u"))).as_bytes()
            ))
        );
        let salted =
            json!({"type":"password_sha_with_salt","params":{"sha_name":0,"sha_salt":"c2FsdA=="}});
        assert_eq!(
            account_passcode(Some(&salted), "u", "p", "").unwrap(),
            hex_lower(&Sha256::digest(b"adminsaltp"))
        );
        for bad in [
            json!({"type":"password_shadow","params":{"passwd_id":9}}),
            json!({"type":"rot13"}),
            json!({"type":2}),
            json!({"type":"password_sha_with_salt","params":{}}),
        ] {
            assert!(account_passcode(Some(&bad), "u", "p", "").is_err(), "{bad}");
        }
        assert!(
            account_passcode(Some(&shadow3), "u", "p", "").is_err(),
            "no MAC"
        );
    }

    #[test]
    fn full_handshake_against_the_verifier() {
        let salt = [9u8; 16];
        let (w0, w1) = derive_w("pass", &salt, 10);
        let y = verifier::scalar([3; 32]);
        let reg = Register {
            salt: salt.to_vec(),
            dev_random: vec![2; 32],
            dev_share: verifier::share(&w0, &y),
            iterations: 10,
            extra_crypt: None,
        };
        let proof = prove("pass", &reg, &[1; 32], &[5; 32]).unwrap();
        let ctx = context(&[1; 32], &[2; 32]);
        let (dev_confirm, shared) =
            verifier::confirm(&w0, &w1, &y, &proof.share, &proof.confirm, &ctx).unwrap();
        let reply = json!({"error_code":0,"result":{"dev_confirm":B64.encode(&dev_confirm),
            "stok":"tok","start_seq":3,"expired":7200}});
        let mut s = finish(&proof, &reply, 0).unwrap();
        assert_eq!(s.expires_ms, 7_140_000);
        let dev = verifier::session(shared, "tok", 3);
        let (seq, body) = s.encrypt(b"{}");
        assert_eq!(dev.open(seq, &body).unwrap(), b"{}");
        // The wrong passcode: the device's confirmation doesn't verify.
        let wrong = prove("nope", &reg, &[1; 32], &[5; 32]).unwrap();
        assert!(verifier::confirm(&w0, &w1, &y, &wrong.share, &wrong.confirm, &ctx).is_none());
        assert!(matches!(
            finish(&wrong, &reply, 0),
            Err(TpapError::Rejected(_))
        ));
        assert!(matches!(
            prove("pass", &reg, &[1; 32], &[0; 32]),
            Err(TpapError::Malformed(_))
        ));
        // RFC 9383 section 3.3: an identity share aborts.
        let identity = Register {
            dev_share: vec![0],
            ..reg
        };
        assert!(matches!(
            prove("pass", &identity, &[1; 32], &[5; 32]),
            Err(TpapError::Malformed(_))
        ));
    }
}
