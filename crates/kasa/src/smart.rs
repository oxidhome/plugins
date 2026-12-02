//! One SMART request to a KLAP or TPAP device over [`Net`]: hand-shake
//! when there is no live session, send, and hand-shake once more when the
//! device says the session is gone.
//!
//! Failures keep the H5 split. The command only travels in the last
//! exchange, so anything that fails during a handshake is
//! [`Failure::NotSent`]; a session the device refused (HTTP 403, or a
//! session `error_code`) didn't run the command either and is retried
//! once with a new handshake. Only a request that went out without a
//! usable reply is [`Failure::Sent`].
//!
//! Credentials never go on the wire: KLAP proves them by hash, TPAP by
//! SPAKE2+. They stay out of every message here.

use serde_json::Value;

use crate::platform::{Net, NetError};
use crate::protocol::http::{HttpRequest, HttpResponse, Method};
use crate::protocol::smart::{self, SmartError};
use crate::protocol::tdp::{self, Scheme, Transport};
use crate::protocol::{klap, tpap};

/// Per-exchange timeout. A TPAP handshake is three exchanges and a
/// request one more, so a poll stays well inside the tick budget.
pub const SMART_TIMEOUT_MS: u64 = 3_000;

/// A live session with one device.
#[derive(Debug, Clone)]
pub enum Session {
    Klap(klap::Session),
    Tpap(tpap::Session),
}

impl Session {
    fn expires_ms(&self) -> u64 {
        match self {
            Session::Klap(s) => s.expires_ms,
            Session::Tpap(s) => s.expires_ms,
        }
    }
}

/// Why a request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The request didn't reach the device (connect, handshake, the tick
    /// budget, or a device that refused the session twice).
    NotSent(String),
    /// The device rejected the credentials, or none are configured for an
    /// account-bound device. Nothing ran.
    Auth(String),
    /// The request went out but no usable reply came back.
    Sent(String),
    /// The device answered with an `error_code`.
    Device(SmartError),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NotSent(m) | Failure::Auth(m) | Failure::Sent(m) => f.write_str(m),
            Failure::Device(e) => write!(f, "{e}"),
        }
    }
}

/// Where and how to reach the device, and what to authenticate with.
pub struct Target<'a> {
    pub host: &'a str,
    pub scheme: &'a Scheme,
    /// The configured Kasa account.
    pub account: Option<(&'a str, &'a str)>,
    /// Monotonic time after which no new exchange starts (the tick
    /// budget); `None` outside a tick.
    pub deadline_ms: Option<u64>,
}

/// The session expired, was refused or failed: hand-shake again.
struct Retry(String);

enum SendError {
    Retry(Retry),
    Fail(Failure),
}

fn post(
    target: &Target<'_>,
    path: String,
    content_type: &str,
    body: Vec<u8>,
    cookie: Option<&str>,
) -> HttpRequest {
    let mut headers = vec![("Content-Type".to_string(), content_type.to_string())];
    if let Some(c) = cookie {
        headers.push(("Cookie".into(), format!("{}={c}", klap::SESSION_COOKIE)));
    }
    HttpRequest {
        method: Method::Post,
        host: target.host.to_string(),
        port: target.scheme.port,
        path,
        headers,
        body,
        pin_key: None,
    }
}

const BUDGET: &str = "tick budget used up; retried later";

fn over<N: Net>(net: &N, target: &Target<'_>) -> bool {
    target.deadline_ms.is_some_and(|d| net.monotonic_ms() >= d)
}

fn exchange<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    req: &HttpRequest,
) -> Result<HttpResponse, NetError> {
    if over(net, target) {
        return Err(NetError::NotSent(BUDGET.into()));
    }
    net.http(req, SMART_TIMEOUT_MS)
}

/// One handshake exchange: any failure is "not sent" for the command.
fn step<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    req: &HttpRequest,
    what: &str,
) -> Result<HttpResponse, Failure> {
    let resp = exchange(net, target, req)
        .map_err(|e| Failure::NotSent(format!("{what}: {}", e.message())))?;
    if resp.status != 200 {
        return Err(Failure::NotSent(format!("{what}: HTTP {}", resp.status)));
    }
    Ok(resp)
}

fn json_step<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    body: &Value,
    what: &str,
) -> Result<Value, Failure> {
    let req = post(
        target,
        tpap::LOGIN_PATH.into(),
        "application/json",
        body.to_string().into_bytes(),
        None,
    );
    let resp = step(net, target, &req, what)?;
    serde_json::from_slice(&resp.body).map_err(|_| Failure::NotSent(format!("{what}: not JSON")))
}

/// Sends `request` (a [`smart`] request), hand-shaking as needed. The
/// session in `session` is reused, replaced or dropped. `login_iterations`
/// gets the PBKDF2 iteration count of a TPAP login this call completed,
/// even when the request then fails.
///
/// # Errors
///
/// See [`Failure`].
pub fn call<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    session: &mut Option<Session>,
    request: &Value,
    login_iterations: &mut Option<u32>,
) -> Result<Value, Failure> {
    let now = net.monotonic_ms();
    if session.as_ref().is_some_and(|s| now >= s.expires_ms()) {
        *session = None;
    }
    loop {
        let fresh = session.is_none();
        if fresh {
            *session = Some(handshake(net, target, login_iterations)?);
        }
        match send(net, target, session, request) {
            Ok(v) => return Ok(v),
            Err(SendError::Fail(f)) => {
                if matches!(f, Failure::Sent(_)) {
                    // Lost in flight: the session's state is unknown.
                    *session = None;
                }
                return Err(f);
            }
            // Dropped before the next login, so a failed login leaves no
            // session behind (and the caller's login backoff applies).
            Err(SendError::Retry(Retry(why))) => {
                *session = None;
                if fresh {
                    return Err(Failure::NotSent(format!(
                        "a new session was refused: {why}"
                    )));
                }
                // The old session is gone (expired early, the device
                // rebooted): the command didn't run, so a new session may
                // carry it, once.
            }
        }
    }
}

fn handshake<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    login_iterations: &mut Option<u32>,
) -> Result<Session, Failure> {
    match target.scheme.transport {
        Transport::Klap { v2 } => klap_handshake(net, target, v2).map(Session::Klap),
        Transport::Tpap => tpap_handshake(net, target).map(|(s, n)| {
            *login_iterations = Some(n);
            Session::Tpap(s)
        }),
    }
}

/// The configured account (and its email lowercased, which the Kasa app
/// sometimes binds), then the factory defaults.
fn klap_candidates<'a>(
    account: Option<(&'a str, &'a str)>,
    lower: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut c = Vec::new();
    if let Some((u, p)) = account {
        c.push((u, p));
        if lower != u {
            c.push((lower, p));
        }
    }
    c.extend(klap::DEFAULT_CREDENTIALS);
    c
}

fn klap_handshake<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    v2: bool,
) -> Result<klap::Session, Failure> {
    let mut local = [0u8; klap::SEED_LEN];
    net.random(&mut local);
    let r1 = step(
        net,
        target,
        &post(
            target,
            klap::HANDSHAKE1_PATH.into(),
            "application/octet-stream",
            local.to_vec(),
            None,
        ),
        "KLAP handshake1",
    )?;
    if r1.body.len() != klap::SEED_LEN + 32 {
        return Err(Failure::NotSent(format!(
            "KLAP handshake1: {}-byte reply",
            r1.body.len()
        )));
    }
    let (remote, server) = r1.body.split_at(klap::SEED_LEN);
    let cookies = r1
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str());
    let (cookie, timeout_s) = klap::parse_cookie(cookies)
        .ok_or_else(|| Failure::NotSent("KLAP handshake1: no session cookie".into()))?;
    let lower = target
        .account
        .map_or_default(|(u, _)| u.trim().to_ascii_lowercase());
    let candidates = klap_candidates(target.account, &lower);
    // The advertised version first; a device that answers the other one
    // is still recognized (the check is local).
    let (v2, auth) = [v2, !v2]
        .into_iter()
        .find_map(|v| {
            klap::match_credentials(v, &local, remote, server, &candidates).map(|(_, a)| (v, a))
        })
        .ok_or_else(|| {
            Failure::Auth(
                "KLAP: the device is bound to a Kasa account other than kasa_username \
                 (or none is configured)"
                    .into(),
            )
        })?;
    step(
        net,
        target,
        &post(
            target,
            klap::HANDSHAKE2_PATH.into(),
            "application/octet-stream",
            klap::client_hash(v2, &local, remote, &auth).to_vec(),
            Some(&cookie),
        ),
        "KLAP handshake2",
    )?;
    Ok(klap::Session::new(
        &local,
        remote,
        &auth,
        cookie,
        timeout_s,
        net.monotonic_ms(),
    ))
}

fn tpap_failure(what: &str, e: tpap::TpapError) -> Failure {
    match e {
        tpap::TpapError::Rejected(m) => Failure::Auth(format!("{what}: {m}")),
        e => Failure::NotSent(format!("{what}: {e}")),
    }
}

/// The configured account for a device bound to one, with the email
/// spelled as the device's `owner` hash has it (as configured, or
/// lowercased). Refused when the hash names another account, or is
/// missing.
fn bound_account<'a>(target: &Target<'a>) -> Result<(String, &'a str), Failure> {
    let (user, pass) = target.account.ok_or_else(|| {
        Failure::Auth(
            "TPAP: the device is bound to a Kasa account; set kasa_username and kasa_password"
                .into(),
        )
    })?;
    let lower = user.trim().to_ascii_lowercase();
    match &target.scheme.owner {
        // Bound devices name their account in discovery; one that asks for
        // the account without naming it isn't sent a proof of it.
        None => Err(Failure::Auth(
            "TPAP: the device asks for a Kasa account but names none".into(),
        )),
        Some(o) if o.eq_ignore_ascii_case(&tdp::owner_of(user)) => Ok((user.to_string(), pass)),
        Some(o) if o.eq_ignore_ascii_case(&tdp::owner_of(&lower)) => Ok((lower, pass)),
        Some(_) => Err(Failure::Auth(
            "TPAP: the device is bound to a Kasa account other than kasa_username".into(),
        )),
    }
}

/// The session and the PBKDF2 iteration count the device asked for.
fn tpap_handshake<N: Net>(
    net: &mut N,
    target: &Target<'_>,
) -> Result<(tpap::Session, u32), Failure> {
    let disc = json_step(net, target, &tpap::discover_request(), "TPAP discover")?;
    let disc = tpap::parse_discover(&disc).map_err(|e| tpap_failure("TPAP discover", e))?;
    if disc.tls {
        return Err(Failure::NotSent(
            "TPAP over TLS is not supported (no observed device asks for it)".into(),
        ));
    }
    let passcode = tpap::Passcode::choose(&disc.pake).ok_or_else(|| {
        let offered: Vec<i64> = disc.pake.iter().take(8).copied().collect();
        Failure::NotSent(format!("TPAP: no supported passcode type in {offered:?}"))
    })?;
    // Checked before `pake_register`: a passcode the device can't take
    // must not count toward its lockout. The account passcode is derived
    // once `pake_register` names its `extra_crypt`.
    let default = match passcode {
        tpap::Passcode::Default => Ok(tpap::default_passcode(&disc.mac)
            .ok_or_else(|| Failure::NotSent("TPAP discover: no MAC".into()))?),
        tpap::Passcode::Account => Err(bound_account(target)?),
    };
    let mut user_random = [0u8; 32];
    net.random(&mut user_random);
    let reg = json_step(
        net,
        target,
        &tpap::register_request(&user_random, passcode, disc.user_hash_type),
        "TPAP pake_register",
    )?;
    let reg = tpap::parse_register(&reg).map_err(|e| tpap_failure("TPAP pake_register", e))?;
    let secret = match default {
        Ok(s) => s,
        Err((user, pass)) => {
            tpap::account_passcode(reg.extra_crypt.as_ref(), &user, pass, &disc.mac)
                .map_err(|e| tpap_failure("TPAP pake_register", e))?
        }
    };
    // PBKDF2 and the curve math are the slow part: not past the budget.
    if over(net, target) {
        return Err(Failure::NotSent(BUDGET.into()));
    }
    let mut x = [0u8; 32];
    net.random(&mut x);
    let proof = tpap::prove(&secret, &reg, &user_random, &x)
        .map_err(|e| tpap_failure("TPAP pake_register", e))?;
    let share = json_step(net, target, &tpap::share_request(&proof), "TPAP pake_share")?;
    tpap::finish(&proof, &share, net.monotonic_ms())
        .map_err(|e| tpap_failure("TPAP pake_share", e))
        .map(|s| (s, reg.iterations))
}

/// A transport failure on the request itself.
fn sent_or_not(e: &NetError) -> Failure {
    if e.maybe_sent() {
        Failure::Sent(e.message().to_string())
    } else {
        Failure::NotSent(e.message().to_string())
    }
}

fn reply(plain: &[u8]) -> Result<Value, SendError> {
    match smart::parse_reply(plain) {
        Ok(v) => Ok(v),
        Err(SmartError::Device(c)) if tpap::is_session_error(c) => {
            Err(SendError::Retry(Retry(format!("session error_code {c}"))))
        }
        Err(SmartError::Malformed) => Err(SendError::Fail(Failure::Sent(
            "malformed SMART reply".into(),
        ))),
        Err(e) => Err(SendError::Fail(Failure::Device(e))),
    }
}

fn send<N: Net>(
    net: &mut N,
    target: &Target<'_>,
    session: &mut Option<Session>,
    request: &Value,
) -> Result<Value, SendError> {
    let plain = request.to_string().into_bytes();
    let fail = |f| Err(SendError::Fail(f));
    // Before a sequence number is used up, so a healthy session survives
    // to the next tick.
    if over(net, target) {
        return fail(Failure::NotSent(BUDGET.into()));
    }
    match session {
        Some(Session::Klap(s)) => {
            let (seq, body) = s.encrypt(&plain);
            let cookie = s.cookie.clone();
            let req = post(
                target,
                klap::request_path(seq),
                "application/octet-stream",
                body,
                Some(&cookie),
            );
            let resp = match exchange(net, target, &req) {
                Ok(r) => r,
                Err(e) => return fail(sent_or_not(&e)),
            };
            match resp.status {
                200 => {}
                403 => {
                    return Err(SendError::Retry(Retry(
                        "KLAP session expired (HTTP 403)".into(),
                    )));
                }
                s => return fail(Failure::Sent(format!("KLAP request: HTTP {s}"))),
            }
            match s.open(seq, &resp.body) {
                Ok(p) => reply(&p),
                Err(e) => fail(Failure::Sent(e.to_string())),
            }
        }
        Some(Session::Tpap(s)) => {
            // The sequence number is used up even if the request fails, so
            // a (key, nonce) pair never encrypts twice.
            let (seq, body) = s.encrypt(&plain);
            let req = post(
                target,
                tpap::ds_path(&s.stok),
                "application/octet-stream",
                body,
                None,
            );
            let result = exchange(net, target, &req);
            let resp = match result {
                Ok(r) => r,
                Err(e) => {
                    *session = None;
                    return fail(sent_or_not(&e));
                }
            };
            if resp.status == 403 {
                return Err(SendError::Retry(Retry(
                    "TPAP session expired (HTTP 403)".into(),
                )));
            }
            if resp.status != 200 {
                *session = None;
                return fail(Failure::Sent(format!("TPAP request: HTTP {}", resp.status)));
            }
            if let Some(code) = tpap::plaintext_error(&resp.body) {
                // Refused in plaintext: the device didn't decrypt it.
                if tpap::is_session_error(code) {
                    return Err(SendError::Retry(Retry(format!(
                        "TPAP session error_code {code}"
                    ))));
                }
                *session = None;
                return fail(Failure::Device(SmartError::Device(code)));
            }
            match s.open(seq, &resp.body) {
                Ok(p) => reply(&p),
                Err(e) => {
                    *session = None;
                    fail(Failure::Sent(e.to_string()))
                }
            }
        }
        None => fail(Failure::NotSent("no session".into())),
    }
}
