//! Test doubles: a recording [`Host`] and a [`Net`] with simulated Kasa
//! devices behind it (smart-home devices on TCP/UDP 9999, KLAP and TPAP
//! devices on UDP 20002 and HTTP 80, cameras on LINKIE2 and the stream
//! port).

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value as Json, json};

use crate::platform::{ByteStream, Host, LocalNetwork, Net, NetError, PipeSink, UdpRecv};
use crate::protocol::http::{HttpRequest, HttpResponse};
use crate::protocol::tdp::{self, Transport};
use crate::protocol::{cipher, iot, klap, linkie, tpap};
use oxidhome_sdk::bindings::oxidhome::plugin::devices::{CommandResult, DeviceInfo};
use oxidhome_sdk::bindings::oxidhome::plugin::logging::Level;
use oxidhome_sdk::bindings::oxidhome::plugin::types::{Error, KeyValue, Value};

/// One published state event.
#[derive(Debug, Clone)]
pub struct Published {
    pub device: String,
    pub capability: String,
    pub fields: Vec<KeyValue>,
}

impl Published {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields
            .iter()
            .find(|kv| kv.key == key)
            .map(|kv| &kv.value)
    }
}

/// Packets written into one pipe.
pub type PipeLog = Rc<RefCell<(Vec<Vec<u8>>, bool)>>;

/// A recording host.
#[derive(Default)]
pub struct FakeHost {
    pub config: HashMap<String, Value>,
    pub storage: HashMap<String, Value>,
    pub devices: Vec<(String, DeviceInfo)>,
    pub updates: Vec<(String, DeviceInfo)>,
    pub events: Vec<Published>,
    pub completed: Vec<(String, CommandResult)>,
    pub blobs: Vec<(String, Vec<u8>, String)>,
    pub logs: Vec<(Level, String)>,
    /// Pipe writers taken: device, track and what was written.
    pub pipes: Vec<(String, u8, PipeLog)>,
    /// Refuse taking pipe writers with this.
    pub refuse_pipes: Option<Error>,
    /// Fail every pipe write with this.
    pub fail_pipe_writes: Option<Error>,
    pub fail_publish: bool,
    pub fail_storage_get: bool,
    pub refuse_register: bool,
    /// Last device id handed out; ids aren't reused after a removal.
    pub seq: usize,
}

impl FakeHost {
    pub fn with_config(pairs: &[(&str, Value)]) -> Self {
        Self {
            config: pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
            ..Self::default()
        }
    }

    /// The registered info of a local id.
    pub fn device(&self, local_id: &str) -> Option<&(String, DeviceInfo)> {
        self.devices.iter().find(|(_, d)| d.local_id == local_id)
    }

    /// Events for one device and capability.
    pub fn events_for(&self, device: &str, capability: &str) -> Vec<&Published> {
        self.events
            .iter()
            .filter(|e| e.device == device && e.capability == capability)
            .collect()
    }
}

struct FakePipe(PipeLog, Option<Error>);

impl PipeSink for FakePipe {
    fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Some(e) = &self.1 {
            return Err(e.clone());
        }
        self.0.borrow_mut().0.push(data.to_vec());
        Ok(())
    }
    fn close(&mut self) {
        self.0.borrow_mut().1 = true;
    }
}

impl Host for FakeHost {
    fn register_device(&mut self, info: DeviceInfo) -> Result<String, Error> {
        if self.refuse_register {
            return Err(Error::PermissionDenied("device quota".into()));
        }
        self.seq += 1;
        let id = format!("dev-{}", self.seq);
        self.devices.push((id.clone(), info));
        Ok(id)
    }
    fn remove_device(&mut self, id: &str) -> Result<(), Error> {
        self.devices.retain(|(i, _)| i != id);
        Ok(())
    }
    fn update_device(&mut self, id: &str, info: DeviceInfo) -> Result<(), Error> {
        self.updates.push((id.to_string(), info.clone()));
        if let Some(d) = self.devices.iter_mut().find(|(i, _)| i == id) {
            d.1 = info;
        }
        Ok(())
    }
    fn publish_state(
        &mut self,
        device: &str,
        capability: &str,
        fields: Vec<KeyValue>,
        _unix_ms: u64,
    ) -> Result<(), Error> {
        if self.fail_publish {
            return Err(Error::Internal("publish failed".into()));
        }
        self.events.push(Published {
            device: device.to_string(),
            capability: capability.to_string(),
            fields,
        });
        Ok(())
    }
    fn complete_command(&mut self, id: &str, result: CommandResult) -> Result<(), Error> {
        self.completed.push((id.to_string(), result));
        Ok(())
    }
    fn config(&mut self, key: &str) -> Option<Value> {
        self.config.get(key).cloned()
    }
    fn storage_get(&mut self, key: &str) -> Result<Option<Value>, Error> {
        if self.fail_storage_get {
            return Err(Error::Unavailable("storage down".into()));
        }
        Ok(self.storage.get(key).cloned())
    }
    fn storage_set(&mut self, key: &str, value: Value) -> Result<(), Error> {
        self.storage.insert(key.to_string(), value);
        Ok(())
    }
    fn storage_delete(&mut self, key: &str) -> Result<(), Error> {
        self.storage.remove(key);
        Ok(())
    }
    fn blob_write(&mut self, name: &str, data: Vec<u8>, mime: &str) -> Result<String, Error> {
        self.blobs.push((name.to_string(), data, mime.to_string()));
        Ok(format!("blob-{}", self.blobs.len()))
    }
    fn log(&mut self, level: Level, message: &str) {
        self.logs.push((level, message.to_string()));
    }
    fn pipe(&mut self, device: &str, track: u8) -> Result<Box<dyn PipeSink>, Error> {
        if let Some(e) = &self.refuse_pipes {
            return Err(e.clone());
        }
        let log = PipeLog::default();
        self.pipes.push((device.to_string(), track, log.clone()));
        Ok(Box::new(FakePipe(log, self.fail_pipe_writes.clone())))
    }
}

/// A simulated smart-home device: its `get_sysinfo` object plus meters.
#[derive(Debug, Clone)]
pub struct FakeIot {
    pub sysinfo: Json,
    pub realtime: Option<Json>,
    /// Fail the next exchanges with this error.
    pub fail: Option<NetError>,
    /// Answer every write with this `err_code`.
    pub err_code: i64,
    /// Requests received (decoded JSON).
    pub requests: Vec<Json>,
}

impl FakeIot {
    pub fn new(sysinfo: Json) -> Self {
        Self {
            sysinfo,
            realtime: None,
            fail: None,
            err_code: 0,
            requests: Vec::new(),
        }
    }

    fn handle(&mut self, req: &Json) -> Json {
        self.requests.push(req.clone());
        let child_ids: Vec<String> = req
            .pointer("/context/child_ids")
            .and_then(Json::as_array)
            .map_or_default(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            });
        let mut out = serde_json::Map::new();
        for (module, methods) in req.as_object().into_iter().flatten() {
            if module == "context" {
                continue;
            }
            let mut mo = serde_json::Map::new();
            for (method, args) in methods.as_object().into_iter().flatten() {
                mo.insert(
                    method.clone(),
                    self.method(module, method, args, &child_ids),
                );
            }
            out.insert(module.clone(), Json::Object(mo));
        }
        Json::Object(out)
    }

    fn method(&mut self, module: &str, method: &str, args: &Json, child_ids: &[String]) -> Json {
        let ok = |mut v: Json| {
            v["err_code"] = json!(0);
            v
        };
        let code = self.err_code;
        let write = |me: &mut Self, f: &dyn Fn(&mut Json)| {
            // `i64::MIN` simulates a write that landed but whose
            // acknowledgement came back without `err_code`.
            if code == 0 || code == i64::MIN {
                f(&mut me.sysinfo);
            }
            if code == i64::MIN {
                json!({})
            } else {
                json!({ "err_code": code })
            }
        };
        match (module, method) {
            ("system", "get_sysinfo") => ok(self.sysinfo.clone()),
            ("system", "set_relay_state") => {
                let s = args["state"].clone();
                if child_ids.is_empty() {
                    write(self, &|si| si["relay_state"] = s.clone())
                } else {
                    let ids = child_ids.to_vec();
                    write(self, &|si| {
                        for c in si["children"].as_array_mut().into_iter().flatten() {
                            let id = c["id"].as_str().unwrap_or_default().to_string();
                            if ids.contains(&id) {
                                c["state"] = s.clone();
                            }
                        }
                    })
                }
            }
            ("system", "set_led_off") => {
                let off = args["off"].clone();
                write(self, &|si| si["led_off"] = off.clone())
            }
            (iot::module::DIMMER, "set_brightness") => {
                let b = args["brightness"].clone();
                write(self, &|si| si["brightness"] = b.clone())
            }
            (iot::module::LIGHTING, "transition_light_state") => {
                let a = args.clone();
                write(self, &|si| {
                    for (k, v) in a.as_object().into_iter().flatten() {
                        if k != "ignore_default" && k != "transition_period" {
                            si["light_state"][k] = v.clone();
                        }
                    }
                })
            }
            (iot::module::EMETER, "get_realtime") => match &self.realtime {
                Some(r) => ok(r.clone()),
                None => json!({ "err_code": -1, "err_msg": "module not support" }),
            },
            (iot::module::TIME, "get_time") => ok(json!({ "year": 2026, "month": 3, "mday": 2 })),
            (iot::module::EMETER, "get_daystat") => ok(json!({ "day_list": [
                { "year": 2026, "month": 3, "day": 2, "energy_wh": 120 },
                { "year": 2026, "month": 3, "day": 1, "energy_wh": 80 },
            ]})),
            (iot::module::EMETER, "get_monthstat") => ok(json!({ "month_list": [
                { "year": 2026, "month": 3, "energy_wh": 200 },
            ]})),
            _ => json!({ "err_code": -2, "err_msg": "member not support" }),
        }
    }
}

/// The device side of a KLAP or TPAP session.
#[derive(Debug, Clone)]
enum ServerSession {
    Klap(klap::Session),
    Tpap(tpap::Session),
}

/// A pending KLAP or TPAP login on the device.
#[derive(Debug, Clone)]
enum Login {
    Klap {
        local: Vec<u8>,
        remote: Vec<u8>,
        auth: Vec<u8>,
        cookie: String,
    },
    Tpap {
        w0: p256::Scalar,
        w1: p256::Scalar,
        y: p256::Scalar,
        ctx: Vec<u8>,
    },
}

/// A simulated KLAP or TPAP device (KS205, KS225, EP40M): UDP 20002 and
/// SMART JSON over HTTP port 80.
#[derive(Debug, Clone)]
pub struct FakeSmart {
    pub transport: Transport,
    /// The TDP discovery result (`device_id`, `device_model`, …).
    pub discovery: Json,
    /// `get_device_info`.
    pub info: Json,
    /// `get_child_device_list` entries.
    pub children: Vec<Json>,
    pub led_rule: String,
    /// The Kasa account the device is bound to; `None`: factory defaults
    /// (KLAP) or the MAC-derived passcode (TPAP).
    pub account: Option<(String, String)>,
    /// Fail the next exchanges with this error.
    pub fail: Option<NetError>,
    /// Answer every write with this `error_code`.
    pub err_code: i64,
    /// Name the bound account (`owner`) in discovery replies.
    pub report_owner: bool,
    /// SMART requests received (decrypted).
    pub requests: Vec<Json>,
    /// Completed logins.
    pub handshakes: usize,
    /// Failed TPAP logins (the real device locks out after 15).
    pub rejected: usize,
    /// PBKDF2 iterations the TPAP device asks for in `pake_register`.
    pub iterations: u32,
    /// TPAP `pake_share` requests received.
    pub shares: usize,
    /// Answer this many TPAP `/ds` requests with a session `error_code`.
    pub refuse_ds: usize,
    login: Option<Login>,
    session: Option<ServerSession>,
}

impl FakeSmart {
    pub fn new(transport: Transport, discovery: Json, info: Json) -> Self {
        Self {
            transport,
            discovery,
            info,
            children: Vec::new(),
            led_rule: "always".into(),
            account: None,
            fail: None,
            err_code: 0,
            report_owner: true,
            requests: Vec::new(),
            handshakes: 0,
            rejected: 0,
            iterations: tpap::MIN_ITERATIONS,
            shares: 0,
            refuse_ds: 0,
            login: None,
            session: None,
        }
    }

    /// The device forgets the session (it expired or the device rebooted).
    pub fn expire_session(&mut self) {
        self.session = None;
    }

    fn mac(&self) -> String {
        self.info["mac"].as_str().unwrap_or_default().to_string()
    }

    fn discovery_reply(&self) -> Vec<u8> {
        let mut r = self.discovery.clone();
        r["mgt_encrypt_schm"]["encrypt_type"] = json!(match self.transport {
            Transport::Klap { .. } => "KLAP",
            Transport::Tpap => "TPAP",
        });
        r["mgt_encrypt_schm"]["lv"] = json!(match self.transport {
            Transport::Klap { v2: false } => 1,
            _ => 2,
        });
        r["mgt_encrypt_schm"]["http_port"] = json!(80);
        if let Some((user, _)) = self.account.as_ref().filter(|_| self.report_owner) {
            r["owner"] = json!(tdp::owner_of(user));
        }
        tdp::packet(
            json!({ "result": r, "error_code": 0 })
                .to_string()
                .as_bytes(),
            1,
        )
    }

    fn handle(&mut self, req: &HttpRequest, now_ms: u64) -> HttpResponse {
        let resp = |status: u16, body: Vec<u8>| HttpResponse {
            status,
            headers: Vec::new(),
            body,
        };
        let path = req.path.as_str();
        match (self.transport, path) {
            (Transport::Klap { v2 }, klap::HANDSHAKE1_PATH) => {
                let (user, pass) = self.account.clone().unwrap_or_else(|| {
                    let (u, p) = klap::DEFAULT_CREDENTIALS[0];
                    (u.to_string(), p.to_string())
                });
                let auth = klap::auth_hash(v2, &user, &pass);
                let remote: Vec<u8> = (0x10..0x20).collect();
                let mut body = remote.clone();
                body.extend_from_slice(&klap::server_hash(v2, &req.body, &remote, &auth));
                let cookie = format!("C{}", self.handshakes);
                self.login = Some(Login::Klap {
                    local: req.body.clone(),
                    remote,
                    auth,
                    cookie: cookie.clone(),
                });
                HttpResponse {
                    status: 200,
                    headers: vec![(
                        "Set-Cookie".into(),
                        format!("{}={cookie};TIMEOUT=86400", klap::SESSION_COOKIE),
                    )],
                    body,
                }
            }
            (Transport::Klap { v2 }, klap::HANDSHAKE2_PATH) => {
                let Some(Login::Klap {
                    local,
                    remote,
                    auth,
                    cookie,
                }) = self.login.take()
                else {
                    return resp(400, Vec::new());
                };
                let sent = req.header("Cookie").unwrap_or_default();
                if sent != format!("{}={cookie}", klap::SESSION_COOKIE)
                    || req.body != klap::client_hash(v2, &local, &remote, &auth)
                {
                    return resp(403, Vec::new());
                }
                self.handshakes += 1;
                self.session = Some(ServerSession::Klap(klap::Session::new(
                    &local,
                    &remote,
                    &auth,
                    cookie,
                    Some(86_400),
                    now_ms,
                )));
                resp(200, Vec::new())
            }
            (Transport::Klap { .. }, p) if p.starts_with("/app/request?seq=") => {
                let Some(ServerSession::Klap(s)) = self.session.clone() else {
                    return resp(403, Vec::new());
                };
                let seq: i32 = p["/app/request?seq=".len()..].parse().expect("seq");
                let plain = s.open(seq, &req.body).expect("a valid KLAP request");
                let reply = self.smart(&plain);
                resp(200, s.seal(seq, &reply))
            }
            (Transport::Tpap, tpap::LOGIN_PATH) => {
                let v: Json = serde_json::from_slice(&req.body).expect("JSON login");
                let reply = self.tpap_login(&v);
                resp(200, reply.to_string().into_bytes())
            }
            (Transport::Tpap, p) if p.starts_with("/stok=") && self.refuse_ds > 0 => {
                self.refuse_ds -= 1;
                resp(200, br#"{"error_code":-40401}"#.to_vec())
            }
            (Transport::Tpap, p) if p.starts_with("/stok=") => {
                let Some(ServerSession::Tpap(s)) = self.session.clone() else {
                    return resp(200, br#"{"error_code":-40401}"#.to_vec());
                };
                if p != tpap::ds_path(&s.stok) {
                    return resp(200, br#"{"error_code":-40401}"#.to_vec());
                }
                let seq = u32::from_be_bytes(req.body[..4].try_into().expect("seq"));
                let plain = s.open(seq, &req.body).expect("a valid TPAP request");
                let reply = self.smart(&plain);
                resp(200, s.seal(seq, &reply))
            }
            _ => resp(404, Vec::new()),
        }
    }

    fn tpap_login(&mut self, v: &Json) -> Json {
        let p = &v["params"];
        match p["sub_method"].as_str().unwrap_or_default() {
            "discover" => json!({"error_code": 0, "result": {
                "mac": self.mac(),
                "tpap": {"pake": [if self.account.is_some() { 2 } else { 0 }], "tls": 0, "port": 80,
                    "user_hash_type": 0}}}),
            "pake_register" => {
                let passcode = match &self.account {
                    Some((u, pw)) => format!("{u}/{pw}"),
                    None => tpap::default_passcode(&self.mac()).expect("MAC"),
                };
                let salt = [7u8; 16];
                let (w0, w1) = tpap::derive_w(&passcode, &salt, self.iterations);
                let y = tpap::verifier::scalar([3; 32]);
                let user_random = B64
                    .decode(p["user_random"].as_str().unwrap_or_default())
                    .expect("user_random");
                let dev_random = [2u8; 32];
                self.login = Some(Login::Tpap {
                    w0,
                    w1,
                    y,
                    ctx: tpap::context(&user_random, &dev_random),
                });
                json!({"error_code": 0, "result": {
                    "dev_salt": B64.encode(salt), "dev_random": B64.encode(dev_random),
                    "dev_share": B64.encode(tpap::verifier::share(&w0, &y)),
                    "iterations": self.iterations, "encryption": "aes_128_ccm", "cipher_suites": 1}})
            }
            "pake_share" => {
                self.shares += 1;
                let Some(Login::Tpap { w0, w1, y, ctx }) = self.login.take() else {
                    return json!({"error_code": -1});
                };
                let b = |k: &str| {
                    B64.decode(p[k].as_str().unwrap_or_default())
                        .unwrap_or_default()
                };
                let Some((confirm, shared)) = tpap::verifier::confirm(
                    &w0,
                    &w1,
                    &y,
                    &b("user_share"),
                    &b("user_confirm"),
                    &ctx,
                ) else {
                    self.rejected += 1;
                    return json!({"error_code": -1501});
                };
                self.handshakes += 1;
                let stok = format!("tok{}", self.handshakes);
                self.session = Some(ServerSession::Tpap(tpap::verifier::session(
                    shared, &stok, 1,
                )));
                json!({"error_code": 0, "result": {"dev_confirm": B64.encode(confirm), "stok": stok,
                    "start_seq": 1, "expired": 3600}})
            }
            _ => json!({"error_code": -1002}),
        }
    }

    /// One SMART request → reply JSON bytes.
    fn smart(&mut self, plain: &[u8]) -> Vec<u8> {
        let req: Json = serde_json::from_slice(plain).expect("SMART JSON");
        self.requests.push(req.clone());
        self.method(&req).to_string().into_bytes()
    }

    fn method(&mut self, req: &Json) -> Json {
        let params = &req["params"];
        let ok = |result: Json| json!({ "error_code": 0, "result": result });
        let write = self.err_code;
        match req["method"].as_str().unwrap_or_default() {
            "get_device_info" => ok(self.info.clone()),
            "get_led_info" => ok(json!({ "led_rule": self.led_rule, "led_status": true })),
            "get_child_device_list" => ok(json!({
                "child_device_list": self.children, "start_index": 0, "sum": self.children.len()
            })),
            _ if write != 0 => json!({ "error_code": write }),
            "set_device_info" => {
                for (k, v) in params.as_object().into_iter().flatten() {
                    self.info[k] = v.clone();
                }
                json!({ "error_code": 0 })
            }
            "set_led_info" => {
                self.led_rule = params["led_rule"].as_str().unwrap_or_default().to_string();
                json!({ "error_code": 0 })
            }
            "control_child" => {
                let id = params["device_id"].clone();
                let inner = &params["requestData"];
                let Some(c) = self.children.iter_mut().find(|c| c["device_id"] == id) else {
                    return json!({ "error_code": -1008 });
                };
                for (k, v) in inner["params"].as_object().into_iter().flatten() {
                    c[k] = v.clone();
                }
                ok(json!({ "responseData": { "error_code": 0 } }))
            }
            _ => json!({ "error_code": -1002 }),
        }
    }
}

/// A simulated camera.
#[derive(Debug, Clone, Default)]
pub struct FakeCam {
    /// On/off values by full module name.
    pub values: HashMap<String, String>,
    pub ptz: bool,
    pub moving: bool,
    /// Answer every call with this HTTP status instead.
    pub status: Option<u16>,
    /// Override the `err_code` of writes.
    pub write_err: Option<i64>,
    pub fail: Option<NetError>,
    /// `(module, method, args)` of every call.
    pub calls: Vec<(String, String, Json)>,
    /// The live stream body, served in chunks.
    pub stream: Vec<Vec<u8>>,
    /// Fail opening the live stream with this.
    pub stream_fail: Option<NetError>,
    /// Live stream opens tried.
    pub stream_opens: usize,
    pub jpeg: Vec<u8>,
    pub auth_seen: Vec<String>,
    /// `(port, pin key)` of every request.
    pub pins_seen: Vec<(u16, Option<String>)>,
}

impl FakeCam {
    /// A camera with LED, siren and camera-enable (no spotlight).
    pub fn basic() -> Self {
        let mut values = HashMap::new();
        for (m, v) in [("led", "on"), ("siren", "off"), ("switch", "on")] {
            values.insert(format!("{}{m}", linkie::MODULE_PREFIX), v.to_string());
        }
        Self {
            values,
            jpeg: vec![0xff, 0xd8, 0xff, 0xe0, 1, 2, 3],
            ..Self::default()
        }
    }

    fn handle(&mut self, req: &Json) -> Json {
        let mut out = serde_json::Map::new();
        for (module, methods) in req.as_object().into_iter().flatten() {
            if module == "context" {
                continue;
            }
            let mut mo = serde_json::Map::new();
            for (method, args) in methods.as_object().into_iter().flatten() {
                self.calls
                    .push((module.clone(), method.clone(), args.clone()));
                mo.insert(method.clone(), self.method(module, method, args));
            }
            out.insert(module.clone(), Json::Object(mo));
        }
        Json::Object(out)
    }

    fn method(&mut self, module: &str, method: &str, args: &Json) -> Json {
        let short = module.strip_prefix(linkie::MODULE_PREFIX).unwrap_or(module);
        let off = self
            .values
            .get(&format!("{}switch", linkie::MODULE_PREFIX))
            .map(String::as_str)
            == Some("off");
        match (short, method) {
            ("ptz", "get_capability") if self.ptz => {
                json!({ "err_code": 0, "max_x": 360, "max_y": 120 })
            }
            ("ptz", "get_all_preset") if self.ptz => {
                json!({ "err_code": 0, "preset_attr": [{ "index": 1, "name": "Door" }] })
            }
            ("ptz", _) if self.ptz => json!({ "err_code": self.write_err.unwrap_or(0) }),
            ("vod", "get_detect_event_state") if off => {
                json!({ "err_code": linkie::err::CAMERA_OFF })
            }
            ("vod", "get_detect_event_state") => json!({ "err_code": 0, "is_moving": self.moving }),
            ("system", "set_reboot") => json!({ "err_code": self.write_err.unwrap_or(0) }),
            _ => match self.values.get_mut(module) {
                Some(v) if method.starts_with("get_") => json!({ "err_code": 0, "value": v }),
                Some(v) if method.starts_with("set_") => {
                    let code = self.write_err.unwrap_or(0);
                    if code == 0 {
                        *v = args["value"].as_str().unwrap_or_default().to_string();
                    }
                    json!({ "err_code": code })
                }
                _ => json!({ "err_code": linkie::err::UNSUPPORTED }),
            },
        }
    }
}

struct FakeStream(VecDeque<Vec<u8>>);

impl ByteStream for FakeStream {
    fn read_available(&mut self, _max: usize) -> Result<Vec<u8>, NetError> {
        self.0
            .pop_front()
            .ok_or_else(|| NetError::Sent("stream closed".into()))
    }
}

/// The simulated network.
#[derive(Default)]
pub struct FakeNet {
    pub iot: HashMap<Ipv4Addr, FakeIot>,
    pub smart: HashMap<Ipv4Addr, FakeSmart>,
    pub cams: HashMap<Ipv4Addr, FakeCam>,
    pub udp_open: bool,
    /// Refuse sends to `255.255.255.255` (no rule names it, or the
    /// network drops it).
    pub refuse_broadcast: bool,
    /// The host's interface networks the grant covers.
    pub local_nets: Vec<LocalNetwork>,
    /// Unicast sends to these fail (the host refused them).
    pub refuse_to: Vec<Ipv4Addr>,
    pub udp_sent: Vec<SocketAddrV4>,
    pub udp_inbox: VecDeque<(Ipv4Addr, Vec<u8>)>,
    /// Receives that answer "not yet" (a flood of refused datagrams)
    /// before the inbox is read.
    pub udp_not_yet: usize,
    pub now_ms: u64,
    pub unix_ms: u64,
    pub slept_ms: u64,
    pub tcp_count: usize,
    /// Plain-HTTP exchanges with KLAP and TPAP devices.
    pub http_count: usize,
    /// Clock advance per TCP or HTTPS call (a slow or timing-out device).
    pub latency_ms: u64,
}

impl FakeNet {
    pub fn advance(&mut self, ms: u64) {
        self.now_ms += ms;
        self.unix_ms += ms;
    }

    fn discovery_reply(&mut self, ip: Ipv4Addr, port: u16) {
        if port == tdp::TDP_PORT {
            if let Some(d) = self.smart.get(&ip) {
                let reply = d.discovery_reply();
                self.udp_inbox.push_back((ip, reply));
            }
            return;
        }
        if let Some(d) = self.iot.get(&ip) {
            let reply = json!({ "system": { "get_sysinfo": d.sysinfo.clone() } });
            self.udp_inbox
                .push_back((ip, cipher::encrypt(reply.to_string().as_bytes())));
        }
    }
}

impl Net for FakeNet {
    fn tcp_exchange(
        &mut self,
        addr: SocketAddrV4,
        frame: &[u8],
        _timeout_ms: u64,
    ) -> Result<Vec<u8>, NetError> {
        self.tcp_count += 1;
        self.now_ms += self.latency_ms;
        let Some(d) = self.iot.get_mut(addr.ip()) else {
            return Err(NetError::NotSent("connection refused".into()));
        };
        if let Some(e) = d.fail.clone() {
            return Err(e);
        }
        assert_eq!(addr.port(), iot::IOT_PORT);
        let req = iot::decode_frame(frame).expect("plugin sent a valid frame");
        let reply = d.handle(&req);
        Ok(iot::encode_frame(&reply.to_string()))
    }
    fn udp_open(&mut self) -> Result<(), NetError> {
        self.udp_open = true;
        Ok(())
    }
    fn udp_send(&mut self, to: SocketAddrV4, data: &[u8]) -> Result<(), NetError> {
        assert!(self.udp_open, "send on a closed socket");
        if to.port() == tdp::TDP_PORT {
            assert!(tdp::is_tdp(data));
            let mut check = data.to_vec();
            check[12..16].copy_from_slice(&0x5A6B_7C8D_u32.to_be_bytes());
            assert_eq!(
                tdp::crc32(&check).to_be_bytes(),
                data[12..16],
                "TDP checksum"
            );
        } else {
            assert_eq!(to.port(), 9999);
            assert_eq!(cipher::decrypt(data), br#"{"system":{"get_sysinfo":{}}}"#);
        }
        if (self.refuse_broadcast && to.ip().is_broadcast()) || self.refuse_to.contains(to.ip()) {
            return Err(NetError::NotSent("permission denied".into()));
        }
        self.udp_sent.push(to);
        let subnet = self
            .local_nets
            .iter()
            .find(|n| n.broadcast() == Some(*to.ip()))
            .copied();
        let mut all: Vec<Ipv4Addr> = self.iot.keys().chain(self.smart.keys()).copied().collect();
        all.sort();
        all.dedup();
        if to.ip().is_broadcast() {
            for ip in all {
                self.discovery_reply(ip, to.port());
            }
        } else if let Some(net) = subnet {
            for ip in all.into_iter().filter(|ip| net.contains((*ip).into())) {
                self.discovery_reply(ip, to.port());
            }
        } else {
            self.discovery_reply(*to.ip(), to.port());
        }
        Ok(())
    }
    fn udp_try_recv(&mut self) -> UdpRecv {
        if self.udp_not_yet > 0 {
            self.udp_not_yet -= 1;
            return UdpRecv::NotYet;
        }
        match self.udp_inbox.pop_front() {
            Some((ip, data)) => UdpRecv::Datagram(ip, data),
            None => UdpRecv::Drained,
        }
    }
    fn udp_close(&mut self) {
        self.udp_open = false;
    }
    fn local_networks(&mut self) -> Vec<LocalNetwork> {
        self.local_nets.clone()
    }
    fn http(&mut self, req: &HttpRequest, _timeout_ms: u64) -> Result<HttpResponse, NetError> {
        self.http_count += 1;
        self.now_ms += self.latency_ms;
        let now = self.now_ms;
        let ip: Ipv4Addr = req
            .host
            .parse()
            .map_err(|_| NetError::NotSent("bad host".into()))?;
        let Some(d) = self.smart.get_mut(&ip) else {
            return Err(NetError::NotSent("connection refused".into()));
        };
        if let Some(e) = d.fail.clone() {
            return Err(e);
        }
        assert_eq!(req.port, 80);
        assert_eq!(req.pin_key, None);
        Ok(d.handle(req, now))
    }

    fn https(&mut self, req: &HttpRequest, _timeout_ms: u64) -> Result<HttpResponse, NetError> {
        self.now_ms += self.latency_ms;
        let ip: Ipv4Addr = req
            .host
            .parse()
            .map_err(|_| NetError::NotSent("bad host".into()))?;
        let Some(cam) = self.cams.get_mut(&ip) else {
            return Err(NetError::NotSent("connection refused".into()));
        };
        if let Some(e) = cam.fail.clone() {
            return Err(e);
        }
        cam.auth_seen
            .push(req.header("Authorization").unwrap_or_default().to_string());
        cam.pins_seen.push((req.port, req.pin_key.clone()));
        if let Some(s) = cam.status {
            return Ok(HttpResponse {
                status: s,
                headers: Vec::new(),
                body: Vec::new(),
            });
        }
        if req.path == crate::protocol::camera::SNAPSHOT_PATH {
            return Ok(HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "image/jpeg".into())],
                body: cam.jpeg.clone(),
            });
        }
        assert_eq!(req.port, linkie::LINKIE_PORT);
        assert!(
            req.header("User-Agent")
                .is_some_and(|u| u.starts_with("Kasa/"))
        );
        let json = linkie::decode_form_body(&req.body).expect("valid LINKIE2 body");
        let reply = cam.handle(&json);
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: linkie::encode_reply(&reply),
        })
    }
    fn https_stream(
        &mut self,
        req: &HttpRequest,
        _timeout_ms: u64,
    ) -> Result<(HttpResponse, Box<dyn ByteStream>), NetError> {
        let ip: Ipv4Addr = req
            .host
            .parse()
            .map_err(|_| NetError::NotSent("bad host".into()))?;
        let cam = self
            .cams
            .get_mut(&ip)
            .ok_or_else(|| NetError::NotSent("refused".into()))?;
        cam.auth_seen
            .push(req.header("Authorization").unwrap_or_default().to_string());
        cam.pins_seen.push((req.port, req.pin_key.clone()));
        cam.stream_opens += 1;
        if let Some(e) = &cam.stream_fail {
            return Err(e.clone());
        }
        Ok((
            HttpResponse {
                status: 200,
                headers: vec![(
                    "Content-Type".into(),
                    "multipart/x-mixed-replace;boundary=data-boundary--".into(),
                )],
                body: Vec::new(),
            },
            Box::new(FakeStream(cam.stream.iter().cloned().collect())),
        ))
    }
    fn monotonic_ms(&self) -> u64 {
        self.now_ms
    }
    fn unix_ms(&self) -> u64 {
        self.unix_ms
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.slept_ms += ms;
    }
    fn random(&mut self, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).unwrap_or(0);
        }
    }
}
