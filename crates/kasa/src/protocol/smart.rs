//! SMART JSON: the request format KLAP and TPAP devices speak instead of
//! the legacy IOT module/method envelope. One request is
//! `{"method":"<name>","params":{…}}`; the reply is
//! `{"error_code":0,"result":{…}}`.
//!
//! Replies are mapped onto the IOT [`SysInfo`] model, so plugs, switches,
//! dimmers and multi-outlet plugs share the rest of the plugin with the
//! legacy devices:
//!
//! | SMART | `SysInfo` |
//! |---|---|
//! | `get_device_info.device_on` | `relay_on` |
//! | `brightness` | `brightness` |
//! | `nickname` (base64 UTF-8) | `alias` |
//! | `model`, `fw_ver`, `hw_ver`, `mac`, `device_id`, `type` | the same fields |
//! | `get_led_info.led_rule` (`never` = off) | `led_off` |
//! | `get_child_device_list` | `children` (`device_id`, `nickname`, `device_on`) |

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use super::iot::{ChildOutlet, SysInfo};
use super::json::{get_i64, get_str, get_u32};

/// SMART error codes the plugin tells apart (python-kasa's `SmartErrorCode`
/// names them).
pub mod err {
    /// Unknown method.
    pub const UNKNOWN_METHOD: i64 = -1002;
    /// Invalid parameters.
    pub const PARAMS: i64 = -1008;
}

/// Errors from a SMART reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartError {
    /// Not JSON, or not an object.
    Malformed,
    /// `error_code` ≠ 0 (outer, or a child's inside `control_child`).
    Device(i64),
}

impl std::fmt::Display for SmartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SmartError::Malformed => f.write_str("malformed SMART reply"),
            SmartError::Device(c) => write!(f, "device returned error_code {c}"),
        }
    }
}

impl SmartError {
    /// The device refused the request itself (an argument or an unknown
    /// method), rather than failing to carry it out.
    #[must_use]
    pub fn is_invalid_request(&self) -> bool {
        matches!(self, SmartError::Device(err::PARAMS | err::UNKNOWN_METHOD))
    }
}

/// `{"method":<method>,"params":<params>}`. TPAP firmware wants `params`
/// even when empty, and KLAP firmware accepts it.
#[must_use]
pub fn request(method: &str, params: &Value) -> Value {
    json!({ "method": method, "params": params })
}

/// `get_device_info`.
#[must_use]
pub fn get_device_info() -> Value {
    request("get_device_info", &json!({}))
}

/// `get_led_info`.
#[must_use]
pub fn get_led_info() -> Value {
    request("get_led_info", &json!({}))
}

/// `get_child_device_list`.
#[must_use]
pub fn get_child_device_list() -> Value {
    request("get_child_device_list", &json!({}))
}

/// `set_device_info` with `device_on`.
#[must_use]
pub fn set_on(on: bool) -> Value {
    request("set_device_info", &json!({ "device_on": on }))
}

/// `set_device_info` with `brightness` (1–100); dimmers turn on with it,
/// as the Kasa app does.
#[must_use]
pub fn set_brightness(brightness: u8) -> Value {
    request(
        "set_device_info",
        &json!({ "device_on": true, "brightness": brightness }),
    )
}

/// `set_led_info`: `always` or `never`.
#[must_use]
pub fn set_led(on: bool) -> Value {
    request(
        "set_led_info",
        &json!({ "led_rule": if on { "always" } else { "never" } }),
    )
}

/// `control_child`: `inner` (a request built here) sent to one outlet.
#[must_use]
pub fn control_child(child_id: &str, inner: &Value) -> Value {
    request(
        "control_child",
        &json!({ "device_id": child_id, "requestData": inner }),
    )
}

/// Parses a decrypted reply and checks `error_code` (outer, and the
/// inner one `control_child` nests under `result.responseData`).
///
/// # Errors
///
/// Not a JSON object, or a non-zero `error_code`.
pub fn parse_reply(plain: &[u8]) -> Result<Value, SmartError> {
    let v: Value = serde_json::from_slice(plain).map_err(|_| SmartError::Malformed)?;
    // Only an explicit `error_code: 0` confirms a request.
    let outer = get_i64(&v, "error_code").ok_or(SmartError::Malformed)?;
    for code in [
        Some(outer),
        // `control_child` nests the outlet's own reply: it must confirm too.
        match v.pointer("/result/responseData") {
            Some(rd) => Some(get_i64(rd, "error_code").ok_or(SmartError::Malformed)?),
            None => None,
        },
    ]
    .into_iter()
    .flatten()
    {
        if code != 0 {
            return Err(SmartError::Device(code));
        }
    }
    Ok(v)
}

/// `result` of a reply, or an empty object.
#[must_use]
pub fn result(reply: &Value) -> &Value {
    static EMPTY: Value = Value::Null;
    reply.get("result").unwrap_or(&EMPTY)
}

/// A nickname: base64 UTF-8 on the wire, plain text tolerated.
#[must_use]
pub fn decode_nickname(raw: &str) -> String {
    let t = raw.trim();
    match B64.decode(t).ok().and_then(|b| String::from_utf8(b).ok()) {
        Some(s) if !s.chars().any(char::is_control) => s.trim().to_string(),
        _ => t.to_string(),
    }
}

/// `get_device_info` as [`SysInfo`].
#[must_use]
pub fn parse_device_info(reply: &Value) -> SysInfo {
    let r = result(reply);
    let s = |k: &str| get_str(r, k).map(str::to_string);
    SysInfo {
        device_id: s("device_id"),
        alias: get_str(r, "nickname")
            .map(decode_nickname)
            .filter(|a| !a.is_empty()),
        model: s("model"),
        mac: s("mac"),
        kind: s("type"),
        sw_ver: s("fw_ver"),
        hw_ver: s("hw_ver"),
        relay_on: r.get("device_on").and_then(Value::as_bool),
        brightness: get_u32(r, "brightness").and_then(|b| u8::try_from(b.min(100)).ok()),
        ..SysInfo::default()
    }
}

/// How many outlets `get_device_info` says the device has (`child_num`).
#[must_use]
pub fn child_count(reply: &Value) -> Option<u32> {
    get_u32(result(reply), "child_num")
}

/// `get_led_info` as "LED on": `led_rule` is the setting (`never` = off);
/// `led_status` (whether it is lit right now) only when no rule is given.
#[must_use]
pub fn parse_led(reply: &Value) -> Option<bool> {
    let r = result(reply);
    get_str(r, "led_rule")
        .map(|rule| rule != "never")
        .or_else(|| r.get("led_status").and_then(Value::as_bool))
}

/// `get_child_device_list` as outlets, in `position` order. An outlet
/// without a nickname is named after its position.
#[must_use]
pub fn parse_children(reply: &Value) -> Vec<ChildOutlet> {
    let Some(list) = result(reply)
        .get("child_device_list")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut out: Vec<(i64, ChildOutlet)> = list
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let id = get_str(c, "device_id")?.to_string();
            let pos = get_i64(c, "position").unwrap_or(i64::try_from(i).unwrap_or(0));
            let alias = get_str(c, "nickname")
                .map(decode_nickname)
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| format!("Outlet {}", pos.saturating_add(1)));
            Some((
                pos,
                ChildOutlet {
                    id,
                    alias,
                    on: c.get("device_on").and_then(Value::as_bool).unwrap_or(false),
                },
            ))
        })
        .collect();
    out.sort_by_key(|(p, _)| *p);
    out.into_iter().map(|(_, c)| c).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_have_the_documented_shape() {
        assert_eq!(
            get_device_info().to_string(),
            r#"{"method":"get_device_info","params":{}}"#
        );
        assert_eq!(
            set_on(true).to_string(),
            r#"{"method":"set_device_info","params":{"device_on":true}}"#
        );
        assert_eq!(set_led(false)["params"]["led_rule"], json!("never"));
        assert_eq!(
            control_child("C1", &set_on(false)),
            json!({"method":"control_child","params":{"device_id":"C1",
                "requestData":{"method":"set_device_info","params":{"device_on":false}}}})
        );
        assert_eq!(
            set_brightness(80)["params"],
            json!({"device_on":true,"brightness":80})
        );
    }

    #[test]
    fn device_info_maps_to_sysinfo() {
        // "Hall light" in base64, as the firmware sends nicknames.
        let reply = json!({"error_code":0,"result":{
            "device_id":"80223", "model":"KS225", "type":"SMART.KASASWITCH",
            "mac":"AA-BB-CC-DD-EE-FF", "fw_ver":"1.1.1 Build 240417", "hw_ver":"1.0",
            "nickname":"SGFsbCBsaWdodA==", "device_on":true, "brightness":80, "child_num":0}});
        let s = parse_device_info(&parse_reply(reply.to_string().as_bytes()).unwrap());
        assert_eq!(s.alias.as_deref(), Some("Hall light"));
        assert_eq!(s.relay_on, Some(true));
        assert_eq!(s.brightness, Some(80));
        assert_eq!(s.kind.as_deref(), Some("SMART.KASASWITCH"));
        assert_eq!(s.sw_ver.as_deref(), Some("1.1.1 Build 240417"));
        assert_eq!(child_count(&reply), Some(0));
        assert_eq!(decode_nickname("plain name"), "plain name");
        assert_eq!(decode_nickname("AAEC"), "AAEC", "binary isn't a name");
    }

    #[test]
    fn errors_and_children() {
        assert_eq!(
            parse_reply(br#"{"error_code":-1008}"#),
            Err(SmartError::Device(-1008))
        );
        assert!(SmartError::Device(-1008).is_invalid_request());
        assert!(!SmartError::Device(-1).is_invalid_request());
        assert_eq!(
            parse_reply(br#"{"error_code":0,"result":{"responseData":{"error_code":-1}}}"#),
            Err(SmartError::Device(-1))
        );
        assert_eq!(parse_reply(b"[1]"), Err(SmartError::Malformed));
        assert_eq!(
            parse_reply(b"{}"),
            Err(SmartError::Malformed),
            "no confirmation"
        );
        assert_eq!(
            parse_reply(br#"{"error_code":0,"result":{"responseData":{}}}"#),
            Err(SmartError::Malformed)
        );
        let list = json!({"error_code":0,"result":{"child_device_list":[
            {"device_id":"B","position":1,"nickname":"","device_on":false},
            {"device_id":"A","position":0,"nickname":"UG9uZA==","device_on":true},
            {"position":2}]}});
        let c = parse_children(&list);
        assert_eq!(c.len(), 2);
        assert_eq!(
            (c[0].id.as_str(), c[0].alias.as_str(), c[0].on),
            ("A", "Pond", true)
        );
        assert_eq!(
            (c[1].id.as_str(), c[1].alias.as_str(), c[1].on),
            ("B", "Outlet 2", false)
        );
        assert_eq!(
            parse_led(&json!({"result":{"led_rule":"never","led_status":true}})),
            Some(false)
        );
        assert_eq!(
            parse_led(&json!({"result":{"led_status":true}})),
            Some(true)
        );
        assert_eq!(parse_led(&json!({"result":{}})), None);
    }
}
