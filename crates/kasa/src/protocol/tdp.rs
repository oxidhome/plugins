//! UDP/20002 discovery (TP-Link's TDP v2), for Matter-era switches and
//! plugs that have no port 9999 at all (KS205, KS225, EP40M) and for
//! dual-protocol ones (KS230 1.1.4).
//!
//! The probe is a 16-byte header and a JSON payload carrying an RSA public
//! key (some firmware only wakes its local HTTP server for a probe with
//! one; nothing is ever encrypted to it here):
//!
//! | Offset | Field | Value |
//! |---|---|---|
//! | 0 | version | `2` |
//! | 1 | message type | `0` |
//! | 2–3 | opcode | `1` (probe) |
//! | 4–5 | payload length | u16 BE |
//! | 6 | flags | `0x11` |
//! | 7 | padding | `0` |
//! | 8–11 | serial | random u32 |
//! | 12–15 | checksum | CRC-32 (IEEE) of the packet with `0x5A6B7C8D` here |
//!
//! The reply is the same header plus plaintext JSON
//! (`{"result":{…},"error_code":0}`): `device_id`, `device_model`,
//! `device_type`, `mac`, `owner` (`md5(account email)` in uppercase hex
//! when bound) and `mgt_encrypt_schm` (`encrypt_type` `KLAP` or `TPAP`,
//! `http_port`, `lv`, `is_support_https`). From the Scrypted plugin's
//! `docs/PROTOCOL.md` and python-kasa's `discover.py`.

use std::net::Ipv4Addr;

use serde_json::{Value, json};

use super::discovery::{Discovered, KasaClass};
use super::iot::SysInfo;
use super::json::{get_i64, get_str, get_u32};

/// Discovery port.
pub const TDP_PORT: u16 = 20002;
/// The HTTP port KLAP and TPAP use when the reply names none.
pub const DEFAULT_HTTP_PORT: u16 = 80;
const HEADER_LEN: usize = 16;
const CRC_PLACEHOLDER: u32 = 0x5A6B_7C8D;

/// A throwaway RSA-1024 public key for the probe payload (its private
/// half was discarded; the plugin never decrypts anything).
const PROBE_RSA_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDxdJE1HG27NpQi8RvrRS4hBcr8\n\
KG9bu1REE8dg92UfsITmWBInPJq0T86NBcGG8KnQVu8mb+sfwF1ItX2/z+m4mnon\n\
GB/cG6E2FQwUZKBwBP+dGcoAR9ZjvrK81MQlFd5McoFwGXoUAPTgFDfR+gb4KCx2\n\
ZQvi6oJ2mQeK/k7LDwIDAQAB\n\
-----END PUBLIC KEY-----\n";

/// The `owner` a device bound to `account` reports: `md5(account)` in
/// uppercase hex.
#[must_use]
pub fn owner_of(account: &str) -> String {
    use md5::{Digest, Md5};
    super::tpap::hex_lower(&Md5::digest(account.as_bytes())).to_ascii_uppercase()
}

/// CRC-32 (IEEE 802.3, reflected, polynomial `0xEDB88320`).
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = u32::MAX;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// A probe with `payload` and `serial`.
#[must_use]
pub fn packet(payload: &[u8], serial: u32) -> Vec<u8> {
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut p = Vec::with_capacity(HEADER_LEN + payload.len());
    p.extend_from_slice(&[2, 0, 0, 1]);
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&[0x11, 0]);
    p.extend_from_slice(&serial.to_be_bytes());
    p.extend_from_slice(&CRC_PLACEHOLDER.to_be_bytes());
    p.extend_from_slice(&payload[..usize::from(len)]);
    let crc = crc32(&p);
    p[12..16].copy_from_slice(&crc.to_be_bytes());
    p
}

/// The probe datagram.
#[must_use]
pub fn probe(serial: u32) -> Vec<u8> {
    let payload = json!({ "params": { "rsa_key": PROBE_RSA_KEY } }).to_string();
    packet(payload.as_bytes(), serial)
}

/// Whether a datagram on the discovery socket is a TDP reply rather than
/// an XOR-obfuscated port-9999 one (whose first byte is `{` ^ `0xAB`).
#[must_use]
pub fn is_tdp(datagram: &[u8]) -> bool {
    datagram.len() > HEADER_LEN && datagram[0] == 2
}

/// The authenticated transport of a device found on port 20002.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// KLAP; `v2` unless the device says `lv: 1`.
    Klap { v2: bool },
    /// TPAP (SPAKE2+).
    Tpap,
}

impl Transport {
    /// Stable storage name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Klap { v2: true } => "klap",
            Transport::Klap { v2: false } => "klap-v1",
            Transport::Tpap => "tpap",
        }
    }

    /// Inverse of [`Transport::as_str`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "klap" => Transport::Klap { v2: true },
            "klap-v1" => Transport::Klap { v2: false },
            "tpap" => Transport::Tpap,
            _ => return None,
        })
    }
}

/// How to reach a device found on port 20002.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheme {
    pub transport: Transport,
    /// HTTP port (80 on every observed device).
    pub port: u16,
    /// `md5(account email)` in uppercase hex, when the device is bound.
    pub owner: Option<String>,
}

/// Why a reply was skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// Not a parsable TDP reply.
    Malformed,
    /// A device the plugin doesn't model or a transport it doesn't speak;
    /// the text names it.
    Unsupported(String),
}

/// The JSON of a reply: the payload after the header, NULs trimmed.
fn payload(datagram: &[u8]) -> Option<Value> {
    let body = if datagram.first() == Some(&b'{') {
        datagram
    } else if is_tdp(datagram) {
        let declared = usize::from(u16::from_be_bytes([datagram[4], datagram[5]]));
        let rest = &datagram[HEADER_LEN..];
        if declared > 0 && declared <= rest.len() {
            &rest[..declared]
        } else {
            rest
        }
    } else {
        return None;
    };
    let end = body.iter().rposition(|b| *b != 0)? + 1;
    let v: Value = serde_json::from_slice(&body[..end]).ok()?;
    match v.get("result") {
        Some(r) if r.is_object() => Some(r.clone()),
        _ => v.is_object().then_some(v),
    }
}

/// The family of a SMART device, from its type and model: KS225 and KS230
/// are dimmers, other switches are switches, plugs are plugs (a plug that
/// lists outlets becomes a strip on its first read). `None` for families
/// the plugin doesn't model (Tapo devices; Kasa bulbs, hubs and cameras on
/// the SMART protocol).
#[must_use]
pub fn classify(device_type: &str, model: &str) -> Option<KasaClass> {
    let t = device_type.to_ascii_uppercase();
    let m = model.to_ascii_uppercase();
    // Kasa only: Tapo devices share the transport but not the models.
    if !t.starts_with("SMART.KASA") {
        return None;
    }
    if m.starts_with("KS225") || m.starts_with("KS230") {
        Some(KasaClass::Dimmer)
    } else if t.ends_with("SWITCH") {
        Some(KasaClass::Switch)
    } else if t.ends_with("PLUG") {
        Some(KasaClass::Plug)
    } else {
        None
    }
}

/// Parses one reply.
///
/// # Errors
///
/// Why the reply was skipped.
pub fn parse_reply(address: Ipv4Addr, datagram: &[u8]) -> Result<Discovered, Skip> {
    let r = payload(datagram).ok_or(Skip::Malformed)?;
    let s = |k: &str| get_str(&r, k).filter(|v| !v.is_empty()).map(str::to_string);
    let model = s("device_model").or_else(|| s("model_name"));
    let device_type = s("device_type").unwrap_or_default();
    let id = s("device_id").or_else(|| s("mac")).ok_or(Skip::Malformed)?;
    let name = || model.clone().unwrap_or_else(|| device_type.clone());
    let class = classify(&device_type, model.as_deref().unwrap_or_default())
        .ok_or_else(|| Skip::Unsupported(format!("{} ({device_type})", name())))?;
    let schm = r
        .get("mgt_encrypt_schm")
        .filter(|v| v.is_object())
        .ok_or_else(|| Skip::Unsupported(format!("{} without an encryption scheme", name())))?;
    let kind = get_str(schm, "encrypt_type")
        .unwrap_or_default()
        .to_ascii_uppercase();
    let transport = match kind.as_str() {
        // Older KS205/KS225 builds send the block without naming KLAP.
        "KLAP" | "" => Transport::Klap {
            v2: get_i64(schm, "lv") != Some(1),
        },
        "TPAP" => Transport::Tpap,
        other => {
            return Err(Skip::Unsupported(format!("{} ({other})", name())));
        }
    };
    let https = schm
        .get("is_support_https")
        .is_some_and(|v| v.as_bool().unwrap_or_else(|| v.as_i64().unwrap_or(0) != 0));
    if https {
        return Err(Skip::Unsupported(format!("{} over HTTPS", name())));
    }
    let port = get_u32(schm, "http_port")
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_HTTP_PORT);
    let owner = s("owner").filter(|o| o.len() == 32 && o.bytes().all(|b| b.is_ascii_hexdigit()));
    Ok(Discovered {
        address,
        id: id.clone(),
        class: Some(class),
        sysinfo: SysInfo {
            device_id: Some(id),
            model,
            mac: s("mac"),
            kind: Some(device_type),
            ..SysInfo::default()
        },
        smart: Some(Scheme {
            transport,
            port,
            owner,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 30);

    fn reply(result: &Value) -> Vec<u8> {
        let body = json!({ "result": result, "error_code": 0 }).to_string();
        let mut p = packet(body.as_bytes(), 7);
        p[3] = 2; // a reply opcode
        p
    }

    #[test]
    fn probe_header_and_checksum() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // Header-only probe, serial 01020304: CRC from Python's zlib.
        let p = packet(&[], 0x0102_0304);
        assert_eq!(
            p,
            [
                2, 0, 0, 1, 0, 0, 0x11, 0, 1, 2, 3, 4, 0xa6, 0x71, 0x9a, 0xdc
            ]
        );
        let probe = probe(9);
        assert_eq!(
            usize::from(u16::from_be_bytes([probe[4], probe[5]])),
            probe.len() - 16
        );
        let v: Value = serde_json::from_slice(&probe[16..]).unwrap();
        assert!(
            v["params"]["rsa_key"]
                .as_str()
                .unwrap()
                .contains("BEGIN PUBLIC KEY")
        );
        assert!(is_tdp(&probe));
        assert!(!is_tdp(&crate::protocol::discovery::probe()));
    }

    #[test]
    fn parses_klap_and_tpap_replies() {
        let ks225 = json!({"device_id":"8022A1","device_model":"KS225(US)",
            "device_type":"SMART.KASASWITCH","mac":"AA-BB-CC-DD-EE-01",
            "owner":"0123456789ABCDEF0123456789ABCDEF","factory_default":false,
            "mgt_encrypt_schm":{"is_support_https":false,"encrypt_type":"KLAP","http_port":80,"lv":2}});
        let d = parse_reply(IP, &reply(&ks225)).unwrap();
        assert_eq!(d.id, "8022A1");
        assert_eq!(d.class, Some(KasaClass::Dimmer));
        let s = d.smart.unwrap();
        assert_eq!(s.transport, Transport::Klap { v2: true });
        assert_eq!(s.port, 80);
        assert_eq!(s.owner.as_deref(), Some("0123456789ABCDEF0123456789ABCDEF"));
        let mut ep40m = ks225.clone();
        ep40m["device_model"] = json!("EP40M(US)");
        ep40m["device_type"] = json!("SMART.KASAPLUG");
        ep40m["mgt_encrypt_schm"]["encrypt_type"] = json!("TPAP");
        let d = parse_reply(IP, &reply(&ep40m)).unwrap();
        assert_eq!(d.class, Some(KasaClass::Plug));
        assert_eq!(d.smart.unwrap().transport, Transport::Tpap);
        // Older builds: a scheme block without a name is KLAP; lv 1 is v1.
        let mut old = ks225.clone();
        old["device_model"] = json!("KS205(US)");
        old["mgt_encrypt_schm"] = json!({"http_port":80,"lv":1});
        let d = parse_reply(IP, &reply(&old)).unwrap();
        assert_eq!(d.class, Some(KasaClass::Switch));
        assert_eq!(d.smart.unwrap().transport, Transport::Klap { v2: false });
        // Raw JSON without a header also parses.
        assert!(parse_reply(IP, json!({"result": ks225}).to_string().as_bytes()).is_ok());
    }

    #[test]
    fn skips_what_it_cannot_drive() {
        let mut aes = json!({"device_id":"X","device_model":"KP125M(US)","device_type":"SMART.KASAPLUG",
            "mgt_encrypt_schm":{"encrypt_type":"AES","http_port":80}});
        assert!(matches!(
            parse_reply(IP, &reply(&aes)),
            Err(Skip::Unsupported(_))
        ));
        aes["mgt_encrypt_schm"] =
            json!({"encrypt_type":"KLAP","is_support_https":1,"http_port":443});
        assert!(matches!(
            parse_reply(IP, &reply(&aes)),
            Err(Skip::Unsupported(_))
        ));
        let tapo = json!({"device_id":"T","device_model":"P110(EU)","device_type":"SMART.TAPOPLUG",
            "mgt_encrypt_schm":{"encrypt_type":"KLAP"}});
        assert!(matches!(
            parse_reply(IP, &reply(&tapo)),
            Err(Skip::Unsupported(_))
        ));
        let bulb = json!({"device_id":"B","device_model":"KL135","device_type":"SMART.KASABULB",
            "mgt_encrypt_schm":{"encrypt_type":"KLAP"}});
        assert!(matches!(
            parse_reply(IP, &reply(&bulb)),
            Err(Skip::Unsupported(_))
        ));
        assert_eq!(parse_reply(IP, b"\x02\x00"), Err(Skip::Malformed));
        assert_eq!(
            parse_reply(IP, &reply(&json!({"x":1}))),
            Err(Skip::Malformed)
        );
        assert_eq!(
            Transport::parse("klap-v1"),
            Some(Transport::Klap { v2: false })
        );
        for t in [Transport::Tpap, Transport::Klap { v2: true }] {
            assert_eq!(Transport::parse(t.as_str()), Some(t));
        }
    }
}
