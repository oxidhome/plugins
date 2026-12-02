//! The pure Kasa protocol core: codecs, request builders and reply parsers
//! with no I/O. Everything here compiles natively and to `wasm32-wasip2`
//! and is unit-tested against known-answer vectors: the Scrypted plugin's
//! `docs/PROTOCOL.md`, RFC 9383 for SPAKE2+, and values computed with
//! Node's `crypto` for KLAP and TPAP.

pub mod camera;
pub mod cipher;
pub mod discovery;
pub mod http;
pub mod iot;
mod json;
pub mod klap;
pub mod linkie;
pub mod multipart;
pub mod rtp;
pub mod smart;
pub mod talk;
pub mod tdp;
pub mod tpap;
