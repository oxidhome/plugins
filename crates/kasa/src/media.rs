//! Live video: the camera's mixed multipart stream re-packetized as RTP and
//! written into the two tracks of the camera's `plugin-pipe` pipeline.
//!
//! [`camera_pipeline`] is what `setup-pipeline` returns: H.264 video and
//! G.711 µ-law audio as RTP tracks, passed through to consumers as they
//! are, on demand. The host says when the pipeline needs data
//! (`on-demand-change`); the plugin then opens the camera's stream and a
//! [`StreamSession`] feeds the pipe writers until the host says it no
//! longer does, or the stream ends.

use crate::platform::{ByteStream, NetError, PipeSink};
use crate::protocol::multipart::{MultipartParser, PartKind, SpsPps, StreamError, more_nals_than};
use crate::protocol::rtp::{
    G711_CLOCK_HZ, G711Packetizer, H264_CLOCK_HZ, H264Packetizer, rtp_ticks,
};
use oxidhome_sdk::bindings::oxidhome::plugin::types::Error;
use oxidhome_sdk::streaming::media::{
    self as wit, ActivationPolicy, AudioCodec, MediaPipeline, PipeFormat, PipeTrack, VideoCodec,
};

/// Most bytes read from the stream per tick.
pub const MAX_READ_PER_TICK: usize = 1024 * 1024;
/// Video parts with more NAL units than this are dropped.
pub const MAX_NALS_PER_PART: usize = 256;
/// The pipe track the video goes into.
pub const VIDEO_TRACK: u8 = 0;
/// The pipe track the audio goes into.
pub const AUDIO_TRACK: u8 = 1;

/// A name from a camera id: `[a-z0-9_-]{1,64}` (the WIT `sink-name`
/// grammar). The readable part is lossy (case, punctuation, length), so a
/// hash of the full id keeps two cameras from sharing a snapshot blob.
#[must_use]
pub fn sink_name(kasa_id: &str) -> String {
    // FNV-1a: stable across builds, which `DefaultHasher` isn't.
    let hash = kasa_id.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    let mut s: String = format!("kasa-{kasa_id}")
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    s.truncate(64 - 9);
    format!("{s}-{hash:08x}")
}

/// What `setup-pipeline` returns for a camera: RTP-framed H.264 at 90 kHz
/// ([`VIDEO_TRACK`]) and PCMU at 8 kHz mono ([`AUDIO_TRACK`]), passed
/// through without steps, on demand (the camera serves one live stream,
/// so nothing should hold it open while no one watches). No sinks until
/// the host serves them (`OxidHome` 9.5/9.6): consumers use the host's
/// own live view.
#[must_use]
pub fn camera_pipeline() -> MediaPipeline {
    wit::plugin_pipe(
        vec![
            PipeTrack {
                clock_rate: Some(90_000),
                ..wit::video_track(PipeFormat::Rtp, VideoCodec::H264)
            },
            PipeTrack {
                clock_rate: Some(8_000),
                sample_rate: Some(8_000),
                channels: Some(1),
                ..wit::audio_track(PipeFormat::Rtp, AudioCodec::PcmMulaw)
            },
        ],
        ActivationPolicy::OnDemand,
    )
}

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    Net(NetError),
    Stream(StreamError),
    Pipe(String),
}

impl std::fmt::Display for SessionEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionEnd::Net(e) => write!(f, "{e}"),
            SessionEnd::Stream(e) => write!(f, "{e}"),
            SessionEnd::Pipe(e) => write!(f, "pipe: {e}"),
        }
    }
}

/// One live stream from one camera into two pipes.
pub struct StreamSession {
    body: Box<dyn ByteStream>,
    parser: MultipartParser,
    video: H264Packetizer,
    audio: G711Packetizer,
    video_pipe: Box<dyn PipeSink>,
    audio_pipe: Box<dyn PipeSink>,
    started_ms: u64,
    audio_ts: Option<u32>,
    /// SPS/PPS seen so far (for a future SDP or cache; the TS plugin
    /// caches them per camera for a fast start).
    pub sps_pps: SpsPps,
    /// Parts forwarded, for logs and tests.
    pub parts: u64,
}

impl StreamSession {
    /// Starts a session on an open stream body.
    #[must_use]
    pub fn new(
        boundary: &str,
        body: Box<dyn ByteStream>,
        video_pipe: Box<dyn PipeSink>,
        audio_pipe: Box<dyn PipeSink>,
        started_ms: u64,
        seeds: [u32; 4],
    ) -> Self {
        let [vseq, vssrc, aseq, assrc] = seeds;
        Self {
            body,
            parser: MultipartParser::new(boundary),
            video: H264Packetizer::new(u16::try_from(vseq & 0xffff).unwrap_or(0), vssrc),
            audio: G711Packetizer::new(u16::try_from(aseq & 0xffff).unwrap_or(0), assrc),
            video_pipe,
            audio_pipe,
            started_ms,
            audio_ts: None,
            sps_pps: SpsPps::default(),
            parts: 0,
        }
    }

    /// Reads what's available and forwards complete parts. Parts are
    /// stamped with the time they were pulled (`now_ms`); audio then
    /// advances by sample count.
    ///
    /// # Errors
    ///
    /// [`SessionEnd`]; the caller drops the session and closes the pipes.
    pub fn pump(&mut self, now_ms: u64) -> Result<(), SessionEnd> {
        // A read may return less than is ready (WASI allows short reads),
        // so keep reading until the stream is drained or the budget is
        // spent.
        let mut budget = MAX_READ_PER_TICK;
        let mut ended = None;
        while budget > 0 {
            match self.body.read_available(budget) {
                Ok(data) if data.is_empty() => break,
                Ok(data) => {
                    budget = budget.saturating_sub(data.len());
                    self.parser.push(&data);
                }
                // Forward what already arrived before ending the session.
                Err(e) => {
                    ended = Some(SessionEnd::Net(e));
                    break;
                }
            }
        }
        let elapsed_us = now_ms.saturating_sub(self.started_ms).saturating_mul(1000);
        while let Some(part) = self.parser.next_part().map_err(SessionEnd::Stream)? {
            self.parts += 1;
            match part.kind() {
                PartKind::Video => {
                    // A real access unit has a handful of NAL units; a part
                    // with thousands would make the packetizer allocate one
                    // buffer per slice.
                    if more_nals_than(&part.body, MAX_NALS_PER_PART) {
                        continue;
                    }
                    if !self.sps_pps.complete() {
                        self.sps_pps.scan(&part.body);
                    }
                    let ts = rtp_ticks(elapsed_us, H264_CLOCK_HZ);
                    for pkt in self.video.packetize(&part.body, ts) {
                        write(self.video_pipe.as_mut(), &pkt)?;
                    }
                }
                PartKind::Audio => {
                    let start = *self
                        .audio_ts
                        .get_or_insert_with(|| rtp_ticks(elapsed_us, G711_CLOCK_HZ));
                    let (pkts, next) = self.audio.packetize(&part.body, start);
                    self.audio_ts = Some(next);
                    for pkt in pkts {
                        write(self.audio_pipe.as_mut(), &pkt)?;
                    }
                }
                PartKind::Other => {}
            }
        }
        match ended {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Closes both pipes.
    pub fn close(&mut self) {
        self.video_pipe.close();
        self.audio_pipe.close();
    }
}

/// Writes one RTP packet. The host refuses a malformed unit on its own
/// (`invalid-argument`) and the pipeline goes on, so only other errors
/// (the pipeline stopped, failed or was updated) end the session.
fn write(pipe: &mut dyn PipeSink, pkt: &[u8]) -> Result<(), SessionEnd> {
    match pipe.write(pkt) {
        Ok(()) | Err(Error::InvalidArgument(_)) => Ok(()),
        Err(e) => Err(SessionEnd::Pipe(format!("{e:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxidhome_sdk::bindings::oxidhome::plugin::types::Error;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct Chunks(Vec<Vec<u8>>);
    impl ByteStream for Chunks {
        fn read_available(&mut self, _max: usize) -> Result<Vec<u8>, NetError> {
            if self.0.is_empty() {
                Err(NetError::Sent("eof".into()))
            } else {
                Ok(self.0.remove(0))
            }
        }
    }

    #[derive(Clone, Default)]
    struct Pipe(Rc<RefCell<(Vec<Vec<u8>>, bool)>>);
    impl PipeSink for Pipe {
        fn write(&mut self, data: &[u8]) -> Result<(), Error> {
            self.0.borrow_mut().0.push(data.to_vec());
            Ok(())
        }
        fn close(&mut self) {
            self.0.borrow_mut().1 = true;
        }
    }

    fn part(ct: &str, body: &[u8]) -> Vec<u8> {
        let mut v = format!(
            "--b\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn forwards_video_and_audio_as_rtp() {
        let mut stream = part(
            "video/x-h264",
            &[0, 0, 0, 1, 0x67, 1, 0, 0, 1, 0x68, 2, 0, 0, 1, 0x65, 3],
        );
        stream.extend(part("audio/g711u", &[0x7f; 320]));
        let split = stream.len() / 2;
        // An empty chunk is "nothing ready yet": one chunk per pump.
        let body = Chunks(vec![
            stream[..split].to_vec(),
            Vec::new(),
            stream[split..].to_vec(),
            Vec::new(),
        ]);
        let (v, a) = (Pipe::default(), Pipe::default());
        let mut s = StreamSession::new(
            "b",
            Box::new(body),
            Box::new(v.clone()),
            Box::new(a.clone()),
            1_000,
            [1, 2, 3, 4],
        );
        s.pump(1_000).unwrap();
        s.pump(2_000).unwrap();
        assert_eq!(s.parts, 2);
        assert!(s.sps_pps.complete());
        assert_eq!(v.0.borrow().0.len(), 3);
        {
            let audio = &a.0.borrow().0;
            assert_eq!(audio.len(), 2);
            // Audio started at 1 s elapsed → 8000 ticks, then +160.
            assert_eq!(&audio[0][4..8], &8_000u32.to_be_bytes());
            assert_eq!(&audio[1][4..8], &8_160u32.to_be_bytes());
        }
        assert!(matches!(s.pump(3_000), Err(SessionEnd::Net(_))));
        s.close();
        assert!(v.0.borrow().1 && a.0.borrow().1);
    }

    #[test]
    fn malformed_stream_ends_the_session() {
        let body = Chunks(vec![b"--x\r\nContent-Length: 1\r\n\r\nz".to_vec()]);
        let mut s = StreamSession::new(
            "b",
            Box::new(body),
            Box::new(Pipe::default()),
            Box::new(Pipe::default()),
            0,
            [0; 4],
        );
        let e = s.pump(0).unwrap_err();
        assert!(matches!(
            e,
            SessionEnd::Stream(StreamError::UnexpectedBoundary(_))
        ));
        assert!(e.to_string().contains("unexpected boundary"));
    }

    /// A pipe that refuses every write with `error`.
    struct Refusing(Error);
    impl PipeSink for Refusing {
        fn write(&mut self, _data: &[u8]) -> Result<(), Error> {
            Err(self.0.clone())
        }
        fn close(&mut self) {}
    }

    fn video_part_session(pipe: Refusing) -> StreamSession {
        // The empty chunk keeps the stream open past the first pump.
        let body = Chunks(vec![
            part("video/x-h264", &[0, 0, 0, 1, 0x65, 1]),
            Vec::new(),
        ]);
        StreamSession::new(
            "b",
            Box::new(body),
            Box::new(pipe),
            Box::new(Pipe::default()),
            0,
            [0; 4],
        )
    }

    #[test]
    fn a_refused_unit_does_not_end_the_session() {
        let mut s = video_part_session(Refusing(Error::InvalidArgument("bad".into())));
        s.pump(0).unwrap();
        assert_eq!(s.parts, 1);
        let mut s = video_part_session(Refusing(Error::Unavailable("stopped".into())));
        assert!(matches!(s.pump(0), Err(SessionEnd::Pipe(e)) if e.contains("stopped")));
    }

    #[test]
    fn pipeline_description() {
        let p = camera_pipeline();
        let wit::MediaSource::PluginPipe(src) = &p.source else {
            panic!("expected a plugin pipe: {:?}", p.source);
        };
        let [video, audio] = &src.tracks[..] else {
            panic!("expected two tracks: {:?}", src.tracks);
        };
        assert!(matches!(video.format, PipeFormat::Rtp));
        assert!(matches!(
            video.codec,
            wit::MediaCodec::Video(VideoCodec::H264)
        ));
        assert_eq!(u64::from(video.clock_rate.unwrap()), H264_CLOCK_HZ);
        assert!(matches!(audio.format, PipeFormat::Rtp));
        assert!(matches!(
            audio.codec,
            wit::MediaCodec::Audio(AudioCodec::PcmMulaw)
        ));
        assert_eq!(u64::from(audio.clock_rate.unwrap()), G711_CLOCK_HZ);
        assert_eq!((audio.sample_rate, audio.channels), (Some(8_000), Some(1)));
        assert!(p.steps.is_empty() && p.sinks.is_empty() && p.snapshot.is_none());
        assert!(matches!(p.activation, ActivationPolicy::OnDemand));
    }

    #[test]
    fn sink_names_are_distinct_and_bounded() {
        assert!(sink_name("80DE:AD").starts_with("kasa-80de-ad-"));
        assert_ne!(sink_name("cam.1"), sink_name("cam-1"));
        assert_eq!(sink_name(&"x".repeat(100)).len(), 64);
    }
}
