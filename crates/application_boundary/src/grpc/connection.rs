use std::{
    io::{ErrorKind, Read, Write},
    mem, str,
};

use super::hpack::Decoder;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(super) const HEAD_LEN: usize = 9;
/// The default SETTINGS_MAX_FRAME_SIZE. This side never raises its own, and
/// every peer accepts it.
pub(super) const MAX_PAYLOAD: usize = 1 << 14;
const DEFAULT_WINDOW: i64 = 65_535;
const MAX_WINDOW: i64 = (1 << 31) - 1;
const MAX_STREAM: u32 = (1 << 31) - 1;
/// Under `DEFAULT_WINDOW`, so a response ends or breaks the connection before
/// its stream needs a WINDOW_UPDATE.
const RESPONSE_MAX: usize = 16 * 1024;
const HEADER_BLOCK_MAX: usize = 16 * 1024;
/// Replies queued for a peer that sends frames and reads none.
const OUTBOUND_MAX: usize = 64 * 1024;

pub(super) mod kind {
    pub const DATA: u8 = 0;
    pub const HEADERS: u8 = 1;
    pub const RST_STREAM: u8 = 3;
    pub const SETTINGS: u8 = 4;
    pub const PUSH_PROMISE: u8 = 5;
    pub const PING: u8 = 6;
    pub const GOAWAY: u8 = 7;
    pub const WINDOW_UPDATE: u8 = 8;
    pub const CONTINUATION: u8 = 9;
}

pub(super) mod flag {
    pub const END_STREAM: u8 = 0x1;
    pub const ACK: u8 = 0x1;
    pub const END_HEADERS: u8 = 0x4;
    pub const PADDED: u8 = 0x8;
    pub const PRIORITY: u8 = 0x20;
}

pub(super) mod setting {
    pub const HEADER_TABLE_SIZE: u16 = 1;
    pub const ENABLE_PUSH: u16 = 2;
    pub const INITIAL_WINDOW_SIZE: u16 = 4;
}

#[derive(Clone, Copy)]
pub(super) struct Head {
    pub len: usize,
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
}

impl Head {
    pub(super) fn parse(bytes: &[u8; HEAD_LEN]) -> Self {
        let [l0, l1, l2, kind, flags, s0, s1, s2, s3] = *bytes;
        Self {
            len: u32::from_be_bytes([0, l0, l1, l2]) as usize,
            kind,
            flags,
            stream: u32::from_be_bytes([s0, s1, s2, s3]) & MAX_STREAM,
        }
    }

    pub(super) fn write(self, out: &mut Vec<u8>) {
        debug_assert!(self.len <= MAX_PAYLOAD);
        out.extend_from_slice(&(self.len as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[self.kind, self.flags]);
        out.extend_from_slice(&self.stream.to_be_bytes());
    }

    /// The first frame of `bytes`; `None` until it is whole.
    fn first(bytes: &[u8]) -> Result<Option<(Self, &[u8])>, Broken> {
        let Some((head, rest)) = bytes.split_first_chunk() else { return Ok(None) };
        let head = Self::parse(head);
        if head.len > MAX_PAYLOAD {
            return Err(Broken("frame over the size limit"));
        }
        Ok(rest.get(..head.len).map(|payload| (head, payload)))
    }

    fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// The payload of a DATA or HEADERS frame without its padding.
    fn unpadded(self, payload: &[u8]) -> Result<&[u8], Broken> {
        if !self.has(flag::PADDED) {
            return Ok(payload);
        }
        payload
            .split_first()
            .and_then(|(&pad, rest)| rest.len().checked_sub(pad as usize).map(|len| &rest[..len]))
            .ok_or(Broken("padding longer than its frame"))
    }
}

/// The connection cannot continue; the reason is for the log.
#[derive(Debug)]
pub(super) struct Broken(pub &'static str);

#[derive(Debug, Default)]
pub(super) struct Response {
    pub http_status: Option<u16>,
    pub grpc_status: Option<u32>,
}

/// How the peer closed the call's stream.
#[derive(Debug)]
pub(super) enum Ended {
    Response(Response),
    Aborted(&'static str),
}

struct Call {
    stream: u32,
    /// Request bytes framed so far.
    sent: usize,
    window: i64,
    end_sent: bool,
    response: Response,
}

/// The client side of one HTTP/2 connection, carrying one call at a time.
pub(super) struct Connection {
    /// Received bytes short of a whole frame.
    inbound: Vec<u8>,
    outbound: Vec<u8>,
    written: usize,
    decoder: Decoder,
    header_block: Vec<u8>,
    /// The HEADERS frame whose block CONTINUATION frames still extend.
    continuing: Option<Head>,
    send_window: i64,
    /// The peer's SETTINGS_INITIAL_WINDOW_SIZE.
    stream_window: i64,
    next_stream: u32,
    call: Option<Call>,
    /// No further call may open: the peer is going away, or left a stream
    /// half-open by answering before the request ended.
    closing: bool,
}

impl Connection {
    pub(super) fn new() -> Self {
        let mut outbound = PREFACE.to_vec();
        // Table size zero keeps the peer's header blocks free of state.
        let settings = [(setting::HEADER_TABLE_SIZE, 0u32), (setting::ENABLE_PUSH, 0)];
        Head { len: settings.len() * 6, kind: kind::SETTINGS, flags: 0, stream: 0 }
            .write(&mut outbound);
        for (id, value) in settings {
            outbound.extend_from_slice(&id.to_be_bytes());
            outbound.extend_from_slice(&value.to_be_bytes());
        }
        Self {
            inbound: Vec::new(),
            outbound,
            written: 0,
            decoder: Decoder::default(),
            header_block: Vec::new(),
            continuing: None,
            send_window: DEFAULT_WINDOW,
            stream_window: DEFAULT_WINDOW,
            next_stream: 1,
            call: None,
            closing: false,
        }
    }

    /// Opens the stream of the next call with the header block `headers`.
    pub(super) fn open(&mut self, headers: &[u8]) {
        debug_assert!(self.call.is_none() && !self.is_spent());
        let stream = self.next_stream;
        self.next_stream += 2;
        Head { len: headers.len(), kind: kind::HEADERS, flags: flag::END_HEADERS, stream }
            .write(&mut self.outbound);
        self.outbound.extend_from_slice(headers);
        self.call = Some(Call {
            stream,
            sent: 0,
            window: self.stream_window,
            end_sent: false,
            response: Response::default(),
        });
    }

    /// Idle and unable to open another call.
    pub(super) fn is_spent(&self) -> bool {
        self.call.is_none() && (self.closing || self.next_stream > MAX_STREAM)
    }

    /// Reads and writes until `io` would block. `request` is the body of the
    /// open call; its response body is appended to `response`.
    pub(super) fn pump(
        &mut self,
        io: &mut (impl Read + Write),
        request: &[u8],
        response: &mut Vec<u8>,
    ) -> Result<Option<Ended>, Broken> {
        let mut ended = None;
        let pumped = self.read(io, response, &mut ended).and_then(|()| self.write(io, request));
        match pumped {
            Ok(()) => Ok(ended),
            // The peer answered, then closed the connection.
            Err(_) if ended.is_some() => {
                self.closing = true;
                Ok(ended)
            }
            Err(broken) => Err(broken),
        }
    }

    fn read(
        &mut self,
        io: &mut impl Read,
        response: &mut Vec<u8>,
        ended: &mut Option<Ended>,
    ) -> Result<(), Broken> {
        let mut chunk = [0; 4096];
        loop {
            match io.read(&mut chunk) {
                Ok(0) => return Err(Broken("connection closed")),
                Ok(n) => {
                    self.inbound.extend_from_slice(&chunk[..n]);
                    self.parse(response, ended)?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Broken("read failed")),
            }
        }
    }

    fn write(&mut self, io: &mut impl Write, request: &[u8]) -> Result<(), Broken> {
        loop {
            if self.written == self.outbound.len() {
                self.outbound.clear();
                self.written = 0;
                self.frame_data(request);
                if self.outbound.is_empty() {
                    return Ok(());
                }
            }
            match io.write(&self.outbound[self.written..]) {
                Ok(0) => return Err(Broken("connection closed")),
                Ok(n) => self.written += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Broken("write failed")),
            }
        }
    }

    /// Queues the next DATA frame the flow-control windows allow.
    fn frame_data(&mut self, request: &[u8]) {
        let Some(call) = &mut self.call else { return };
        let window = self.send_window.min(call.window).clamp(0, MAX_PAYLOAD as i64) as usize;
        let len = window.min(request.len() - call.sent);
        if len == 0 {
            return;
        }
        let data = &request[call.sent..][..len];
        call.sent += len;
        call.window -= len as i64;
        self.send_window -= len as i64;
        call.end_sent = call.sent == request.len();
        let flags = if call.end_sent { flag::END_STREAM } else { 0 };
        Head { len, kind: kind::DATA, flags, stream: call.stream }.write(&mut self.outbound);
        self.outbound.extend_from_slice(data);
    }

    fn parse(&mut self, response: &mut Vec<u8>, ended: &mut Option<Ended>) -> Result<(), Broken> {
        let inbound = mem::take(&mut self.inbound);
        let mut rest = inbound.as_slice();
        while let Some((head, payload)) = Head::first(rest)? {
            self.on_frame(head, payload, response, ended)?;
            rest = &rest[HEAD_LEN + head.len..];
        }
        if self.outbound.len() - self.written > OUTBOUND_MAX {
            return Err(Broken("peer reads no replies"));
        }
        let parsed = inbound.len() - rest.len();
        self.inbound = inbound;
        self.inbound.drain(..parsed);
        Ok(())
    }

    fn on_frame(
        &mut self,
        head: Head,
        payload: &[u8],
        response: &mut Vec<u8>,
        ended: &mut Option<Ended>,
    ) -> Result<(), Broken> {
        if let Some(headers) = self.continuing &&
            (head.kind != kind::CONTINUATION || head.stream != headers.stream)
        {
            return Err(Broken("header block interrupted"));
        }
        match head.kind {
            kind::DATA => self.on_data(head, payload, response, ended),
            kind::HEADERS => {
                let fragment = head.unpadded(payload)?;
                let priority = if head.has(flag::PRIORITY) { 5 } else { 0 };
                let fragment = fragment.get(priority..).ok_or(Broken("truncated HEADERS"))?;
                self.header_block.clear();
                self.on_header_fragment(head, head.has(flag::END_HEADERS), fragment, ended)
            }
            kind::CONTINUATION => {
                let headers = self.continuing.ok_or(Broken("CONTINUATION without HEADERS"))?;
                self.on_header_fragment(headers, head.has(flag::END_HEADERS), payload, ended)
            }
            kind::RST_STREAM => {
                if self.call.as_ref().is_some_and(|call| call.stream == head.stream) {
                    self.call = None;
                    *ended = Some(Ended::Aborted("stream reset by the peer"));
                }
                Ok(())
            }
            kind::SETTINGS => self.on_settings(head, payload),
            kind::PUSH_PROMISE => Err(Broken("push while disabled")),
            kind::PING => {
                if payload.len() != 8 {
                    return Err(Broken("PING of a wrong size"));
                }
                if !head.has(flag::ACK) {
                    Head { flags: flag::ACK, ..head }.write(&mut self.outbound);
                    self.outbound.extend_from_slice(payload);
                }
                Ok(())
            }
            kind::GOAWAY => {
                let last = payload.first_chunk().ok_or(Broken("truncated GOAWAY"))?;
                let last = u32::from_be_bytes(*last) & MAX_STREAM;
                self.closing = true;
                if self.call.as_ref().is_some_and(|call| call.stream > last) {
                    self.call = None;
                    *ended = Some(Ended::Aborted("refused by a closing peer"));
                }
                Ok(())
            }
            kind::WINDOW_UPDATE => self.on_window_update(head, payload),
            // PRIORITY and extension frames.
            _ => Ok(()),
        }
    }

    fn on_data(
        &mut self,
        head: Head,
        payload: &[u8],
        response: &mut Vec<u8>,
        ended: &mut Option<Ended>,
    ) -> Result<(), Broken> {
        // The connection window counts padding, and frames of closed streams.
        if head.len > 0 {
            Head { len: 4, kind: kind::WINDOW_UPDATE, flags: 0, stream: 0 }
                .write(&mut self.outbound);
            self.outbound.extend_from_slice(&(head.len as u32).to_be_bytes());
        }
        if self.call.as_ref().is_none_or(|call| call.stream != head.stream) {
            return Ok(());
        }
        let data = head.unpadded(payload)?;
        if response.len() + data.len() > RESPONSE_MAX {
            return Err(Broken("response over the size limit"));
        }
        response.extend_from_slice(data);
        if head.has(flag::END_STREAM) {
            *ended = self.end_call();
        }
        Ok(())
    }

    /// `headers` is the HEADERS frame that began the block.
    fn on_header_fragment(
        &mut self,
        headers: Head,
        end_headers: bool,
        fragment: &[u8],
        ended: &mut Option<Ended>,
    ) -> Result<(), Broken> {
        if self.header_block.len() + fragment.len() > HEADER_BLOCK_MAX {
            return Err(Broken("header block over the size limit"));
        }
        self.header_block.extend_from_slice(fragment);
        if !end_headers {
            self.continuing = Some(headers);
            return Ok(());
        }
        self.continuing = None;

        // A block of another stream changes no decoder state, so it is
        // skipped whole.
        let Some(call) = self.call.as_mut().filter(|call| call.stream == headers.stream) else {
            return Ok(());
        };
        let response = &mut call.response;
        self.decoder
            .decode(&self.header_block, |name, value| match name {
                b":status" => response.http_status = number(value),
                b"grpc-status" => response.grpc_status = number(value),
                b"grpc-message" => {
                    silver_log::debug!(message = %String::from_utf8_lossy(value), "grpc-message")
                }
                _ => {}
            })
            .map_err(|_| Broken("malformed header block"))?;
        if headers.has(flag::END_STREAM) {
            *ended = self.end_call();
        }
        Ok(())
    }

    fn end_call(&mut self) -> Option<Ended> {
        let call = self.call.take()?;
        self.closing |= !call.end_sent;
        Some(Ended::Response(call.response))
    }

    fn on_settings(&mut self, head: Head, payload: &[u8]) -> Result<(), Broken> {
        if head.has(flag::ACK) {
            return Ok(());
        }
        let (entries, []) = payload.as_chunks::<6>() else {
            return Err(Broken("SETTINGS of a partial entry"));
        };
        for &[i0, i1, v0, v1, v2, v3] in entries {
            if u16::from_be_bytes([i0, i1]) != setting::INITIAL_WINDOW_SIZE {
                continue;
            }
            let window = u32::from_be_bytes([v0, v1, v2, v3]) as i64;
            if window > MAX_WINDOW {
                return Err(Broken("initial window over the limit"));
            }
            if let Some(call) = &mut self.call {
                call.window += window - self.stream_window;
            }
            self.stream_window = window;
        }
        Head { len: 0, kind: kind::SETTINGS, flags: flag::ACK, stream: 0 }
            .write(&mut self.outbound);
        Ok(())
    }

    fn on_window_update(&mut self, head: Head, payload: &[u8]) -> Result<(), Broken> {
        let Ok(increment) = <[u8; 4]>::try_from(payload) else {
            return Err(Broken("WINDOW_UPDATE of a wrong size"));
        };
        let increment = (u32::from_be_bytes(increment) & MAX_STREAM) as i64;
        let window = match &mut self.call {
            _ if head.stream == 0 => &mut self.send_window,
            Some(call) if call.stream == head.stream => &mut call.window,
            _ => return Ok(()),
        };
        *window += increment;
        if increment == 0 || *window > MAX_WINDOW {
            return Err(Broken("invalid WINDOW_UPDATE"));
        }
        Ok(())
    }
}

fn number<T: str::FromStr>(text: &[u8]) -> Option<T> {
    str::from_utf8(text).ok()?.parse().ok()
}
