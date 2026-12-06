//! A gRPC client for unary calls to one method of one server, over HTTP/2
//! without TLS. It runs on the tile's readiness loop and never blocks.

mod connection;
mod hpack;
mod huffman;
#[cfg(test)]
pub(crate) mod tests;

use std::{
    mem,
    time::{Duration, Instant},
};

use mio::{Events, Interest, Registry, Token, event::Event};
use silver_httpcore::{Address, Stream};

use self::{
    connection::{Connection, Ended, MAX_PAYLOAD, Response},
    hpack::{AUTHORITY, CONTENT_TYPE, HeaderBlock, METHOD_POST, PATH, SCHEME_HTTP},
};

/// A gRPC message's compression flag and big-endian length.
const MESSAGE_HEAD: usize = 5;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CallError {
    /// The server's non-zero `grpc-status`.
    Status(u32),
    /// No whole answer came. The server may still have taken the request.
    Transport(&'static str),
    Timeout,
}

#[expect(clippy::large_enum_variant, reason = "one per client, moved only to open or close")]
enum Socket {
    Closed,
    Resolving,
    Connecting(Stream),
    Open { stream: Stream, http2: Connection },
}

pub(crate) struct GrpcClient {
    token: Token,
    address: Address,
    /// The header block every call opens with.
    headers: Vec<u8>,
    timeout: Duration,
    socket: Socket,
    request: Vec<u8>,
    response: Vec<u8>,
    /// Set while a call awaits its answer.
    deadline: Option<Instant>,
    outcome: Option<Result<(), CallError>>,
}

impl GrpcClient {
    /// `endpoint` is `http://host:port`. `path` is `/package.Service/Method`.
    /// A call that has no answer `timeout` after it began fails.
    pub(crate) fn new(
        endpoint: &str,
        path: &str,
        metadata: &[(String, String)],
        timeout: Duration,
        token: Token,
    ) -> Result<Self, String> {
        let authority = authority(endpoint)?;
        let mut headers = HeaderBlock::default()
            .indexed(METHOD_POST)
            .indexed(SCHEME_HTTP)
            .named(PATH, path.as_bytes())
            .named(AUTHORITY, authority.as_bytes())
            .named(CONTENT_TYPE, b"application/grpc")
            .literal(b"te", b"trailers");
        for (name, value) in metadata {
            headers = headers.literal(name.to_ascii_lowercase().as_bytes(), value.as_bytes());
        }
        let headers = headers.into_bytes();
        if headers.len() > MAX_PAYLOAD {
            return Err(format!("{endpoint}: request headers exceed one HTTP/2 frame"));
        }
        Ok(Self {
            token,
            address: Address::of_host_port(authority.to_owned()),
            headers,
            timeout,
            socket: Socket::Closed,
            request: Vec::new(),
            response: Vec::new(),
            deadline: None,
            outcome: None,
        })
    }

    /// No call is in flight and none has an outcome left to take.
    pub(crate) fn is_idle(&self) -> bool {
        self.deadline.is_none() && self.outcome.is_none()
    }

    /// Begins a call. `encode` appends the request message.
    pub(crate) fn call(&mut self, registry: &Registry, encode: impl FnOnce(&mut Vec<u8>)) {
        debug_assert!(self.is_idle());
        self.request.clear();
        self.request.resize(MESSAGE_HEAD, 0);
        encode(&mut self.request);
        let len = (self.request.len() - MESSAGE_HEAD) as u32;
        self.request[1..MESSAGE_HEAD].copy_from_slice(&len.to_be_bytes());
        self.response.clear();
        self.deadline = Some(Instant::now() + self.timeout);

        match &mut self.socket {
            Socket::Closed => self.connect(registry),
            Socket::Open { http2, .. } => {
                http2.open(&self.headers);
                self.pump(registry);
            }
            Socket::Resolving | Socket::Connecting(_) => {}
        }
    }

    /// The call's outcome, once: the response message, or why there is none.
    pub(crate) fn spin(
        &mut self,
        events: &Events,
        registry: &Registry,
    ) -> Option<Result<&[u8], CallError>> {
        if matches!(self.socket, Socket::Resolving) &&
            let Some(resolved) = self.address.poll_resolved()
        {
            self.socket = Socket::Closed;
            match resolved {
                Ok(()) => self.connect(registry),
                Err(_) => self.fail(registry, "name resolution failed"),
            }
        }
        let token = self.token;
        for event in events.iter().filter(|event| event.token() == token) {
            self.on_event(event, registry);
        }
        if self.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            self.disconnect(registry);
            self.deadline = None;
            self.outcome = Some(Err(CallError::Timeout));
        }
        let outcome = self.outcome.take()?;
        Some(outcome.map(|()| &self.response[MESSAGE_HEAD..]))
    }

    fn on_event(&mut self, event: &Event, registry: &Registry) {
        match &self.socket {
            Socket::Closed | Socket::Resolving => {}
            Socket::Open { .. } => self.pump(registry),
            Socket::Connecting(stream) => {
                let closed = event.is_error() || event.is_read_closed() || event.is_write_closed();
                if closed || (event.is_writable() && stream.connect_complete().is_err()) {
                    self.address.forget_resolved();
                    return self.fail(registry, "connect failed");
                }
                if !event.is_writable() {
                    return;
                }
                let Socket::Connecting(stream) = mem::replace(&mut self.socket, Socket::Closed)
                else {
                    unreachable!()
                };
                // Only a call connects, and its end closes a socket still
                // connecting.
                debug_assert!(self.deadline.is_some());
                let mut http2 = Connection::new();
                http2.open(&self.headers);
                self.socket = Socket::Open { stream, http2 };
                self.pump(registry);
            }
        }
    }

    fn connect(&mut self, registry: &Registry) {
        let Some(connected) = self.address.connect() else {
            self.socket = Socket::Resolving;
            return;
        };
        // Both interests for the socket's life: readiness is edge-triggered,
        // and every pump reads and writes until the socket would block.
        let registered = connected.and_then(|mut stream| {
            // Nagle would hold a call's first write until the peer
            // acknowledges the WINDOW_UPDATE that followed the previous call.
            if let Stream::Tcp(tcp) = &stream {
                tcp.set_nodelay(true)?;
            }
            registry.register(&mut stream, self.token, Interest::READABLE | Interest::WRITABLE)?;
            Ok(stream)
        });
        match registered {
            Ok(stream) => self.socket = Socket::Connecting(stream),
            Err(_) => {
                self.address.forget_resolved();
                self.fail(registry, "connect failed");
            }
        }
    }

    fn pump(&mut self, registry: &Registry) {
        let Socket::Open { stream, http2 } = &mut self.socket else { return };
        let pumped = http2.pump(stream, &self.request, &mut self.response);
        let spent = http2.is_spent();
        match pumped {
            Err(broken) => return self.fail(registry, broken.0),
            Ok(None) => {}
            Ok(Some(ended)) => {
                self.deadline = None;
                self.outcome = Some(self.settle(ended));
            }
        }
        if spent {
            self.disconnect(registry);
        }
    }

    fn settle(&self, ended: Ended) -> Result<(), CallError> {
        let Response { http_status, grpc_status } = match ended {
            Ended::Response(response) => response,
            Ended::Aborted(reason) => return Err(CallError::Transport(reason)),
        };
        match grpc_status {
            Some(code) if code != 0 => Err(CallError::Status(code)),
            _ if http_status != Some(200) => Err(CallError::Transport("HTTP status is not 200")),
            None => Err(CallError::Transport("response without a grpc-status")),
            Some(_) if !is_one_plain_message(&self.response) => {
                Err(CallError::Transport("malformed response message"))
            }
            Some(_) => Ok(()),
        }
    }

    /// Closes the socket. A call in flight fails with `reason`.
    fn fail(&mut self, registry: &Registry, reason: &'static str) {
        silver_log::debug!(reason, "grpc connection closed");
        self.disconnect(registry);
        if self.deadline.take().is_some() {
            self.outcome = Some(Err(CallError::Transport(reason)));
        }
    }

    fn disconnect(&mut self, registry: &Registry) {
        match mem::replace(&mut self.socket, Socket::Closed) {
            Socket::Connecting(mut stream) | Socket::Open { mut stream, .. } => {
                let _ = registry.deregister(&mut stream);
            }
            Socket::Closed | Socket::Resolving => {}
        }
    }
}

/// `response` is one whole uncompressed gRPC message.
fn is_one_plain_message(response: &[u8]) -> bool {
    response.split_first_chunk().is_some_and(|(&[compressed, l0, l1, l2, l3], message)| {
        compressed == 0 && u32::from_be_bytes([l0, l1, l2, l3]) as usize == message.len()
    })
}

fn authority(endpoint: &str) -> Result<&str, String> {
    if endpoint.starts_with("https://") {
        return Err(format!("{endpoint}: gRPC over TLS is not supported"));
    }
    let authority = endpoint.strip_prefix("http://").map(|rest| rest.trim_end_matches('/'));
    let has_port = |authority: &str| {
        authority
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
    };
    match authority {
        Some(authority) if has_port(authority) && !authority.contains(['/', '?', '#', '@']) => {
            Ok(authority)
        }
        _ => Err(format!("{endpoint}: a gRPC endpoint is http://host:port")),
    }
}
