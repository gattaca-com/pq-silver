use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use mio::Token;
use silver_httpcore::Readiness;

use super::{
    CallError, GrpcClient,
    connection::{HEAD_LEN, Head, flag, kind, setting},
    hpack::{CONTENT_TYPE, Decoder, HeaderBlock},
    huffman,
};

const PATH: &str = "/pkg.Service/Method";
const STATUS_200: usize = 8;
const PATIENT: Duration = Duration::from_secs(5);

struct Client {
    readiness: Readiness,
    grpc: GrpcClient,
}

impl Client {
    fn new(endpoint: &str, timeout: Duration) -> Self {
        let metadata = [("X-Token".to_owned(), "secret".to_owned())];
        let grpc = GrpcClient::new(endpoint, PATH, &metadata, timeout, Token(7)).unwrap();
        Self { readiness: Readiness::new(8), grpc }
    }

    fn call(&mut self, message: &[u8]) -> Result<Vec<u8>, CallError> {
        assert!(self.grpc.is_idle());
        self.grpc.call(self.readiness.registry(), |out| out.extend_from_slice(message));
        let give_up = Instant::now() + Duration::from_secs(10);
        loop {
            self.readiness.wait(Duration::from_millis(5));
            let outcome = self.grpc.spin(self.readiness.events(), self.readiness.registry());
            if let Some(outcome) = outcome {
                return outcome.map(<[u8]>::to_vec);
            }
            assert!(Instant::now() < give_up, "the call has no outcome");
        }
    }
}

/// Runs `script` as the server, on a port of its own.
pub(crate) fn serve(
    script: impl FnOnce(&TcpListener) + Send + 'static,
) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("localhost:0").unwrap();
    let endpoint = format!("http://{}", authority(&listener));
    (endpoint, thread::spawn(move || script(&listener)))
}

fn authority(listener: &TcpListener) -> String {
    format!("localhost:{}", listener.local_addr().unwrap().port())
}

#[derive(Default)]
pub(crate) struct Request {
    pub(crate) stream: u32,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// The server end of one connection.
pub(crate) struct Peer {
    socket: TcpStream,
    decoder: Decoder,
    /// The stream window this peer advertised.
    max_data: usize,
    settings_acked: bool,
}

impl Peer {
    pub(crate) fn accept(listener: &TcpListener, settings: &[(u16, u32)]) -> Self {
        let (mut socket, _) = listener.accept().unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let decoder = Decoder::default();
        let mut peer = Self { socket, decoder, max_data: usize::MAX, settings_acked: false };

        let (head, payload) = peer.frame();
        assert_eq!((head.kind, head.flags, head.stream), (kind::SETTINGS, 0, 0));
        let no_table_no_push = [0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        assert_eq!(payload, no_table_no_push);

        let payload: Vec<u8> = settings
            .iter()
            .flat_map(|&(id, value)| [&id.to_be_bytes()[..], &value.to_be_bytes()].concat())
            .collect();
        peer.send(kind::SETTINGS, 0, 0, &payload);
        peer.send(kind::SETTINGS, flag::ACK, 0, &[]);
        peer
    }

    fn send(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut frame = Vec::new();
        Head { len: payload.len(), kind, flags, stream }.write(&mut frame);
        frame.extend_from_slice(payload);
        self.socket.write_all(&frame).unwrap();
    }

    fn frame(&mut self) -> (Head, Vec<u8>) {
        let mut head = [0; HEAD_LEN];
        self.socket.read_exact(&mut head).unwrap();
        let head = Head::parse(&head);
        let mut payload = vec![0; head.len];
        self.socket.read_exact(&mut payload).unwrap();
        (head, payload)
    }

    /// The next HEADERS or DATA frame.
    fn stream_frame(&mut self) -> (Head, Vec<u8>) {
        loop {
            let (head, payload) = self.frame();
            match head.kind {
                kind::SETTINGS => self.settings_acked |= head.flags & flag::ACK != 0,
                kind::WINDOW_UPDATE | kind::PING => {}
                kind::HEADERS | kind::DATA => return (head, payload),
                other => panic!("unexpected frame kind {other}"),
            }
        }
    }

    fn grant(&mut self, stream: u32, increment: usize) {
        self.send(kind::WINDOW_UPDATE, 0, stream, &(increment as u32).to_be_bytes());
    }

    fn request_headers(&mut self) -> Request {
        let (head, block) = self.stream_frame();
        assert_eq!((head.kind, head.flags), (kind::HEADERS, flag::END_HEADERS));
        let mut request = Request { stream: head.stream, ..Request::default() };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        self.decoder
            .decode(&block, |name, value| request.headers.push((text(name), text(value))))
            .unwrap();
        request
    }

    /// One DATA frame of `request`; true at END_STREAM.
    fn request_data(&mut self, request: &mut Request) -> bool {
        let (head, data) = self.stream_frame();
        assert_eq!((head.kind, head.stream), (kind::DATA, request.stream));
        assert!(!data.is_empty() && data.len() <= self.max_data);
        request.body.extend_from_slice(&data);
        head.flags & flag::END_STREAM != 0
    }

    /// Reads one request whole, restoring the windows it uses.
    pub(crate) fn request(&mut self) -> Request {
        let mut request = self.request_headers();
        loop {
            let before = request.body.len();
            let ended = self.request_data(&mut request);
            self.grant(0, request.body.len() - before);
            if ended {
                return request;
            }
            self.grant(request.stream, request.body.len() - before);
        }
    }

    pub(crate) fn respond(&mut self, stream: u32, message: &[u8]) {
        self.send(kind::HEADERS, flag::END_HEADERS, stream, &response_headers());
        self.send(kind::DATA, 0, stream, &grpc_message(message));
        self.send(kind::HEADERS, flag::END_HEADERS | flag::END_STREAM, stream, &trailers("0"));
    }

    fn serve_echo(&mut self) {
        let request = self.request();
        self.respond(request.stream, &request.body[5..]);
    }
}

/// Waits for the client to close. A close with input unread resets the
/// connection, and the reset discards a response still queued here.
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Write);
        let _ = self.socket.set_read_timeout(Some(PATIENT));
        let _ = io::copy(&mut self.socket, &mut io::sink());
    }
}

fn response_headers() -> Vec<u8> {
    HeaderBlock::default().indexed(STATUS_200).named(CONTENT_TYPE, b"application/grpc").into_bytes()
}

/// Huffman-coded, as grpc-go and most servers send them.
fn trailers(status: &str) -> Vec<u8> {
    let coded = |text: &str| {
        let coded = huffman::tests::encode(text.as_bytes());
        [&[0x80 | coded.len() as u8][..], &coded].concat()
    };
    let field = |name, value| [&[0x00][..], &coded(name), &coded(value)].concat();
    [field("grpc-status", status), field("grpc-message", "a reason")].concat()
}

fn grpc_message(message: &[u8]) -> Vec<u8> {
    [&[0][..], &(message.len() as u32).to_be_bytes(), message].concat()
}

#[test]
fn calls_share_one_connection() {
    let (endpoint, server) = serve(|listener| {
        let mut peer = Peer::accept(listener, &[]);
        for stream in [1, 3] {
            let request = peer.request();
            assert_eq!(request.stream, stream);
            let expected = [
                (":method", "POST"),
                (":scheme", "http"),
                (":path", PATH),
                (":authority", &authority(listener)),
                ("content-type", "application/grpc"),
                ("te", "trailers"),
                ("x-token", "secret"),
            ];
            let sent: Vec<_> = request.headers.iter().map(|(n, v)| (&**n, &**v)).collect();
            assert_eq!(sent, expected);
            let (head, message) = request.body.split_at(5);
            assert_eq!(head, &grpc_message(message)[..5]);
            peer.respond(stream, &[message, b"!"].concat());
        }
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert_eq!(client.call(b"one"), Ok(b"one!".to_vec()));
    assert_eq!(client.call(b""), Ok(b"!".to_vec()));
    drop(client);
    server.join().unwrap();
}

#[test]
fn failed_calls_leave_the_connection_usable() {
    let (endpoint, server) = serve(|listener| {
        let mut peer = Peer::accept(listener, &[]);

        let stream = peer.request().stream;
        let trailers_only = [response_headers(), trailers("14")].concat();
        peer.send(kind::HEADERS, flag::END_HEADERS | flag::END_STREAM, stream, &trailers_only);

        let stream = peer.request().stream;
        let compressed = [&[1][..], &grpc_message(b"zz")[1..]].concat();
        peer.send(kind::HEADERS, flag::END_HEADERS, stream, &response_headers());
        peer.send(kind::DATA, 0, stream, &compressed);
        peer.send(kind::HEADERS, flag::END_HEADERS | flag::END_STREAM, stream, &trailers("0"));

        let stream = peer.request().stream;
        peer.send(kind::RST_STREAM, 0, stream, &[0, 0, 0, 2]);

        let stream = peer.request().stream;
        peer.send(kind::HEADERS, flag::END_HEADERS | flag::END_STREAM, stream, &[0x8e]);

        peer.serve_echo();
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert_eq!(client.call(b"a"), Err(CallError::Status(14)));
    assert_eq!(client.call(b"b"), Err(CallError::Transport("malformed response message")));
    assert_eq!(client.call(b"c"), Err(CallError::Transport("stream reset by the peer")));
    assert_eq!(client.call(b"d"), Err(CallError::Transport("HTTP status is not 200")));
    assert_eq!(client.call(b"e"), Ok(b"e".to_vec()));
    drop(client);
    server.join().unwrap();
}

#[test]
fn request_is_cut_to_the_stream_window() {
    let (endpoint, server) = serve(|listener| {
        let mut peer = Peer::accept(listener, &[(setting::INITIAL_WINDOW_SIZE, 10)]);
        // The first call may leave before the client reads SETTINGS.
        peer.serve_echo();
        peer.max_data = 10;
        peer.serve_echo();
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert_eq!(client.call(b"abc"), Ok(b"abc".to_vec()));
    assert_eq!(client.call(&[7; 100]), Ok(vec![7; 100]));
    drop(client);
    server.join().unwrap();
}

#[test]
fn request_stalls_at_the_connection_window() {
    const WINDOW: usize = 65_535;
    const MESSAGE: usize = 200_000;

    let (endpoint, server) = serve(|listener| {
        let mut peer = Peer::accept(listener, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
        peer.serve_echo();

        let mut request = peer.request_headers();
        while request.body.len() < WINDOW {
            assert!(!peer.request_data(&mut request));
        }
        assert_eq!(request.body.len(), WINDOW);
        peer.socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let beyond_window = peer.socket.read(&mut [0]).unwrap_err();
        assert!(matches!(beyond_window.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut));
        peer.socket.set_read_timeout(None).unwrap();

        peer.grant(0, 1 << 20);
        while !peer.request_data(&mut request) {}
        assert_eq!(request.body.len(), 5 + MESSAGE);
        peer.respond(request.stream, b"all");
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert_eq!(client.call(b"warm"), Ok(b"warm".to_vec()));
    assert_eq!(client.call(&vec![9; MESSAGE]), Ok(b"all".to_vec()));
    drop(client);
    server.join().unwrap();
}

#[test]
fn fragmented_and_padded_responses_reassemble() {
    let (endpoint, server) = serve(|listener| {
        let mut peer = Peer::accept(listener, &[]);
        let stream = peer.request().stream;
        peer.send(kind::PING, 0, 0, b"pingpong");

        let headers = response_headers();
        let (first, second) = headers.split_at(1);
        peer.send(kind::HEADERS, 0, stream, first);
        peer.send(kind::CONTINUATION, flag::END_HEADERS, stream, second);

        let message = grpc_message(b"padded");
        let (first, second) = message.split_at(7);
        peer.send(kind::DATA, flag::PADDED, stream, &[&[3][..], first, &[0; 3]].concat());
        peer.send(kind::DATA, 0, stream, second);

        let prioritised = [&[2, 0, 0, 0, 0, 16][..], &trailers("0"), &[0; 2]].concat();
        let flags = flag::END_HEADERS | flag::END_STREAM | flag::PADDED | flag::PRIORITY;
        peer.send(kind::HEADERS, flags, stream, &prioritised);

        loop {
            let (head, payload) = peer.frame();
            peer.settings_acked |= head.kind == kind::SETTINGS && head.flags == flag::ACK;
            if head.kind == kind::PING {
                assert_eq!((head.flags, &payload[..]), (flag::ACK, &b"pingpong"[..]));
                break;
            }
        }
        assert!(peer.settings_acked);
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert_eq!(client.call(b"x"), Ok(b"padded".to_vec()));
    // The PING may arrive after the call's outcome.
    let give_up = Instant::now() + PATIENT;
    while !server.is_finished() {
        client.readiness.wait(Duration::from_millis(5));
        assert!(client.grpc.spin(client.readiness.events(), client.readiness.registry()).is_none());
        assert!(Instant::now() < give_up);
    }
    drop(client);
    server.join().unwrap();
}

#[test]
fn dropped_connection_fails_the_call_and_the_next_reconnects() {
    let (endpoint, server) = serve(|listener| {
        drop(listener.accept().unwrap());
        Peer::accept(listener, &[]).serve_echo();
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert!(matches!(client.call(b"lost"), Err(CallError::Transport(_))));
    assert_eq!(client.call(b"kept"), Ok(b"kept".to_vec()));
    drop(client);
    server.join().unwrap();
}

#[test]
fn unanswered_call_times_out_and_the_next_reconnects() {
    let (endpoint, server) = serve(|listener| {
        let silent = listener.accept().unwrap();
        Peer::accept(listener, &[]).serve_echo();
        drop(silent);
    });

    let mut client = Client::new(&endpoint, Duration::from_millis(200));
    assert_eq!(client.call(b"lost"), Err(CallError::Timeout));
    assert_eq!(client.call(b"kept"), Ok(b"kept".to_vec()));
    drop(client);
    server.join().unwrap();
}

#[test]
fn goaway_retires_the_connection() {
    let (endpoint, server) = serve(|listener| {
        let mut peer = Peer::accept(listener, &[]);
        let request = peer.request();
        peer.send(kind::GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
        peer.respond(request.stream, b"last");

        let mut peer = Peer::accept(listener, &[]);
        let request = peer.request();
        assert_eq!(request.stream, 1);
        peer.respond(request.stream, b"first");

        peer.request();
        peer.send(kind::GOAWAY, 0, 0, &[0; 8]);
        Peer::accept(listener, &[]).serve_echo();
    });

    let mut client = Client::new(&endpoint, PATIENT);
    assert_eq!(client.call(b"a"), Ok(b"last".to_vec()));
    assert_eq!(client.call(b"b"), Ok(b"first".to_vec()));
    assert_eq!(client.call(b"c"), Err(CallError::Transport("refused by a closing peer")));
    assert_eq!(client.call(b"d"), Ok(b"d".to_vec()));
    drop(client);
    server.join().unwrap();
}

#[test]
fn endpoint_is_plain_http_with_a_port() {
    let client = |endpoint| GrpcClient::new(endpoint, PATH, &[], PATIENT, Token(0));
    assert!(client("http://collector:4317").is_ok());
    assert!(client("http://[::1]:4317/").is_ok());
    for endpoint in ["https://collector:4317", "collector:4317", "http://collector", "http://:1"] {
        assert!(client(endpoint).is_err(), "{endpoint}");
    }
    assert!(client("http://collector:4317/v1/logs").is_err());
}
