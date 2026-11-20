//! The game's end of the IPC connection (`ipc::Client`, `spec/client/core.md` §1.2–§3.1).
//!
//! The session claims a client relation index, connects the primary Messenger `SC<k>` to the daemon, serves the
//! browser Messenger `BC<k>` and reads the daemon's ServerIO section. It owns the three roots the controllers
//! work on: the received `ServerData` ([`ServerMirror`]), the live `ClientData` ([`ClientImage`]) and the last
//! accepted ServerIO body.
//!
//! Primary stream: hello (`0x0001A5E8001A8801`) → strict Combined snapshot (which also replaces the live
//! `ClientData` with the daemon's copy) → `ServerData` prefixes; while streaming, every idle pass publishes the
//! changed `ClientData` prefix. Every primary connection change restarts the stream and detaches ServerIO; it
//! does not touch the roots. The browser stream publishes the game's view of both roots on request.

use std::rc::Rc;

use backend::ipc::IpcPlatform;

use crate::header::HEADER_LEN;
use crate::messenger::{MessengerEvents, State};
use crate::relation::Relation;
use crate::schema::image::{ClientImage, ServerIoMirror, ServerMirror};
use crate::serverio::Receiver;
use crate::stream::{ClientError, ClientPhase, ClientStream, MessageSink, SecondaryStream};
use crate::transport::{ClientExchange, ClientFault};

/// Callbacks of the primary Messenger (`0x5D6760`, publisher `0x5D6750`).
struct PrimaryEvents<'a> {
    stream: &'a mut ClientStream,
    svio: &'a mut Receiver,
    client: &'a [u8],
}

impl MessengerEvents for PrimaryEvents<'_> {
    fn state_changed(&mut self, _new: State, _old: State) {
        self.stream.reset();
        self.svio.reset();
    }

    fn idle(&mut self, sink: &mut dyn MessageSink) {
        self.stream.publish(sink, self.client);
    }
}

/// Callbacks of the browser Messenger (`0x5D6730`, publisher `0x5D6720` → `0x5E9DE0`).
struct BrowserEvents<'a> {
    stream: &'a mut SecondaryStream,
    server: &'a [u8],
    client: &'a [u8],
}

impl MessengerEvents for BrowserEvents<'_> {
    fn state_changed(&mut self, _new: State, _old: State) {
        self.stream.reset();
    }

    fn idle(&mut self, sink: &mut dyn MessageSink) {
        self.stream.publish(sink, self.server, self.client);
    }
}

/// `ipc::Client::Impl`.
#[derive(Debug)]
pub struct Client {
    // Declaration order is destruction order: the ServerIO receiver, then the relation (Messengers, then the
    // index claim).
    svio: Receiver,
    relation: Relation,
    primary: ClientStream,
    browser: SecondaryStream,
    server: ServerMirror,
    client: ClientImage,
}

impl Client {
    /// Claims a client relation index and creates both Messengers and the ServerIO receiver (`0x5D6190`). Without
    /// an index every Messenger is inert and the session never connects.
    pub fn new(platform: &Rc<dyn IpcPlatform>) -> Self {
        let relation = Relation::new(platform.as_ref(), false);
        let svio = Receiver::new(Rc::clone(platform), relation.index());
        Self {
            svio,
            relation,
            primary: ClientStream::default(),
            browser: SecondaryStream::default(),
            server: ServerMirror::new(),
            client: ClientImage::new(),
        }
    }
}

impl ClientExchange for Client {
    fn relation_index(&self) -> Option<u32> {
        self.relation.index()
    }

    /// Streaming on an operational primary Messenger (`0x5E9B20`).
    fn primary_ready(&self) -> bool {
        self.primary.phase() == ClientPhase::Streaming && self.relation.primary().state() == State::Operational
    }

    fn server(&self) -> &ServerMirror {
        &self.server
    }

    fn client_bytes(&self) -> &[u8] {
        self.client.bytes()
    }

    fn roots_mut(&mut self) -> (&ServerMirror, &mut ClientImage, &ServerIoMirror) {
        (&self.server, &mut self.client, self.svio.body())
    }

    fn server_io(&self) -> &ServerIoMirror {
        self.svio.body()
    }

    /// ServerIO packets accepted since the primary connection last changed.
    fn server_io_generation(&self) -> u64 {
        self.svio.generation()
    }

    /// Reads ServerIO while the primary stream is ready, then runs and drains the primary Messenger, then the
    /// browser Messenger. A daemon of another protocol version is a fault; an undecodable message is ignored.
    fn exchange(&mut self) -> Vec<ClientFault> {
        let mut faults = Vec::new();
        if self.primary_ready() {
            self.svio.read();
        }

        let mut events = PrimaryEvents { stream: &mut self.primary, svio: &mut self.svio, client: self.client.bytes() };
        let primary = self.relation.primary_mut();
        primary.execute(&mut events);
        while primary.has_message() {
            let message = primary.front();
            if message.len() >= HEADER_LEN {
                match self.primary.on_reply(message, self.server.bytes_mut(), self.client.bytes_mut()) {
                    Ok(()) => {}
                    Err(ClientError::VersionMismatch(token)) => {
                        faults.push(ClientFault::VersionMismatch(token));
                    }
                    Err(ClientError::Decode(error)) => {
                        tracing::warn!(%error, "ignoring an undecodable daemon message");
                    }
                }
            }
            if !primary.pop() {
                break;
            }
        }

        let mut events =
            BrowserEvents { stream: &mut self.browser, server: self.server.bytes(), client: self.client.bytes() };
        let browser = self.relation.secondary_mut();
        browser.execute(&mut events);
        while browser.has_message() {
            let message = browser.front();
            if message.len() >= HEADER_LEN {
                self.browser.on_inbound(message);
            }
            if !browser.pop() {
                break;
            }
        }
        faults
    }
}
