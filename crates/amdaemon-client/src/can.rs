//! CAN send batching, accepted-send data and received ACK publication (`spec/client/io.md` §7).
//! These caches and the special F4 error report are protocol semantics, not a general CAN implementation.

use std::cell::{Ref, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use amdaemon_proto::schema::can::{CanTargetType, ClientCan, ClientSendInfo, MAX_TARGETS, PORT_COUNT, ServerTargetRef};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::U16CStr;

use crate::Client;
use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::payload::{Info, payload_mut};
use crate::received::received;
use crate::request::{Executor, RequestState};
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut};

#[derive(Debug, Clone, Copy)]
pub(crate) struct AckData {
    pub data: [u8; 8],
    pub size: usize,
    pub error: u8,
}

#[derive(Debug, Default)]
pub(crate) struct AckCache {
    ports: Vec<Vec<HashMap<u8, AckData>>>,
}

impl AckCache {
    pub(crate) fn get(&self, port: usize, target: usize, command: u8) -> Option<&AckData> {
        self.ports.get(port)?.get(target)?.get(&command)
    }
    fn sync(&mut self, counts: impl Iterator<Item = usize>) {
        let mut count = 0;
        for (index, targets) in counts.take(PORT_COUNT).enumerate() {
            if index == self.ports.len() {
                self.ports.push(Vec::new());
            }
            self.ports[index].resize_with(targets.min(MAX_TARGETS), HashMap::new);
            count = index + 1;
        }
        self.ports.truncate(count);
    }
}

#[derive(Debug, Default)]
struct Batch {
    bytes: Info<0xE4>,
    count: usize,
}
impl Batch {
    fn push(&mut self, target: usize, command: u8, data: &[u8], priority: u8) {
        let mut info = payload_mut!(ClientSendInfo, self.bytes);
        let mut commands = info.commands_mut();
        let mut frame = commands.get_mut(self.count).expect("a batch contains at most sixteen commands");
        frame.target_index_mut().set(target as u16).expect("an integer accepts every value");
        frame.command_mut().set(command).expect("an integer accepts every value");
        frame.data_size_mut().set(data.len() as u8).expect("an integer accepts every value");
        let mut padded = [0; 8];
        padded[..data.len()].copy_from_slice(data);
        frame.data_mut().set(&padded).expect("a CAN frame has eight payload bytes");
        frame.priority_mut().set(priority).expect("an integer accepts every value");
        self.count += 1;
        info.command_count_mut().set(self.count as u32).expect("an integer accepts every value");
    }
}

#[derive(Debug, Default)]
struct Port {
    executor: Executor<Batch>,
    last_sent: Vec<HashMap<u8, AckData>>,
}

#[derive(Debug)]
pub(crate) struct CanCtrl {
    snapshot: BlockSnapshot,
    ports: Vec<Port>,
    acks: Rc<RefCell<AckCache>>,
}

impl CanCtrl {
    pub fn new(setup: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientCan @ 0x1628),
            ports: Vec::new(),
            acks: Rc::clone(&setup.shared.can_acks),
        }
    }

    fn sync(&mut self, server: &ServerMirror) {
        let block = received!(server, can);
        self.ports.resize_with((block.port_count() as usize).min(PORT_COUNT), Port::default);
        for (index, port) in self.ports.iter_mut().enumerate() {
            let count = block.ports().get(index).map_or(0, |port| port.target_count() as usize);
            port.last_sent.resize_with(count.min(MAX_TARGETS), HashMap::new);
        }
        self.acks.borrow_mut().sync(self.ports.iter().map(|port| port.last_sent.len()));
    }

    fn validate(&self, port: usize, target: usize) -> Result<(), Error> {
        let port = self.ports.get(port).ok_or_else(|| Error::logic("CAN port index is out of range"))?;
        if target >= port.last_sent.len() {
            return Err(Error::logic("CAN target index is out of range"));
        }
        Ok(())
    }

    pub(crate) fn send(
        &mut self,
        port: usize,
        target: usize,
        command: u8,
        data: &[u8],
        priority: u8,
    ) -> Result<RequestState, Error> {
        self.validate(port, target)?;
        if data.len() > 8 {
            return Err(Error::logic("CAN data size is out of range"));
        }
        if priority > 15 {
            return Err(Error::logic("CAN priority is out of range"));
        }
        let mut frame = AckData { data: [0; 8], size: data.len(), error: 0 };
        frame.data[..data.len()].copy_from_slice(data);
        let port_state = &mut self.ports[port];
        port_state.last_sent[target].insert(command, frame);
        self.acks.borrow_mut().ports[port][target].remove(&command);
        if let Some(pending) = port_state.executor.pending_mut().back_mut().filter(|pending| pending.info.count < 16) {
            pending.info.push(target, command, data, priority);
            return Ok(pending.state());
        }
        let mut batch = Batch::default();
        batch.push(target, command, data, priority);
        Ok(port_state.executor.enqueue(0, batch))
    }

    pub(crate) fn last_sent_data(&self, port: usize, target: usize, command: u8) -> Result<Option<&[u8]>, Error> {
        self.validate(port, target)?;
        Ok(self.ports[port].last_sent[target].get(&command).map(|frame| &frame.data[..frame.size]))
    }
}

impl Controller for CanCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
        self.sync(io.server);
    }

    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        for port in &mut self.ports {
            port.executor.reset();
            for target in &mut port.last_sent {
                for frame in target.values_mut() {
                    frame.size = 0;
                }
            }
        }
        let mut block = snapshot_mut!(ClientCan, self.snapshot);
        let mut ports = block.ports_mut();
        for index in 0..self.ports.len() {
            let Some(mut port) = ports.get_mut(index) else { break };
            port.request_mut().generation_mut().set(0).expect("an integer accepts every value");
            port.request_mut().task_mut().set(0).expect("an integer accepts every value");
        }
    }

    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, can);
        let mut block = snapshot_mut!(ClientCan, self.snapshot);
        let mut ports = block.ports_mut();
        for (index, port) in self.ports.iter_mut().enumerate() {
            let Some(response) = server.ports().get(index).map(|port| port.response()) else { break };
            let Some(mut client_port) = ports.get_mut(index) else { break };
            let mut request = client_port.request_mut();
            if let Some(sent) = port.executor.try_send(request.generation(), response.generation()) {
                request.generation_mut().set(sent.generation).expect("an integer accepts every value");
                request.task_mut().set(0).expect("an integer accepts every value");
                request.info_mut().set(&sent.request.info.bytes.0).expect("a batch has the info length");
            }
        }
        self.snapshot.restore(io.client);
    }

    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, can);
        let mut block = snapshot_mut!(ClientCan, self.snapshot);
        let mut client_ports = block.ports_mut();
        let mut cache = self.acks.borrow_mut();
        for (index, port) in self.ports.iter_mut().enumerate() {
            let Some(server_port) = server.ports().get(index) else { break };
            let Some(mut client_port) = client_ports.get_mut(index) else { break };
            let response = server_port.response();
            port.executor.try_complete(client_port.request().generation(), response.generation(), response.succeeded());
            let ack = server_port.ack();
            if client_port.ack().task_no() == ack.task_no() {
                continue;
            }
            for packet in ack.packets().iter().take(ack.packet_count() as usize) {
                let target = packet.target_index() as usize;
                let size = packet.data_size() as usize;
                if target >= port.last_sent.len() || size > 8 {
                    continue;
                }
                let frame = AckData { data: *packet.data(), size, error: 0 };
                let commands = &mut cache.ports[index][target];
                commands.insert(packet.command(), frame);
                if packet.command() == 0xF4 && size >= 2 {
                    let error = frame.data[1] & 0xF;
                    if error != 0 {
                        commands.insert(frame.data[0], AckData { error, ..frame });
                    }
                }
            }
            client_port.ack_mut().task_no_mut().set(ack.task_no()).expect("an integer accepts every value");
        }
    }

    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

/// CAN bus facade.
#[derive(Debug)]
pub struct Can<'a> {
    client: &'a mut Client,
}
/// A bound CAN port.
#[derive(Debug)]
pub struct CanPort<'a> {
    client: &'a mut Client,
    port: usize,
}
/// A bound target; sending does not wait for a target ACK.
#[derive(Debug)]
pub struct CanTarget<'a> {
    client: &'a mut Client,
    port: usize,
    target: usize,
}
/// Borrowed target metadata from ServerData.
#[derive(Debug)]
pub struct CanTargetProperty<'a> {
    data: ServerTargetRef<'a>,
}
/// A live lookup of the latest ACK for one command; getters do not consume it.
#[derive(Debug)]
pub struct CanAck<'a> {
    client: &'a Client,
    port: usize,
    target: usize,
    command: u8,
}

impl Client {
    /// Borrows the CAN bus facade.
    pub fn can(&mut self) -> Can<'_> {
        Can { client: self }
    }
}
impl Can<'_> {
    /// Whether at least one node or port is currently published.
    pub fn is_available(&self) -> bool {
        self.port_count() != 0
    }
    /// Returns the number of CAN ports cached at activation.
    pub fn port_count(&self) -> usize {
        self.client.controllers.can.ports.len()
    }
    /// The original returning-hook fallback binds port -1.
    pub fn port(&mut self, port: usize) -> CanPort<'_> {
        let port = if port < self.port_count() {
            port
        } else {
            crate::error::raise(Error::logic("CAN port index is out of range"));
            usize::MAX
        };
        CanPort { client: self.client, port }
    }

    pub fn try_port(&mut self, port: usize) -> Result<CanPort<'_>, Error> {
        if port >= self.port_count() {
            return Err(Error::logic("CAN port index is out of range"));
        }
        Ok(CanPort { client: self.client, port })
    }
}
impl CanPort<'_> {
    /// The original returning-hook fallback is zero.
    pub fn target_count(&self) -> usize {
        crate::error::or(self.try_target_count(), 0)
    }

    pub fn try_target_count(&self) -> Result<usize, Error> {
        self.client
            .controllers
            .can
            .ports
            .get(self.port)
            .map(|port| port.last_sent.len())
            .ok_or_else(|| Error::logic("CAN port index is out of range"))
    }
    /// The original returning-hook fallback binds port/target -1.
    pub fn target(&mut self, target: usize) -> CanTarget<'_> {
        let target =
            crate::error::or(self.client.controllers.can.validate(self.port, target).map(|()| target), usize::MAX);
        CanTarget { client: self.client, port: self.port, target }
    }

    pub fn try_target(&mut self, target: usize) -> Result<CanTarget<'_>, Error> {
        self.client.controllers.can.validate(self.port, target)?;
        Ok(CanTarget { client: self.client, port: self.port, target })
    }
}
impl CanTarget<'_> {
    /// The original returning-hook fallback is an empty property view.
    pub fn property(&self) -> CanTargetProperty<'_> {
        crate::error::or(
            self.try_property(),
            CanTargetProperty {
                data: amdaemon_proto::schema::can::ServerTarget::access_prefix(crate::zero::block())
                    .expect("zero block")
                    .0,
            },
        )
    }

    pub fn try_property(&self) -> Result<CanTargetProperty<'_>, Error> {
        self.client.controllers.can.validate(self.port, self.target)?;
        let server = received!(self.client.server(), can);
        let data = server
            .ports()
            .get(self.port)
            .and_then(|port| port.targets().get(self.target))
            .ok_or_else(|| Error::logic("CAN target index is out of range"))?;
        Ok(CanTargetProperty { data })
    }
    /// Queues a frame; an empty slice is the safe equivalent of null with size zero. The original validation
    /// fallback is an empty RequestState.
    pub fn send(&mut self, command: u8, data: &[u8], priority: u8) -> RequestState {
        crate::error::or(self.try_send(command, data, priority), RequestState::empty())
    }

    pub fn try_send(&mut self, command: u8, data: &[u8], priority: u8) -> Result<RequestState, Error> {
        self.client.controllers.can.send(self.port, self.target, command, data, priority)
    }
    /// Last accepted send, not received bytes. The original returning-hook fallback is null/size zero.
    pub fn last_sent_data(&self, command: u8) -> Option<&[u8]> {
        crate::error::or(self.try_last_sent_data(command), None)
    }

    pub fn try_last_sent_data(&self, command: u8) -> Result<Option<&[u8]>, Error> {
        self.client.controllers.can.last_sent_data(self.port, self.target, command)
    }
    /// Binds a live view of the latest received ACK for a command; no request is sent.
    pub fn ack(&self, command: u8) -> CanAck<'_> {
        CanAck { client: self.client, port: self.port, target: self.target, command }
    }
}
impl CanTargetProperty<'_> {
    /// Whether the daemon published a nonzero target identifier.
    pub fn valid(&self) -> bool {
        self.data.id() != 0
    }
    /// Returns the target type published by the daemon.
    pub fn target_type(&self) -> CanTargetType {
        self.data.target_type()
    }
    /// Returns the hardware target identifier published by the daemon.
    pub fn id(&self) -> u8 {
        self.data.id()
    }
    /// Returns the target firmware revision published by the daemon.
    pub fn firm_revision(&self) -> u8 {
        self.data.firm_revision()
    }
    /// Returns the target firmware checksum published by the daemon.
    pub fn firm_sum(&self) -> u16 {
        self.data.firm_sum()
    }
    /// Borrows the target product name from ServerData.
    pub fn product(&self) -> &U16CStr {
        self.data.product()
    }
    /// Borrows the target custom-chip name from ServerData.
    pub fn custom_chip(&self) -> &U16CStr {
        self.data.custom_chip()
    }
}
impl CanAck<'_> {
    fn cache(&self) -> Result<Ref<'_, AckCache>, Error> {
        self.client.controllers.can.validate(self.port, self.target)?;
        Ok(self.client.controllers.can.acks.borrow())
    }
    /// The original invalid-index fallback is false.
    pub fn exists(&self) -> bool {
        crate::error::or(self.try_exists(), false)
    }

    pub fn try_exists(&self) -> Result<bool, Error> {
        Ok(self.cache()?.get(self.port, self.target, self.command).is_some())
    }
    /// Returns the command byte this ACK view is bound to.
    pub fn command(&self) -> u8 {
        self.command
    }
    /// The original invalid-index fallback is zero.
    pub fn error_report(&self) -> u8 {
        crate::error::or(self.try_error_report(), 0)
    }

    pub fn try_error_report(&self) -> Result<u8, Error> {
        Ok(self.cache()?.get(self.port, self.target, self.command).map_or(0, |data| data.error))
    }
    /// The original invalid-index fallback is false.
    pub fn is_error(&self) -> bool {
        crate::error::or(self.try_is_error(), false)
    }

    pub fn try_is_error(&self) -> Result<bool, Error> {
        Ok(self.try_error_report()? != 0)
    }
    /// The original invalid-index fallback is zero.
    pub fn data_size(&self) -> usize {
        crate::error::or(self.try_data_size(), 0)
    }

    pub fn try_data_size(&self) -> Result<usize, Error> {
        Ok(self.cache()?.get(self.port, self.target, self.command).map_or(0, |data| data.size))
    }
    /// A borrow of the current cache entry, absent until an ACK is published. The original invalid-index fallback
    /// is null. Drop the borrow before another operation can modify the ACK cache.
    pub fn data(&self) -> Option<Ref<'_, [u8]>> {
        crate::error::or(self.try_data(), None)
    }

    pub fn try_data(&self) -> Result<Option<Ref<'_, [u8]>>, Error> {
        Ok(Ref::filter_map(self.cache()?, |cache| {
            cache.get(self.port, self.target, self.command).map(|data| &data.data[..data.size])
        })
        .ok())
    }
}
