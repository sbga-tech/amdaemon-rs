//! USB driver reconnect requests (`spec/client/io.md` §8). Completion acknowledges starting reconnect; the
//! separately published busy/result fields describe the driver's later completion.

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::usb_device::{ClientUsbDevice, UsbDeviceReconnectResult, UsbDeviceTask};

use crate::Client;
use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::error::Error;
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};

#[derive(Debug)]
pub(crate) struct UsbDeviceCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<(u16, u16)>,
}

impl UsbDeviceCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientUsbDevice @ 0x161C), executor: Executor::default() }
    }
}

impl Controller for UsbDeviceCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }

    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientUsbDevice, self.snapshot);
        block.generation_mut().set(0).expect("an integer accepts every value");
        block.task_mut().set(0).expect("an integer accepts every value");
    }

    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let generation = snapshot_ref!(ClientUsbDevice, self.snapshot).generation();
        let response = received!(io.server, usb_device).response();
        if let Some(sent) = self.executor.try_send(generation, response.generation()) {
            let mut block = snapshot_mut!(ClientUsbDevice, self.snapshot);
            block.generation_mut().set(sent.generation).expect("an integer accepts every value");
            block.task_mut().set(sent.request.task).expect("an integer accepts every value");
            let mut info = block.info_mut();
            info.vendor_id_mut().set(sent.request.info.0).expect("an integer accepts every value");
            info.product_id_mut().set(sent.request.info.1).expect("an integer accepts every value");
        }
        self.snapshot.restore(io.client);
    }

    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let generation = snapshot_ref!(ClientUsbDevice, self.snapshot).generation();
        let response = received!(io.server, usb_device).response();
        self.executor.try_complete(generation, response.generation(), response.succeeded());
    }

    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(
            snapshot_ref!(ClientUsbDevice, self.snapshot).generation(),
            received!(server, usb_device).response().generation(),
        )
    }
}

/// USB device reconnect facade.
#[derive(Debug)]
pub struct UsbDevice<'a> {
    client: &'a mut Client,
}

impl Client {
    /// Borrows the USB reconnect service.
    pub fn usb_device(&mut self) -> UsbDevice<'_> {
        UsbDevice { client: self }
    }
}

impl UsbDevice<'_> {
    /// Starts reconnect, blocking until the daemon accepts or rejects the request. Already busy returns false.
    /// The original returning-hook fallback on manager refusal is false; the queued request is withdrawn.
    pub fn start_reconnect(&mut self, vendor_id: u16, product_id: u16) -> bool {
        crate::error::or(self.try_start_reconnect(vendor_id, product_id), false)
    }

    pub fn try_start_reconnect(&mut self, vendor_id: u16, product_id: u16) -> Result<bool, Error> {
        if self.is_reconnect_busy() {
            return Ok(false);
        }
        let state = self
            .client
            .controllers
            .usb_device
            .executor
            .enqueue(UsbDeviceTask::Reconnect as u32, (vendor_id, product_id));
        self.client.execute_blocking(ControllerId::UsbDevice, state, |controllers| &mut controllers.usb_device.executor)
    }

    /// Whether the daemon is still reconnecting the USB device.
    pub fn is_reconnect_busy(&self) -> bool {
        received!(self.client.server(), usb_device).reconnect().busy()
    }
    /// Returns the daemon's latest completed reconnect result.
    pub fn last_reconnect_result(&self) -> UsbDeviceReconnectResult {
        received!(self.client.server(), usb_device).reconnect().last_result()
    }
}
