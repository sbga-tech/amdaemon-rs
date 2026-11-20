//! The simulated COM ports of a cabinet.
//!
//! [`SimSerial`] maps COM numbers to devices and enforces exclusive ownership for the lifetime of each port.
//! Unopened Aime contexts do not claim the device. Dropping a port makes it available for a later send or another
//! COM user. Unclaimed numbers attach the healthy device described by the line settings; device-specific open
//! failures still refuse acquisition.
//!
//! [`SimSerial::aime_reader`], [`SimSerial::as6db`] and [`SimSerial::vfd`] return the device on that COM, attaching
//! a fresh one when the number is free, so a test can script the device before the first open and inspect it after.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::io;
use std::rc::Rc;
use std::time::Duration;

use backend::serial::{FlowControl, SerialPort, SerialPorts, SerialSettings};

use super::devices::{SimAimeReader, SimAs6db, SimVfd};

/// A device that can be attached to one COM number.
pub trait SerialDevice: Debug + Any {
    /// Opens this device with `settings`. The COM number was already chosen by the map.
    fn open(&self, settings: &SerialSettings) -> io::Result<Box<dyn SerialPort>>;

    /// Recovers the concrete device so a script handle can be handed back.
    fn as_any(&self) -> &dyn Any;
}

#[derive(Debug, Default)]
struct Map {
    devices: HashMap<u16, Rc<dyn SerialDevice>>,
    owned: HashSet<u16>,
}

/// The simulated serial ports. Clones share the map.
#[derive(Debug, Clone, Default)]
pub struct SimSerial(Rc<std::cell::RefCell<Map>>);

impl SimSerial {
    /// No device attached. The first open of a COM number attaches the healthy device its settings describe.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches `device` to `com`, replacing whatever was there.
    pub fn attach(&self, com: u16, device: Rc<dyn SerialDevice>) {
        self.0.borrow_mut().devices.insert(com, device);
    }

    /// Removes the device on `com`. The next open attaches a healthy one again.
    pub fn detach(&self, com: u16) {
        self.0.borrow_mut().devices.remove(&com);
    }

    /// The reader on `com`, attached now if the port was free.
    pub fn aime_reader(&self, com: u16) -> SimAimeReader {
        if let Some(reader) = self.existing::<SimAimeReader>(com) {
            return reader;
        }
        let reader = SimAimeReader::on_port(com);
        self.attach(com, Rc::new(reader.clone()));
        reader
    }

    /// The coin selector on `com`, attached now if the port was free.
    pub fn as6db(&self, com: u16) -> SimAs6db {
        if let Some(selector) = self.existing::<SimAs6db>(com) {
            return selector;
        }
        let selector = SimAs6db::on_port(com);
        self.attach(com, Rc::new(selector.clone()));
        selector
    }

    /// The panel on `com`, attached now if the port was free.
    pub fn vfd(&self, com: u16) -> SimVfd {
        if let Some(panel) = self.existing::<SimVfd>(com) {
            return panel;
        }
        let panel = SimVfd::on_port(com);
        self.attach(com, Rc::new(panel.clone()));
        panel
    }

    fn existing<T: Any + Clone>(&self, com: u16) -> Option<T> {
        self.0.borrow().devices.get(&com).and_then(|device| device.as_any().downcast_ref::<T>().cloned())
    }

    fn device_for(&self, com: u16, settings: &SerialSettings) -> Rc<dyn SerialDevice> {
        if let Some(device) = self.0.borrow().devices.get(&com) {
            return Rc::clone(device);
        }
        if settings.flow_control == FlowControl::Hardware {
            let panel = SimVfd::on_port(com);
            let device: Rc<dyn SerialDevice> = Rc::new(panel);
            self.attach(com, Rc::clone(&device));
            device
        } else if settings.baud == 9600 {
            let selector = SimAs6db::on_port(com);
            let device: Rc<dyn SerialDevice> = Rc::new(selector);
            self.attach(com, Rc::clone(&device));
            device
        } else {
            let reader = SimAimeReader::on_port(com);
            let device: Rc<dyn SerialDevice> = Rc::new(reader);
            self.attach(com, Rc::clone(&device));
            device
        }
    }
}

impl SerialPorts for SimSerial {
    fn open(&self, com: u16, settings: &SerialSettings) -> io::Result<Box<dyn SerialPort>> {
        if self.0.borrow().owned.contains(&com) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "COM port already owned"));
        }
        let line = self.device_for(com, settings).open(settings)?;
        self.0.borrow_mut().owned.insert(com);
        Ok(Box::new(Lease { line, map: Rc::clone(&self.0), com }))
    }
}

/// Keeps exclusive physical ownership separate from device state, which survives closing/reopening the line.
#[derive(Debug)]
struct Lease {
    line: Box<dyn SerialPort>,
    map: Rc<std::cell::RefCell<Map>>,
    com: u16,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.map.borrow_mut().owned.remove(&self.com);
    }
}

impl SerialPort for Lease {
    fn bytes_to_read(&mut self) -> io::Result<usize> {
        self.line.bytes_to_read()
    }
    fn bytes_to_write(&mut self) -> io::Result<usize> {
        self.line.bytes_to_write()
    }
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.line.read(buf)
    }
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.line.write(data)
    }
    fn drain(&mut self, timeout: Duration) -> io::Result<bool> {
        self.line.drain(timeout)
    }
    fn purge(&mut self) -> io::Result<()> {
        self.line.purge()
    }
}
