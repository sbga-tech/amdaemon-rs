use amdaemon_proto::schema::epayment::EPAYMENT_TEXT_COUNT;
use amdaemon_proto::schema::image::ServerMirror;
use widestring::{U16CStr, u16cstr};

use crate::Client;
use crate::controller::{Controller, Io, Setup};
use crate::received::received;

#[derive(Debug, Default)]
pub(crate) struct EPaymentCtrl;

impl EPaymentCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self
    }
}

impl Controller for EPaymentCtrl {
    fn activate(&mut self, _io: &mut Io<'_>, _first: bool) {}
    fn reset(&mut self, _io: &mut Io<'_>) {}
    fn before_exchange(&mut self, _io: &mut Io<'_>) {}
    fn after_exchange(&mut self, _io: &mut Io<'_>) {}
    fn keeps_pumping(&self, _server: &ServerMirror) -> bool {
        false
    }
}

#[derive(Debug)]
pub struct EPayment<'a> {
    client: &'a Client,
}

impl<'a> EPayment<'a> {
    pub fn text(&self, index: usize) -> &'a U16CStr {
        if index >= EPAYMENT_TEXT_COUNT {
            return u16cstr!("");
        }
        received!(self.client.server(), epayment).texts().get(index).unwrap_or(u16cstr!(""))
    }
}

impl Client {
    pub fn epayment(&self) -> EPayment<'_> {
        EPayment { client: self }
    }
}
