use amdaemon_proto::schema::epayment::EPAYMENT_TEXT_COUNT;
use amdaemon_proto::schema::text::fit_wide;

use crate::controllers::controller::{Controller, ControllerId, Ctx};

#[derive(Debug, Default)]
pub struct EPaymentController;

impl EPaymentController {
    pub fn new() -> Self {
        Self
    }

    pub fn set_text(ctx: &mut Ctx<'_>, index: usize, text: &[u16]) {
        if index >= EPAYMENT_TEXT_COUNT {
            return;
        }
        let mut block = ctx.server.epayment_mut();
        let mut texts = block.texts_mut();
        let mut slot = texts.get_mut(index).expect("epayment text slot");
        let fitted = fit_wide(text, slot.capacity());
        slot.set(&fitted).expect("fitted epayment text");
    }
}

impl Controller for EPaymentController {
    fn id(&self) -> ControllerId {
        ControllerId::EPayment
    }

    fn is_busy(&self, _ctx: &Ctx<'_>) -> bool {
        false
    }

    fn clear_server_data(&mut self, _ctx: &mut Ctx<'_>) {}

    fn update_server_data(&mut self, _ctx: &mut Ctx<'_>) {}

    fn accept_requests(&mut self, _ctx: &mut Ctx<'_>) {}
}
