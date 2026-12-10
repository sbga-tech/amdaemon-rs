use widestring::U16CStr;
use zero_schema::zero;

use crate::schema::server_block;

pub const EPAYMENT_TEXT_COUNT: usize = 2;

#[zero(endian = "little")]
#[derive(Debug)]
pub struct ServerEPayment<'b> {
    #[zero(capacity = 241)]
    pub texts: [&'b U16CStr; EPAYMENT_TEXT_COUNT],
}

server_block!(epayment, epayment_mut: ServerEPayment, ServerEPaymentRef, ServerEPaymentMut @ 0x4E00);

const _: () = {
    assert!(ServerEPayment::SCHEMA_SIZE == 0x3C4);
    assert!(ServerEPayment::SCHEMA_ALIGN == 2);
};
