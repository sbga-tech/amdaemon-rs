//! A zeroed block the size of the largest published record, for the views that stand in for a missing record.

#[repr(align(16))]
struct Block([u8; 1024]);

static ZERO: Block = Block([0; 1024]);

pub(crate) fn block() -> &'static [u8] {
    &ZERO.0
}
