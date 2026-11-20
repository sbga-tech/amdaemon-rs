use amdaemon_client::AccessCode;
use widestring::u16str;

#[test]
fn formatted_access_code_retains_native_non_roundtripping_separator_behavior() {
    let separator = u16str!("-");
    let source = u16str!("01234567-890123456789");
    let code = AccessCode::parse(source, Some(separator)).expect("one separator is accepted");
    let formatted = code.to_u16string(Some(separator));
    assert!(!AccessCode::can_make(&formatted, Some(separator)));
    assert!(AccessCode::parse(&formatted, Some(separator)).is_err());
}
