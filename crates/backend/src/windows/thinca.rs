use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr::{null, null_mut};

use crate::ThincaSdk;
use crate::thinca::{Callbacks, ThincaError, ThincaInit};

const NO_SDK: u32 = 1;
const GOODS_CODE: &str = "0990";
const RW_ADAPTER_NAME: &str = "TfpsAimeRwAdapter";
const SERVICE_IDS: [u32; 2] = [41, 142];
const QR_BRAND_MIN: u32 = 1001;

type Object = *mut c_void;

#[link(name = "ThincaPayment2", kind = "raw-dylib")]
unsafe extern "C" {
    #[link_ordinal(1)]
    fn ThincaPayment2_GetVersion() -> *const c_char;
    #[link_ordinal(2)]
    fn ThincaPayment2_CreateHandle(
        config_path: *const c_char,
        p12_path: *const c_char,
        password: *const c_char,
        out_handle: *mut Object,
    ) -> u32;
    #[link_ordinal(3)]
    fn ThincaPayment2_CloseHandle(handle: Object) -> u32;
    #[link_ordinal(4)]
    fn ThincaPayment2_IsReady(handle: Object) -> u32;
    #[link_ordinal(5)]
    fn ThincaPayment2_LoadBrandResource(handle: Object, path: *const c_char) -> u32;
    #[link_ordinal(6)]
    fn ThincaPayment2_LoadRwAdapter(handle: Object, name: *const c_char, param: *const c_char) -> u32;
    #[link_ordinal(9)]
    fn ThincaPayment2_SetGoodsCode(handle: Object, code: *const c_char) -> u32;
    #[link_ordinal(10)]
    fn ThincaPayment2_SetQrCodeImageFormat(handle: Object, format: u32, size: u32) -> u32;
    #[link_ordinal(11)]
    fn ThincaPayment2_GetBrandName(handle: Object, brand: u32, buf: *mut c_char, len: *mut u32) -> u32;
    #[link_ordinal(12)]
    fn ThincaPayment2_GetBrandIcon(handle: Object, brand: u32, buf: *mut c_char, len: *mut u32) -> u32;
    #[link_ordinal(14)]
    fn ThincaPayment2_AddEvent(handle: Object, event_id: u32, callback: *const c_void, user: *mut c_void) -> u32;
    #[link_ordinal(18)]
    fn ThincaPayment2_AuthenticateTerminal(handle: Object, serial: *const c_char, aux: *const c_char) -> u32;
    #[link_ordinal(20)]
    fn ThincaPayment2_RemoveTerminal(handle: Object, mode: u32, brand: u32) -> u32;
    #[link_ordinal(24)]
    fn ThincaPayment2_CheckDeal(handle: Object, deal_number: *const c_char) -> u32;
    #[link_ordinal(26)]
    fn ThincaPayment2_NfcPayment(handle: Object, slip: u32, amount: u32, brand: u32) -> u32;
    #[link_ordinal(41)]
    fn ThincaPayment2_NfcBalanceInquiry(handle: Object, slip: u32, brand: u32) -> u32;
    #[link_ordinal(45)]
    fn ThincaPayment2_QrMpmPayment(handle: Object, slip: u32, amount: u32, brand: u32) -> u32;
    #[link_ordinal(47)]
    fn ThincaPayment2_QrMpmVoidPayment(handle: Object, slip: u32, deal_number: *const c_char) -> u32;
    #[link_ordinal(48)]
    fn ThincaPayment2_CancelRequest(handle: Object) -> u32;
    #[link_ordinal(52)]
    fn ThincaPayment2_CheckBrandListForEachService(handle: Object, services: *const u32, count: u32) -> u32;
}

fn c_text(value: &str) -> CString {
    CString::new(value).unwrap_or_default()
}

fn check(method: &'static str, code: u32) -> Result<(), ThincaError> {
    if code == 0 { Ok(()) } else { Err(ThincaError { method, code }) }
}

fn parse_version(raw: *const c_char) -> u32 {
    if raw.is_null() {
        return 0;
    }
    let text = unsafe { CStr::from_ptr(raw) }.to_string_lossy();
    let mut parts = text.split('.').filter_map(|p| p.parse::<u32>().ok());
    let a = parts.next().unwrap_or(0) & 0xFF;
    let b = parts.next().unwrap_or(0) & 0xFF;
    let c = parts.next().unwrap_or(0) & 0xFF;
    let d = parts.next().unwrap_or(0) & 0xFF;
    (a << 24) | (b << 16) | (c << 8) | d
}

#[derive(Debug)]
pub struct WindowsThinca {
    handle: Object,
    init: Option<ThincaInit>,
    callbacks: Option<Box<Callbacks>>,
    p12: String,
    password: String,
}

impl Default for WindowsThinca {
    fn default() -> Self {
        Self {
            handle: null_mut(),
            init: None,
            callbacks: None,
            p12: String::new(),
            password: String::new(),
        }
    }
}

impl Drop for WindowsThinca {
    fn drop(&mut self) {
        let _ = self.dispose();
    }
}

impl WindowsThinca {
    fn setup(&mut self, p12: Option<&str>, password: Option<&str>) -> Result<(), ThincaError> {
        if !self.handle.is_null() {
            let code = unsafe { ThincaPayment2_CloseHandle(self.handle) };
            check("ThincaPayment2_CloseHandle", code)?;
            self.handle = null_mut();
        }
        let Some(init) = self.init.as_ref() else {
            return Err(ThincaError { method: "ThincaPayment2_CreateHandle", code: NO_SDK });
        };
        let config_path = c_text(&init.resource_dir);
        let p12_c = p12.map(c_text);
        let pass_c = password.map(c_text);
        let mut handle: Object = null_mut();
        let code = unsafe {
            ThincaPayment2_CreateHandle(
                config_path.as_ptr(),
                p12_c.as_ref().map_or(null(), |s| s.as_ptr()),
                pass_c.as_ref().map_or(null(), |s| s.as_ptr()),
                &mut handle,
            )
        };
        check("ThincaPayment2_CreateHandle", code)?;
        self.handle = handle;
        let resource_file = c_text(&format!("{}\\brand_resource.xml", init.resource_dir));
        check("ThincaPayment2_LoadBrandResource", unsafe {
            ThincaPayment2_LoadBrandResource(self.handle, resource_file.as_ptr())
        })?;
        let rw_name = c_text(RW_ADAPTER_NAME);
        let adapter = c_text(&init.adapter);
        check("ThincaPayment2_LoadRwAdapter", unsafe {
            ThincaPayment2_LoadRwAdapter(self.handle, rw_name.as_ptr(), adapter.as_ptr())
        })?;
        let goods = c_text(GOODS_CODE);
        check("ThincaPayment2_SetGoodsCode", unsafe { ThincaPayment2_SetGoodsCode(self.handle, goods.as_ptr()) })?;
        check("ThincaPayment2_SetQrCodeImageFormat", unsafe {
            ThincaPayment2_SetQrCodeImageFormat(self.handle, 1, 200)
        })?;
        let _ = ThincaPayment2_AddEvent as *const c_void;
        Ok(())
    }

    fn query_brand_text(
        &self,
        f: unsafe extern "C" fn(Object, u32, *mut c_char, *mut u32) -> u32,
        brand: u32,
    ) -> Option<String> {
        if self.handle.is_null() {
            return None;
        }
        let mut buf = [0u8; 64];
        let mut len = buf.len() as u32;
        let code = unsafe { f(self.handle, brand, buf.as_mut_ptr().cast(), &mut len) };
        if code != 0 {
            return None;
        }
        let used = usize::try_from(len).ok()?.min(buf.len());
        let end = buf[..used].iter().position(|&b| b == 0).unwrap_or(used);
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    }
}

impl ThincaSdk for WindowsThinca {
    fn open(&mut self, init: &ThincaInit, callbacks: &Callbacks) -> Result<u32, ThincaError> {
        self.init = Some(init.clone());
        self.callbacks = Some(Box::new(callbacks.clone()));
        self.setup(None, None)?;
        Ok(parse_version(unsafe { ThincaPayment2_GetVersion() }))
    }

    fn dispose(&mut self) -> u32 {
        if self.handle.is_null() {
            return 0;
        }
        let code = unsafe { ThincaPayment2_CloseHandle(self.handle) };
        self.handle = null_mut();
        code
    }

    fn prelude(&mut self) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        if unsafe { ThincaPayment2_IsReady(self.handle) } == 1 { 0 } else { NO_SDK }
    }

    fn set_client_certificate(&mut self, p12: &str, password: &str) -> u32 {
        self.p12 = p12.to_owned();
        self.password = password.to_owned();
        match self.setup(Some(p12), Some(password)) {
            Ok(()) => 0,
            Err(err) => err.code,
        }
    }

    fn set_terminal_serial(&mut self, _serial: &str) -> u32 {
        0
    }

    fn init_auth_term(&mut self, serial: &str, aux: &str) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        let serial = c_text(serial);
        let aux = c_text(aux);
        unsafe { ThincaPayment2_AuthenticateTerminal(self.handle, serial.as_ptr(), aux.as_ptr()) }
    }

    fn remove_term(&mut self, brand: u32) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        unsafe { ThincaPayment2_RemoveTerminal(self.handle, 0, brand) }
    }

    fn check_brands(&mut self) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        unsafe {
            ThincaPayment2_CheckBrandListForEachService(self.handle, SERVICE_IDS.as_ptr(), SERVICE_IDS.len() as u32)
        }
    }

    fn check_deal(&mut self, deal_number: &str) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        let deal_number = c_text(deal_number);
        unsafe { ThincaPayment2_CheckDeal(self.handle, deal_number.as_ptr()) }
    }

    fn payment(&mut self, slip: u32, amount: u32, brand: u32) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        if brand >= QR_BRAND_MIN {
            unsafe { ThincaPayment2_QrMpmPayment(self.handle, slip, amount, brand) }
        } else {
            unsafe { ThincaPayment2_NfcPayment(self.handle, slip, amount, brand) }
        }
    }

    fn balance_inquiry(&mut self, slip: u32, brand: u32) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        unsafe { ThincaPayment2_NfcBalanceInquiry(self.handle, slip, brand) }
    }

    fn void_payment(&mut self, slip: u32, deal_number: &str) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        let deal_number = c_text(deal_number);
        unsafe { ThincaPayment2_QrMpmVoidPayment(self.handle, slip, deal_number.as_ptr()) }
    }

    fn cancel_request(&mut self) -> u32 {
        if self.handle.is_null() {
            return NO_SDK;
        }
        unsafe { ThincaPayment2_CancelRequest(self.handle) }
    }

    fn select_button(&mut self, _id: u32) -> u32 {
        0
    }

    fn brand_name(&mut self, brand: u32) -> Option<String> {
        self.query_brand_text(ThincaPayment2_GetBrandName, brand)
    }

    fn brand_icon(&mut self, brand: u32) -> Option<String> {
        self.query_brand_text(ThincaPayment2_GetBrandIcon, brand)
    }
}
