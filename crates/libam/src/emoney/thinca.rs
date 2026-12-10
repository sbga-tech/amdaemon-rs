//! The command-result record of the Thinca payment SDK (`spec/libam/payment.md` part "thinca" 3): libam's own
//! reading of the result objects the SDK hands its callbacks. The SDK boundary itself (the trait, the result
//! objects and the callback rings) is the backend interface [`backend::thinca`].

use crate::emoney::EMoneyDealInfo;
use crate::time::Tm;

use backend::thinca::{SdkDetail, SdkResult, kind};

/// The command-result record libam builds from a result (`0x140268780`, 220 bytes in the original).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultRecord {
    /// `+0x00` result code.
    pub code: u32,
    /// `+0x04` Thinca brand number.
    pub sdk_brand: u32,
    /// `+0x08` text (deal number).
    pub text: String,
    pub brand_mask: u32,
    pub brands: Vec<u32>,
    pub deal: EMoneyDealInfo,
    /// `+0xD8` a detail record was present, i.e. a deal exists.
    pub has_deal: bool,
    /// The DealInfo cash flag (`+132`).
    pub cash: bool,
    /// Eight IDM bytes parsed from the SDK's type-4 text; invalid or absent text yields zeros.
    pub idm: [u8; 8],
}

impl ResultRecord {
    /// An empty record (code 0).
    pub fn empty() -> Self {
        Self {
            code: 0,
            sdk_brand: 0,
            text: String::new(),
            brand_mask: 0,
            brands: Vec::new(),
            deal: crate::emoney::deal_log::empty_deal(),
            has_deal: false,
            cash: false,
            idm: [0; 8],
        }
    }
    pub fn has_brand(&self, sdk_brand: u32) -> bool {
        (sdk_brand < 32 && self.brand_mask & (1 << sdk_brand) != 0) || self.brands.contains(&sdk_brand)
    }

    /// The record builder `0x140268780`; the SDK adapter already captured any local-time fallback at receipt.
    pub fn build(result: &SdkResult) -> Self {
        let mut record = Self::empty();
        record.code = result.code;
        record.sdk_brand = result.brand;
        record.text = result.text.chars().take(15).collect();
        // The text of the result is the deal number of the DealInfo (`0x140268780`).
        crate::emoney::deal_log::set_deal_number(&mut record.deal, &record.text);
        record.brands = result.brands.clone();
        for &brand in result.brands.iter().filter(|&&brand| brand < 32) {
            record.brand_mask |= 1 << brand;
        }
        record.deal.status = match result.code {
            0 => 0,
            101 => 2,
            801 => 3,
            802 | 803 if !matches!(result.brand, 3 | 4 | 8) || result.brand == 7 => 3,
            _ => 1,
        };
        record.deal.brand = crate::emoney::deal_log::libam_brand_of_sdk(result.brand);
        if let Some(deal) = &result.deal {
            crate::emoney::deal_log::set_card(&mut record.deal, &deal.card);
            record.deal.balance_after = deal.balance_after;
            if let Some(text) = &deal.idm_text
                && text.len() == 16
                && text.is_ascii()
            {
                let mut idm = [0; 8];
                let valid = idm.iter_mut().zip(text.as_bytes().chunks_exact(2)).all(|(byte, pair)| {
                    let pair = std::str::from_utf8(pair).unwrap_or_default().trim_start();
                    let (negative, digits) = pair.strip_prefix('-').map_or((false, pair), |digits| (true, digits));
                    match u8::from_str_radix(digits, 16) {
                        Ok(value) => {
                            *byte = if negative { value.wrapping_neg() } else { value };
                            true
                        }
                        Err(_) => false,
                    }
                });
                if valid {
                    record.idm = idm;
                }
            }
        }
        if let Some(details) = &result.details {
            for detail in details {
                record.apply(detail);
            }
        } else if matches!(result.kind, kind::PAYMENT | kind::BALANCE)
            && let Some(time) = result.fallback_time
        {
            record.deal.time = Tm::from(time);
        }
        record
    }

    /// Optional cards retain prior text only for NULL; optional balances always replace with handler defaults.
    fn apply(&mut self, detail: &SdkDetail) {
        self.has_deal = true;
        let deal = &mut self.deal;
        match (detail.kind, detail.type_) {
            (1, 1) => {
                if let Some(time) = detail.time {
                    deal.time = Tm::from(time);
                }
                if let Some(card) = &detail.card {
                    crate::emoney::deal_log::set_card(deal, card);
                }
                deal.amount = detail.amount;
                deal.balance_before = if detail.has_balance == 1 { detail.balance_before } else { 0 };
                deal.balance_after = if detail.has_balance == 1 { detail.balance_after } else { 0 };
                if deal.status == 0 {
                    deal.status = 4;
                }
            }
            (1, 3) | (2, 3) if detail.kind == 1 || detail.status != 3 => {
                if let Some(time) = detail.time {
                    deal.time = Tm::from(time);
                }
                if let Some(card) = &detail.card {
                    crate::emoney::deal_log::set_card(deal, card);
                }
                deal.amount = detail.amount;
                deal.balance_before = if detail.has_balance == 1 { detail.balance_before } else { 0 };
                deal.balance_after = 0;
            }
            (1, 5) => {
                if let Some(time) = detail.time {
                    deal.time = Tm::from(time);
                }
                if let Some(card) = &detail.card {
                    crate::emoney::deal_log::set_card(deal, card);
                }
                deal.amount = 0;
                deal.balance_after = detail.balance_after;
                deal.balance_before = 0;
            }
            _ => {}
        }
    }
}
