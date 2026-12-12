//! The e-money module through `EMoneyPort` on the simulated backend (`spec/libam/payment.md`): a store card
//! activates the terminal, an amount payment runs against the scripted SDK, and the events and the deal log show
//! what the original delivers to the game.

use backend::HttpResponse;
use backend::mock::SimClock;
use backend::mock::SimHttp;
use backend::mock::thinca::{Callback, Method, SdkCall, SimThinca};
use backend::thinca::{SdkDeal, SdkDetail, SdkResult, kind};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use libam::Libam;
use libam::aime::AimePort;
use libam::apm::{ApmPort, AppVersion};
use libam::config::{AimeUnit, WideStr};
use libam::emoney::{EMoneyAppConfig, EMoneyEvent, EMoneyPort, StoreCard};
use libam::interface::{AmInterface, CabinetAppConfig, LibamEvent, LibamwConfig};
use libam::mock::devices::{SimAimeReader, SimCard, encrypt_card};
use libam::mock::{SIMULATED_RESOURCE_PATH, SimBackend};
use libam::nvram::GameId;
use libam::result::AmError;
use md5::{Digest, Md5};
use serde_json::json;
use tempfile::TempDir;

const DEAL_NUMBER: &str = "DEAL00000000001";
const CARD_NUMBER: &str = "7777000011112222";

struct Cabinet {
    interface: Box<dyn AmInterface>,
    port: Box<dyn EMoneyPort>,
    aime_port: Box<dyn AimePort>,
    apm: Box<dyn ApmPort>,
    clock: SimClock,
    http: SimHttp,
    sdk: SimThinca,
    aime_reader: SimAimeReader,
    events: Vec<EMoneyEvent>,
    _root: TempDir,
}

/// A cabinet whose e-money module reads the store card through the Aime reader unit of the simulated COM port 1.
fn cabinet() -> Cabinet {
    cabinet_with_apm(false)
}

fn cabinet_with_apm(apm: bool) -> Cabinet {
    let root = tempfile::tempdir().expect("temporary directory");
    let (backend, sim) = SimBackend::new(root.path());
    // The environment of the e-money module: the activation URL and the obfuscated certificate password.
    let env = json!({"tasms": {"root_endpoint": "https://sms.example/root"}, "thincapayment": {"ca_file": "secret"}});
    std::fs::write(root.path().join("r").join("res").join("env.json"), env.to_string()).expect("env.json");

    let sdk = sim.thinca.clone();
    sdk.add_brand(1, "Brand One", "one.png");
    sdk.add_brand(2, "Brand Two", "two.png");
    let (http, clock, aime_reader) = (sim.http.clone(), sim.clock.clone(), sim.serial.aime_reader(1));

    let libam = Libam::new(backend);
    let mut interface = libam.interface();
    interface.initialize(&LibamwConfig::default()).expect("initialize");
    for _ in 0..20 {
        if interface.execute().iter().any(|event| matches!(event, LibamEvent::LoadCabinetType(_))) {
            break;
        }
    }
    let mut config = CabinetAppConfig::default();
    config.am.common.resource.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("resource path");
    config.am.common.resource.language = WideStr::new("en").expect("language");
    config.am.network.enable = true;
    config.am.network.use_gateway = true;
    config.am.network.use_location_router = true;
    config.display_flag = true;
    config.display_value = 2;
    config.sinks.display_complete = true;
    config.am.aime.enable = true;
    config.am.aime.high_baudrate = true;
    config.am.aime.units.push(AimeUnit { com_port: 1, unit_index: 1, flag: false }).expect("one reader");
    config.controllers.aime.task_finished_listener = true;
    config.controllers.aime.need_acceptation_listener = true;
    config.am.emoney.enable = true;
    config.am.apm.enable = apm;
    config.am.emoney.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("e-money resource path");
    config.controllers.emoney = EMoneyAppConfig {
        complete_task_listener: true,
        notify_deal_result_listener: true,
        play_sound_listener: true,
        notify_cancel_listener: true,
        hold_card_listener: true,
    };
    interface.load_cabinet_type_result(true, config);
    let (port, aime_port) = (libam.emoney(), libam.aime());
    Cabinet {
        interface,
        port,
        aime_port,
        apm: libam.apm(),
        clock,
        http,
        sdk,
        aime_reader,
        events: Vec::new(),
        _root: root,
    }
}

impl Cabinet {
    fn frames(&mut self, count: usize) {
        for _ in 0..count {
            self.clock.advance_ms(20);
            self.interface.execute();
            self.events.extend(self.port.take_events());
        }
    }

    /// Frames until `done` holds, at most `limit`.
    fn run_until(&mut self, limit: usize, done: impl Fn(&Self) -> bool) {
        for _ in 0..limit {
            if done(self) {
                return;
            }
            self.frames(1);
        }
        assert!(
            done(self),
            "condition not reached; events so far: {:?}; sdk calls: {:?}",
            self.events,
            self.sdk.calls()
        );
    }

    fn take(&mut self) -> Vec<EMoneyEvent> {
        std::mem::take(&mut self.events)
    }
}

fn http_ok(status: u16, headers: Vec<(String, String)>, body: String) -> Result<HttpResponse, backend::HttpError> {
    Ok(HttpResponse { status, headers, body: body.into_bytes() })
}

/// What the sales-management site answers to the activation request, and then to the alive run that follows.
fn script_site(http: &SimHttp) {
    let certificate = b"client certificate".to_vec();
    let digest: String = Md5::digest(&certificate).iter().map(|byte| format!("{byte:02x}")).collect();
    let settings = json!({
        "endpoints": {
            "terminals": {"uri": "https://sms.example/terminals"},
            "statuses": {"uri": "https://sms.example/statuses"},
            "sales": {"uri": "https://sms.example/sales"},
            "counters": {"uri": "https://sms.example/counters"}
        },
        "intervals": {"checkSetting": 15, "sendStatus": 30},
        "settigsType": "AmusementTerminalSettings",
        "status": "10",
        "terminalId": "123456789012345678901234567890",
        "version": "2024-05-01T09:00:00",
        "availableElectronicMoney": [1, 2],
        "cashAvailability": false,
        "productCode": 7
    });
    let body = json!({"certificate": STANDARD.encode(&certificate), "initSettings": settings}).to_string();
    http.push_answer(http_ok(200, vec![("x-certificate-md5".into(), digest)], body));
    http.push_answer(http_ok(304, vec![], String::new()));
    http.push_answer(http_ok(204, vec![], String::new()));
    http.push_answer(http_ok(204, vec![], String::new()));
}

fn card_fields() -> StoreCard {
    StoreCard {
        store_card_id: "0123456789ABCDEF".into(),
        merchant_code: "M0000000000000000001".into(),
        branch: "00123".into(),
        aux: "AUXAUXAUXAUXAUXX".into(),
    }
}

/// Puts the store card of the tests on the simulated Aime reader (id bytes 1..=7, kind 2).
fn place_store_card(reader: &SimAimeReader) {
    const ID: [u8; 7] = [1, 2, 3, 4, 5, 6, 7];
    let card = encrypt_card(&ID, 2, &card_fields());
    reader.place_card(SimCard::Store { id: ID.to_vec(), blocks: card.blocks });
}

fn payment_result() -> SdkResult {
    SdkResult {
        code: 0,
        brand: 1,
        text: DEAL_NUMBER.into(),
        brands: vec![],
        deal: Some(SdkDeal { card: CARD_NUMBER.into(), balance_after: 700, idm_text: None }),
        details: Some(vec![SdkDetail {
            kind: 1,
            type_: 1,
            status: 0,
            has_balance: 1,
            time: None,
            card: Some(CARD_NUMBER.into()),
            amount: 300,
            balance_before: 1000,
            balance_after: 700,
        }]),
        kind: kind::PAYMENT,
        fallback_time: None,
    }
}

/// Both commands are asynchronous: InitAuthTerm progress authenticates, and CheckBrands progress publishes usability.
fn script_authentication(sdk: &SimThinca) {
    let auth = SdkResult { code: 0, brands: vec![1, 2], kind: kind::INIT_AUTH_TERM, ..SdkResult::default() };
    sdk.script_burst(vec![Callback::Progress(auth.clone()), Callback::Finished(auth)]);
    let brands = SdkResult { code: 0, brands: vec![1, 2], kind: kind::PAYMENT, ..SdkResult::default() };
    sdk.script_burst(vec![Callback::Progress(brands.clone()), Callback::Finished(brands)]);
}

#[test]
fn initialized_brand_records_have_ids_and_balance_flags_before_sdk_refresh() {
    let cabinet = cabinet();
    for (id, balance_flag) in [(0, 0), (1, 1), (2, 1), (3, 0), (4, 1), (5, 1), (6, 1), (7, 1)] {
        assert_eq!(
            cabinet.port.brand_info(libam::emoney::LibamBrand(id)),
            libam::emoney::EMoneyBrandInfo::new(id, "", "", balance_flag),
            "brand {id} immediately after initialization"
        );
    }
}

/// A blank terminal is activated with a store card; an amount payment of 300 yen then runs against the SDK and
/// is completed by the game. `NotifyDealResult` precedes `CompleteTask`, and the deal log keeps the result.
#[test]
fn activated_terminal_pays_an_amount_and_logs_the_deal() {
    let mut cabinet = cabinet();
    assert!(cabinet.port.is_enabled());
    cabinet.frames(200);

    // Activation: the reader, the site (activate, check setting, counters, status) and `initAuthTerm`.
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    let before = cabinet.aime_reader.requests().len();
    cabinet.port.terminal_auth().expect("terminalAuth starts");
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 1, .. }))
    });
    let completions: Vec<_> = cabinet
        .take()
        .into_iter()
        .filter_map(|event| match event {
            EMoneyEvent::CompleteTask { task, status } => Some((task, status)),
            _ => None,
        })
        .collect();
    assert_eq!(completions, [(1, 0)], "the activation completes with status 0");
    let sent = cabinet.aime_reader.requests();
    assert!(sent.iter().skip(before).any(|frame| frame.request.cmd == 0x40), "the card read started the reader");
    // `stops()` recorded each stop's `red` flag, not the blue blink polling starts with. Off is nine zero bytes;
    // a refused card is solid red (`255, 0, 0, ...`).
    let stops: Vec<_> = sent
        .iter()
        .skip(before)
        .filter(|frame| frame.request.cmd == 0x82)
        .skip(1)
        .map(|frame| frame.request.payload.clone())
        .collect();
    assert_eq!(stops, vec![vec![0; 9]], "an accepted card does not blink red");
    assert!(cabinet.port.terminal_id().is_some(), "the activated terminal has an id");

    // The payment.
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(4));
    cabinet.sdk.script_burst(vec![
        Callback::DealId(DEAL_NUMBER.into()),
        Callback::Cancellable(false),
        Callback::Progress(payment_result()),
    ]);
    let brand = cabinet.port.brand(0).expect("an authenticated brand");
    let item_id: Vec<u16> = "1234567890123".encode_utf16().collect();
    cabinet.port.amount_pay(300, 1, brand, &item_id).expect("amountPay starts");
    // Progress announces the stored deal. Final only completes it, even when the final payload differs.
    cabinet.run_until(400, |cabinet| cabinet.port.deal_log_count() == 1);
    assert_eq!(cabinet.port.deal_log_item(0).expect("pending deal").status, 4);
    assert!(cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::NotifyDealResult { task: 4, .. })));
    assert!(!cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 4, .. })));
    assert_eq!(cabinet.port.complete_pay(), Err(AmError::code(AmError::BUSY)));
    let mut final_result = payment_result();
    final_result.text = "DIFFERENT-FINAL".into();
    let final_details = final_result.details.as_mut().expect("present detail list");
    final_details[0].amount = 999;
    final_details[0].balance_after = 1;
    cabinet.sdk.fire(&[Callback::Finished(final_result)]);
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 4, status: 4 }))
    });
    cabinet.port.complete_pay().expect("completePay acknowledges the completed amount payment");

    let events = cabinet.take();
    let notified = events
        .iter()
        .position(|event| matches!(event, EMoneyEvent::NotifyDealResult { task: 4, .. }))
        .expect("NotifyDealResult(4)");
    let completed = events
        .iter()
        .position(|event| matches!(event, EMoneyEvent::CompleteTask { task: 4, status: 4 }))
        .expect("CompleteTask(4, 4)");
    assert!(notified < completed, "the deal is announced before the task completes: {events:?}");

    let deal = cabinet.port.deal_log_item(0).expect("the deal log entry");
    assert_eq!(cabinet.port.deal_log_count(), 1);
    assert_eq!(deal.status, 0, "completePay turns the pending status 4 into 0");
    assert_eq!((deal.amount, deal.balance_before, deal.balance_after), (300, 1000, 700));
    let number: String = char::decode_utf16(deal.deal_number.iter().copied().take_while(|&unit| unit != 0))
        .map(|unit| unit.unwrap_or('?'))
        .collect();
    assert_eq!(number, DEAL_NUMBER);
    let log_card: String = char::decode_utf16(deal.card_number.iter().copied().take_while(|&unit| unit != 0))
        .map(|unit| unit.unwrap_or('?'))
        .collect();
    assert_eq!(log_card, CARD_NUMBER);
}

/// The store card is read through the Aime reader unit e-money is configured with: the simulated reader of COM port
/// 1 holds a MIFARE card whose sectors open with key A `thinca`, and the activation completes with status 0. The
/// reader receives exactly the seven unit commands of PayEmSvc 6.4 in their order: `StartPolling`, the blue LED
/// blink, `CardDetect`, the key, one authentication per sector with its three block reads (the key diversifier is
/// the last four bytes of the 7-byte card ID), `StopPolling`, the LED off.
#[test]
fn activation_reads_the_store_card_through_the_aime_unit() {
    let mut cabinet = cabinet();
    cabinet.frames(200);

    script_site(&cabinet.http);
    script_authentication(&cabinet.sdk);
    place_store_card(&cabinet.aime_reader);

    let before = cabinet.aime_reader.requests().len();
    cabinet.port.terminal_auth().expect("terminalAuth starts");
    // While e-money reads the card it holds the reader lease: the Aime module does not touch the unit.
    cabinet.run_until(400, |cabinet| {
        cabinet.aime_reader.requests().iter().skip(before).any(|sent| sent.request.cmd == 0x40)
    });
    assert_eq!(cabinet.aime_port.set_led(0, 0xFF, 0, 0), Err(AmError::code(AmError::BUSY)));
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 1, .. }))
    });
    let completions: Vec<_> = cabinet
        .take()
        .into_iter()
        .filter_map(|event| match event {
            EMoneyEvent::CompleteTask { task, status } => Some((task, status)),
            _ => None,
        })
        .collect();
    assert_eq!(completions, [(1, 0)], "the activation completes with status 0");
    assert!(cabinet.port.terminal_id().is_some(), "the activated terminal has an id");
    assert_eq!(
        cabinet.aime_port.set_led(0, 0xFF, 0, 0),
        Ok(()),
        "the Aime module has the unit back once the activation is over"
    );

    // `(destination, command, payload)`: the unit commands go to the reader of configured unit 1, which is wire unit 0
    // (`port + 1000 * (unit - 1)`), the LED frames to its LED board (unit address | 8).
    let wire: Vec<(u8, u8, Vec<u8>)> = cabinet
        .aime_reader
        .requests()
        .into_iter()
        .skip(before)
        .filter(|sent| sent.com == 1)
        .map(|sent| (sent.request.dst, sent.request.cmd, sent.request.payload))
        .collect();
    let on_card = |block: u8| (0, 0x52, vec![4, 5, 6, 7, block]);
    let authenticate = |trailer: u8| (0, 0x51, vec![4, 5, 6, 7, trailer]);
    let expected = vec![
        (0, 0x40, vec![0x01]),
        (8, 0x82, vec![0, 0, 255, 0, 0, 0x01, 0xF4, 0x01, 0xF4]),
        (0, 0x42, vec![]),
        (0, 0x50, b"thinca".to_vec()),
        authenticate(7),
        on_card(4),
        on_card(5),
        on_card(6),
        authenticate(11),
        on_card(8),
        on_card(9),
        on_card(10),
        authenticate(15),
        on_card(12),
        on_card(13),
        on_card(14),
        (0, 0x41, vec![]),
        (8, 0x82, vec![0; 9]),
    ];
    assert_eq!(wire, expected);
}

/// Authentication accepts every progress mask; service checks do not start reports until final completion.
#[test]
fn authentication_and_service_use_progress_state_not_final_payloads() {
    let mut cabinet = cabinet();
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    let auth = |brands| SdkResult { code: 0, brands, kind: kind::INIT_AUTH_TERM, ..SdkResult::default() };
    cabinet.sdk.script_burst(vec![Callback::Progress(auth(vec![1])), Callback::Progress(auth(vec![1, 2]))]);
    cabinet.sdk.script_burst(vec![]);
    cabinet.port.terminal_auth().expect("terminalAuth");
    cabinet.run_until(400, |cabinet| cabinet.sdk.calls().iter().any(|call| matches!(call, SdkCall::InitAuthTerm(..))));
    cabinet.frames(3);
    assert!(!cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 1, .. })));
    cabinet.sdk.fire(&[Callback::Finished(auth(vec![]))]);
    cabinet.run_until(400, |cabinet| cabinet.sdk.calls().contains(&SdkCall::CheckBrands));
    let requests = cabinet.http.requests().len();
    cabinet.frames(10);
    assert_eq!(cabinet.http.requests().len(), requests, "request acceptance does not start HTTP reports");
    cabinet.sdk.fire(&[Callback::Progress(SdkResult {
        code: 203,
        brands: vec![1],
        kind: kind::PAYMENT,
        ..SdkResult::default()
    })]);
    cabinet.frames(1);
    cabinet.sdk.fire(&[Callback::Progress(SdkResult {
        code: 300,
        brands: vec![2],
        kind: kind::PAYMENT,
        ..SdkResult::default()
    })]);
    cabinet.frames(1);
    assert_eq!(cabinet.http.requests().len(), requests, "service progress still owns the command");
    assert!(!cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 1, .. })));
    cabinet.sdk.fire(&[Callback::Finished(SdkResult {
        code: 203,
        brands: vec![1],
        kind: kind::PAYMENT,
        ..SdkResult::default()
    })]);
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 1, status: 0 }))
    });
    assert_eq!(cabinet.port.brand_count(), 1);
    let brand = cabinet.port.brand(0).expect("the second brand remains authenticated and usable");
    let info = cabinet.port.brand_info(brand);
    let name: Vec<_> = info.name().expect("brand name").iter().copied().take_while(|&unit| unit != 0).collect();
    assert_eq!(String::from_utf16(&name).expect("UTF-16"), "Brand Two");
    assert!(cabinet.http.requests().len() > requests, "reports follow SDK completion");
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(4));
    cabinet.sdk.fire(&[Callback::Progress(SdkResult { code: 205, ..SdkResult::default() })]);
    cabinet.frames(1);
    assert!(!cabinet.port.deal_available(), "unowned SDK progress invalidates shared reader readiness");
}

#[test]
fn the_payment_menu_remains_available_while_aime_owns_the_reader() {
    let mut cabinet = cabinet();
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    cabinet.port.terminal_auth().unwrap();
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(3));
    let brand = cabinet.port.brand(0).unwrap();
    cabinet.aime_reader.remove_card();
    cabinet.aime_port.start_scan_offline(0).unwrap();
    cabinet.frames(3);
    assert!(cabinet.port.deal_available());
    assert!(!cabinet.port.can_operate(3));
    assert_eq!(cabinet.port.balance(brand), Err(AmError::code(AmError::BUSY)));
    cabinet.aime_port.cancel(0).unwrap();
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(3));
    cabinet.port.balance(brand).unwrap();
    assert_eq!(cabinet.aime_port.start_scan_offline(0), Err(AmError::code(AmError::BUSY)));
}

/// Nonzero cancellation replies retain retries beyond the increment cap; acceptance disarms subsequent frames.
#[test]
fn cancellation_retries_until_acceptance_then_waits_without_resending() {
    let mut cabinet = cabinet();
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    cabinet.port.terminal_auth().expect("terminalAuth");
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(3));
    cabinet.take();
    cabinet.sdk.script_burst(vec![Callback::Cancellable(true)]);
    let brand = cabinet.port.brand(0).expect("brand");
    cabinet.port.balance(brand).expect("balance");
    cabinet
        .run_until(400, |cabinet| cabinet.sdk.calls().iter().any(|call| matches!(call, SdkCall::BalanceInquiry(..))));
    cabinet.frames(1);
    let mut returns = vec![202; 110];
    returns.extend([99; 7]);
    returns.push(0);
    cabinet.sdk.script_return(Method::CancelRequest, &returns);
    cabinet.port.cancel();
    cabinet.frames(130);
    let requests = cabinet.sdk.calls().iter().filter(|call| matches!(call, SdkCall::CancelRequest)).count();
    assert_eq!(requests, returns.len(), "busy and other errors keep retrying; zero accepts cancellation");
    cabinet.frames(10);
    assert_eq!(cabinet.sdk.calls().iter().filter(|call| matches!(call, SdkCall::CancelRequest)).count(), requests);
    cabinet.sdk.fire(&[Callback::Finished(SdkResult { code: 0, kind: kind::BALANCE, ..SdkResult::default() })]);
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 3, .. }))
    });
}

/// An uncertain payment retains its deal ID, waits strictly longer than five seconds, and checks before any balance inquiry.
#[test]
fn uncertain_payment_checks_the_original_deal_without_unconditional_balance_verification() {
    let mut cabinet = cabinet();
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    cabinet.port.terminal_auth().expect("terminalAuth");
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(4));
    cabinet.take();
    let mut uncertain = payment_result();
    uncertain.code = 801;
    cabinet.sdk.script_burst(vec![
        Callback::DealId(DEAL_NUMBER.into()),
        Callback::Progress(uncertain),
        Callback::Finished(SdkResult { code: 0, kind: kind::PAYMENT, ..SdkResult::default() }),
    ]);
    cabinet.sdk.script_burst(vec![
        Callback::Progress(SdkResult { code: 310, kind: kind::PAYMENT, ..SdkResult::default() }),
        Callback::Finished(payment_result()),
    ]);
    let brand = cabinet.port.brand(0).expect("brand");
    cabinet.port.amount_pay(300, 1, brand, &[]).expect("amountPay");
    cabinet.run_until(400, |cabinet| cabinet.sdk.calls().iter().any(|call| matches!(call, SdkCall::Payment(..))));
    cabinet.frames(1);
    cabinet.frames(250);
    assert!(
        !cabinet.sdk.calls().iter().any(|call| matches!(call, SdkCall::CheckDeal(..))),
        "exactly five seconds still waits"
    );
    cabinet.frames(1);
    assert!(cabinet.sdk.calls().contains(&SdkCall::CheckDeal(DEAL_NUMBER.into())));
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 4, status: 1 }))
    });
    assert!(
        !cabinet.sdk.calls().iter().any(|call| matches!(call, SdkCall::BalanceInquiry(..))),
        "resolved CheckDeal must not query the card"
    );
    assert!(
        cabinet
            .events
            .iter()
            .any(|event| matches!(event, EMoneyEvent::NotifyDealResult { task: 4, deal } if deal.status == 1))
    );
    assert_eq!(cabinet.port.deal_log_count(), 1, "final payload neither appends nor replaces the deal");
    assert_eq!(
        cabinet.port.deal_log_item(0).expect("recovered deal").status,
        3,
        "the original persisted unknown flag is retained on in-place updates"
    );
}

#[test]
fn apm_can_start_while_a_balance_operation_has_saved_deal_information() {
    let mut cabinet = cabinet_with_apm(true);
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    cabinet.port.terminal_auth().expect("terminalAuth");
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(3));
    cabinet.take();
    cabinet.sdk.script_burst(vec![Callback::Cancellable(true)]);
    let brand = cabinet.port.brand(0).expect("brand");
    cabinet.port.balance(brand).expect("balance inquiry");
    cabinet.frames(3);
    assert!(!cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 3, .. })));
    let id = GameId::parse(&[b'S', b'B', b'Z', b'Z', 0].map(u16::from)).expect("game id");
    let version = AppVersion::from_raw(0x0001_0000).expect("version");
    // Balance leaves the saved-deal-information flag set. Cancellation is requested, but there has been no
    // SDK finish callback, so requiring the flow itself to disappear would incorrectly keep APM busy.
    cabinet.apm.start_app(&id, version, true).expect("saved deal info permits handover without balance completion");
    assert_eq!(cabinet.apm.state(), 1);
    assert!(!cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 3, .. })));
}

/// SDK callback buffers are interpreted at receipt, before the manager frame, while detail pointers retain
/// NULL/present-empty meaning and each detail handler replaces only the fields the original writes.
#[test]
fn sdk_receipt_time_detail_defaults_and_sound_copy_reach_public_events() {
    let mut cabinet = cabinet();
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    cabinet.port.terminal_auth().expect("terminalAuth");
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(3));
    cabinet.take();
    let brand = cabinet.port.brand(0).expect("brand");
    cabinet.port.balance(brand).expect("balance");
    cabinet
        .run_until(400, |cabinet| cabinet.sdk.calls().iter().any(|call| matches!(call, SdkCall::BalanceInquiry(..))));

    let receipt = [1, 2, 3, 4, 5, 124, 2, 123, 0];
    cabinet.sdk.set_callback_time(receipt);
    let first = SdkDetail {
        kind: 1,
        type_: 1,
        has_balance: 1,
        time: Some(receipt),
        card: Some("FIRST".into()),
        amount: 300,
        balance_before: 1000,
        balance_after: 700,
        ..SdkDetail::default()
    };
    let payment = SdkDetail { card: None, time: None, has_balance: 0, amount: 400, ..first.clone() };
    let withdrawal =
        SdkDetail { type_: 3, card: Some(String::new()), time: None, has_balance: 0, amount: 500, ..first.clone() };
    let balance = SdkDetail { type_: 5, card: None, time: None, balance_after: 42, ..first.clone() };
    let mut callbacks = vec![
        Callback::Sound(Some("s".repeat(255))),
        Callback::Sound(Some("s".repeat(256))),
        Callback::Sound(Some("s".repeat(258))),
        Callback::Sound(Some("😀".repeat(128))),
        Callback::Progress(SdkResult { kind: kind::BALANCE, ..SdkResult::default() }),
        Callback::Progress(SdkResult { kind: kind::BALANCE, details: Some(vec![]), ..SdkResult::default() }),
    ];
    for last in [payment, withdrawal, balance] {
        callbacks.push(Callback::Progress(SdkResult {
            kind: kind::BALANCE,
            deal: Some(SdkDeal { card: "OUTER".into(), balance_after: 888, idm_text: None }),
            details: Some(vec![first.clone(), last]),
            ..SdkResult::default()
        }));
    }
    cabinet.sdk.fire(&callbacks[..6]);
    cabinet.sdk.set_callback_time([59, 58, 23, 31, 11, 130, 4, 364, 0]);
    cabinet.clock.advance_ms(10_000);
    cabinet.frames(4);
    cabinet.sdk.fire(&callbacks[6..]);
    cabinet.frames(3);
    let events = cabinet.take();
    let sounds: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            EMoneyEvent::PlaySound { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sounds, [Some(vec![u16::from(b's'); 255]), None, None, None]);
    let deals: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            EMoneyEvent::NotifyDealResult { task: 3, deal } => Some(deal),
            _ => None,
        })
        .collect();
    assert_eq!(deals.len(), 5);
    assert_eq!(deals[0].time, libam::time::Tm::from(receipt), "NULL detail lists use callback receipt time");
    assert_eq!(deals[1].time, libam::time::Tm::default(), "present-empty does not trigger fallback");
    assert_eq!((deals[2].amount, deals[2].balance_before, deals[2].balance_after), (400, 0, 0));
    assert_eq!((deals[3].amount, deals[3].balance_before, deals[3].balance_after), (500, 0, 0));
    assert_eq!((deals[4].amount, deals[4].balance_before, deals[4].balance_after), (0, 0, 42));
    let card: Vec<_> = "FIRST".encode_utf16().collect();
    assert_eq!(&deals[2].card_number[..card.len()], card.as_slice(), "NULL retains earlier card");
    assert_eq!(deals[3].card_number, [0; 21], "present-empty replaces earlier card");
    assert_eq!(&deals[4].card_number[..card.len()], card.as_slice());
    assert!(
        deals[2..].iter().all(|deal| deal.time == libam::time::Tm::from(receipt)),
        "NULL times retain earlier time"
    );
    cabinet.sdk.fire(&[Callback::Finished(SdkResult { kind: kind::BALANCE, ..SdkResult::default() })]);
    cabinet.run_until(400, |cabinet| {
        cabinet.events.iter().any(|event| matches!(event, EMoneyEvent::CompleteTask { task: 3, .. }))
    });
}

/// An existing certificate is part of startup, not contingent on performing a new activation.
#[test]
fn persisted_certificate_is_imported_on_startup_with_configured_reader() {
    let mut cabinet = cabinet();
    cabinet.frames(200);
    script_site(&cabinet.http);
    place_store_card(&cabinet.aime_reader);
    script_authentication(&cabinet.sdk);
    cabinet.port.terminal_auth().expect("initial terminalAuth");
    cabinet.run_until(400, |cabinet| cabinet.port.can_operate(3));
    let id = cabinet.port.terminal_id().expect("activated terminal id");
    // Restart over the actual persisted EmoneyInfo and certificate files. A blank NVRAM image intentionally
    // does not rescan certificates in the original and would not exercise startup certificate import.
    let (backend, sim) = SimBackend::new(cabinet._root.path());
    sim.thinca.add_brand(1, "Brand One", "one.png");
    sim.thinca.add_brand(2, "Brand Two", "two.png");
    let libam = Libam::new(backend);
    let mut interface = libam.interface();
    interface.initialize(&LibamwConfig::default()).expect("restart initialize");
    for _ in 0..20 {
        if interface.execute().iter().any(|event| matches!(event, LibamEvent::LoadCabinetType(_))) {
            break;
        }
    }
    let mut config = CabinetAppConfig::default();
    config.am.common.resource.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("resource path");
    config.am.common.resource.language = WideStr::new("en").expect("language");
    config.am.network.enable = true;
    config.am.network.use_gateway = true;
    config.am.network.use_location_router = true;
    config.display_flag = true;
    config.display_value = 2;
    config.sinks.display_complete = true;
    config.am.aime.enable = true;
    config.am.aime.high_baudrate = true;
    config.am.aime.units.push(AimeUnit { com_port: 1, unit_index: 1, flag: false }).expect("reader");
    config.am.emoney.enable = true;
    config.am.emoney.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("e-money resource path");
    config.controllers.aime.task_finished_listener = true;
    config.controllers.aime.need_acceptation_listener = true;
    config.controllers.emoney = EMoneyAppConfig {
        complete_task_listener: true,
        notify_deal_result_listener: true,
        play_sound_listener: true,
        notify_cancel_listener: true,
        hold_card_listener: true,
    };
    interface.load_cabinet_type_result(true, config);
    cabinet.interface = interface;
    cabinet.port = libam.emoney();
    cabinet.aime_port = libam.aime();
    cabinet.clock = sim.clock.clone();
    cabinet.sdk = sim.thinca.clone();
    cabinet.sdk.script_return(Method::ClientCertificate, &[202, 202, 0]);
    cabinet.frames(200);
    assert_eq!(cabinet.port.terminal_id(), Some(id));
    let calls = cabinet.sdk.calls();
    let certificates: Vec<_> = calls
        .iter()
        .filter_map(|call| match call {
            SdkCall::ClientCertificate(path, password) => Some((path.as_str(), password.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(certificates.len(), 3, "busy startup imports retry until accepted");
    assert!(certificates.iter().all(|(path, _)| *path == r"C:\amfs\emoney\123456789012345678901234567890.p12"));
    let adapter = calls
        .iter()
        .find_map(|call| match call {
            SdkCall::Open(init) => Some(init.adapter.as_str()),
            _ => None,
        })
        .expect("SDK opened");
    assert_eq!(adapter, r"TfpsAimeRwAdapter,\\.\COM1:115200:00");
    assert!(calls.iter().any(|call| matches!(call, SdkCall::TerminalSerial(serial) if !serial.is_empty())));
    cabinet.frames(20);
    assert_eq!(cabinet.sdk.calls().iter().filter(|call| matches!(call, SdkCall::ClientCertificate(..))).count(), 3);
}

/// Native state 1 creates the SDK registry configuration before trying to load env.json in state 2.
#[test]
fn tfpayment_startup_writes_all_native_volatile_registry_values() {
    let root = tempfile::tempdir().expect("temporary directory");
    let (backend, sim) = SimBackend::new(root.path());
    let libam = Libam::new(backend);
    let mut interface = libam.interface();
    interface.initialize(&LibamwConfig::default()).expect("initialize");
    for _ in 0..20 {
        if interface.execute().iter().any(|event| matches!(event, LibamEvent::LoadCabinetType(_))) {
            break;
        }
    }
    let mut config = CabinetAppConfig::default();
    config.am.common.resource.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("resource path");
    config.am.common.resource.language = WideStr::new("en").expect("language");
    config.am.network.enable = true;
    config.am.network.use_gateway = true;
    config.am.network.use_location_router = true;
    config.display_flag = true;
    config.display_value = 2;
    config.sinks.display_complete = true;
    config.am.aime.enable = true;
    config.am.aime.high_baudrate = true;
    config.am.aime.units.push(AimeUnit { com_port: 3, unit_index: 2, flag: false }).expect("reader");
    config.am.emoney.enable = true;
    config.am.emoney.root_path = WideStr::new(r"C:\vendor\").expect("SDK base folder");
    config.am.emoney.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("e-money resource path");
    config.controllers.aime.task_finished_listener = true;
    config.controllers.aime.need_acceptation_listener = true;
    config.controllers.emoney = EMoneyAppConfig {
        complete_task_listener: true,
        notify_deal_result_listener: true,
        play_sound_listener: true,
        notify_cancel_listener: true,
        hold_card_listener: true,
    };
    interface.load_cabinet_type_result(true, config);
    for _ in 0..200 {
        sim.clock.advance_ms(20);
        interface.execute();
    }
    use backend::RegValue::{Dword, Text};
    let adapter = r"SOFTWARE\TFPaymentService\ThincaRwAdapter";
    let client = r"SOFTWARE\TFPaymentService\ThincaTcapClient";
    let url0 = r"SOFTWARE\TFPaymentService\ThincaTcapClient\URL0";
    let url1 = r"SOFTWARE\TFPaymentService\ThincaTcapClient\URL1";
    for key in [adapter, client, url0, url1] {
        assert!(sim.registry.is_volatile(key), "{key}");
    }
    for (key, name, expected) in [
        (adapter, "TfpsAimeRwAdapter", Text(r"C:\vendor\aime_rw_adapterMD.dll".into())),
        (client, "CaLocation", Text(r"C:\vendor\ca.pem".into())),
        (client, "ThincaTcapClientPath", Text(r"C:\vendor\thincatcapclient.dll".into())),
        (client, "ClientNetworkTimeout", Dword(20_000)),
        (url0, "Pattern", Text(r".*\.jsp".into())),
        (url0, "ClientNetworkTimeout", Dword(5_000)),
        (url1, "Pattern", Text(".*(closing|remove).*".into())),
        (url1, "ClientNetworkTimeout", Dword(60_000)),
    ] {
        assert_eq!(sim.registry.get(key, name), Some(expected), "{key}\\{name}");
    }
}
