//! NetDelivery's explicit instruction request and received image metadata (`spec/client/services.md` §8).
//!
//! Downloading and image activation stay in the daemon. The counter union and tables here are protocol-specific;
//! percentage convenience behavior is inferred from the comparison DLL rather than from counter field names.

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::net_delivery::{
    ClientNetDelivery, DownloadInstructionUri, ServerNetDeliveryAppInfoRef, ServerNetDeliveryOptionInfoRef,
};
use widestring::{U16CStr, U16Str, u16cstr};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, Terminated, payload_mut, until_nul};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, DateTime, Error, Version};

/// Published download status, preserving unknown numeric values for fallible table lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetDeliveryStatus(pub u32);
impl NetDeliveryStatus {
    /// Exact English/Japanese 2024 tables. Out-of-range null fallback inferred from DLL `0x1800F3030`.
    pub fn text(self, japanese: bool) -> Option<&'static U16CStr> {
        const EN: [&U16CStr; 8] = [
            u16cstr!("UNKNOWN"),
            u16cstr!("ERROR"),
            u16cstr!("NOT START"),
            u16cstr!("DOWNLOAD"),
            u16cstr!("COMPLETE"),
            u16cstr!("UPDATE READY"),
            u16cstr!("UP TO DATE"),
            u16cstr!("RETRY"),
        ];
        const JA: [&U16CStr; 8] = [
            u16cstr!("不明"),
            u16cstr!("エラー"),
            u16cstr!("ダウンロード開始前"),
            u16cstr!("ダウンロード中"),
            u16cstr!("ダウンロード完了"),
            u16cstr!("公開可能"),
            u16cstr!("公開済み"),
            u16cstr!("リトライ"),
        ];
        if japanese { JA.get(self.0 as usize).copied() } else { EN.get(self.0 as usize).copied() }
    }
}

/// Download counters. The total/current attribution follows DLL `0x180010BC0`/`0x180010BD0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetDeliveryProgress {
    total: u32,
    current: u32,
}
impl NetDeliveryProgress {
    /// Total counter (first wire word).
    pub fn total(self) -> u32 {
        self.total
    }
    /// Current counter (second wire word).
    pub fn current(self) -> u32 {
        self.current
    }
    /// DLL `0x180010BE0` inference: signed 32-bit counters, double-precision division then f32 conversion;
    /// zero total yields 0, with no clamping or integer rounding.
    pub fn to_percentage(self) -> f32 {
        if self.total == 0 {
            0.0
        } else {
            (f64::from(self.current as i32) * 100.0 / f64::from(self.total as i32)) as f32
        }
    }
}

/// The two calendar times preceding an image's status/progress block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetDeliveryTimeInfo {
    order: DateTime,
    release: DateTime,
}
impl NetDeliveryTimeInfo {
    /// Order time.
    pub fn order(self) -> DateTime {
        self.order
    }
    /// Release time.
    pub fn release(self) -> DateTime {
        self.release
    }
    /// Both times nonzero, inferred from DLL `0x180010AF0`; independent of delivery availability.
    pub fn exists_image(self) -> bool {
        self.order.micros() != 0 && self.release.micros() != 0
    }
}

/// Application image's status and progress, not the preceding time-info record.
#[derive(Debug, Clone, Copy)]
pub struct NetDeliveryAppImageInfo<'a> {
    data: ServerNetDeliveryAppInfoRef<'a>,
}
impl NetDeliveryAppImageInfo<'_> {
    /// Published status.
    pub fn status(&self) -> NetDeliveryStatus {
        NetDeliveryStatus(self.data.status())
    }
    /// Application progress.
    pub fn progress(&self) -> NetDeliveryProgress {
        let p = self.data.progress();
        NetDeliveryProgress { total: p.first(), current: p.second() }
    }
    /// Application version.
    pub fn version(&self) -> Version {
        Version::from_raw(self.data.version())
    }
    /// Image creation time.
    pub fn creation_time(&self) -> DateTime {
        DateTime::from_micros(self.data.creation_time() as u64)
    }
}

/// Option image's two independent progress pairs.
#[derive(Debug, Clone, Copy)]
pub struct NetDeliveryOptionImageInfo<'a> {
    data: ServerNetDeliveryOptionInfoRef<'a>,
}
impl NetDeliveryOptionImageInfo<'_> {
    /// Published status.
    pub fn status(&self) -> NetDeliveryStatus {
        NetDeliveryStatus(self.data.status())
    }
    /// Required progress.
    pub fn progress(&self) -> NetDeliveryProgress {
        let p = self.data.progress();
        NetDeliveryProgress { total: p.first(), current: p.second() }
    }
    /// Optional progress.
    pub fn optional_progress(&self) -> NetDeliveryProgress {
        let p = self.data.progress2();
        NetDeliveryProgress { total: p.first(), current: p.second() }
    }
    /// Pairwise wrapping sum, inferred from DLL `0x180010B80`; no percentage averaging.
    pub fn calc_total_progress(&self) -> NetDeliveryProgress {
        let first = self.progress();
        let second = self.optional_progress();
        NetDeliveryProgress {
            total: first.total.wrapping_add(second.total),
            current: first.current.wrapping_add(second.current),
        }
    }
}

#[derive(Debug)]
pub(crate) struct NetDeliveryCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<516>>,
}
impl NetDeliveryCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientNetDelivery @ 0x1810), executor: Executor::default() }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientNetDelivery, self.snapshot).generation()
    }
}
impl Controller for NetDeliveryCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientNetDelivery, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        if let Some(sent) =
            self.executor.try_send(self.generation(), received!(io.server, net_delivery).response().generation())
        {
            let mut block = snapshot_mut!(ClientNetDelivery, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, net_delivery).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, net_delivery).response().generation())
    }
}

/// NetDelivery facade.
#[derive(Debug)]
pub struct NetDelivery<'a> {
    client: &'a mut Client,
}
impl Client {
    /// Delivery metadata and explicit instruction requests.
    pub fn net_delivery(&mut self) -> NetDelivery<'_> {
        NetDelivery { client: self }
    }
}
impl NetDelivery<'_> {
    /// Published availability.
    pub fn is_available(&self) -> bool {
        received!(self.client.server(), net_delivery).available()
    }
    /// Available and daemon asks the game to exit.
    pub fn is_exit_needed(&self) -> bool {
        let data = received!(self.client.server(), net_delivery);
        data.available() && data.exit_needed()
    }
    /// Version and creation time both nonzero, with no availability guard.
    pub fn exists_app(&self) -> bool {
        let data = received!(self.client.server(), net_delivery).app();
        data.version() != 0 && data.creation_time() != 0
    }
    /// Either required or optional total nonzero, with no availability guard.
    pub fn exists_option(&self) -> bool {
        let data = received!(self.client.server(), net_delivery).option();
        data.progress().first() != 0 || data.progress2().first() != 0
    }
    /// Application time record.
    pub fn app_time_info(&self) -> NetDeliveryTimeInfo {
        let data = received!(self.client.server(), net_delivery).app();
        NetDeliveryTimeInfo {
            order: DateTime::from_micros(data.order_time() as u64),
            release: DateTime::from_micros(data.release_time() as u64),
        }
    }
    /// Application status/progress record.
    pub fn app_image_info(&self) -> NetDeliveryAppImageInfo<'_> {
        NetDeliveryAppImageInfo { data: received!(self.client.server(), net_delivery).app() }
    }
    /// Option time record.
    pub fn option_time_info(&self) -> NetDeliveryTimeInfo {
        let data = received!(self.client.server(), net_delivery).option();
        NetDeliveryTimeInfo {
            order: DateTime::from_micros(data.order_time() as u64),
            release: DateTime::from_micros(data.release_time() as u64),
        }
    }
    /// Option status/progress record.
    pub fn option_image_info(&self) -> NetDeliveryOptionImageInfo<'_> {
        NetDeliveryOptionImageInfo { data: received!(self.client.server(), net_delivery).option() }
    }
    /// Install explicit instruction URIs. None is empty; each is at most 128 UTF-16 units.
    /// The target `0x417751` thunk resolves to blocking wrapper `0x5A5CB0`.
    /// Invalid-length/not-ready returning-hook fallback: false.
    pub fn set_download_instruction_uri(&mut self, app: Option<&U16Str>, option: Option<&U16Str>) -> bool {
        crate::error::or(self.try_set_download_instruction_uri(app, option), false)
    }

    pub fn try_set_download_instruction_uri(
        &mut self,
        app: Option<&U16Str>,
        option: Option<&U16Str>,
    ) -> Result<bool, Error> {
        let app = app.map(until_nul);
        let option = option.map(until_nul);
        if app.is_some_and(|s| s.len() > 128) {
            return Err(Error::logic("application instruction URI exceeds 128 units"));
        }
        if option.is_some_and(|s| s.len() > 128) {
            return Err(Error::logic("option instruction URI exceeds 128 units"));
        }
        if !self.is_available() {
            return Ok(false);
        }
        let mut info = Info::default();
        let app = Terminated::<129>::new(app.unwrap_or(U16Str::from_slice(&[]))).expect("validated app URI");
        let option = Terminated::<129>::new(option.unwrap_or(U16Str::from_slice(&[]))).expect("validated option URI");
        let mut payload = payload_mut!(DownloadInstructionUri, info);
        payload.app_path_mut().set(app.as_ucstr()).expect("bounded URI");
        payload.option_path_mut().set(option.as_ucstr()).expect("bounded URI");
        let state = self.client.controllers.net_delivery.executor.enqueue(0, info);
        self.client.execute_blocking(ControllerId::NetDelivery, state, |c| &mut c.net_delivery.executor)
    }
}
