//! `amdaemon::server::allnet::AirController` (vtable `0x1405E2868`, `App+0xDA8`, `0x80` bytes, new in
//! 2024).
//!
//! A placeholder: the controller never touches libam. It mirrors the process-config flag
//! `allnet_air.enable` into `ServerData+0x47A4`, publishes a fixed payload (`state = 1`, `error = 4`,
//! 32 × `X`) while that flag is set, and accepts the single client task `Clear` without doing anything.
//! The release build refuses `allnet_air.enable = true` at config load (spec `controllers/allnet.md`
//! §5.6), which this crate leaves to the config loader (evidence ids `allnet.air.*`).

use libam::allnet::{AirEvent, AirPort};

use crate::executor::{RequestExecutor, RequestState};
use crate::manager::Manager;
use amdaemon_proto::schema::allnet::{AirTask, ClientAirRef, ServerAirDataPatch};
use amdaemon_proto::schema::text::fit_wide;

use crate::controllers::controller::{Controller, ControllerId, Ctx, commit_check};
use libam::config::ProcessConfig;

const TRACE_HEADER: &str = "ALL.Net Air - task: ";

pub struct AirController {
    port: Box<dyn AirPort>,
    executor: RequestExecutor,
    last_task_state: RequestState,
}

impl std::fmt::Debug for AirController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AirController").field("executor", &self.executor).finish_non_exhaustive()
    }
}

impl AirController {
    pub fn new(port: Box<dyn AirPort>) -> Self {
        Self { port, executor: RequestExecutor::default(), last_task_state: RequestState::Succeeded }
    }

    fn check_result(&mut self, ctx: &mut Ctx<'_>) {
        let generation = ctx.client.allnet_air().generation();
        let task = ctx.client.allnet_air().task_kind();
        let mut block = ctx.server.allnet_air_mut();
        let mut payload = block.payload_mut();
        let response_generation = payload.response().generation();
        let state = if task == Some(AirTask::Clear) { self.last_task_state } else { RequestState::Succeeded };
        let outcome = self.executor.check_result(generation, response_generation, || state);
        commit_check(outcome, &mut payload.response_mut());
    }

    fn update_info(&self, ctx: &mut Ctx<'_>) {
        if self.port.handle().is_err() {
            tracing::warn!("libam is not ready");
            return;
        }
        let status_code = self.port.status_code();
        let text_buf = self.port.text();
        let mut block = ctx.server.allnet_air_mut();
        let mut payload = block.payload_mut();
        payload.status_code_mut().set(status_code).expect("i32 accepts every value");
        let mut text = payload.text_mut();
        let fitted = fit_wide(text_buf.as_ref().map(|t| t.as_slice()).unwrap_or_default(), text.capacity());
        text.set(&fitted).expect("fitted to the field");
    }
}

fn request_trace(request: &ClientAirRef<'_>) -> String {
    let mut text = String::from(TRACE_HEADER);
    match request.task_kind() {
        Some(AirTask::Clear) => text.push_str("Clear"),
        Some(AirTask::Validation) => {
            text.push_str("Validation, valid: ");
            text.push_str(if request.valid() != 0 { "true" } else { "false" });
        }
        None => {}
    }
    text
}

fn accept_task(port: &mut dyn AirPort, manager: &mut Manager, request: &ClientAirRef<'_>) -> RequestState {
    if manager.debug_dump() {
        let text = request_trace(request);
        tracing::info!("{text}");
    }
    if port.handle().is_err() {
        tracing::warn!("libam is not ready");
        return RequestState::Failed;
    }
    let result = match request.task_kind() {
        Some(AirTask::Clear) => port.clear(),
        Some(AirTask::Validation) => port.set_validation(request.valid() != 0),
        None => return RequestState::Failed,
    };
    if result.is_ok() { RequestState::Pending } else { RequestState::Failed }
}

impl Controller for AirController {
    fn id(&self) -> ControllerId {
        ControllerId::AllnetAir
    }

    fn is_busy(&self, ctx: &Ctx<'_>) -> bool {
        self.executor
            .is_busy(ctx.client.allnet_air().generation(), ctx.server.allnet_air().payload().response().generation())
    }

    fn clear_server_data(&mut self, ctx: &mut Ctx<'_>) {
        if self.port.handle().is_err() {
            tracing::warn!("libam is not ready");
            return;
        }
        let enabled = self.port.is_enabled();
        let mut block = ctx.server.allnet_air_mut();
        block.enabled_mut().set(enabled).expect("bool accepts every value");
        let mut payload = block.payload_mut();
        let patch = ServerAirDataPatch { activation_code: Some(0), ..ServerAirDataPatch::default() };
        payload.copy_from(&patch).expect("scalar fields accept every value");
    }

    fn update_server_data(&mut self, ctx: &mut Ctx<'_>) {
        self.update_info(ctx);
        self.check_result(ctx);
    }

    fn accept_requests(&mut self, ctx: &mut Ctx<'_>) {
        let request = ctx.client.allnet_air();
        let response_generation = ctx.server.allnet_air().payload().response().generation();
        let manager = &mut *ctx.manager;
        let port = self.port.as_mut();
        self.executor.accept(request.generation(), response_generation, || accept_task(port, manager, &request));
    }

    fn on_libam_events(&mut self, ctx: &mut Ctx<'_>) {
        for event in self.port.take_events() {
            let mut block = ctx.server.allnet_air_mut();
            let mut payload = block.payload_mut();
            match event {
                AirEvent::ChangeConnectStatus(state) => {
                    payload.state_mut().set(state).expect("u32 accepts every value");
                }
                AirEvent::AwaitActivation(code) => {
                    payload.state_mut().set(1).expect("u32 accepts every value");
                    payload.activation_code_mut().set(code.to_be()).expect("u32 accepts every value");
                }
                AirEvent::CompleteTask { task, status } => {
                    if task == 1 {
                        self.last_task_state = match status {
                            1 => RequestState::Pending,
                            2 => RequestState::Succeeded,
                            3 => RequestState::Failed,
                            _ => RequestState::Idle,
                        };
                    }
                }
            }
        }
    }

    fn on_process_config(&mut self, config: &ProcessConfig, ctx: &mut Ctx<'_>) {
        ctx.server.allnet_air_mut().enabled_mut().set(config.allnet_air.enable).expect("bool accepts true and false");
    }
}

#[cfg(test)]
mod tests {
    use libam::allnet::AirProcessConfig;

    use amdaemon_proto::schema::allnet::{ClientAirPatch, ServerAirPatch};
    use amdaemon_proto::schema::shared::ResponsePatch;

    use super::*;
    use crate::controllers::controller::ControllerSlot;
    use crate::controllers::controller::testing::Harness;

    const BLOCK: usize = 0x60BC;
    const BLOCK_SIZE: usize = 0x5C;
    struct NoLibam;
    impl AirPort for NoLibam {}

    struct Rig {
        h: Harness,
        slot: ControllerSlot,
    }

    impl Rig {
        fn new() -> Self {
            Self { h: Harness::running(), slot: ControllerSlot::new(Box::new(AirController::new(Box::new(NoLibam)))) }
        }

        fn pre(&mut self) {
            self.slot.pre_execute(&mut self.h.ctx());
        }

        fn post(&mut self) {
            self.slot.post_execute(&mut self.h.ctx());
        }

        fn busy(&mut self) -> bool {
            self.slot.controller().is_busy(&self.h.ctx())
        }

        fn configure(&mut self, enable: bool) {
            let config = ProcessConfig { allnet_air: AirProcessConfig { enable }, ..ProcessConfig::default() };
            self.slot.controller_mut().on_process_config(&config, &mut self.h.ctx());
        }

        fn submit(&mut self, raw_task: u32) {
            let generation = self.h.client.allnet_air().generation() + 1;
            let patch = ClientAirPatch { generation: Some(generation), task: Some(raw_task), valid: Some(0) };
            self.h.client.allnet_air_mut().copy_from(&patch).expect("plain fields");
        }

        /// The published response `(generation, succeeded)`.
        fn response(&self) -> (u32, bool) {
            let response = self.h.server.allnet_air().payload().response();
            (response.generation(), response.succeeded())
        }

        /// The raw bytes of the Air block, to see padding and the units behind a terminator.
        fn raw(&self) -> &[u8] {
            &self.h.server.bytes()[BLOCK..BLOCK + BLOCK_SIZE]
        }
    }

    #[test]
    fn the_config_observer_stores_allnet_air_enable_in_the_wrapper_byte() {
        let mut rig = Rig::new();
        rig.configure(true);
        rig.pre();
        rig.h.server.span_mut(BLOCK + 1, 3).fill(0x77);
        let before = rig.raw().to_vec();
        rig.configure(true);
        assert_eq!(rig.raw()[0], 1);
        rig.configure(false);
        assert_eq!(rig.raw()[0], 0);
        assert_eq!(&rig.raw()[1..], &before[1..], "padding and the payload are not touched");
    }

    #[test]
    fn update_publishes_default_status_code_and_empty_text() {
        let mut rig = Rig::new();
        rig.pre();
        let payload = rig.h.server.allnet_air().payload();
        assert_eq!((payload.state(), payload.activation_code(), payload.status_code()), (0, 0, -1));
        assert!(payload.text().is_empty());
    }

    #[test]
    fn clear_sets_enabled_from_port_and_zeroes_activation_code() {
        let mut rig = Rig::new();
        let stale = fit_wide(&[u16::from(b'X'); 32], 33);
        let sentinel = ServerAirPatch {
            enabled: Some(true),
            payload: Some(ServerAirDataPatch {
                response: Some(ResponsePatch { generation: Some(0xABAB_ABAB), succeeded: Some(true) }),
                state: Some(0xABAB_ABAB),
                activation_code: Some(0xABAB_ABAB),
                status_code: Some(5),
                text: Some(&stale),
            }),
        };
        rig.h.server.allnet_air_mut().copy_from(&sentinel).expect("fits the fields");
        rig.slot.controller_mut().clear_server_data(&mut rig.h.ctx());
        let air = rig.h.server.allnet_air();
        assert!(!air.enabled());
        assert_eq!(air.payload().activation_code(), 0);
        assert_eq!(air.payload().response().generation(), 0xABAB_ABAB);
    }

    #[test]
    fn a_clear_request_is_accepted_acknowledged_and_changes_nothing_else() {
        let mut rig = Rig::new();
        rig.configure(true);
        rig.pre();
        let before = rig.raw().to_vec();

        rig.submit(0);
        rig.post();
        assert!(rig.busy(), "accepted but not yet retired");
        assert_eq!(rig.response().0, 0);

        rig.pre();
        assert_eq!(rig.response(), (1, true));
        assert!(!rig.busy());
        let after = rig.raw();
        // Only the response header (`+4..+0xC` of the wrapper) differs from before the request.
        assert_eq!(&after[..4], &before[..4]);
        assert_eq!(&after[12..], &before[12..]);
    }

    #[test]
    fn validation_succeeds_and_unknown_tasks_fail() {
        let mut rig = Rig::new();
        rig.pre();
        rig.submit(1);
        rig.post();
        rig.pre();
        assert_eq!(rig.response(), (1, true), "Validation task");
        for raw in [2, u32::MAX] {
            let mut rig = Rig::new();
            rig.pre();
            rig.submit(raw);
            rig.post();
            rig.pre();
            assert_eq!(rig.response(), (1, false), "task {raw}");
        }
    }
}
