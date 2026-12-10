//! Controller construction (`App::App` `0x140001000`, steps 6 and 9).
//!
//! The 27 controllers are constructed in a fixed order which is also the registry, `preExecute`,
//! `postExecute`, busy-scan and hub-callback order and the reverse of the destruction order
//! (`spec/controllers/lifecycle.md` §3.3). Every controller owns one libam port; the three shared pointers of
//! the original (`ServerData*`, `ClientData*`, `Manager*`) and the ServerIO block are reached through
//! [`crate::controllers::controller::Ctx`] instead.

use amdaemon_proto::transport::ServerTransport;
use libam::Ports;

use crate::controllers::abaas_log::LogController;
use crate::controllers::aime::AimeController;
use crate::controllers::aime_pay::AimePayController;
use crate::controllers::allnet_accounting::AccountingController;
use crate::controllers::allnet_air::AirController;
use crate::controllers::allnet_auth::AuthController;
use crate::controllers::allnet_wifi::WiFiController;
use crate::controllers::apm::ApmController;
use crate::controllers::app_image::AppImageController;
use crate::controllers::backup::BackupController;
use crate::controllers::board_io::BoardIoController;
use crate::controllers::can::CanController;
use crate::controllers::common::CommonController;
use crate::controllers::controller::Controller;
use crate::controllers::credit::CreditController;
use crate::controllers::emoney::EMoneyController;
use crate::controllers::epayment::EPaymentController;
use crate::controllers::error::ErrorController;
use crate::controllers::input::InputController;
use crate::controllers::jvs::JvsController;
use crate::controllers::lan_install::LanInstallController;
use crate::controllers::net_delivery::NetDeliveryController;
use crate::controllers::network::NetworkController;
use crate::controllers::output::OutputController;
use crate::controllers::process::ProcessController;
use crate::controllers::sequence::SequenceController;
use crate::controllers::system_info::SystemInfoController;
use crate::controllers::usb_device::UsbDeviceController;
use crate::controllers::usb_io::UsbIoController;
use crate::daemon::app::{AppServices, SystemServices};
use crate::daemon::log::LogPath;

impl AppServices {
    /// The services of the App on `transport` and the facades in `ports`: the 27 controllers are constructed in
    /// construction order (`ControllerId::ORDER`). The Backup controller owns the transport's Backup object
    /// (`+0x88`) and receives the relation index the server claimed (`BackupController` 5th constructor argument,
    /// `Server::Impl+0x1C078` → `0x14006BD00`), which is why the server exists before the controllers.
    pub fn with_ports(system: SystemServices, transport: ServerTransport, ports: Ports, log: LogPath) -> Self {
        let ServerTransport { exchange, backup } = transport;
        // `0x14006BD00` reads the `i32` relation field unsigned: `u32::MAX` when no slot was claimed.
        let relation_index = exchange.relation_index().unwrap_or(u32::MAX);
        let Ports {
            interface,
            config_loader,
            process,
            common,
            system_info,
            error,
            sequence,
            jvs,
            can,
            usb_io,
            input,
            output,
            backup: backup_port,
            board_io,
            usb_device,
            app_image,
            credit,
            network,
            lan_install,
            net_delivery,
            allnet_auth,
            allnet_accounting,
            allnet_wifi,
            allnet_air,
            aime,
            emoney,
            aime_pay,
            abaas_log,
            apm,
        } = ports;
        let controllers: Vec<Box<dyn Controller>> = vec![
            Box::new(ProcessController::new(process)),
            Box::new(CommonController::new(common)),
            Box::new(SystemInfoController::new(system_info)),
            Box::new(ErrorController::new(error)),
            Box::new(SequenceController::new(sequence)),
            Box::new(JvsController::new(jvs)),
            Box::new(CanController::new(can)),
            Box::new(UsbIoController::new(usb_io)),
            Box::new(InputController::new(input)),
            Box::new(OutputController::new(output)),
            Box::new(BackupController::new(backup_port, backup, relation_index)),
            Box::new(BoardIoController::new(board_io)),
            Box::new(UsbDeviceController::new(usb_device)),
            Box::new(AppImageController::new(app_image)),
            Box::new(CreditController::new(credit)),
            Box::new(NetworkController::new(network)),
            Box::new(LanInstallController::new(lan_install)),
            Box::new(NetDeliveryController::new(net_delivery)),
            Box::new(AuthController::new(allnet_auth)),
            Box::new(AccountingController::new(allnet_accounting)),
            Box::new(WiFiController::new(allnet_wifi)),
            Box::new(AirController::new(allnet_air)),
            Box::new(AimeController::new(aime)),
            Box::new(EMoneyController::new(emoney)),
            Box::new(AimePayController::new(aime_pay)),
            Box::new(EPaymentController::new()),
            Box::new(LogController::new(abaas_log)),
            Box::new(ApmController::new(apm)),
        ];
        Self { system, server: exchange, controllers, interface, config_loader, log }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::rc::Rc;

    use amdaemon_proto::transport::amdipc;

    use super::*;
    use crate::daemon::app::App;
    use crate::daemon::args::ArgumentsParser;
    use crate::daemon::window::MessagePump;
    use crate::mock::{self, FakeClock, FakeConsole, FakeWindow, Recorded, Seen};

    /// The daemon's main loop with every controller port, the interface and the configuration loader from the
    /// real libam on a simulated healthy cabinet: libam asks for the cabinet type, the daemon answers from the
    /// `config.json` next to the executable (whose defaults name the `am_resources` folder beside it and the
    /// Japanese resource set), libam enters Operating (it opens the application file of the keychip's game id)
    /// and moves the sequence to advertise, and no fatal error is raised.
    #[test]
    fn the_daemon_runs_its_frames_through_libam_on_a_simulated_cabinet() {
        let root = tempfile::tempdir().expect("temporary directory");
        let exe_dir = root.path().join("exe");
        let resources = exe_dir.join("am_resources");
        fs::create_dir_all(&resources).expect("resource directory");
        fs::write(exe_dir.join("config.json"), r#"{"common": {"max_player": 2}}"#).expect("config");
        fs::write(resources.join("error.japanese.json"), "[]").expect("error resource");
        fs::write(resources.join("warning.japanese.json"), "[]").expect("warning resource");
        let module_path = exe_dir.join("amdaemon.exe").display().to_string();

        let cabinet = root.path().join("cabinet");
        let (backend, _) = libam::mock::SimBackend::new(&cabinet);
        let transport = amdipc::server(Rc::new(backend::ipc::LoopbackPlatform::new()));
        let libam = libam::Libam::new(backend);
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut ports = libam.ports();
        ports.interface = Box::new(Recorded { inner: ports.interface, events: Rc::clone(&events) });
        let trace = mock::new_trace();
        let mut window = FakeWindow::new(&trace);
        window.pump.extend(std::iter::repeat_n(MessagePump::Idle, 120));
        window.pump.push_back(MessagePump::Quit);
        let system = SystemServices {
            clock: Box::new(FakeClock::new(&trace)),
            window: Box::new(window),
            console: Box::new(FakeConsole::new(&trace)),
            fatal: Box::new(crate::manager::StopDaemon),
        };
        let services = AppServices::with_ports(system, transport, ports, LogPath::new(&module_path));
        let mut app = App::new(services).expect("27 controllers in registry order");
        let mut arguments = ArgumentsParser::new();
        arguments.parse(["amdaemon.exe"], &module_path).expect("no options");
        assert_eq!(app.run(&arguments), 0);

        let events = events.borrow();
        let requested = events.iter().position(|event| *event == Seen::CabinetTypeRequest);
        let advertise = events.iter().position(|event| *event == Seen::ChangeState(3));
        assert!(requested.is_some() && advertise > requested, "cabinet type, then advertise: {events:?}");
        // Number 0 is the empty item the error manager announces when it has no error to show.
        assert!(
            !events.iter().any(|event| matches!(event, Seen::FatalError(number) if *number != 0)),
            "no fatal error on a healthy cabinet: {events:?}"
        );
        assert!(cabinet.join("c").join("appdata").join("SDAA").join("appfile.dat").is_file());
    }
}
