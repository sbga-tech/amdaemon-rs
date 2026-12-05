//! The client against the daemon's IPC end on the in-process hub: connection and readiness, a request answered by
//! the daemon, and a daemon restart.

use std::rc::Rc;

use amdaemon_client::Client;
use amdaemon_proto::schema::shared::Completion;
use amdaemon_proto::transport::amdipc::{self, Server};
use backend::ipc::IpcPlatform;
use backend::ipc::LoopbackPlatform;

/// The daemon side of the test: the real IPC server plus the Process controller's answer to every request.
struct Daemon {
    server: Server,
    answered: u32,
}

impl Daemon {
    fn start(platform: &dyn IpcPlatform, boot_clock: i64) -> Self {
        let mut daemon = Self { server: Server::new(platform), answered: 0 };
        let roots = daemon.server.roots_mut();
        let mut process = roots.server.process_mut();
        process.manager_running_mut().set(true).expect("a bool field");
        process.boot_clock_mut().set(boot_clock).expect("an integer field");
        daemon
    }

    /// One daemon frame: answer a new Process request with success, then publish.
    fn frame(&mut self) {
        let generation = self.server.client_data().process().generation();
        let roots = self.server.roots_mut();
        let mut process = roots.server.process_mut();
        if generation != process.response().generation() {
            process.response_mut().complete(Completion { generation, succeeded: Some(true) });
            self.answered += 1;
        }
        self.server.execute();
    }
}

/// Runs daemon and client frames until `done` holds; panics after a bound.
fn run_until(daemon: &mut Daemon, client: &mut Client, what: &str, done: impl Fn(&Client) -> bool) {
    for _ in 0..500 {
        daemon.frame();
        client.execute();
        if done(client) {
            return;
        }
    }
    panic!("{what} did not happen");
}

#[test]
fn a_client_becomes_ready_gets_answers_and_follows_a_daemon_restart() {
    let root = tempfile::tempdir().expect("temporary directory");
    let backend = backend::mock::machine(root.path());
    let ipc: Rc<dyn IpcPlatform> = Rc::new(LoopbackPlatform::new());
    let mut daemon = Daemon::start(&*ipc, 1);
    let mut client = Client::new(&backend, amdipc::client(Rc::clone(&ipc)));
    assert_eq!(client.relation_index(), Some(0), "the first client takes index 0, where the daemon waits");
    assert!(!client.is_ready());

    run_until(&mut daemon, &mut client, "readiness", Client::is_ready);
    assert!(!client.is_exited());

    // A nonblocking request goes on the wire, is answered and completes.
    let preload = client.preload_data_section();
    assert!(preload.is_valid() && !preload.is_sent());
    run_until(&mut daemon, &mut client, "the preload answer", |_| preload.is_done());
    assert!(preload.is_sent() && preload.is_succeeded());
    assert_eq!(daemon.answered, 1);
    assert!(!client.preload_data_section().is_valid(), "a succeeded preload is not repeated");

    // The daemon restarts: a new boot clock resets the client, which becomes ready again on the new session.
    drop(daemon);
    let mut daemon = Daemon::start(&*ipc, 2);
    run_until(&mut daemon, &mut client, "the restart reset", |client| !client.is_ready());
    run_until(&mut daemon, &mut client, "readiness after the restart", Client::is_ready);
    assert!(!client.preload_data_section().is_valid(), "the preload latch survives a daemon restart");
    assert!(client.take_errors().is_empty());
}
