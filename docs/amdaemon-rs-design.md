# amdaemon-rs design: crates, composition, distros and transports

How amdaemon-rs's crates fit together, how a host composes the daemon or the game-side library from them, how a
distro builds something runnable on them, and where transports plug in. The original's behaviour is specified in
`spec/`; this document covers amdaemon-rs's own structure only.

## Crates

| crate | role |
|---|---|
| `backend` | The external interfaces of every amdaemon-rs crate that reads state it does not own: one trait per interface, each a Cargo feature, gathered in `Backend` (one public field per enabled interface). |
| `amdaemon-proto` | The protocol both ends share (images, schemas, Messenger crypto, framing, streams) and the exchange seam `transport`, with the original's exchange `transport::amdipc`. |
| `libam` | The libam layer on `Backend`; `Libam::ports()` gives every facade the daemon is built against as one `Ports` value. |
| `amdaemon-server` | The daemon as a library: the App, the 27 controllers, the Manager hub, `run_process` (`wWinMain`) and the seams of the daemon's own services. It owns no process. |
| `amdaemon-bin` | The process host: the Win32 window, console, fatal policy and launch lock, `run(machine, transport)`, and the plain `amdaemon` executable. |
| `amdaemon-embed` | The embedded host: `start(machine, module path, arguments)` puts the daemon into a game's process and returns it with a `Client` on the same machine; the game calls `Daemon::step` in its frame. `start_with_log` also takes the `LogPath`, whose `with_files` gives the log file a file store of its own. |
| `amdaemon-client` | The game-side library: `Client::new(&Backend, ClientTransport)`, `Client::connect()`. |
| `amdaemon-api` | `amdaemon_api.dll`: the original DLL's exports over the client. |

```mermaid
graph TD
    backend
    proto[amdaemon-proto] --> backend
    libam --> backend
    server[amdaemon-server] --> proto
    server --> libam
    bin[amdaemon-bin] --> server
    bin --> proto
    client[amdaemon-client] --> proto
    client --> backend
    api[amdaemon-api] --> client
    embed[amdaemon-embed] --> server
    embed --> bin
    embed --> proto
    embed --> client
```

`backend`'s features keep each consumer's build to what it uses: the client enables `clock` and `ipc` only, so it
builds for `wasm32-unknown-unknown` (see [wasm32-unknown-unknown](#wasm32-unknown-unknown)); libam enables everything but `ipc`; `full` enables all. Features are additive, so
a build that compiles several consumers together (a workspace or battery-included build) compiles the union.

## wasm32-unknown-unknown

`backend` (with `full`), `libam`, `amdaemon-server` and `amdaemon-embed` build for `wasm32-unknown-unknown`, with no
JavaScript glue and no `wasm-bindgen`, `js-sys` or `web-sys` in the graph. The target has no operating system, so:

| what | on wasm32 |
|---|---|
| portable implementations that need an operating system (`http`, `dns`, `icmp`, `lan`, `wlan`, `aime_db`, `serial`, TLS, the native clock) | not compiled; `Backend::default` takes `Unsupported`, and a distro supplies the interface through `Backend` like any other machine |
| `fs` | every file, folder and directory listing of the daemon (NVRAM backup files, ICF, error resources, ABaaS, the log file) goes through `Fs`, whose methods use `backend::fs::File` (a boxed `FileHandle`) and `backend::fs::Metadata`, never `std::fs` types, so a distro answers them from any file store; `NativeFs` stays and reports `std`'s unsupported errors; disk space and directory links report `Unsupported` |
| OpenSSL in `libam` | not built. `backend::tls::TrustStore` is an uninhabited type there, so no session has a certificate store and Auth 2.0 CMS verification refuses every object |
| random bytes | `Backend::random` is `Unsupported`, which a distro replaces. It serves the Auth 2.0 fallback packet and, through `LoopbackPlatform::with_random` (`amdaemon-embed` passes it) or `Services::with_random` for an exchange of its own, the Messenger session keys. Unreplaced, the fallback packet fails like a failed generator and every Messenger stays inert, each logging an error that names the missing source |
| background work (network engine jobs and probes, LAN-install role workers, DNS tickets, ALL.Net exchange, Aime DB jobs) | `Backend::workers` is `Unsupported`, which a distro replaces (see [Background work](#background-work)); unreplaced, the start fails and each site takes its existing failed-worker path |
| worker thread of the billing report | not behind `Workers` yet: the spawn fails and the site takes its existing failed-worker path; no job runs inline |
| main-loop clock of `amdaemon-embed` | `StdClock` does not exist; the host reads the machine's `Clock` (`tick_ms`, `sleep_ms`) |
| log timestamps (`amdaemon-server`) | none: the local-time formatter reads a system clock the target lacks |
| timers of the client library (network blink, inactivity watchdog) | the machine's `Clock` (`tick_ms`), which the distro supplies through `Backend::clock`: with none, `Unsupported` stands still, so the blink keeps its phase and the watchdog never alarms |
| `amdaemon-bin` | only `launch::LaunchChecker` (a registry of the names this module holds); the process host `run` is not built |

The client builds for the target with `clock` and `ipc`, as before.

## Background work

The daemon's background work starts through `Backend::workers` (`backend::Workers`), not through `std::thread`: the
network engine's property jobs and traceroute probes, the two LAN-install role workers, the DNS ticket worker, the
ALL.Net exchange worker and the Aime DB jobs (name resolution, and each request with its reconnects, send, receive, deadline
and retry pause). A site hands it a `Task`, which the runner calls step by step: a step returns `Step::Done`, or
`Step::Wait(d)` to be called again no sooner than `d` later. A one-shot job is a task whose first step is `Done`
(`backend::workers::once`); a service loop returns `Wait` between rounds. `Workers::start` returns a `Worker`: dropping it
stops the task, `Worker::detach` lets it run to its end.

| runner | how it runs a task |
|---|---|
| `Threads` (the built-in off `wasm32`) | one thread per task, named as the site names it; the loop calls `step` with `Turn::blocking` true until `Done`, parks for `Wait`, and stops when the `Worker` is dropped. The service loops block on their channel inside the step, as the threads they replace did |
| `Unsupported` (the built-in on `wasm32`) | the start fails, as before |
| a distro's own | any: a runner on the daemon's own thread keeps the tasks it is given, runs a first step inside `start` if it chooses, and runs the steps that are due when libam calls `Workers::turn` at the start of every frame (`Core::execute`). It reads time from its own clock, which it also answers in `Workers::now` and passes as `Turn::now` |

A step on the daemon's thread has `Turn::blocking` false, and a service loop then returns `Wait(Duration::ZERO)` when its
channel is empty instead of waiting on it. An Aime DB job reads time only from `Turn::now`, receives in slices of zero
length instead of 20 ms, and returns `Wait` for its reconnect and retry pauses and between slices, so a step does no more
than one connect with its send, or one receive. What a step calls, the machine's transports (`Dns`, `Icmp`, `Adapters`,
`LanNet`, `AimeDbTransport`), blocks the tick for as long as the machine lets it, so a distro without a
network makes them fail or time out. The exchange's `AllnetTls` is the exception: it may answer would-block.

The ALL.Net exchange's session may answer `TlsError::WouldBlock` from `connect`, `connect_plain`, `write` or `read` when
its transport is poll-style: the operation has done nothing yet. The exchange's task keeps the stage's command and
returns `Wait` without replying, then asks the session again with the same arguments on a later turn (`Wait(ZERO)` on
the daemon's thread, 10 ms where `Turn::blocking` is true). `Exchange::step` keeps answering `Poll::Pending`, and its own
60 s stage deadline still runs on the frame's ticks, so a session that never answers ends in `ConnectTimeout` or
`Timeout` and drops the task, which closes the session on its next turn. A session that blocks inside its operations
never answers `WouldBlock`, so on a thread the timing, the order and the results of an exchange are what they were. The
accounting report's link only blocks and takes `WouldBlock` for an I/O error.

## Composition

A daemon host (`amdaemon_bin::run`) composes the process in this order:

```mermaid
sequenceDiagram
    participant D as distro
    participant H as host
    participant S as amdaemon-server
    D->>H: run(machine, transport)
    H->>D: machine()
    Note over H: a failure ends the process with 1
    H->>S: run_process: single-instance lock, command line
    S->>H: build
    H->>D: transport()
    H->>S: AppServices::with_ports(system services, transport, Libam::new(backend).ports(), log)
    S->>S: App::new, run, shutdown
```

`machine` runs before the entry point would, where an injected hook DLL installs its hooks, with the daemon's log
already installed; `transport` runs behind the lock, where the original builds its IPC server and libam. On
`Backend::default()` and with `amdaemon_bin::amdipc` this is the original's process: the plain `amdaemon` executable.

The game side has no composition step of its own: `Client::connect()` takes the platform's clocks and the original's
exchange on the platform's IPC objects. It uses each interface's own `native()` selection rather than
`Backend::default()`, which in a feature-unified build would construct, and on Windows link, interfaces the game
process never uses. A host with its own machine or exchange calls `Client::new(&backend, transport)`; the client keeps
the interfaces it reads (the clocks), and its timers (the network blink, the inactivity watchdog) read that clock's
`tick_ms`.

`wasm32-unknown-unknown` has no clock of its own: `NativeClock` does not exist there and `backend::clock::native()` is
`Unsupported`, a clock that stands still, so a client built by `Client::connect()` never advances its timers. A host
there replaces `Backend::clock` with the machine's and calls `Client::new`.

An embedded host (`amdaemon_embed::start`) composes both ends in the game's process, on the thread that calls it:

```mermaid
sequenceDiagram
    participant G as game
    participant E as amdaemon-embed
    participant S as amdaemon-server
    G->>E: start(machine, module path, arguments)
    E->>E: single-instance lock
    Note over E: held by another process: Client::connect(), no daemon
    E->>G: machine()
    E->>E: Client::new(&backend, amdipc on one LoopbackPlatform)
    E->>S: compose: command line, Libam::new(backend).ports(), App::new
    E->>S: App::start
    E->>G: Daemon, Client
    loop every game frame
        G->>E: Daemon::step
        G->>G: Client::execute
    end
```

The module path is the path the daemon takes as its executable's: its default configuration and resources are found
beside it and its log is named after it. The arguments are `amdaemon.exe`'s.

| part of the daemon | in the embedded host |
|---|---|
| scheduling | the game's thread: `Daemon::step` runs one tick when the daemon's frame period has passed (66 Hz, 120 Hz with `-f`), so a faster game frame does not tick the daemon faster. `Daemon::tick` runs one tick at once, for a game that paces the daemon from its own frame: a game frame as long as the daemon's period otherwise misses the tick whenever it arrives early |
| the client's waits | where the client waits for the daemon (between the exchanges of the pump, which a synchronous request, `Client::kill`, `execute_blocking` and `run_blocking` hold, and for readiness before a kill) the daemon gets its turn on the same thread: `App::turn` sleeps on the daemon's loop clock until the frame period has passed since the last tick, runs that tick and returns, so a request the client waits for completes without the game calling `Daemon::step`. A client without a peer (`Client::connect`, or `Status::External`) yields the time slice as before |
| machine | composed once by `machine`; the client reads its clock |
| exchange | `amdipc` on one `backend::ipc::LoopbackPlatform`: no operating-system object exists, so no other process can connect |
| window, message pump, console | none: the game's message loop and console are untouched |
| fatal condition | stops the daemon (`Status::Crashed`); the game keeps running |
| log | the daemon's log file, written by a subscriber that is the default only during the daemon's calls; nothing global is installed |
| single-instance lock | the lock of `amdaemon.exe`; while another process holds it, `start` returns `Client::connect()` and a daemon with `Status::External` |
| end of the daemon | its loop finishing or a fatal condition (in `Daemon::step` or in a wait) destroys the App and releases the lock; the client then sees a daemon that is gone, as after a process exit, and its waits sleep 1 ms on the machine's clock until its watchdog says so |

What the daemon blocks on, it blocks the game's frame on: libam flushes each NVRAM record write to disk in the tick
that makes it, and its two `process::abort` calls (an out-of-range error resource, an oversized ICF record count) end
the game's process.

## Distros

amdaemon-rs is an SDK: the libraries, the two hosts and the plain `amdaemon` executable. A distro is a separate Cargo
project that depends on these crates and builds something runnable: a daemon on an emulated cabinet, a game with the
daemon inside, a packaged release. It extends the daemon in ordinary Rust, compiled in; amdaemon-rs loads no
extension at run time.

| a distro chooses | how |
|---|---|
| the machine | a `Backend`: `Backend::default()` with fields replaced or wrapped, returned from the `machine` closure its host calls |
| the exchange | the transport it passes to its host, matching the game side's (see [Transports](#transports)); `amdipc` on `ipc::native()`, or on `with_account(..)` of it where the game side opens its IPC objects for another account |
| libam's facades | `libam::Ports` with ports wrapped before `AppServices::with_ports`, in its own composition over `run_process` (a process) or `compose` (a host that steps the App) |
| the daemon's own services | `SystemServices`: `amdaemon_bin::system_services()`, or its own clock, window, console and fatal policy |

What a daemon's distro changes, and where the game side gets the same part:

| part | the distro can change it | the game side gets it from |
|---|---|---|
| the exchange and its IPC objects | only together with the game side | its own host, matching the daemon's (see [Transports](#transports)) |
| the clock | yes | its own process |
| the rest of the machine, and libam's facades | yes | the daemon, through the exchange |

The client reads the clock of the process it runs in, as the original does. The exchange reads no clock, and the
times the daemon produces reach the game as finished values, so the two clocks need not agree. A clock a distro gives
the daemon does not reach a separate game process: that process's clock is its host's, or a hook DLL's inside it.

## Transports

The swap point is the exchange, not `backend`'s `IpcPlatform`: the original's exchange shares memory sections that a
remote peer cannot map. Each end takes a bundle of the image exchange and the Backup records (`ServerTransport`,
`ClientTransport`); the daemon's App and the client's controllers see only the traits.

| transport | status |
|---|---|
| `amdipc` (relation table, Messengers over named pipes, ServerIO and Backup sections) | built; the only one an original `chusanApp.exe` speaks |
| socket | not built |
| direct (in-process function calls) | not built; an optimisation to build only if profiling asks for it |

Where each part lives:

| part | place |
|---|---|
| the exchange traits | `amdaemon_proto::transport` |
| built-in transports | `amdaemon_proto::transport::<name>`, each its own Cargo feature once there is a second one: they share the crate's protocol internals (Messenger, framing, streams, the hello version check), and a wasm32 client drops the ones it cannot run |
| their OS objects | `backend`: `ipc` for `amdipc` (`ipc::native()` between processes, one `ipc::LoopbackPlatform` inside a process), a socket interface for a socket transport, none for direct |
| other transports | any crate implementing the traits |
| the daemon's choice | the daemon host: `amdaemon_bin::run(machine, transport)`; the plain executable passes `amdaemon_bin::amdipc`, which is `amdipc` on `backend::ipc::native()` |
| the game's choice | the game-side host: `Client::new(&backend, transport)`; `Client::connect()` is `amdipc` |
| direct | the embedded host, which builds both ends as one pair and hands one to each end |

The transport and its OS objects are chosen by the hosts of the two ends: a pair only works when both ends use the
same transport on matching objects. A transport selectable at run time (socket) is read by both ends from one setting
through one parser in `amdaemon-proto`, so the same text means the same transport on both sides; a mismatched pair
never connects, which looks like a missing daemon. The setting is not a command-line option, because the original
parser prints its usage on an unknown option and continues with the defaults. Where the setting lives is undecided.

## Scenarios

| scenario | status |
|---|---|
| 1. `amdaemon.exe` beside the game, on a cabinet or under a hook stack | built: the plain `amdaemon` executable, the original's imports |
| 2. a daemon on an emulated cabinet instead of the hooks | a distro: it composes the emulation as its machine and passes it to `amdaemon_bin::run` |
| 3. one battery-included executable | a distro with everything it needs compiled in |
| 4. a swappable transport | the seam is built and chosen by the hosts; `amdipc` is its only implementation |
| 5. the daemon in the game process (embedded) | built: `amdaemon-embed` (see [Composition](#composition)) |

Not built for the embedded host: `amdaemon-api` as a library with the exports plus a thin package producing
`amdaemon_api.dll`, which a game that calls the C exports needs to link the exports and the daemon together; and the
direct transport.

## CI

TBD.
