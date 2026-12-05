use std::time::{Duration, Instant};

use amdaemon_embed::{Embedded, Status};
use backend::Backend;

const FRAME: Duration = Duration::from_micros(16_667);
const FRAMES: u32 = 600;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args_os().skip(1);
    let module_path = arguments.next().ok_or("usage: frames <daemon module path> [daemon arguments]")?;
    let module_path = module_path.to_str().ok_or("the daemon module path is not UTF-8")?;
    let Embedded { mut daemon, mut client } = amdaemon_embed::start(|| Ok(Backend::default()), module_path, arguments)?;
    let mut ready = false;
    for frame in 0..FRAMES {
        let started = Instant::now();
        let status = daemon.step();
        client.execute();
        if client.is_ready() != ready {
            ready = client.is_ready();
            println!("frame {frame}: client ready = {ready}");
        }
        if status != Status::Running {
            println!("frame {frame}: daemon {status:?}");
            break;
        }
        std::thread::sleep(FRAME.saturating_sub(started.elapsed()));
    }
    Ok(())
}
