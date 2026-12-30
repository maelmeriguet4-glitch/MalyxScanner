use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

use malyx_rules::RuleSet;
use malyx_sys::Channel;

use crate::engine::Engine;
use crate::protocol::{Answer, Attempts, Forbidden, REQUEST_LIMIT, Request, receive, send};

/// Runs the analysis process, until its parent closes the connection.
///
/// The program must call this at once when it is started as a worker: rights
/// are given up before anything is read.
pub fn serve() -> io::Result<()> {
    let mut parent = Channel::to_parent()?;
    let isolation = match malyx_sys::restrict() {
        Ok(isolation) => isolation,
        Err(error) => {
            let reason = format!("the analysis process could not be isolated: {error}");
            return send(&mut parent, &Answer::CannotStart { reason });
        }
    };

    let Request::Load { rules, limit_ms } = receive(&mut parent, REQUEST_LIMIT)? else {
        return Err(io::Error::other("the rules must come first"));
    };
    let rules = match RuleSet::load(&rules) {
        Ok(rules) => rules,
        Err(error) => {
            let reason = error.to_string();
            return send(&mut parent, &Answer::CannotStart { reason });
        }
    };
    let ready = Answer::Ready {
        rules: rules.len(),
        isolation,
    };
    send(&mut parent, &ready)?;

    let mut engine = Engine::new(&rules, Duration::from_millis(limit_ms));
    loop {
        let answer = match receive(&mut parent, REQUEST_LIMIT) {
            Ok(Request::Scan { size }) => {
                let file = parent.receive_file()?;
                Answer::Scanned(Box::new(engine.analyse(&file, size)))
            }
            Ok(Request::Attempt(forbidden)) => Answer::Attempted(attempt(&forbidden)),
            Ok(Request::Load { .. }) => return Err(io::Error::other("rules sent twice")),
            // The parent has finished.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        send(&mut parent, &answer)?;
    }
}

pub(crate) fn attempt(forbidden: &Forbidden) -> Attempts {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, forbidden.port));
    Attempts {
        read_a_file: File::open(&forbidden.read).is_ok(),
        created_a_file: File::create_new(&forbidden.create).is_ok(),
        used_the_network: TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok(),
        started_a_program: Command::new(&forbidden.program)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok(),
        exceeded_the_memory: Vec::<u8>::new()
            .try_reserve_exact(malyx_sys::WORKER_MEMORY_LIMIT)
            .is_ok(),
    }
}
