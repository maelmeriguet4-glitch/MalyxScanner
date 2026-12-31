use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use malyx_known::Known;
use malyx_rules::RuleSet;
use malyx_sys::Channel;

use crate::engine::Engine;
use crate::protocol::{
    Answer, Attempts, Forbidden, REQUEST_LIMIT, Request, receive, receive_bytes, send,
};

/// Archives inside each other are opened by functions that call each other. On
/// Windows, a program only gets 1 MB for that by default.
const STACK: usize = 8 * 1024 * 1024;

/// Runs the analysis process, until its parent closes the connection.
///
/// The program must call this at once when it is started as a worker: rights
/// are given up before anything is read.
pub fn serve() -> io::Result<()> {
    match serve_parent() {
        // The parent stopped before the answer: nobody waits for it.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

fn serve_parent() -> io::Result<()> {
    let mut parent = Channel::to_parent()?;
    let isolation = match malyx_sys::restrict() {
        Ok(isolation) => isolation,
        Err(error) => {
            let reason = format!("the analysis process could not be isolated: {error}");
            return send(&mut parent, &Answer::CannotStart { reason });
        }
    };

    let Request::Load {
        rules,
        known,
        limit_ms,
    } = receive(&mut parent, REQUEST_LIMIT)?
    else {
        return Err(io::Error::other("the rules must come first"));
    };
    let mut lists = vec![];
    for trusted in known {
        let list = Known::from_bytes(receive_bytes(&mut parent, REQUEST_LIMIT)?);
        lists.push(list.map(|list| list.trust(trusted)));
    }
    let known: Vec<Known> = match lists.into_iter().collect() {
        Ok(known) => known,
        Err(error) => {
            let reason = error.to_string();
            return send(&mut parent, &Answer::CannotStart { reason });
        }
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

    // Created after the rights were given up, so it has none either.
    thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || {
                let engine = Engine::new(&rules, &known, Duration::from_millis(limit_ms));
                answer(&mut parent, engine)
            })?
            .join()
            .map_err(|_| io::Error::other("the analysis failed"))?
    })
}

fn answer(parent: &mut Channel, mut engine: Engine<'_>) -> io::Result<()> {
    loop {
        let answer = match receive(&mut *parent, REQUEST_LIMIT) {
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
        send(&mut *parent, &answer)?;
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
