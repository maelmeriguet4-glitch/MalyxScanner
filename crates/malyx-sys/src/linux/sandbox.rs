use std::collections::BTreeMap;
use std::io;

use landlock::{ABI, Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetStatus, Scope};
use rustix::process::{Resource, Rlimit, setrlimit};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::{Isolation, WORKER_MEMORY_LIMIT};

/// Takes away every right that analysing an already open file does not need.
///
/// Must be called before anything dangerous is read and before any thread is
/// started. There is no way back.
pub fn restrict() -> io::Result<Isolation> {
    limit_resources()?;
    let landlock = deny_files_and_network()?;
    allow_only_needed_calls()?;

    let mut isolation = Isolation {
        active: vec![
            "seccomp".into(),
            format!("memory limit of {} MB", WORKER_MEMORY_LIMIT / (1024 * 1024)),
        ],
        missing: vec![],
    };
    let list = if landlock {
        &mut isolation.active
    } else {
        &mut isolation.missing
    };
    list.push("landlock".into());
    Ok(isolation)
}

fn limit_resources() -> io::Result<()> {
    for (resource, limit) in [
        (Resource::Data, WORKER_MEMORY_LIMIT as u64),
        // No file may be written, not even a memory dump after a crash: it
        // would hold the content of the scanned file.
        (Resource::Fsize, 0),
        (Resource::Core, 0),
    ] {
        let limit = Some(limit);
        setrlimit(
            resource,
            Rlimit {
                current: limit,
                maximum: limit,
            },
        )?;
    }
    Ok(())
}

/// Second lock, after seccomp. Kernels older than 5.13 do not have it, and it
/// can be turned off, so its absence is reported instead of being an error.
fn deny_files_and_network() -> io::Result<bool> {
    let newest = ABI::V6;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(newest))
        .and_then(|rules| rules.handle_access(AccessNet::from_all(newest)))
        .and_then(|rules| rules.scope(Scope::from_all(newest)))
        .and_then(Ruleset::create)
        .and_then(landlock::RulesetCreated::restrict_self)
        .map_err(io::Error::other)?;
    Ok(status.ruleset != RulesetStatus::NotEnforced)
}

/// Every call that is not listed here fails with "operation not permitted":
/// opening a file, using the network, starting a program, and so on.
fn allow_only_needed_calls() -> io::Result<()> {
    let own_process = u64::from(std::process::id());
    let thread_flag = libc::CLONE_THREAD as u64;

    let mut allowed: BTreeMap<i64, Vec<SeccompRule>> = [
        // The channel with the parent, and the file it gave.
        libc::SYS_read,
        libc::SYS_pread64,
        libc::SYS_write,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_sendto,
        libc::SYS_lseek,
        libc::SYS_close,
        // Memory. The rule engine compiles rules to machine code.
        libc::SYS_brk,
        libc::SYS_madvise,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_munmap,
        // Threads, inside this process only (see `clone` below).
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_futex,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_membarrier,
        libc::SYS_rseq,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_yield,
        libc::SYS_set_robust_list,
        // Signals, which is how the rule engine catches its own errors.
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        // Time and random numbers.
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_getrandom,
        libc::SYS_nanosleep,
        libc::SYS_restart_syscall,
    ]
    .into_iter()
    .map(|call| (call, vec![]))
    .collect();
    allowed.insert(
        libc::SYS_clone,
        vec![only_if(
            0,
            SeccompCmpOp::MaskedEq(thread_flag),
            thread_flag,
        )?],
    );
    // Allowed here so that the other filter decides.
    allowed.insert(libc::SYS_clone3, vec![]);
    // Names given to threads and to memory areas.
    allowed.insert(
        libc::SYS_prctl,
        vec![
            only_if(0, SeccompCmpOp::Eq, libc::PR_SET_NAME as u64)?,
            only_if(0, SeccompCmpOp::Eq, libc::PR_SET_VMA as u64)?,
        ],
    );
    // Used to stop on a serious error.
    allowed.insert(
        libc::SYS_tgkill,
        vec![only_if(0, SeccompCmpOp::Eq, own_process)?],
    );

    // The arguments of `clone3` cannot be checked by a filter. Saying that it
    // does not exist makes the C library use `clone`, which can be checked.
    // Installed first, because the main filter forbids adding another one.
    install(SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, vec![])]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        architecture()?,
    ))?;
    install(SeccompFilter::new(
        allowed,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        architecture()?,
    ))
}

fn only_if(argument: u8, operator: SeccompCmpOp, value: u64) -> io::Result<SeccompRule> {
    SeccompCondition::new(argument, SeccompCmpArgLen::Qword, operator, value)
        .and_then(|condition| SeccompRule::new(vec![condition]))
        .map_err(io::Error::other)
}

fn architecture() -> io::Result<TargetArch> {
    std::env::consts::ARCH.try_into().map_err(io::Error::other)
}

fn install(filter: Result<SeccompFilter, seccompiler::BackendError>) -> io::Result<()> {
    let program: BpfProgram = filter
        .and_then(BpfProgram::try_from)
        .map_err(io::Error::other)?;
    seccompiler::apply_filter(&program).map_err(io::Error::other)
}
