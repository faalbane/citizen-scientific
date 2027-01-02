"""System calls and Mach traps that the sandbox process may need: memory, threads, clocks and the pipes it has."""
UNIX = """
exit read read_nocancel write write_nocancel writev writev_nocancel close close_nocancel fstat64 lseek
mmap munmap mprotect madvise mincore msync minherit
bsdthread_create bsdthread_terminate bsdthread_ctl __disable_threadsignal thread_selfid thread_selfusage
__pthread_sigmask __pthread_kill __pthread_markcancel __pthread_canceled sigprocmask sigaction sigaltstack sigreturn
psynch_cvbroad psynch_cvclrprepost psynch_cvsignal psynch_cvwait psynch_mutexdrop psynch_mutexwait
psynch_rw_rdlock psynch_rw_longrdlock psynch_rw_unlock psynch_rw_wrlock psynch_rw_yieldwrlock
ulock_wait ulock_wait2 ulock_wake __semwait_signal __semwait_signal_nocancel
gettimeofday getentropy getpid getppid getuid geteuid getgid getegid issetugid getrusage getrlimit proc_rlimit_control
sysctl sysctlbyname kdebug_trace kdebug_trace64 kdebug_typefilter kdebug_trace_string
workq_kernreturn workq_open kevent_id kevent_qos os_fault_with_payload abort_with_payload
objc_bp_assist_cfg_np map_with_linking_np mremap_encrypted dup dup2 fcntl fcntl_nocancel ioctl select poll poll_nocancel select_nocancel
proc_info csops csops_audittoken __mac_syscall pipe memorystatus_available_memory
""".split()
MACH = """
_kernelrpc_mach_vm_allocate_trap _kernelrpc_mach_vm_deallocate_trap _kernelrpc_mach_vm_map_trap _kernelrpc_mach_vm_protect_trap
_kernelrpc_mach_vm_purgable_control_trap mach_vm_reclaim_update_kernel_accounting_trap
_kernelrpc_mach_port_allocate_trap _kernelrpc_mach_port_construct_trap _kernelrpc_mach_port_deallocate_trap _kernelrpc_mach_port_destruct_trap
_kernelrpc_mach_port_mod_refs_trap _kernelrpc_mach_port_insert_right_trap _kernelrpc_mach_port_type_trap
_kernelrpc_mach_port_guard_trap _kernelrpc_mach_port_unguard_trap _kernelrpc_mach_port_get_attributes_trap
mach_reply_port thread_self_trap task_self_trap host_self_trap thread_get_special_reply_port
semaphore_signal_trap semaphore_signal_all_trap semaphore_wait_trap semaphore_wait_signal_trap semaphore_timedwait_trap semaphore_timedwait_signal_trap
swtch swtch_pri syscall_thread_switch mach_timebase_info_trap mach_wait_until clock_sleep_trap mach_generate_activity_id
""".split()
MESSAGES = "mach_msg_trap mach_msg_overwrite_trap mach_msg2_trap".split()


def profile(unix=UNIX, mach=MACH, extra=""):
    def known(prefix, names):
        return " ".join(f"(when (defined? '{prefix}{name}) {prefix}{name})" for name in names)

    return (
        "(version 3)(deny default)"
        + "".join(f"(when (defined? 'SYS_{name}) (allow syscall-unix (syscall-number SYS_{name})))" for name in unix)
        + "".join(f"(when (defined? 'MSC_{name}) (allow syscall-mach (machtrap-number MSC_{name})))" for name in mach)
        + extra
    )
