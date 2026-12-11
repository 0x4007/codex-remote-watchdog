#include "watchdog/platform/confinement.hpp"

#include "confinement_path.hpp"
#include <bit>
#include <utility>

#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
#include <cerrno>
#include <cstddef>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace watchdog::platform::linux_confinement {

BubblewrapPlan make_plan(const WorkerGrant& grant, const std::filesystem::path& worker) {
    std::vector<std::string> args{
        "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
    };
    const auto add_bind = [&](const char* mode, const std::filesystem::path& root) {
        std::error_code error;
        if (std::filesystem::exists(root, error)) {
            const auto path = root.string();
            args.insert(args.end(), {mode, path, path});
        }
    };
    // The dynamic loader and runtime libraries are available without a host-home mount.
    for (const auto* root : {"/usr/lib", "/lib", "/lib64"}) {
        add_bind("--ro-bind", root);
    }
    args.insert(args.end(), {"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind",
                             worker.string(), std::string(WORKER_MOUNT)});
    for (const auto& root : grant.read_roots()) {
        add_bind("--ro-bind", root);
    }
    for (const auto& root : grant.write_roots()) {
        add_bind("--bind", root);
    }
    args.insert(args.end(), {"--setenv", "HOME", grant.home().string(), "--setenv",
                             "WATCHDOG_PLATFORM_WORKER", "1", "--", std::string(WORKER_MOUNT)});
    return {std::filesystem::path(BWRAP), std::move(args), worker,
            grant.role() == PlatformRole::controller || grant.role() == PlatformRole::helper};
}

core::Result<BubblewrapPlan, std::string> plan(const WorkerGrant& grant,
                                             const std::filesystem::path& worker) {
    auto canonical = detail::canonical_object(worker, std::filesystem::file_type::regular,
                                               "worker is not a regular non-symlink file");
    if (!canonical) {
        return canonical.error();
    }
    return make_plan(grant, *canonical);
}

core::Result<void, std::string> install_worker_seccomp() {
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
#if defined(__aarch64__)
    constexpr unsigned architecture = AUDIT_ARCH_AARCH64;
#else
    constexpr unsigned architecture = AUDIT_ARCH_X86_64;
#endif
    constexpr std::array<unsigned, 13> denied{
        SYS_execve, SYS_execveat, SYS_socket, SYS_socketpair, SYS_mount, SYS_umount2, SYS_unshare,
        SYS_setns, SYS_ptrace, SYS_bpf, SYS_pivot_root, SYS_chroot, SYS_open_by_handle_at,
    };
    constexpr unsigned namespace_flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET |
        CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP | CLONE_NEWTIME;
    constexpr unsigned deny = SECCOMP_RET_ERRNO | EPERM;
    constexpr unsigned unimplemented = SECCOMP_RET_ERRNO | ENOSYS;

    std::vector<sock_filter> filter{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, architecture, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
#if defined(__x86_64__)
        // The x32 syscall table has the same audit architecture but a separate ABI number bit.
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        // clone3 stores its flags behind a pointer. ENOSYS lets libc use the checked clone ABI.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, unimplemented),
    };
    for (const auto number : denied) {
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, number, 0, 1));
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, deny));
    }
    // Supported release architectures are little-endian. All eight namespace bits
    // are in the low word of clone's first argument, including CLONE_NEWTIME.
    static_assert(std::endian::native == std::endian::little);
    filter.insert(filter.end(), {
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, namespace_flags, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, deny),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    });
    sock_fprog program{static_cast<unsigned short>(filter.size()), filter.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0 ||
        syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0U, &program) != 0) {
        return std::error_code(errno, std::generic_category()).message();
    }
    return {};
#elif defined(__linux__)
    return std::string("unsupported seccomp architecture");
#else
    return std::string("seccomp is only available on Linux");
#endif
}

}  // namespace watchdog::platform::linux_confinement
