/*
 * Compile-only check of lightbox_sys.h, lightbox_seccomp.h and
 * lightbox_devices.h against the kernel's own headers.
 *
 * lightbox is freestanding and carries a few syscall numbers, constants and
 * structure layouts of its own, and its seccomp table lists numbers for two
 * architectures. A wrong one does not fail to build; it calls or denies a
 * different syscall, or reads the wrong bytes. This file makes it fail to build.
 *
 *   make check-sys
 *
 * compiles it with the native compiler and with every cross compiler it finds
 * (aarch64-linux-gnu-gcc, x86_64-linux-gnu-gcc). Nothing is linked or run.
 *
 * Only kernel headers are included here. What can be checked only next to the
 * C library's headers is in sys_check_net.c.
 */

#define LIGHTBOX_SYS_CHECK 1

#include <stddef.h>
#include <stdint.h>

#include <asm/errno.h>
#include <asm/mman.h>
#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/fcntl.h>
#include <linux/filter.h>
#include <linux/major.h>
#include <linux/openat2.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/stat.h>

#include "../lightbox_sys.h"
#include "../lightbox_seccomp.h"
#include "../lightbox_devices.h"

#define SAME_NR(name) \
    _Static_assert(LB_SYS_##name == __NR_##name, \
                   "LB_SYS_" #name " differs from the kernel's __NR_" #name)

/* ─── lightbox_sys.h ────────────────────────────────────────────────────── */

/* The numbers lightbox still holds: lightc wraps every other call it
 * makes, with numbers, constants and structures of its own that lightc
 * holds to the kernel's headers (ROADMAP L.1). */
SAME_NR(faccessat);
SAME_NR(ftruncate);
SAME_NR(recvmsg);
SAME_NR(sendmsg);

#define SAME_VALUE(ours, kernels) \
    _Static_assert((ours) == (kernels), #ours " differs from the kernel's " #kernels)

#define SAME_SIZE(ours, kernels) \
    _Static_assert(sizeof(struct ours) == sizeof(struct kernels), \
                   "struct " #ours " is not the size of the kernel's struct " #kernels)

#define SAME_FIELD(ours, kernels, field) \
    _Static_assert(offsetof(struct ours, field) == offsetof(struct kernels, field) && \
                   sizeof(((struct ours *)0)->field) == sizeof(((struct kernels *)0)->field), \
                   "struct " #ours "." #field " does not match the kernel's struct " #kernels)

/* ─── lightbox_seccomp.h ────────────────────────────────────────────────── */

/* Every row of the deny table holds the kernel's number for its name, on the
 * architecture this file is being compiled for. */
#if defined(__x86_64__)
#define ROW_NR(x86_64, aarch64) (x86_64)
#else
#define ROW_NR(x86_64, aarch64) (aarch64)
#endif

#define CHECK_ROW(name, x86_64, aarch64, err) \
    _Static_assert(ROW_NR(x86_64, aarch64) == __NR_##name, \
                   "lightbox_seccomp.h: wrong number for " #name);
LB_SECCOMP_DENY(CHECK_ROW)

/* The x86_64-only rows: right on x86_64, and really absent everywhere else. If
 * the kernel's headers define __NR_<name>, NR_TEXT(__NR_<name>) is its digits;
 * if they do not, it is the name itself. */
#define NR_TEXT_(token) #token
#define NR_TEXT(token)  NR_TEXT_(token)

#if defined(__x86_64__)
#define CHECK_ROW_X86_64(name, nr, err) \
    _Static_assert((nr) == __NR_##name, "lightbox_seccomp.h: wrong x86_64 number for " #name);
#else
#define CHECK_ROW_X86_64(name, nr, err) \
    _Static_assert(sizeof(NR_TEXT(__NR_##name)) == sizeof("__NR_" #name), \
                   "lightbox_seccomp.h: " #name " exists on this architecture; move it to LB_SECCOMP_DENY");
#endif
LB_SECCOMP_DENY_X86_64(CHECK_ROW_X86_64)

/* the mode table, as the deny table */
#define CHECK_MODE_ROW(name, x86_64, aarch64, mode, flags) CHECK_ROW(name, x86_64, aarch64, 0)
LB_SECCOMP_MODE(CHECK_MODE_ROW)
#define CHECK_MODE_ROW_X86_64(name, nr, mode, flags) CHECK_ROW_X86_64(name, nr, 0)
LB_SECCOMP_MODE_X86_64(CHECK_MODE_ROW_X86_64)
/* the allow table, as the deny table */
#define CHECK_ALLOW_ROW(name, x86_64, aarch64) CHECK_ROW(name, x86_64, aarch64, 0)
LB_SECCOMP_ALLOW(CHECK_ALLOW_ROW)
#define CHECK_ALLOW_ROW_X86_64(name, nr) CHECK_ROW_X86_64(name, nr, 0)
LB_SECCOMP_ALLOW_X86_64(CHECK_ALLOW_ROW_X86_64)
/* the tables of the process that unpacks and of the relay, as the allow table */
LB_SECCOMP_UNPACK(CHECK_ALLOW_ROW)
LB_SECCOMP_RELAY(CHECK_ALLOW_ROW)
#if defined(__x86_64__)
SAME_VALUE(LB_SECCOMP_NR_MMAP, LB_SECCOMP_NR_MMAP_X86_64);
SAME_VALUE(LB_SECCOMP_NR_EXECVE, LB_SECCOMP_NR_EXECVE_X86_64);
SAME_VALUE(LB_SECCOMP_NR_IOCTL, LB_SECCOMP_NR_IOCTL_X86_64);
#else
SAME_VALUE(LB_SECCOMP_NR_MMAP, LB_SECCOMP_NR_MMAP_AARCH64);
SAME_VALUE(LB_SECCOMP_NR_EXECVE, LB_SECCOMP_NR_EXECVE_AARCH64);
SAME_VALUE(LB_SECCOMP_NR_IOCTL, LB_SECCOMP_NR_IOCTL_AARCH64);
#endif
SAME_VALUE(LB_SECCOMP_NR_MMAP, __NR_mmap);
SAME_VALUE(LB_SECCOMP_NR_EXECVE, __NR_execve);
SAME_VALUE(LB_SECCOMP_NR_IOCTL, __NR_ioctl);
SAME_VALUE(LB_SECCOMP_PROT_EXEC, PROT_EXEC);
#if defined(__x86_64__)
SAME_VALUE(LB_SECCOMP_NR_SOCKET, LB_SECCOMP_NR_SOCKET_X86_64);
SAME_VALUE(LB_SECCOMP_NR_SOCKETPAIR, LB_SECCOMP_NR_SOCKETPAIR_X86_64);
#else
SAME_VALUE(LB_SECCOMP_NR_SOCKET, LB_SECCOMP_NR_SOCKET_AARCH64);
SAME_VALUE(LB_SECCOMP_NR_SOCKETPAIR, LB_SECCOMP_NR_SOCKETPAIR_AARCH64);
#endif
SAME_VALUE(LB_SECCOMP_NR_SOCKET, __NR_socket);
SAME_VALUE(LB_SECCOMP_NR_SOCKETPAIR, __NR_socketpair);
SAME_VALUE(LB_SC_EAFNOSUPPORT, EAFNOSUPPORT);

SAME_VALUE(LB_SECCOMP_SUID_SGID, S_ISUID | S_ISGID);
SAME_VALUE(LB_SECCOMP_CREATE_FLAGS, O_CREAT | __O_TMPFILE);

SAME_VALUE(LB_SECCOMP_NR_CLONE, __NR_clone);
SAME_VALUE(LB_SC_EPERM, EPERM);
SAME_VALUE(LB_SC_ENOSYS, ENOSYS);

#if defined(__x86_64__)
SAME_VALUE(LB_SECCOMP_AUDIT_ARCH, AUDIT_ARCH_X86_64);
SAME_VALUE(LB_X32_SYSCALL_BIT, __X32_SYSCALL_BIT);
#else
SAME_VALUE(LB_SECCOMP_AUDIT_ARCH, AUDIT_ARCH_AARCH64);
#endif
SAME_VALUE(LB_AUDIT_ARCH_X86_64, AUDIT_ARCH_X86_64);
SAME_VALUE(LB_AUDIT_ARCH_AARCH64, AUDIT_ARCH_AARCH64);

SAME_VALUE(LB_SECCOMP_MODE_STRICT, SECCOMP_MODE_STRICT);
SAME_VALUE(LB_SECCOMP_MODE_FILTER, SECCOMP_MODE_FILTER);
SAME_VALUE(LB_SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_PROCESS);
SAME_VALUE(LB_SECCOMP_RET_ERRNO, SECCOMP_RET_ERRNO);
SAME_VALUE(LB_SECCOMP_RET_ALLOW, SECCOMP_RET_ALLOW);
/* an errno travels in the low 16 bits of the return value */
SAME_VALUE(0xffffU, SECCOMP_RET_DATA);

SAME_VALUE(LB_BPF_LD_W_ABS, BPF_LD | BPF_W | BPF_ABS);
SAME_VALUE(LB_BPF_JEQ_K, BPF_JMP | BPF_JEQ | BPF_K);
SAME_VALUE(LB_BPF_JGE_K, BPF_JMP | BPF_JGE | BPF_K);
SAME_VALUE(LB_BPF_JSET_K, BPF_JMP | BPF_JSET | BPF_K);
SAME_VALUE(LB_BPF_RET_K, BPF_RET | BPF_K);

SAME_VALUE(LB_SECCOMP_DATA_NR, offsetof(struct seccomp_data, nr));
SAME_VALUE(LB_SECCOMP_DATA_ARCH, offsetof(struct seccomp_data, arch));
SAME_VALUE(LB_SECCOMP_DATA_ARG0_LO, offsetof(struct seccomp_data, args));
SAME_VALUE(LB_SECCOMP_DATA_ARG_LO(1), offsetof(struct seccomp_data, args[1]));
SAME_VALUE(LB_SECCOMP_DATA_ARG_LO(2), offsetof(struct seccomp_data, args[2]));
SAME_VALUE(LB_SECCOMP_DATA_ARG_LO(3), offsetof(struct seccomp_data, args[3]));

SAME_VALUE(LB_SECCOMP_CLONE_NS_FLAGS,
           CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
           CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET);
/* CLONE_NEWTIME is left out of that mask because it overlaps the exit signal */
SAME_VALUE(CLONE_NEWTIME & ~CSIGNAL, 0);

SAME_SIZE(lb_sock_filter, sock_filter);
SAME_FIELD(lb_sock_filter, sock_filter, code);
SAME_FIELD(lb_sock_filter, sock_filter, jt);
SAME_FIELD(lb_sock_filter, sock_filter, jf);
SAME_FIELD(lb_sock_filter, sock_filter, k);

SAME_SIZE(lb_sock_fprog, sock_fprog);
SAME_FIELD(lb_sock_fprog, sock_fprog, len);
SAME_FIELD(lb_sock_fprog, sock_fprog, filter);

/* ─── The device program (lightbox_devices.h) ───────────────────────────── */

SAME_VALUE(LB_BPF_PROG_LOAD, BPF_PROG_LOAD);
SAME_VALUE(LB_BPF_PROG_ATTACH, BPF_PROG_ATTACH);
SAME_VALUE(LB_BPF_PROG_TYPE_CGROUP_DEVICE, BPF_PROG_TYPE_CGROUP_DEVICE);
SAME_VALUE(LB_BPF_CGROUP_DEVICE, BPF_CGROUP_DEVICE);
SAME_VALUE(LB_BPF_OBJ_NAME_LEN, BPF_OBJ_NAME_LEN);

SAME_VALUE(LB_DEVCG_ACC_MKNOD, BPF_DEVCG_ACC_MKNOD);
SAME_VALUE(LB_DEVCG_ACC_READ, BPF_DEVCG_ACC_READ);
SAME_VALUE(LB_DEVCG_ACC_WRITE, BPF_DEVCG_ACC_WRITE);
SAME_VALUE(LB_DEVCG_DEV_BLOCK, BPF_DEVCG_DEV_BLOCK);
SAME_VALUE(LB_DEVCG_DEV_CHAR, BPF_DEVCG_DEV_CHAR);
SAME_VALUE(LB_DEVCG_CTX_ACCESS_TYPE, offsetof(struct bpf_cgroup_dev_ctx, access_type));
SAME_VALUE(LB_DEVCG_CTX_MAJOR, offsetof(struct bpf_cgroup_dev_ctx, major));
SAME_VALUE(LB_DEVCG_CTX_MINOR, offsetof(struct bpf_cgroup_dev_ctx, minor));
SAME_VALUE(LB_DEVCG_CTX_MINOR + 4, sizeof(struct bpf_cgroup_dev_ctx));

SAME_VALUE(LB_EBPF_LDX_MEM_W, BPF_LDX | BPF_MEM | BPF_W);
SAME_VALUE(LB_EBPF_ALU64_MOV_K, BPF_ALU64 | BPF_MOV | BPF_K);
SAME_VALUE(LB_EBPF_ALU64_MOV_X, BPF_ALU64 | BPF_MOV | BPF_X);
SAME_VALUE(LB_EBPF_ALU64_AND_K, BPF_ALU64 | BPF_AND | BPF_K);
SAME_VALUE(LB_EBPF_ALU64_RSH_K, BPF_ALU64 | BPF_RSH | BPF_K);
SAME_VALUE(LB_EBPF_JMP_JNE_K, BPF_JMP | BPF_JNE | BPF_K);
SAME_VALUE(LB_EBPF_JMP_JLT_K, BPF_JMP | BPF_JLT | BPF_K);
SAME_VALUE(LB_EBPF_JMP_JGT_K, BPF_JMP | BPF_JGT | BPF_K);
SAME_VALUE(LB_EBPF_JMP_JSET_K, BPF_JMP | BPF_JSET | BPF_K);
SAME_VALUE(LB_EBPF_JMP_EXIT, BPF_JMP | BPF_EXIT);

/* The registers' nibbles are bit-fields, which offsetof cannot see:
 * tests/devices_filter.c reads them back through the kernel's struct. */
SAME_SIZE(lb_ebpf_insn, bpf_insn);
SAME_FIELD(lb_ebpf_insn, bpf_insn, code);
SAME_FIELD(lb_ebpf_insn, bpf_insn, off);
SAME_FIELD(lb_ebpf_insn, bpf_insn, imm);

SAME_VALUE(LB_DEV_MEM_MAJOR, MEM_MAJOR);
SAME_VALUE(LB_DEV_TTYAUX_MAJOR, TTYAUX_MAJOR);
SAME_VALUE(LB_DEV_PTS_MAJOR, UNIX98_PTY_SLAVE_MAJOR);
SAME_VALUE(LB_DEV_PTS_MAJORS, UNIX98_PTY_MAJOR_COUNT);
