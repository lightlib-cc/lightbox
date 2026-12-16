/*
 * lightbox — a minimal, secure Linux container runtime
 *
 * Built on lightc (freestanding C, no libc). Uses raw Linux syscalls for
 * namespace isolation, cgroups v2, pivot_root, seccomp, and capability dropping.
 *
 * Usage: lightbox <command> [args]
 *   setup                         — initialize host networking
 *   create <name> [<ip>] [options] — create a container
 *   start  <name> [-t <seconds>]  — start a container
 *   stop   <name> [-t <seconds>]  — stop a container
 *   rm     <name>                 — remove a container
 *   exec   <name> [cmd...]        — run a command in a container
 *   logs   <name> [-f]            — show what a container has printed
 *   ls                            — list containers
 */

#include <lightc/syscall.h>
#include <lightc/types.h>
#include <lightc/string.h>
#include <lightc/print.h>
#include <lightc/format.h>
#include <lightc/io.h>

#include "lightbox.h"
#include "lightbox_seccomp.h"
#include "lightbox_devices.h"

/* ─── Compile-time limits ───────────────────────────────────────────────── */

#define MAX_PATH         512
#define CHILD_STACK_SIZE (1024 * 1024) /* 1 MiB */

/* ─── Configurable defaults ─────────────────────────────────────────────── */

/* All runtime-configurable values live here. Initialized to built-in defaults,
 * then overridden by lightbox.conf if present. */
global_config cfg_global;

/* cfg_global_init() and cfg_global_load() defined after utility functions */

/* ─── Structs ───────────────────────────────────────────────────────────── */

/* ─── Utility functions ─────────────────────────────────────────────────── */

/* Is this an address a container can ask for names: IPv4, and not this
 * host's own loopback, which in a container is the container's? */
static bool usable_name_server(const char *text) {
    uint32_t addr;
    return parse_ipv4(text, &addr) && (addr >> 24) != 127 && addr != 0;
}

/*
 * The name servers a resolv.conf lists that a container can use, in its
 * order: how many, at most MAX_DNS. A resolver on the host's loopback is
 * left out, and so is IPv6, which containers do not have.
 */
static int name_servers_of(const char *resolv_path, char out[][16]) {
    static char text[8192];
    if (read_file(resolv_path, text, sizeof(text)) <= 0)
        return 0;

    int count = 0;
    for (char *line = text; *line && count < MAX_DNS; ) {
        char *end = line;
        while (*end && *end != '\n') end++;
        bool last = *end == '\0';
        *end = '\0';

        while (*line == ' ' || *line == '\t') line++;
        if (lc_string_starts_with(line, lc_string_length(line), "nameserver", 10) &&
            (line[10] == ' ' || line[10] == '\t')) {
            char *address = line + 10;
            while (*address == ' ' || *address == '\t') address++;
            size_t len = 0;
            while (address[len] && address[len] != ' ' && address[len] != '\t' && address[len] != '\r')
                len++;
            address[len] = '\0';
            if (usable_name_server(address) && str_copy(out[count], address, 16))
                count++;
        }
        line = last ? end : end + 1;
    }
    return count;
}

/* A list of addresses as the dns setting has it, separated by commas or
 * spaces: how many, or -1 when something in it is not a usable address or
 * there are more than MAX_DNS. */
static int name_servers_listed(const char *list, char out[][16]) {
    int count = 0;
    for (const char *p = list; *p; ) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        size_t len = 0;
        while (p[len] && p[len] != ' ' && p[len] != '\t' && p[len] != ',') len++;
        if (len == 0)
            break;
        char address[16];
        if (len >= sizeof(address) || count == MAX_DNS)
            return -1;
        lc_bytes_copy(address, p, len);
        address[len] = '\0';
        if (!usable_name_server(address) || !str_copy(out[count], address, 16))
            return -1;
        count++;
        p += len;
    }
    return count;
}

static void parse_volume_spec_or_die(const char *spec, volume_spec *vol) {
    const char *wrong = parse_volume_spec(spec, vol);
    if (wrong) {
        print_str(STDERR, "Error: ");
        print_str(STDERR, wrong);
        print_str(STDERR, ": ");
        print_str(STDERR, spec);
        lc_print_char(STDERR, '\n');
        fail_now();
    }
}

static bool name_char_ok(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

/* Validate container name: [a-zA-Z0-9_-], 1 to NAME_MAX_LEN characters */
void validate_name(const char *name) {
    if (!name || !name[0]) die("Error: container name required");
    size_t len = lc_string_length(name);
    if (len > NAME_MAX_LEN) die("Error: container name must be " STRINGIFY(NAME_MAX_LEN) " characters or fewer");
    for (size_t i = 0; i < len; i++) {
        if (!name_char_ok(name[i]))
            die("Error: container name must only contain [a-zA-Z0-9_-]");
    }
}

/* The same rule as a question, for names lightbox finds instead of being given. */
bool name_is_valid(const char *name) {
    if (!name || !name[0])
        return false;
    size_t len = 0;
    for (; name[len]; len++) {
        if (len == NAME_MAX_LEN || !name_char_ok(name[len]))
            return false;
    }
    return true;
}

/* ─── Time ──────────────────────────────────────────────────────────────── */

/* Wait until a descriptor has something to read, or has hung up, for at
 * most ms milliseconds, by lightc's lc_wait_fd: again to the same deadline
 * after each signal that ends the wait, as lightc leaves to its caller. */
static bool readable_within(int32_t fd, int64_t ms) {
    int64_t deadline = lc_time_now_ns(LC_CLOCK_MONOTONIC) + ms * 1000000;
    lc_result ready;
    do
        ready = lc_wait_fd(fd, LC_POLLIN, deadline);
    while (ready.error == LC_ERR_INTR);
    return !ready.error;
}

/* ─── Cgroup management ─────────────────────────────────────────────────── */

[[nodiscard]] static bool cgroup_path(char *buf, const char *name) {
    return !lc_path_join(buf, MAX_PATH, cfg_global.cgroup_base, name).error;
}

/* Write one of a cgroup's files, which is never made where it is missing,
 * as for a controller that is not enabled: 0, or -1. */
[[nodiscard]] static int cgroup_write(const char *cg, const char *file, const char *value) {
    char path[MAX_PATH];
    if (lc_path_join(path, sizeof(path), cg, file).error)
        return -1;
    return write_text(path, value, 0, LC_FILE_WRITE_EXISTING).error ? -1 : 0;
}

/* The controllers a container's cgroup can have, in the order they are enabled. */
enum { CTL_MEMORY, CTL_PIDS, CTL_CPU, CTL_IO, CTL_COUNT };
static const char *const CONTROLLER_NAMES[CTL_COUNT] = { "memory", "pids", "cpu", "io" };

/* Is a controller in the text of a cgroup.controllers, names and spaces? */
static bool controller_listed(const char *list, const char *name) {
    size_t len = lc_string_length(name);
    for (const char *p = list; *p; ) {
        while (*p == ' ' || *p == '\n')
            p++;
        size_t n = 0;
        while (p[n] && p[n] != ' ' && p[n] != '\n')
            n++;
        if (n > 0 && lc_string_compare(p, n, name, len) == 0)
            return true;
        p += n;
    }
    return false;
}

/*
 * The controllers a container's limits need: memory for a memory limit, and
 * for a swap limit it was given; pids for a process limit; cpu always, since
 * every container has a CPU limit; io for an I/O limit. The swap limit of 0
 * that a container has without --swap needs none: without the controller
 * there is no limit to set, and that is said.
 */
static void controllers_needed(const container_config *c, bool need[CTL_COUNT]) {
    need[CTL_MEMORY] = !streq(c->mem, "max") || (c->swap[0] && !streq(c->swap, "max"));
    need[CTL_PIDS] = !streq(c->pids, "max");
    need[CTL_CPU] = true;
    need[CTL_IO] = c->io[0] != '\0';
}

/*
 * What a container's cgroup has of the controllers, from the text of its
 * cgroup.controllers: NULL, or why the container cannot have its limits. A
 * controller that it lacks and does not need is a warning, once, and the
 * container runs without it.
 */
static const char *controllers_check(const char *listed, const container_config *config, bool have[CTL_COUNT]) {
    static const char *const lacking[CTL_COUNT] = {
        "the container's cgroup has no memory controller, and the container has a memory or a swap limit",
        "the container's cgroup has no pids controller, and the container has a process limit",
        "the container's cgroup has no cpu controller, and every container has a CPU limit",
        "the container's cgroup has no io controller, and the container has an I/O limit",
    };
    static const char *const without[CTL_COUNT] = {
        "Warning: the container's cgroup has no memory controller: nothing keeps the container from swapping\n",
        "Warning: the container's cgroup has no pids controller; the container has no process limit that needs it\n",
        "",
        "Warning: the container's cgroup has no io controller; the container has no I/O limit that needs it\n",
    };
    bool need[CTL_COUNT];
    controllers_needed(config, need);
    for (int i = 0; i < CTL_COUNT; i++) {
        have[i] = controller_listed(listed, CONTROLLER_NAMES[i]);
        if (!have[i] && need[i])
            return lacking[i];
    }
    for (int i = 0; i < CTL_COUNT; i++) {
        if (!have[i])
            print_str(STDERR, without[i]);
    }
    return NULL;
}

/*
 * Make a container's cgroup, give it the container's limits and put init in
 * it. NULL, or what failed.
 */
/* What cpu.max is given for a CPU limit: "<quota> <period>". */
static bool cpu_max_text(const char *cpu, char *out, size_t max) {
    int quota;
    bool cut = false;
    if (!parse_cpu_limit(cpu, &quota))
        return false;
    size_t len = (size_t)fmt_int(out, quota);
    str_append(out, len, " " STRINGIFY(CPU_PERIOD_US), max, &cut);
    return !cut;
}

/* "<before><number><after>" in buf, for a message that names a number. */
static const char *text_with_number(char *buf, size_t bufsz, const char *before, int number,
                                    const char *after) {
    char digits[16];
    bool cut = false;       /* a message that lost its end is still the message */
    fmt_int(digits, number);
    size_t pos = str_append(buf, 0, before, bufsz, &cut);
    pos = str_append(buf, pos, digits, bufsz, &cut);
    str_append(buf, pos, after, bufsz, &cut);
    return buf;
}

/*
 * The device program of lightbox_devices.h, attached to a container's cgroup
 * before init is in it (ROADMAP 8.4). Its processes then open the devices of
 * its /dev and no other, wherever a node of another is, and make none. A
 * program attached so is the cgroup's until the cgroup is removed, and no
 * cgroup below it may have another. NULL, or what failed: a container that
 * is not privileged does not start without it.
 */
static const char *device_filter_attach(const char *cg, const struct lb_dev_row *given, size_t ngiven) {
    static char err[200], log[4096];
    lc_sysret prog = device_program_load(given, ngiven, log, sizeof(log));
    if (prog < 0) {
        if (log[0]) {
            print_str(STDERR, "The kernel's verifier said of the device program:\n");
            print_str(STDERR, log);
        }
        return text_with_number(err, sizeof(err), "the kernel did not load the device program (errno ",
                                (int)-prog, "); doctor says whether it can");
    }
    lc_sysret cgfd = lc_kernel_open_file(cg, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (cgfd < 0) {
        lc_kernel_close_file((int32_t)prog);
        return text_with_number(err, sizeof(err), "cannot open the container's cgroup for its device program (errno ",
                                (int)-cgfd, ")");
    }
    lc_bpf_prog_attach attach = {
        .target_fd = (int32_t)cgfd,
        .program_fd = (int32_t)prog,
        .attach_type = LB_BPF_CGROUP_DEVICE,
        .flags = 0,
    };
    lc_sysret rc = lc_kernel_bpf(LB_BPF_PROG_ATTACH, &attach, sizeof(attach));
    lc_kernel_close_file((int32_t)cgfd);
    lc_kernel_close_file((int32_t)prog);
    if (rc < 0)
        return text_with_number(err, sizeof(err),
                                "the kernel did not attach the device program to the container's cgroup (errno ",
                                (int)-rc, ")");
    return NULL;
}

static const char *cgroup_create(const char *name, int pid, const container_config *config,
                                 const struct lb_dev_row *given) {
    char cg[MAX_PATH], path[MAX_PATH];
    if (!cgroup_path(cg, name) || lc_path_join(path, sizeof(path), cg, "cgroup.controllers").error)
        return "the path of the container's cgroup is too long";

    /* The controllers one at a time, at the root and below it: one that a
     * level cannot have does not keep the others from it. What the
     * container's cgroup then lists is what it has. */
    (void)lc_kernel_mkdirat(AT_FDCWD, cfg_global.cgroup_base, 0755);
    for (int i = 0; i < CTL_COUNT; i++) {
        char plus[16] = "+";
        lc_bytes_copy(plus + 1, CONTROLLER_NAMES[i], lc_string_length(CONTROLLER_NAMES[i]) + 1);
        (void)cgroup_write(cfg_global.cgroup_root, "cgroup.subtree_control", plus);
        (void)cgroup_write(cfg_global.cgroup_base, "cgroup.subtree_control", plus);
    }
    (void)lc_kernel_mkdirat(AT_FDCWD, cg, 0755);
    char listed[256];
    if (read_file(path, listed, sizeof(listed)) < 0)
        return "failed to create the container's cgroup";

    bool have[CTL_COUNT];
    const char *lacking = controllers_check(listed, config, have);
    if (lacking)
        return lacking;

    if (have[CTL_MEMORY]) {
        if (cgroup_write(cg, "memory.max", config->mem) < 0)
            return "failed to set the memory limit";
        /* No swap unless the container was given some: past its memory
         * limit a process is killed, and does not go on in swap. */
        if (cgroup_write(cg, "memory.swap.max", config->swap[0] ? config->swap : "0") < 0) {
            char swap_path[MAX_PATH];
            if (lc_path_join(swap_path, sizeof(swap_path), cg, "memory.swap.max").error || lc_file_exists(swap_path).value)
                return "failed to set the swap limit";
            if (config->swap[0] && !streq(config->swap, "max"))
                return "this kernel does not count swap for cgroups, and the container has a swap limit";
            if (!config->swap[0])
                print_str(STDERR, "Warning: this kernel does not count swap for cgroups: nothing keeps the container from swapping\n");
        }
        /* and what the kernel kills for it is the whole container, not some
         * part of it that the rest goes on without */
        if (cgroup_write(cg, "memory.oom.group", "1") < 0)
            return "failed to set memory.oom.group";
    }
    if (have[CTL_PIDS] && cgroup_write(cg, "pids.max", config->pids) < 0)
        return "failed to set the process limit";

    /* cpu: so much of every period, on all CPUs together */
    char cpu_max[32];
    if (!cpu_max_text(config->cpu, cpu_max, sizeof(cpu_max)))
        return "the container's CPU limit is not one";
    if (cgroup_write(cg, "cpu.max", cpu_max) < 0)
        return "failed to set the CPU limit";

    if (config->io[0] && cgroup_write(cg, "io.max", config->io) < 0)
        return "failed to set the I/O limit; the kernel takes one for a disk that is there, and not for a partition";

    /* the devices it may open, before anything of it runs in the cgroup */
    if (!config->privileged) {
        const char *failed = device_filter_attach(cg, given, (size_t)config->ndevs);
        if (failed)
            return failed;
    }

    /* move container process into this cgroup */
    char pidbuf[16];
    fmt_int(pidbuf, pid);
    if (cgroup_write(cg, "cgroup.procs", pidbuf) < 0)
        return "failed to move init into the container's cgroup";
    return NULL;
}

/*
 * Call fn for every PID a cgroup.procs lists. The list is read to its end,
 * however long it is, and a number is put together across reads: taken from
 * a buffer that ends in the middle of one, it would be another process's.
 * How many there were, or -1 when the list could not be read.
 */
static int each_listed_pid_in(int32_t fd, void (*fn)(int pid));

static int each_listed_pid(const char *procs_path, void (*fn)(int pid)) {
    lc_sysret fd = lc_kernel_open_file(procs_path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int count = each_listed_pid_in((int32_t)fd, fn);
    lc_kernel_close_file((int32_t)fd);
    return count;
}

/* The same, from the start of a cgroup.procs that is open: read again from
 * its beginning every time. The descriptor stays open. */
static int each_listed_pid_in(int32_t fd, void (*fn)(int pid)) {
    if (lc_kernel_seek_position(fd, 0, SEEK_SET) < 0)
        return -1;

    char buf[4096];
    int count = 0;
    int64_t pid = 0;
    bool in_number = false;
    for (;;) {
        lc_sysret n = lc_kernel_read_retry(fd, buf, sizeof(buf));
        if (n < 0)
            return -1;
        /* at the end of the list a number without a newline ends too */
        for (lc_sysret i = 0; i < (n == 0 ? 1 : n); i++) {
            char c = n == 0 ? '\n' : buf[i];
            if (c >= '0' && c <= '9') {
                if (pid <= INT32_MAX)
                    pid = pid * 10 + (c - '0');
                in_number = true;
            } else {
                if (in_number && pid > 0 && pid <= INT32_MAX) {
                    fn((int)pid);
                    count++;
                }
                pid = 0;
                in_number = false;
            }
        }
        if (n == 0)
            break;
    }
    return count;
}

static void kill_pid(int pid) {
    lc_kernel_send_signal(pid, SIGKILL);
}

/* Does the cgroup's own account say that no process is left in it? */
static bool cgroup_is_empty(const char *cg) {
    char path[MAX_PATH], events[256];
    if (lc_path_join(path, MAX_PATH, cg, "cgroup.events").error ||
        read_file(path, events, sizeof(events)) <= 0)
        return false;
    for (const char *line = events; *line; ) {
        if (lc_string_starts_with(line, lc_string_length(line), "populated 0", 11))
            return true;
        while (*line && *line != '\n') line++;
        if (*line == '\n') line++;
    }
    return false;
}

/* How long a cgroup gets to become empty once everything in it is killed. */
#define CGROUP_EMPTY_MS 5000

/*
 * How deep below a container's cgroup there are cgroups to take away. Its
 * processes cannot reach cgroupfs, so there are only those of its execs, one
 * level down; a privileged container could make more of its own.
 */
#define CGROUP_DEPTH_MAX 4

/* struct linux_dirent64, as getdents64 fills a buffer with it */
#define CG_DIRENT_RECLEN 16     /* uint16_t */
#define CG_DIRENT_TYPE   18     /* uint8_t; cgroupfs always gives it */
#define CG_DIRENT_NAME   19
#define CG_DIRENT_DIR    4      /* DT_DIR */

/*
 * fn(path, entry) for every cgroup below cg, to depth levels, each after the
 * ones below it, and not for cg itself.
 */
static void each_cgroup_below(const char *cg, int depth, void (*fn)(const char *path, const char *entry)) {
    if (depth <= 0)
        return;
    lc_sysret fd = lc_kernel_open_file(cg, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0)
        return;
    char buf[1024];
    for (;;) {
        lc_sysret n = lc_kernel_read_directory((int32_t)fd, buf, sizeof(buf));
        if (n <= 0)
            break;
        for (lc_sysret pos = 0; pos < n; ) {
            uint16_t reclen;
            lc_bytes_copy(&reclen, buf + pos + CG_DIRENT_RECLEN, sizeof(reclen));
            if (reclen == 0)
                break;
            uint8_t type = (uint8_t)buf[pos + CG_DIRENT_TYPE];
            const char *entry = buf + pos + CG_DIRENT_NAME;
            pos += reclen;
            bool dot = entry[0] == '.' && (entry[1] == '\0' || (entry[1] == '.' && entry[2] == '\0'));
            char path[MAX_PATH];
            if (dot || type != CG_DIRENT_DIR || lc_path_join(path, sizeof(path), cg, entry).error)
                continue;
            each_cgroup_below(path, depth - 1, fn);
            fn(path, entry);
        }
    }
    lc_kernel_close_file((int32_t)fd);
}

static void kill_listed_in(const char *path, const char *entry) {
    (void)entry;
    char procs[MAX_PATH];
    if (!lc_path_join(procs, sizeof(procs), path, "cgroup.procs").error)
        (void)each_listed_pid(procs, kill_pid);
}

static void remove_cgroup_dir(const char *path, const char *entry) {
    (void)entry;
    (void)lc_kernel_unlinkat(AT_FDCWD, path, AT_REMOVEDIR);
}

/*
 * End everything in a cgroup and the cgroups below it once: cgroup.kill
 * (Linux 5.14) ends it all at once, including what is forked while it does,
 * and without it, what the lists show is killed. True when cgroup.kill did.
 */
static bool cgroup_kill_all(const char *cg) {
    if (cgroup_write(cg, "cgroup.kill", "1") == 0)
        return true;
    char procs[MAX_PATH];
    if (!lc_path_join(procs, sizeof(procs), cg, "cgroup.procs").error)
        (void)each_listed_pid(procs, kill_pid);
    each_cgroup_below(cg, CGROUP_DEPTH_MAX, kill_listed_in);
    return false;
}

/*
 * End everything in a cgroup and below it, and wait until the kernel says
 * that nothing is left, or until the deadline. Without cgroup.kill the lists
 * are killed again and again until they are empty. True when it is empty.
 */
static bool cgroup_end_all(const char *cg, int64_t deadline) {
    bool at_once = cgroup_kill_all(cg);
    while (!cgroup_is_empty(cg) && lc_time_monotonic_ms() < deadline) {
        lc_time_sleep_milliseconds(10);
        if (!at_once)
            (void)cgroup_kill_all(cg);
    }
    return cgroup_is_empty(cg);
}

/*
 * Remove an empty cgroup with the cgroups below it, those first: the result
 * of the last rmdir. EBUSY is retried until the deadline: the last process
 * can be gone before the kernel has finished with it, and an exec that began
 * as the container was being stopped can have made a cgroup meanwhile.
 */
static lc_sysret cgroup_remove_all(const char *cg, int64_t deadline) {
    for (;;) {
        each_cgroup_below(cg, CGROUP_DEPTH_MAX, remove_cgroup_dir);
        lc_sysret rc = lc_kernel_unlinkat(AT_FDCWD, cg, AT_REMOVEDIR);
        if (rc != -LC_ERR_BUSY || lc_time_monotonic_ms() >= deadline)
            return rc;
        lc_time_sleep_milliseconds(10);
        if (!cgroup_is_empty(cg))
            (void)cgroup_kill_all(cg);
    }
}

/*
 * Remove a container's cgroup: kill what is left in it and in the cgroups of
 * its execs, wait until the kernel says it is empty, and only then remove
 * the directories, theirs first. 0, or -1 with the reason reported when the
 * container's is still there.
 */
static int cgroup_destroy(const char *name) {
    char cg[MAX_PATH];
    if (!cgroup_path(cg, name)) {
        print_str(STDERR, "Error: the path of the container's cgroup is too long\n");
        return -1;
    }

    if (!lc_file_exists(cg).value) return 0;

    int64_t deadline = lc_time_monotonic_ms() + CGROUP_EMPTY_MS;
    (void)cgroup_end_all(cg, deadline);
    lc_sysret rc = cgroup_remove_all(cg, deadline);
    if (rc < 0 && rc != -LC_ERR_NOENT) {
        char digits[16];
        fmt_int(digits, (int)-rc);
        print_str(STDERR, "Error: cannot remove the cgroup ");
        print_str(STDERR, cg);
        print_str(STDERR, " (errno ");
        print_str(STDERR, digits);
        print_str(STDERR, ")\n");
        return -1;
    }
    return 0;
}

/*
 * Every exec runs in a cgroup of its own below the container's (ROADMAP 8.7),
 * made by the process that ran exec: "exec-<pid>-<start time>" of that
 * process, a name no other process has had since boot. The container's
 * limits hold for it, as they hold for everything below, and the container
 * cannot reach cgroupfs to leave it: what the command starts, in the
 * background or in a session of its own, is in it until it ends.
 */
#define EXEC_CGROUP_PREFIX "exec-"

/* Is entry the cgroup of an exec: the PID and the start time of its own? */
static bool exec_cgroup_owner(const char *entry, int *pid, const char **started) {
    size_t prefix = lc_string_length(EXEC_CGROUP_PREFIX);
    if (!lc_string_starts_with(entry, lc_string_length(entry), EXEC_CGROUP_PREFIX, prefix))
        return false;
    const char *p = entry + prefix;
    int64_t value = 0;
    size_t digits = 0;
    for (; p[digits] >= '0' && p[digits] <= '9'; digits++) {
        value = value * 10 + (p[digits] - '0');
        if (value > INT32_MAX)
            return false;
    }
    if (digits == 0 || value == 0 || p[digits] != '-' || p[digits + 1] == '\0')
        return false;
    for (const char *t = p + digits + 1; *t; t++)
        if (*t < '0' || *t > '9')
            return false;
    *pid = (int)value;
    *started = p + digits + 1;
    return true;
}

/* An exec's cgroup that is left when its exec is over: removed when nothing
 * is in it. One whose exec is still running is left alone, as it can be
 * there before anything has joined it. */
static void remove_exec_cgroup_left(const char *path, const char *entry) {
    int pid;
    const char *started;
    if (!exec_cgroup_owner(entry, &pid, &started))
        return;
    char now[32];
    if (proc_starttime(pid, now, sizeof(now)) == 0 && streq(now, started))
        return;
    (void)lc_kernel_unlinkat(AT_FDCWD, path, AT_REMOVEDIR);     /* EBUSY while something is in it */
}

/* This process's exec, as its cgroup and the audit log name it:
 * EXEC_CGROUP_PREFIX<pid>-<start time>. */
static void exec_entry_name(char entry[64]) {
    char self[16], started[32];
    int pid = lc_kernel_get_process_id();
    fmt_int(self, pid);
    if (proc_starttime(pid, started, sizeof(started)) < 0)
        die("Error: cannot read the start time of this process for the cgroup of the exec");
    bool cut = false;
    size_t at = str_append(entry, 0, EXEC_CGROUP_PREFIX, 64, &cut);
    at = str_append(entry, at, self, 64, &cut);
    at = str_append(entry, at, "-", 64, &cut);
    (void)str_append(entry, at, started, 64, &cut);
    if (cut)
        die("Error: the path of the exec's cgroup is too long");
}

/* Make this process's exec cgroup below the container's: its path in cg. */
static void exec_cgroup_make(const char *name, char cg[MAX_PATH]) {
    char container_cg[MAX_PATH], entry[64];
    exec_entry_name(entry);
    if (!cgroup_path(container_cg, name) || lc_path_join(cg, MAX_PATH, container_cg, entry).error)
        die("Error: the path of the exec's cgroup is too long");
    lc_sysret rc = lc_kernel_mkdirat(AT_FDCWD, cg, 0755);
    if (rc < 0) {
        char digits[16];
        fmt_int(digits, (int)-rc);
        print_str(STDERR, "Error: cannot make the cgroup of the exec (errno ");
        print_str(STDERR, digits);
        die(")");
    }
}

/*
 * The end of an exec's cgroup, in the process that ran exec once its worker
 * is gone. With a time limit nothing the command started outlives it: what
 * is left is ended. Without one it goes on, and the cgroup stays until it
 * has ended too; it is removed then by a later exec, or by stop. The cgroups
 * that earlier execs left and that are empty now go as well.
 */
static void exec_cgroup_end(const char *name, const char *cg, bool limited) {
    if (limited)
        (void)cgroup_end_all(cg, lc_time_monotonic_ms() + CGROUP_EMPTY_MS);
    if (cgroup_is_empty(cg))
        (void)cgroup_remove_all(cg, lc_time_monotonic_ms() + 1000);
    char container_cg[MAX_PATH];
    if (cgroup_path(container_cg, name))
        each_cgroup_below(container_cg, 1, remove_exec_cgroup_left);
}

/*
 * The cgroup of the containers' monitors (ROADMAP M.1), beside the
 * containers' own in cgroup_base. A monitor that stayed in the cgroup of
 * what ran start, a login session or a service, would be ended with it: by
 * logind at a logout where it ends a user's processes, or by the service's
 * stop, and its container would then be cleared away by the next command
 * alone. Here it is out of their reach, and out of its container's limits,
 * its device filter and the kill of its stop. The first start makes it, and
 * it is kept as the monitors come and go; setup --teardown takes it away.
 */
static void monitor_cgroup_make(char cg[MAX_PATH]) {
    if (lc_path_join(cg, MAX_PATH, cfg_global.cgroup_base, MONITOR_CGROUP).error)
        die("Error: the path of the containers' monitors' cgroup is too long");
    (void)lc_kernel_mkdirat(AT_FDCWD, cfg_global.cgroup_base, 0755);
    lc_sysret rc = lc_kernel_mkdirat(AT_FDCWD, cg, 0755);
    if (rc < 0 && rc != -LC_ERR_EXIST) {
        char digits[16];
        fmt_int(digits, (int)-rc);
        print_str(STDERR, "Error: cannot make the cgroup of the containers' monitors ");
        print_str(STDERR, cg);
        print_str(STDERR, " (errno ");
        print_str(STDERR, digits);
        print_str(STDERR, ")\n");
        lc_kernel_exit(failure_status);
    }
}

/* Move this process into a cgroup that is there: 0, or the negative errno.
 * Nothing is made, as write_file would make it: a path that is no cgroup
 * has no cgroup.procs to write to. */
static lc_sysret cgroup_enter(const char *cg) {
    char path[MAX_PATH], self[16];
    if (lc_path_join(path, sizeof(path), cg, "cgroup.procs").error)
        return -LC_ERR_NAMETOOLONG;
    lc_sysret fd = lc_kernel_open_file(path, O_WRONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return fd;
    fmt_int(self, lc_kernel_get_process_id());
    size_t len = lc_string_length(self);
    lc_sysret n = lc_kernel_write_bytes((int32_t)fd, self, len);
    lc_kernel_close_file((int32_t)fd);
    return n == (lc_sysret)len ? 0 : n < 0 ? n : -LC_ERR_IO;
}

/* Move this process into a cgroup, the one of its exec. */
static void cgroup_join_self(const char *cg) {
    char pidbuf[16];
    fmt_int(pidbuf, lc_kernel_get_process_id());
    if (cgroup_write(cg, "cgroup.procs", pidbuf) < 0)
        die2("Error: cannot join the cgroup of the exec: ", cg);
}

/* ─── Security: capabilities ────────────────────────────────────────────── */

/* Default non-privileged container capabilities.
 * Deliberately stricter than Docker's historical default:
 * - no CAP_NET_RAW: avoid raw sockets/packet capture by default
 * - no CAP_MKNOD: device node creation is unnecessary with our fixed /dev setup
 * - no CAP_SETFCAP (ROADMAP 8.2): a file capability that a container's root
 *   wrote on a program in a volume would hold on the host, as root's without
 *   --userns, for whoever runs it there. In the container it would give
 *   nothing, as no_new_privs keeps an execve from granting it.
 */
static const int ALLOWED_CAPS[] = {
    CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID,
    CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP,
    CAP_NET_BIND_SERVICE, CAP_SYS_CHROOT,
    CAP_AUDIT_WRITE,
};
#define N_ALLOWED_CAPS (sizeof(ALLOWED_CAPS) / sizeof(ALLOWED_CAPS[0]))

/*
 * Reduce every capability set of this process to the allowed capabilities.
 *
 *   bounding                 what a later execve can give back
 *   effective and permitted  what the process holds itself: init never
 *                            executes anything, so for it the bounding set
 *                            alone would change nothing
 *   inheritable and ambient  what it passes on; emptied
 *
 * Any step that fails ends the process: a container must not run with more
 * than this.
 */
static void drop_capabilities(void) {
    uint64_t allowed = 0;
    for (size_t i = 0; i < N_ALLOWED_CAPS; i++)
        allowed |= 1ULL << ALLOWED_CAPS[i];

    /* PR_CAPBSET_READ fails past the last capability this kernel knows */
    for (int cap = 0; cap < 64; cap++) {
        lc_sysret held = lc_kernel_prctl(PR_CAPBSET_READ, (uint64_t)cap, 0, 0, 0);
        if (held < 0)
            break;
        if (held == 1 && !(allowed & (1ULL << cap)) &&
            lc_kernel_prctl(PR_CAPBSET_DROP, (uint64_t)cap, 0, 0, 0) < 0)
            die("Error: failed to drop a capability from the bounding set");
    }

    /* never more than the process has: capset cannot add to permitted */
    lc_cap_header hdr = { LC_CAPABILITY_VERSION_3, 0 };
    lc_cap_data sets[LC_CAPABILITY_U32S_3];
    if (lc_kernel_capget(&hdr, sets) < 0)
        die("Error: failed to read the capability sets");
    for (int word = 0; word < LC_CAPABILITY_U32S_3; word++) {
        uint32_t keep = sets[word].permitted & (uint32_t)(allowed >> (32 * word));
        sets[word].effective = keep;
        sets[word].permitted = keep;
        sets[word].inheritable = 0;
    }
    if (lc_kernel_capset(&hdr, sets) < 0)
        die("Error: failed to reduce the capability sets");

    if (lc_kernel_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0)
        die("Error: failed to clear the ambient capability set");
}

/* ─── Security: seccomp ─────────────────────────────────────────────────── */

/*
 * Install a profile of lightbox_seccomp.h for this architecture: the
 * deny-list, or with allow the allow-list (ROADMAP 8.3). Both refuse the x32
 * range on x86_64, clone with namespace flags and a mode with the setuid or
 * setgid bit. The caller has set no_new_privs or holds CAP_SYS_ADMIN.
 */
static void apply_seccomp(bool allow) {
    struct lb_sock_filter filter[LB_SECCOMP_PROG_MAX];
    struct lb_sock_fprog prog = {
        .len = (uint16_t)(allow ? lb_seccomp_build_allow(filter) : lb_seccomp_build(filter)),
        .filter = filter,
    };

    if (prog.len != (allow ? LB_SECCOMP_ALLOW_PROG_LEN : LB_SECCOMP_PROG_LEN))
        die("Error: seccomp program has an unexpected length");
    if (lc_kernel_prctl(PR_SET_SECCOMP, LB_SECCOMP_MODE_FILTER, (uint64_t)&prog, 0, 0) < 0)
        die("Error: failed to install seccomp filter");
}

/*
 * What everything in a non-privileged container runs under: the reduced
 * capability sets, no_new_privs and the seccomp profile. Init applies it
 * before its hook, so the hook and all it starts inherit it; exec applies it
 * to the command it runs. Any step that fails ends the process.
 */
static void apply_sandbox(bool allow_list) {
    drop_capabilities();
    if (lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        die("Error: failed to enable no_new_privs");
    apply_seccomp(allow_list);
}

/* ─── Security: /proc masking ───────────────────────────────────────────── */

/* Where init makes the cover of a file: in the container's /dev, lightbox's
 * own tmpfs, which no volume may be under, a directory that is not there
 * before and is gone after. */
#define MASK_PLACE "/dev/.lightbox-cover"

/* Cover a path: a directory with an empty read-only tmpfs, anything else
 * with a read-only bind of cover. What this kernel does not have is left
 * out. */
static void mask_path(const char *path, const char *cover) {
    lc_file_info stx;
    lc_sysret rc = -lc_file_stat_at(AT_FDCWD, path, 0, &stx).error;
    if (rc == -LC_ERR_NOENT)
        return;
    if (rc < 0)
        die2("Error: cannot examine a path that must be masked: ", path);

    if (stx.type == LC_DT_DIR) {
        require_mount("tmpfs", path, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=555");
    } else {
        require_mount(cover, path, NULL, MS_BIND, NULL);
        require_mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    }
}

/*
 * Keep a non-privileged container away from the parts of /proc and /sys that
 * show or change the host: the paths Docker masks or makes read-only by
 * default, with sysrq-trigger masked where Docker makes it read-only, and
 * those that the host's uid 0, which is a container's root without --userns,
 * reads or writes with no capability (ROADMAP U.9): the kernel's dynamic
 * debug, the users of the keyrings, the pages of physical memory, the slab
 * allocator, vmalloc's areas and the counts of the serial ports. /proc/driver
 * is read-only. A mount that fails ends the start; a container must not run
 * with a path left open.
 *
 * A file's cover is an empty file of mode 0 and root's, on a tmpfs of its own
 * whose superblock is read-only, bound read-only: a write is refused, and
 * what reads it reads nothing, where /dev/null, the cover before, took a
 * write and said it was done, and showed crw-rw-rw-. place is a directory
 * that is not there, in a directory that only init writes; the tmpfs is
 * mounted there for the covers to be bound from, and taken away with it.
 */
static void mask_proc_paths(const char *place) {
    char cover[MAX_PATH];
    path_join_or_die(cover, sizeof(cover), place, "cover");
    if (lc_kernel_mkdirat(AT_FDCWD, place, 0700) < 0)
        die2("Error: cannot make the place of the cover of /proc's masked files: ", place);
    require_mount("tmpfs", place, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4k,nr_inodes=4,mode=700");
    lc_sysret fd = lc_kernel_open_file(cover, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0)
        die2("Error: cannot make the cover of /proc's masked files: ", cover);
    lc_kernel_close_file((int32_t)fd);
    require_mount(NULL, place, NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

    static const char *const masked[] = {
        "/proc/acpi", "/proc/asound", "/proc/dynamic_debug", "/proc/interrupts", "/proc/kcore",
        "/proc/key-users", "/proc/keys", "/proc/kpagecgroup", "/proc/kpagecount", "/proc/kpageflags",
        "/proc/latency_stats", "/proc/pagetypeinfo", "/proc/sched_debug", "/proc/scsi", "/proc/slabinfo",
        "/proc/sysrq-trigger", "/proc/timer_list", "/proc/timer_stats", "/proc/tty/driver", "/proc/vmallocinfo",
        "/sys/devices/virtual/powercap", "/sys/firmware",
    };
    for (size_t i = 0; i < sizeof(masked) / sizeof(masked[0]); i++)
        mask_path(masked[i], cover);

    if (lc_kernel_umount(place, MNT_DETACH) < 0 || lc_kernel_unlinkat(AT_FDCWD, place, AT_REMOVEDIR) < 0)
        die2("Error: cannot take away the place of the cover of /proc's masked files: ", place);

    static const char *const read_only[] = {
        "/proc/bus", "/proc/driver", "/proc/fs", "/proc/irq", "/proc/sys",
    };
    for (size_t i = 0; i < sizeof(read_only) / sizeof(read_only[0]); i++) {
        if (!lc_file_exists(read_only[i]).value)
            continue;
        require_mount(read_only[i], read_only[i], NULL, MS_BIND, NULL);
        require_mount(NULL, read_only[i], NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    }
}

/* ─── Options ───────────────────────────────────────────────────────────── */

/* The value of the option at argv[*i]: the argument after it, which *i then
 * stands on. An option that is the last argument has none, and is told so. */
static const char *option_value(int argc, char **argv, int *i) {
    if (*i + 1 >= argc) {
        print_str(STDERR, "Error: option ");
        print_str(STDERR, argv[*i]);
        print_str(STDERR, " requires a value\n");
        fail_now();
    }
    return argv[++*i];
}

/* "<prefix><subject> <what>" for an option or a setting, and the end. */
[[noreturn]] static void die_about(const char *prefix, const char *what, const char *subject) {
    print_str(STDERR, prefix);
    print_str(STDERR, subject);
    print_str(STDERR, ": ");
    print_str(STDERR, what);
    lc_print_char(STDERR, '\n');
    fail_now();
}

/* ─── cmd_create ────────────────────────────────────────────────────────── */

/* NULL when the disk an I/O limit names is one on this host, or why the
 * kernel will not take a limit for it: io.max is for whole disks. */
static const char *io_disk_problem(const char *limit) {
    char path[64] = "/sys/dev/block/";
    size_t pos = lc_string_length(path), i = 0;
    while (limit[i] && limit[i] != ' ' && pos + 1 < sizeof(path))
        path[pos++] = limit[i++];
    path[pos] = '\0';
    if (!lc_file_exists(path).value)
        return "there is no block device with that number on this host";
    char partition[80];
    if (lc_path_join(partition, sizeof(partition), path, "partition").error || lc_file_exists(partition).value)
        return "that is a partition, and the kernel limits only whole disks";
    return NULL;
}

[[noreturn]] static void die_about_address(const char *address, const char *why) {
    print_str(STDERR, "Error: a container cannot have the address ");
    print_str(STDERR, address);
    print_str(STDERR, ": ");
    print_str(STDERR, why);
    lc_print_char(STDERR, '\n');
    lc_kernel_exit(failure_status);
}

/*
 * The address of a new container: the one asked for, when no container has
 * it, or with none asked for the lowest of the subnet that is free. One of
 * its own name, which --check may find, is the one it takes the place of,
 * and leaves it its address. Decided
 * with the store locked, so that no other create decides at the same time,
 * and from what every container has on record, running or not.
 */
static void choose_address(const container_network *net, const char *name, const uint32_t *asked, char out[IPV4_TEXT_MAX]) {
    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    static uint32_t taken[MAX_LISTED];
    static int holder[MAX_LISTED];
    bool more = false;
    int count = list_containers(names, MAX_LISTED, &more);
    if (more)
        die("Error: there are more than " STRINGIFY(MAX_LISTED) " containers, and which addresses they have cannot be told");

    int ntaken = 0;
    for (int i = 0; i < count; i++) {
        char text[IPV4_TEXT_MAX];
        if (!streq(names[i], name) && read_container_ip(names[i], text, sizeof(text)) == 0 &&
            parse_ipv4(text, &taken[ntaken]))
            holder[ntaken++] = i;
    }

    if (asked) {
        format_ipv4(out, *asked);
        for (int i = 0; i < ntaken; i++) {
            if (taken[i] != *asked)
                continue;
            print_str(STDERR, "Error: a container cannot have the address ");
            print_str(STDERR, out);
            print_str(STDERR, ": it is the address of the container '");
            print_str(STDERR, names[holder[i]]);
            print_str(STDERR, "'\n");
            lc_kernel_exit(failure_status);
        }
        return;
    }

    for (uint32_t candidate = net->network + 1; candidate < net->broadcast; candidate++) {
        if (candidate == net->gateway)
            continue;
        bool is_free = true;
        for (int i = 0; i < ntaken && is_free; i++)
            is_free = taken[i] != candidate;
        if (is_free) {
            format_ipv4(out, candidate);
            return;
        }
    }
    die2("Error: every address of the subnet has a container: ", cfg_global.subnet);
}

/*
 * --mem, --pids and --cpu, as create and update take them: the value checked
 * and put in the configuration, or the option named with what it takes.
 * False for any other option.
 */
static bool limit_option(int argc, char **argv, int *i, container_config *cfg) {
    const char *opt = argv[*i];
    if (streq(opt, "--mem")) {
        const char *value = option_value(argc, argv, i);
        if (!mem_limit_ok(value) || !str_copy(cfg->mem, value, sizeof(cfg->mem)))
            die2("Error: --mem takes <number>[K|M|G|T] or max, not: ", value);
    } else if (streq(opt, "--pids")) {
        const char *value = option_value(argc, argv, i);
        if (!pids_limit_ok(value) || !str_copy(cfg->pids, value, sizeof(cfg->pids)))
            die2("Error: --pids takes a number from 1 to " STRINGIFY(PIDS_LIMIT_MAX) " or max, not: ", value);
    } else if (streq(opt, "--cpu")) {
        const char *value = option_value(argc, argv, i);
        int quota;
        if (!parse_cpu_limit(value, &quota) || !str_copy(cfg->cpu, value, sizeof(cfg->cpu)))
            die2("Error: --cpu takes a number of CPUs from 0.01 to " STRINGIFY(CPU_LIMIT_MAX)
                 ", such as 2 or 0.5, not: ", value);
    } else {
        return false;
    }
    return true;
}

/*
 * The container's name and how it finds names: resolv.conf, its hostname,
 * and its own name added to the image's hosts. These go into the image as
 * the container will see it, with root as its root, so a link in the image,
 * of etc or of any of the three files, cannot put them anywhere else. NULL,
 * or what failed.
 */
/* A hosts file's text without the lines create wrote for a container of one
 * of two names, "<address>\t<name>": its new length. */
static size_t without_own_lines(char *text, size_t len, const char *name, const char *former) {
    size_t kept = 0;
    for (size_t at = 0; at < len; ) {
        size_t end = at;
        while (end < len && text[end] != '\n')
            end++;
        size_t next = end < len ? end + 1 : end;
        /* the line as two fields with one tab between them */
        char address[IPV4_TEXT_MAX], who[NAME_MAX_LEN + 1];
        size_t tab = at;
        while (tab < end && text[tab] != '\t')
            tab++;
        uint32_t parsed;
        bool own = false;
        if (tab < end && tab - at < sizeof(address) && end - tab - 1 < sizeof(who)) {
            lc_bytes_copy(address, text + at, tab - at);
            address[tab - at] = '\0';
            lc_bytes_copy(who, text + tab + 1, end - tab - 1);
            who[end - tab - 1] = '\0';
            own = parse_ipv4(address, &parsed) && (streq(who, name) || (former[0] && streq(who, former)));
        }
        if (!own) {
            lc_bytes_move(text + kept, text + at, next - at);
            kept += next - at;
        }
        at = next;
    }
    text[kept] = '\0';
    return kept;
}

/* former: with import, what the container was called where its image was
 * made, or "" for an image that does not say; the lines create wrote there
 * for that name and for this one are not kept beside the new one. NULL:
 * the hosts file is the base's, and is added to as it is. */
static const char *write_etc_files(const char *root, const char *name, const char *ip, const char *resolv,
                                   const char *former) {
    char text[4096];
    bool cut = false;
    /* inside the container's own filesystem, so readable by its users */
    if (write_file_in_root(root, "etc", "resolv.conf", resolv, MODE_PUBLIC_FILE) < 0)
        return "failed to write resolv.conf";
    size_t pos = str_append(text, 0, name, sizeof(text), &cut);
    str_append(text, pos, "\n", sizeof(text), &cut);
    if (cut || write_file_in_root(root, "etc", "hostname", text, MODE_PUBLIC_FILE) < 0)
        return "failed to write the container's hostname file";

    /* the image's hosts file, with the container's name added to it */
    int had = read_file_in_root(root, "etc", "hosts", text, sizeof(text) - 64);
    if (had < 0) {
        print_str(STDERR, "Warning: the image's /etc/hosts is not a file that can be added to; it is left as it is\n");
        return NULL;
    }
    pos = (size_t)had;
    if (former)
        pos = without_own_lines(text, pos, name, former);
    if (pos == 0)
        pos = str_append(text, pos, "127.0.0.1\tlocalhost\n", sizeof(text), &cut);
    else if (text[pos - 1] != '\n')
        pos = str_append(text, pos, "\n", sizeof(text), &cut);
    /* a container of --net none has no address: its name is a loopback one */
    pos = str_append(text, pos, ip[0] ? ip : "127.0.1.1", sizeof(text), &cut);
    pos = str_append(text, pos, "\t", sizeof(text), &cut);
    pos = str_append(text, pos, name, sizeof(text), &cut);
    str_append(text, pos, "\n", sizeof(text), &cut);
    if (cut || write_file_in_root(root, "etc", "hosts", text, MODE_PUBLIC_FILE) < 0)
        return "failed to write the container's hosts file";
    return NULL;
}

/* <container_dir>/<name>/.work and .merged: the overlay's work directory,
 * and where it is mounted in the container's mount namespace */
static bool overlay_dirs(const char *name, char work[MAX_PATH], char merged[MAX_PATH]) {
    char cdir[MAX_PATH];
    container_dir_path(cdir, name);
    return !lc_path_join(work, MAX_PATH, cdir, ".work").error && !lc_path_join(merged, MAX_PATH, cdir, ".merged").error;
}

#define OVERLAY_CANNOT_MOUNT 3

static void say_with_number(const char *before, int number, const char *after);

/* What in_overlay does: the overlay of these options mounted at merged; for
 * a container with --userns, its lower layer first replaced by an idmapped
 * mount of itself, and the files written as the container's root on the
 * host; then what write_etc_files writes, unless name is NULL. */
struct overlay_job {
    const char *merged;
    const char *options;
    const char *lower;                  /* the layer to idmap; NULL: none */
    uint32_t    uid_start, gid_start;
    const char *name, *ip, *resolv;
    const char *former;                 /* as write_etc_files takes it */
};

/* In a child, with a mount namespace of its own. 0, OVERLAY_CANNOT_MOUNT as
 * said, or 1 as said: a container with --userns has no copy to fall back on. */
static int in_overlay(const struct overlay_job *job);

/* "Error: <before><step>, errno <n><after>" */
static void say_failed_step(const char *before, const char *step, int rc, const char *after) {
    char digits[16];
    fmt_int(digits, -rc);
    print_str(STDERR, "Error: ");
    print_str(STDERR, before);
    print_str(STDERR, step);
    print_str(STDERR, ", errno ");
    print_str(STDERR, digits);
    print_str(STDERR, after);
}

/* An idmapped copy of the mount at path put over path itself, in this
 * process's mount namespace, with the ids of a container's range. 0, or -1
 * as said. */
static int idmap_in_place(const char *path, uint32_t uid_start, uint32_t gid_start, bool privileged) {
    int ns = userns_fd_with(uid_start, gid_start);
    if (ns < 0) {
        say_failed_step("cannot make a user namespace for the container's ids (", "unshare", ns, ")\n");
        return -1;
    }
    const char *step = "";
    int tree = idmapped_tree(path, ns, privileged, &step);
    lc_kernel_close_file(ns);
    int rc = tree < 0 ? tree : attach_tree(tree, path);
    if (tree >= 0)
        lc_kernel_close_file(tree);
    if (rc < 0) {
        say_failed_step("the kernel or the filesystem cannot make an idmapped mount here (", tree < 0 ? step : "move_mount", rc,
                        "): --userns needs Linux 5.12 and a filesystem with idmapped mounts\n");
        print_str(STDERR, "  of: ");
        print_str(STDERR, path);
        lc_print_char(STDERR, '\n');
        return -1;
    }
    return 0;
}

/*
 * Can an overlay with its upper layer where a container's would be be
 * mounted here at all? Tried before a snapshot is taken, with empty layers
 * beside the container's, so that a host without overlayfs, or a command
 * without the right to mount, does not copy the base twice.
 */
static int in_overlay(const struct overlay_job *job) {
    lc_sysret child = lc_kernel_fork();
    if (child < 0)
        return 1;
    if (child == 0) {
        lc_sysret rc = lc_kernel_unshare(CLONE_NEWNS);
        if (rc == 0)
            rc = lc_kernel_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        if (rc == 0 && job->lower && idmap_in_place(job->lower, job->uid_start, job->gid_start, false) != 0)
            lc_kernel_exit(failure_status);
        if (rc == 0)
            rc = lc_kernel_mount("overlay", job->merged, "overlay", MS_NODEV | MS_NOSUID, job->options);
        if (rc < 0 && job->lower) {
            say_with_number("Error: an overlay cannot be put on an idmapped layer here (errno ", (int)-rc,
                            "): that needs Linux 5.19; --copy makes a container with --userns that needs 5.12\n");
            lc_kernel_exit(failure_status);
        }
        if (rc < 0) {
            say_with_number("Note: an overlay cannot be mounted here (errno ", (int)-rc,
                            "): the container is a copy of its base; lightbox doctor says why\n");
            lc_kernel_exit(OVERLAY_CANNOT_MOUNT);
        }
        /* The files of a container with --userns are its root's on the host:
         * written as that uid, which cannot pass the directories of
         * lightbox's above the overlay, so from inside it. */
        if (job->name && lc_kernel_chdir(job->merged) < 0) {
            print_str(STDERR, "Error: cannot enter the container's overlay\n");
            lc_kernel_exit(failure_status);
        }
        if (job->name && job->lower &&
            (lc_kernel_setgroups(0, NULL) < 0 || lc_kernel_setgid(job->gid_start) < 0 || lc_kernel_setuid(job->uid_start) < 0)) {
            print_str(STDERR, "Error: cannot write the container's files as its root\n");
            lc_kernel_exit(failure_status);
        }
        const char *wrong = job->name ? write_etc_files(".", job->name, job->ip, job->resolv, job->former) : NULL;
        if (wrong) {
            print_str(STDERR, "Error: ");
            print_str(STDERR, wrong);
            lc_print_char(STDERR, '\n');
            lc_kernel_exit(failure_status);
        }
        lc_kernel_exit(0);
    }
    lc_wait_status status;
    return wait_child((int32_t)child, &status) == 0 ? lc_wait_status_exit_code(&status) : 1;
}

static bool overlay_mounts_here(const char *name, const container_config *userns) {
    char cdir[MAX_PATH], lower[MAX_PATH], upper[MAX_PATH], work[MAX_PATH], merged[MAX_PATH], options[4 * MAX_PATH];
    container_dir_path(cdir, name);
    if (lc_path_join(lower, sizeof(lower), cdir, ".try-lower").error ||
        lc_path_join(upper, sizeof(upper), cdir, ".try-upper").error ||
        lc_path_join(work, sizeof(work), cdir, ".try-work").error ||
        lc_path_join(merged, sizeof(merged), cdir, ".try-root").error)
        return false;
    const char *dirs[] = { lower, upper, work, merged };
    bool made = true;
    for (size_t i = 0; i < 4; i++)
        made = made && lc_kernel_mkdirat(AT_FDCWD, dirs[i], MODE_PRIVATE_DIR) == 0;
    bool cut = false;
    size_t pos = str_append(options, 0, "lowerdir=", sizeof(options), &cut);
    pos = str_append(options, pos, lower, sizeof(options), &cut);
    pos = str_append(options, pos, ",upperdir=", sizeof(options), &cut);
    pos = str_append(options, pos, upper, sizeof(options), &cut);
    pos = str_append(options, pos, ",workdir=", sizeof(options), &cut);
    pos = str_append(options, pos, work, sizeof(options), &cut);
    str_append(options, pos, "," OVERLAY_WHOLE_OPTIONS, sizeof(options), &cut);
    struct overlay_job job = {
        .merged = merged, .options = options,
        .lower = userns ? lower : NULL,
        .uid_start = userns ? userns->uid_start : 0, .gid_start = userns ? userns->gid_start : 0,
    };
    bool mounts = made && !cut && in_overlay(&job) == 0;
    for (size_t i = 0; i < 4; i++)
        if (lc_file_exists(dirs[i]).value)
            require_rm_rf(dirs[i]);
    return mounts;
}


/*
 * The /etc files of a container that overlays a snapshot, written through
 * the overlay as the container will see it, in a mount namespace of a child
 * of this command's: the kernel copies up what they change, and a link in
 * the image leads where it leads in the container. 0; OVERLAY_CANNOT_MOUNT
 * where no overlay can be mounted here, as said; anything else when the
 * files could not be written, as said.
 */
static int overlay_etc(const char *name, const container_config *cfg, const char *ip, const char *resolv,
                       const char *former) {
    const char *base = cfg->base;
    char upper[MAX_PATH], work[MAX_PATH], merged[MAX_PATH], options[3 * MAX_PATH + 48], lower[MAX_PATH];
    container_root(upper, name);
    if (!overlay_dirs(name, work, merged) || !base_rootfs_path(lower, base))
        return 1;
    /* the upper layer is there already when import unpacked a layer into it */
    lc_sysret made = lc_kernel_mkdirat(AT_FDCWD, upper, 0755);
    if ((made < 0 && !(former && made == -LC_ERR_EXIST)) || lc_kernel_mkdirat(AT_FDCWD, work, MODE_PRIVATE_DIR) < 0 ||
        lc_kernel_mkdirat(AT_FDCWD, merged, MODE_PRIVATE_DIR) < 0)
        return 1;
    /* the root of the merged tree is the upper layer's: the container's root's */
    if (cfg->userns && lc_kernel_fchownat(AT_FDCWD, upper, cfg->uid_start, cfg->gid_start, 0) < 0)
        return 1;
    if (!overlay_options(options, sizeof(options), base, upper, work)) {
        print_str(STDERR, "Note: a path of lightbox's has a comma, a colon or a backslash, which an overlay's\n"
                          "options cannot carry: the container is a copy of its base\n");
        return OVERLAY_CANNOT_MOUNT;
    }
    struct overlay_job job = {
        .merged = merged, .options = options,
        .lower = cfg->userns ? lower : NULL, .uid_start = cfg->uid_start, .gid_start = cfg->gid_start,
        .name = name, .ip = ip, .resolv = resolv, .former = former,
    };
    int code = in_overlay(&job);
    if (code == OVERLAY_CANNOT_MOUNT) {
        /* nothing was written: the copy goes where the upper layer was */
        (void)lc_kernel_unlinkat(AT_FDCWD, merged, AT_REMOVEDIR);
        if (lc_file_exists(work).value)
            require_rm_rf(work);
    }
    return code;
}

/*
 * What a container asks for names, as create writes it in its resolv.conf:
 * for --net proxy none, as its proxy looks names up; otherwise the ones
 * --dns gave (dns, ndns); or with none given, the ones on record in cfg,
 * which --net outside keeps; or the dns setting; or the ones this host asks,
 * without its own loopback; or two public ones. For --net outside what it
 * asks goes on record in cfg. NULL, or what failed.
 */
#define RESOLV_TEXT_MAX 4096
static const char *make_resolv(container_config *cfg, char dns[MAX_DNS][16], int ndns, char resolv[RESOLV_TEXT_MAX]) {
    if (cfg->net == NET_PROXY) {
        /* none: a lookup of its own could carry data out */
        static const char proxy_resolv[] = "# --net proxy: the proxy looks up names\n";
        lc_bytes_copy(resolv, proxy_resolv, sizeof(proxy_resolv));
        return NULL;
    }
    if (ndns == 0 && cfg->ndns > 0) {
        for (int i = 0; i < cfg->ndns && i < MAX_DNS; i++)
            lc_bytes_copy(dns[i], cfg->dns[i], sizeof(cfg->dns[0]));
        ndns = cfg->ndns < MAX_DNS ? cfg->ndns : MAX_DNS;
    }
    if (ndns == 0 && cfg_global.dns[0]) {
        ndns = name_servers_listed(cfg_global.dns, dns);
        if (ndns <= 0)
            return "the dns setting in lightbox.conf is not a list of up to " STRINGIFY(MAX_DNS) " IPv4 addresses";
    }
    if (ndns == 0)
        ndns = name_servers_of("/etc/resolv.conf", dns);
    if (ndns == 0)      /* behind systemd-resolved's stub, the servers it asks */
        ndns = name_servers_of("/run/systemd/resolve/resolv.conf", dns);
    const char *const public_servers[] = { "1.1.1.1", "8.8.8.8" };
    bool cut = false;
    size_t pos = 0;
    resolv[0] = '\0';
    for (int i = 0; i < (ndns ? ndns : 2); i++) {
        pos = str_append(resolv, pos, "nameserver ", RESOLV_TEXT_MAX, &cut);
        pos = str_append(resolv, pos, ndns ? dns[i] : public_servers[i], RESOLV_TEXT_MAX, &cut);
        pos = str_append(resolv, pos, "\n", RESOLV_TEXT_MAX, &cut);
    }
    if (cut)
        return "the name servers do not fit in resolv.conf";
    /* --net outside lets it ask them, and only them of the addresses it may
     * not reach: on record, as the container may write its own resolv.conf */
    if (cfg->net == NET_OUTSIDE) {
        cfg->ndns = ndns ? ndns : 2;
        for (int i = 0; i < cfg->ndns; i++)
            if (!str_copy(cfg->dns[i], ndns ? dns[i] : public_servers[i], sizeof(cfg->dns[0])))
                return "a name server is too long to be one";
    }
    return NULL;
}

/*
 * create's options that take a value and those that take none, for run,
 * which has to tell them from its command (ROADMAP 8.8). Kept in step with
 * cmd_create's loop: validation gives run every option create --help names.
 */
static const char *const create_value_options[] = {
    "--mem", "--swap", "--pids", "--cpu", "--io-max", "--vol", "--rootfs", "--base", "--seccomp", "--net",
    "--oom-score", "--ttl", "--link", "--dns", "--profile", "--workspace", "--device", "-p", "--publish",
    "--restart", "--log-size", "--env", "-e", "--proxy-login",
};
static const char *const create_flag_options[] = { "--userns", "--read-only", "--copy", "--privileged", "--gpu", "--ipv6" };

/*
 * --profile agent (ROADMAP 8.10): what this phase built, with one switch. A
 * user namespace, the allow-list filter, an overlay root, and --net none
 * unless --net outside or proxy:<port> is given; the limits and the lifetime
 * that no option gives, from the agent_* settings. What would undo it is
 * refused, by its name; what tightens it further, such as --read-only, is
 * taken. Each setting goes in .conf under its own key, beside profile=agent.
 * agent_profile is what holds on every host, agent_limits what this host's
 * lightbox.conf gives.
 */
static void agent_profile(container_config *cfg, bool net_given, bool full_copy) {
    if (cfg->privileged)
        die("Error: --profile agent refuses --privileged");
    if (cfg->nlinks > 0)
        die("Error: --profile agent refuses --link");
    if (net_given && cfg->net == NET_NAT)
        die("Error: --profile agent refuses --net nat");
    /* by the maintainer's word of 2026-11-25: its rules are IPv4's (N.3) */
    if (cfg->ipv6)
        die("Error: --profile agent refuses --ipv6: an agent's box has IPv4 alone");
    if (!cfg->seccomp_allow)
        die("Error: --profile agent refuses --seccomp deny");
    if (full_copy)
        die("Error: --profile agent refuses --copy: its root is an overlay of its base");
    /* its box is no server for the network: what an agent that a prompt has
     * turned can read, it would give whoever connects, past every rule of
     * what leaves it (ROADMAP N.1, by the maintainer's word of 2026-11-25) */
    if (cfg->nports > 0)
        die("Error: --profile agent refuses -p: an agent's box publishes no port; the host reaches one of "
            "--net outside or proxy at its address");
    cfg->profile = PROFILE_AGENT;
    cfg->userns = true;
    if (!net_given)
        cfg->net = NET_NONE;
}

static void agent_limits(container_config *cfg) {
    static const char *const why = "this setting of lightbox.conf cannot be used, and no option gave the box of --profile agent that limit";
    struct { char *field; size_t size; const char *value; const char *key; } limits[] = {
        { cfg->mem,  sizeof(cfg->mem),  cfg_global.agent_mem,  "agent_mem" },
        { cfg->pids, sizeof(cfg->pids), cfg_global.agent_pids, "agent_pids" },
        { cfg->cpu,  sizeof(cfg->cpu),  cfg_global.agent_cpu,  "agent_cpu" },
    };
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        if (limits[i].field[0])
            continue;
        if (!limits[i].value[0] || !str_copy(limits[i].field, limits[i].value, limits[i].size))
            die_about("Error: ", why, limits[i].key);
    }
    if (!cfg->ttl[0]) {
        if (!cfg_global.agent_ttl_ok)
            die_about("Error: ", "this setting of lightbox.conf cannot be used, and no --ttl gave the box of --profile agent a lifetime",
                      "agent_ttl");
        if (!streq(cfg_global.agent_ttl, "none") &&
            (!parse_duration_ms(cfg_global.agent_ttl, &cfg->ttl_ms) ||
             !str_copy(cfg->ttl, cfg_global.agent_ttl, sizeof(cfg->ttl))))
            die_about("Error: ", "this setting of lightbox.conf cannot be used", "agent_ttl");
    }
}

/* --workspace <dir>: the directory at /workspace, as a volume, which with
 * --userns is its owner's (ROADMAP 8.2), and where every exec runs. */
static void add_workspace(container_config *cfg, const char *dir) {
    if (dir[0] != '/')
        die2("Error: --workspace takes an absolute path: ", dir);
    for (const char *c = dir; *c; c++) {
        if (*c == ':')
            die2("Error: --workspace takes a directory whose path has no ':', as a volume's has none: ", dir);
    }
    char spec[MAX_PATH + sizeof(WORKSPACE_DIR) + 1];
    size_t at = 0;
    bool cut = false;
    at = str_append(spec, at, dir, sizeof(spec), &cut);
    at = str_append(spec, at, ":", sizeof(spec), &cut);
    (void)str_append(spec, at, WORKSPACE_DIR, sizeof(spec), &cut);
    if (cut)
        die2("Error: --workspace takes a directory whose path is shorter: ", dir);
    volume_spec vol = {0};
    parse_volume_spec_or_die(spec, &vol);
    const char *wrong = config_add_volume(cfg, &vol);
    if (wrong)
        die_about("Error: --workspace: ", wrong, dir);
    str_copy_or_die(cfg->workdir, WORKSPACE_DIR, sizeof(cfg->workdir), "--workspace");
}

/* Set by run: what create writes in the box's .runner, right after its mark,
 * so that no box of run is ever without it once it can be started. */
static char create_runner[48];

/* "<before><count><after>" on standard output */
static void say_count(const char *before, uint64_t count, const char *after) {
    char digits[24];
    int at = (int)sizeof(digits);
    digits[--at] = '\0';
    do { digits[--at] = (char)('0' + count % 10); count /= 10; } while (count);
    print_str(STDOUT, before);
    print_str(STDOUT, digits + at);
    print_str(STDOUT, after);
}

/* What an import made a container of, and what of the image it left out. */
static void say_imported(const image *img, const container_config *cfg, const image_unpacked *unpacked, const char *taken_base) {
    print_str(STDOUT, "Image sha256:");
    print_str(STDOUT, img->manifest);
    say_count(": ", (uint64_t)img->nlayers, img->nlayers == 1 ? " layer" : " layers");
    if (cfg->base[0]) {
        print_str(STDOUT, taken_base[0] ? ", on the new base snapshot " : ", on the base snapshot ");
        print_str(STDOUT, cfg->base);
        print_str(STDOUT, taken_base[0] ? "\n" : ", which was here\n");
    } else {
        print_str(STDOUT, ", as a copy\n");
    }
    const struct { const char *key, *value, *given; } limits[] = {
        { "mem", img->mem, cfg->mem }, { "swap", img->swap, cfg->swap }, { "pids", img->pids, cfg->pids },
        { "cpu", img->cpu, cfg->cpu }, { "ttl", img->ttl, cfg->ttl },
    };
    bool any = false;
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        if (!limits[i].value[0] || !streq(limits[i].value, limits[i].given))
            continue;
        print_str(STDOUT, any ? " " : "Limits of the image's: ");
        print_str(STDOUT, limits[i].key);
        print_str(STDOUT, "=");
        print_str(STDOUT, limits[i].value);
        any = true;
    }
    if (any)
        lc_print_char(STDOUT, '\n');
    image_notes(img, unpacked);
}

/*
 * Set by import (ROADMAP I.6): the image create makes the container of, in
 * the place of a base. Everything else is create's: the name, the address,
 * the options and what they may be, the store's lock, the mark while the
 * container is half made, and what is taken away when it cannot be made.
 */
static const image *create_image;

/* .overlay-whole: that a container's own files are all there (ROADMAP I.14), see require_upper_whole */
static int upper_whole_keep(const char *name);

/* How much of a thing a limit lets a container have: bytes of memory or of
 * swap, processes, or microseconds of CPU in each period. False for a text
 * that is no such limit. */
enum { LIMIT_MEM, LIMIT_SWAP, LIMIT_PIDS, LIMIT_CPU };

static bool limit_amount(int kind, const char *text, uint64_t *amount) {
    int count;
    int quota;
    switch (kind) {
    case LIMIT_MEM:
    case LIMIT_SWAP:
        return (kind == LIMIT_SWAP ? swap_limit_ok(text) : mem_limit_ok(text)) && limit_bytes(text, amount);
    case LIMIT_PIDS:
        if (streq(text, "max")) {
            *amount = UINT64_MAX;
            return true;
        }
        if (!pids_limit_ok(text) || !parse_int_in(text, 1, PIDS_LIMIT_MAX, &count))
            return false;
        *amount = (uint64_t)count;
        return true;
    default:
        if (!parse_cpu_limit(text, &quota))
            return false;
        *amount = (uint64_t)quota;
        return true;
    }
}

/*
 * The limits no option gave, and no profile, are the image's, where it
 * carries them and where they give the container no more than lightbox.conf
 * gives a new one: its default_mem, default_pids and default_cpu, and no
 * swap. An image is somebody else's word; what a container may use up of
 * this host is said here. One that asks for more is told, and the option
 * gives it. A lifetime only takes away, and is the image's.
 */
static void take_image_limits(const image *img, container_config *cfg) {
    struct { int kind; const char *name; char *field; size_t size; const char *images, *hosts; } limits[] = {
        { LIMIT_MEM,  "mem",  cfg->mem,  sizeof(cfg->mem),  img->mem,  cfg_global.default_mem },
        { LIMIT_SWAP, "swap", cfg->swap, sizeof(cfg->swap), img->swap, "0" },
        { LIMIT_PIDS, "pids", cfg->pids, sizeof(cfg->pids), img->pids, cfg_global.default_pids },
        { LIMIT_CPU,  "cpu",  cfg->cpu,  sizeof(cfg->cpu),  img->cpu,  cfg_global.default_cpu },
    };
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        uint64_t asked, given;
        if (limits[i].field[0] || !limits[i].images[0] || !limit_amount(limits[i].kind, limits[i].images, &asked))
            continue;
        /* a setting that cannot be used holds nothing against: the image's is not taken */
        if (limits[i].hosts[0] && limit_amount(limits[i].kind, limits[i].hosts, &given) && asked <= given) {
            str_copy_or_die(limits[i].field, limits[i].images, limits[i].size, "a limit of the image's");
            continue;
        }
        print_str(STDOUT, "Note: the image has ");
        print_str(STDOUT, limits[i].name);
        print_str(STDOUT, "=");
        print_str(STDOUT, limits[i].images);
        if (limits[i].kind == LIMIT_SWAP) {
            print_str(STDOUT, ", and a new container here has no swap: it has none, and --swap gives it some\n");
        } else {
            print_str(STDOUT, ", which is more than lightbox.conf gives a new container");
            if (limits[i].hosts[0]) {
                print_str(STDOUT, ", ");
                print_str(STDOUT, limits[i].hosts);
            }
            print_str(STDOUT, ": it is not taken, and --");
            print_str(STDOUT, limits[i].name);
            print_str(STDOUT, " gives it more\n");
        }
    }
    if (!cfg->ttl[0] && img->ttl[0] && parse_duration_ms(img->ttl, &cfg->ttl_ms))
        str_copy_or_die(cfg->ttl, img->ttl, sizeof(cfg->ttl), "the lifetime of the image's");
}

/*
 * create's options (ROADMAP H.1: a fleet's file gives a box the same ones,
 * on a machine that is not the one the box is for). create_request_take
 * takes the one at argv[*i], with its value; create_request_settle, once all
 * are taken, what of them does not go together. Neither asks anything of
 * this host, which cmd_create does after them. A value is what its option
 * takes or the command ends here, with the option named: none is cut to fit
 * and none is stored to be found wrong when the container is started.
 */
void create_request_init(create_request *r) {
    *r = (create_request){0};
    container_config_init(&r->cfg);
    /* A new container has the allow-list unless it asks for the deny-list
     * (ROADMAP 8.3). A .conf without the line is a container made before
     * 0.8, which keeps the deny-list it was made with. */
    r->cfg.seccomp_allow = true;
    /* and reaches the internet and its name servers only, unless it asks
     * for more or for nothing (ROADMAP 8.5); a .conf without the line is of
     * a container made before 0.8, which has today's network */
    r->cfg.net = NET_OUTSIDE;
}

void create_request_take(create_request *r, int argc, char **argv, int *i) {
    container_config *cfg = &r->cfg;
    const char *opt = argv[*i];
    if (limit_option(argc, argv, i, cfg)) {
        /* --mem, --pids or --cpu */
    } else if (streq(opt, "--swap")) {
        const char *value = option_value(argc, argv, i);
        if (!swap_limit_ok(value) || !str_copy(cfg->swap, value, sizeof(cfg->swap)))
            die2("Error: --swap takes 0, <number>[K|M|G|T] or max, not: ", value);
    } else if (streq(opt, "--io-max")) {
        const char *value = option_value(argc, argv, i);
        if (cfg->io[0])
            die("Error: --io-max is given once: a container has an I/O limit for one disk");
        if (!io_limit_ok(value) || !str_copy(cfg->io, value, sizeof(cfg->io)))
            die2("Error: --io-max takes \"<major>:<minor> <key>=<value> ...\", each key one of rbps, wbps, "
                 "riops and wiops and each value a number or max, not: ", value);
    } else if (streq(opt, "--userns")) {
        cfg->userns = true;
    } else if (streq(opt, "--privileged")) {
        cfg->privileged = true;
    } else if (streq(opt, "--seccomp")) {
        const char *value = option_value(argc, argv, i);
        if (!parse_seccomp_profile(value, &cfg->seccomp_allow))
            die2("Error: --seccomp takes allow or deny, not: ", value);
    } else if (streq(opt, "--net")) {
        const char *value = option_value(argc, argv, i);
        const char *wrong = config_set_net(cfg, value);
        if (wrong && streq(wrong, NET_MODE_WRONG))
            die2("Error: --net takes nat, outside, none, proxy:<port> or proxy:<address>:<port>, not: ", value);
        if (wrong)
            die_about("Error: --net ", wrong, value);
        r->net_given = true;
    } else if (streq(opt, "--profile")) {
        const char *value = option_value(argc, argv, i);
        if (!streq(value, "agent"))
            die2("Error: --profile takes agent, not: ", value);
        r->agent = true;
    } else if (streq(opt, "--workspace")) {
        const char *value = option_value(argc, argv, i);
        if (r->workspace)
            die("Error: --workspace is given once: a box has one workspace");
        r->workspace = value;
    } else if (streq(opt, "--rootfs")) {
        if (create_image)
            die("Error: import makes a container of an image, which is all the base it has: no --rootfs");
        r->rootfs = option_value(argc, argv, i);
        if (lc_string_length(r->rootfs) >= MAX_PATH)
            die2("Error: --rootfs is too long: ", r->rootfs);
    } else if (streq(opt, "--base")) {
        const char *value = option_value(argc, argv, i);
        if (create_image)
            die("Error: import makes a container of an image, which is all the base it has: no --base");
        if (r->base_id)
            die("Error: --base is given once: a container has one base");
        if (!base_id_ok(value))
            die2("Error: --base takes the id of a base snapshot, as base ls shows it, not: ", value);
        r->base_id = value;
    } else if (streq(opt, "--copy")) {
        r->full_copy = true;
    } else if (streq(opt, "--read-only")) {
        cfg->read_only = true;
    } else if (streq(opt, "--gpu")) {
        cfg->gpu = true;
    } else if (streq(opt, "--ipv6")) {
        cfg->ipv6 = true;
    } else if (streq(opt, "--oom-score")) {
        const char *value = option_value(argc, argv, i);
        if (!parse_oom_score(value, &cfg->oom_score))
            die2("Error: --oom-score takes a number from -1000 to 1000, not: ", value);
    } else if (streq(opt, "--ttl")) {
        const char *value = option_value(argc, argv, i);
        if (!parse_duration_ms(value, &cfg->ttl_ms) || !str_copy(cfg->ttl, value, sizeof(cfg->ttl)))
            die2("Error: --ttl takes a duration above 0 and up to 365d, such as 30m or 8h: ", value);
    } else if (streq(opt, "--log-size")) {
        const char *value = option_value(argc, argv, i);
        uint64_t bytes;
        if (!parse_log_size(value, &bytes) || !str_copy(cfg->log_size, value, sizeof(cfg->log_size)))
            die2("Error: --log-size takes a size of " LOG_SIZE_MIN_TEXT " or more, such as 16M, or max: ", value);
    } else if (streq(opt, "--restart")) {
        const char *value = option_value(argc, argv, i);
        if (!parse_restart_policy(value, &cfg->restart, &cfg->restart_tries))
            die2("Error: --restart takes no, always, on-failure or on-failure:<n> of 1 to "
                 STRINGIFY(RESTART_TRIES_MAX) ": ", value);
    } else if (streq(opt, "--vol")) {
        const char *value = option_value(argc, argv, i);
        volume_spec vol = {0};
        parse_volume_spec_or_die(value, &vol);
        const char *wrong = config_add_volume(cfg, &vol);
        if (wrong)
            die_about("Error: --vol: ", wrong, value);
    } else if (streq(opt, "--device")) {
        const char *value = option_value(argc, argv, i);
        device_spec dev;
        const char *wrong = parse_device_spec(value, &dev);
        if (!wrong)
            wrong = config_add_device(cfg, &dev);
        if (wrong)
            die_about("Error: --device: ", wrong, value);
    } else if (streq(opt, "-p") || streq(opt, "--publish")) {
        const char *value = option_value(argc, argv, i);
        port_spec port;
        const char *wrong = parse_port_spec(value, &port);
        if (!wrong)
            wrong = config_add_port(cfg, &port);
        if (wrong)
            die_about("Error: -p: ", wrong, value);
    } else if (streq(opt, "--dns")) {
        const char *value = option_value(argc, argv, i);
        if (r->ndns >= MAX_DNS) die("Error: more than " STRINGIFY(MAX_DNS) " --dns options: a resolver reads no more");
        if (!usable_name_server(value) || !str_copy(r->dns[r->ndns], value, sizeof(r->dns[0])))
            die2("Error: --dns takes an IPv4 address that a container can reach: ", value);
        r->ndns++;
    } else if (streq(opt, "--env") || streq(opt, "-e")) {
        const char *value = option_value(argc, argv, i);
        const char *wrong = config_add_env(cfg, value);
        if (wrong) {
            /* its name alone: a value is often a password */
            static char key[BOX_ENV_MAX];
            size_t len = 0;
            while (value[len] && value[len] != '=' && len + 1 < sizeof(key)) len++;
            lc_bytes_copy(key, value, len);
            key[len] = '\0';
            die_about("Error: --env: ", wrong, key);
        }
    } else if (streq(opt, "--proxy-login")) {
        /* the file is create's to read, on the host the box is for
         * (ROADMAP N.8): a fleet's file names one on each host */
        const char *value = option_value(argc, argv, i);
        if (value[0] != '/')
            die2("Error: --proxy-login takes the absolute path of the file of the login: ", value);
        r->proxy_login = value;
        cfg->proxy_login = true;
    } else if (streq(opt, "--link")) {
        const char *value = option_value(argc, argv, i);
        if (cfg->nlinks >= MAX_LINKS) die("Error: too many links");
        validate_name(value);
        str_copy_or_die(cfg->links[cfg->nlinks++], value, sizeof(cfg->links[0]), "--link");
    } else {
        die2(opt[0] == '-' ? "Error: unknown option: " : "Error: unexpected argument: ", opt);
    }
}

void create_request_settle(create_request *r) {
    container_config *cfg = &r->cfg;
    if (r->base_id && r->rootfs)
        die("Error: --rootfs names a base and --base a snapshot of one: a container is made of one of the two");
    if (r->agent)
        agent_profile(cfg, r->net_given, r->full_copy);
    if (r->workspace)
        add_workspace(cfg, r->workspace);
    /* --net none: loopback, and no address, link or rule to have */
    if (cfg->net == NET_NONE) {
        if (r->address)
            die2("Error: a container with --net none has no address: ", r->address);
        if (cfg->nlinks > 0)
            die("Error: a container with --net none has no network for --link");
    }
    /* --net proxy: one port of the gateway, and no link or name server to
     * reach besides; its names are the proxy's to look up (ROADMAP 8.6) */
    if (cfg->net == NET_PROXY) {
        if (cfg->nlinks > 0)
            die("Error: a container with --net proxy reaches its proxy and nothing else: no --link");
        if (r->ndns > 0)
            die("Error: a container with --net proxy has its proxy look up names: no --dns");
    }
    /* --proxy-login (ROADMAP N.8): what its relay puts on what it sends its
     * proxy */
    if (cfg->proxy_login && cfg->net != NET_PROXY)
        die("Error: --proxy-login is for a box of --net proxy, whose relay puts the login on what it sends");
    /* --ipv6 (ROADMAP N.3): with nat and outside */
    if (cfg->ipv6) {
        if (cfg->net == NET_NONE)
            die("Error: a container with --net none has no network for --ipv6");
        if (cfg->net == NET_PROXY)
            die("Error: a container with --net proxy reaches its proxy over IPv4 and nothing else: no --ipv6");
    }
}

/* --check before create (ROADMAP H.2): it ends once the host was found to
 * have what the options need, with nothing made. One of that name may be
 * there, for which the new one is then the next: fleet apply asks before it
 * removes the old one. */
static bool create_checked;

static void cmd_create(int argc, char **argv) {
    if (!create_image)
        require_tool("cp", tool_path_cp());
    if (argc < 1)
        die(create_image ? "Usage: lightbox import <dir> <name> [<ip>] [options]"
                         : "Usage: lightbox create <name> [<ip>] [options]");
    const char *name = argv[0];
    validate_name(name);

    /* The address, when there is one: what follows the name and is not an
     * option. Whether another container has it is looked at further down,
     * with the store locked. */
    container_network net;
    container_network_load_or_die(&net);
    bool address_given = argc >= 2 && argv[1][0] != '-';
    uint32_t asked = 0;
    if (address_given) {
        if (!parse_ipv4(argv[1], &asked))
            die2("Error: invalid IPv4 address: ", argv[1]);
        const char *why = address_unusable(&net, asked);
        if (why)
            die_about_address(argv[1], why);
    }

    /* The options, and what of them does not go together. */
    static create_request given;
    create_request_init(&given);
    if (address_given)
        given.address = argv[1];
    for (int i = address_given ? 2 : 1; i < argc; i++)
        create_request_take(&given, argc, argv, &i);
    create_request_settle(&given);
    container_config *const cfg = &given.cfg;
    const char *const base_id = given.base_id;     /* --base: the snapshot it is made of, and no base directory */
    const bool full_copy = given.full_copy;        /* --copy: a copy of its base, not an overlay */

    /* What of them this host has to have. */
    if (given.rootfs)
        str_copy_or_die(cfg_global.rootfs, given.rootfs, MAX_PATH, "--rootfs");
    if (cfg->io[0]) {
        const char *why = io_disk_problem(cfg->io);
        if (why)
            die_about("Error: --io-max: ", why, cfg->io);
    }
    if (given.agent)
        agent_limits(cfg);
    if (given.workspace && !lc_file_is_directory(given.workspace).value)
        die2("Error: --workspace takes a directory that is there: ", given.workspace);
    /* --proxy-login (ROADMAP N.8): the login, read once, here, and kept in
     * .proxy-login, where start alone reads it */
    static char login[PROXY_LOGIN_B64 + 1];
    if (given.proxy_login) {
        const char *why = proxy_login_read(given.proxy_login, login);
        if (why)
            die_about("Error: --proxy-login: ", why, given.proxy_login);
    }
    /* each device as the host has it now, which start looks at again
     * (ROADMAP G.1): never one that gives the host away, and to a box of
     * --profile agent a GPU's compute nodes alone */
    for (int d = 0; d < cfg->ndevs; d++) {
        uint32_t major, minor, group;
        const char *refused = device_check(&cfg->devs[d], cfg->profile == PROFILE_AGENT, &major, &minor);
        /* and with --userns, one that it could open (ROADMAP G.2) */
        lc_file_info stx;
        if (!refused && cfg->userns &&
            !lc_file_stat_at(AT_FDCWD, cfg->devs[d].host, 0, &stx).error)
            refused = device_userns_group(cfg->devs[d].host, &stx, cfg->devs[d].ro, &group);
        if (refused)
            die2("Error: --device: ", refused);
    }
    if (create_image)
        take_image_limits(create_image, cfg);

    /* what no option gave comes from lightbox.conf */
    {
        const char *unusable = container_config_fill_defaults(cfg);
        if (unusable)
            die_about("Error: ", "this setting of lightbox.conf cannot be used, and no option gave the container that limit",
                      unusable);
    }

    /* its own ids, and the right to give them out, which only root has */
    if (cfg->userns)
        require_root(given.agent ? "create --profile agent" : "create --userns");

    /* --net outside and proxy are lightbox's firewall rules: without them
     * each would be nat */
    if (cfg->net == NET_OUTSIDE && !cfg_global.firewall)
        die("Error: --net outside, the default, needs lightbox's firewall rules, and lightbox.conf has\n"
            "firewall = false; create the container with --net nat or --net none");
    if (cfg->net == NET_PROXY && !cfg_global.firewall)
        die("Error: --net proxy needs lightbox's firewall rules, and lightbox.conf has firewall = false");
    /* proxy:<address>:<port> (ROADMAP N.7): a proxy beyond the boxes' subnet,
     * where the bridge takes nothing of a box of --net proxy; the one at the
     * gateway is proxy:<port> */
    if (cfg->net == NET_PROXY && cfg->proxy_addr[0]) {
        container_network boxes;
        uint32_t address;
        container_network_load_or_die(&boxes);
        if (!parse_ipv4(cfg->proxy_addr, &address) || (address >= boxes.network && address <= boxes.broadcast))
            die2("Error: --net proxy:<address>:<port> is for a proxy beyond the boxes' subnet, and one at its\n"
                 "gateway is proxy:<port>: ", cfg->proxy_addr);
    }
    /* --ipv6 (ROADMAP N.3): on a host that opted in */
    if (cfg->ipv6) {
        const char *wrong = ipv6_unusable();
        if (wrong)
            die2("Error: --ipv6 cannot be given here: ", wrong);
    }

    /* check if container already exists */
    char cdir[MAX_PATH], root[MAX_PATH];
    container_dir_path(cdir, name);
    container_root(root, name);
    if (!create_checked && lc_file_exists(cdir).value) die2("Error: container already exists: ", name);

    /* The base must be a directory with something in it. A link to one is
     * followed. Checked before anything is created, so a refusal leaves
     * nothing behind. An image has been read whole by now. */
    if (base_id) {
        /* the snapshot's files are the base, for a copy too; it is looked at
         * once more with the store locked, when no base rm can come between */
        if (!base_rootfs_path(cfg_global.rootfs, base_id) || !lc_file_is_directory(cfg_global.rootfs).value)
            die2("Error: there is no base snapshot ", base_id);
    } else if (!create_image) {
        lc_file_info stx;
        if (lc_file_stat_at(AT_FDCWD, cfg_global.rootfs, 0, &stx).error)
            die2("Error: base rootfs does not exist: ", cfg_global.rootfs);
        if (stx.type != LC_DT_DIR)
            die2("Error: base rootfs is not a directory: ", cfg_global.rootfs);
        lc_result empty = lc_directory_is_empty(cfg_global.rootfs);
        if (empty.error)
            die2("Error: base rootfs cannot be read: ", cfg_global.rootfs);
        if (empty.value)
            die2("Error: base rootfs is empty: ", cfg_global.rootfs);
        if (image_layout_at(cfg_global.rootfs)) {
            print_str(STDERR, "Error: the base is an image and no root filesystem: ");
            print_str(STDERR, cfg_global.rootfs);
            print_str(STDERR, "\nlightbox import <dir> <name> makes a container of one, and lightbox base import <dir> a\n"
                              "base that create --base <id> takes\n");
            lc_kernel_exit(failure_status);
        }
    }

    /* One create at a time: what one decides about names and addresses holds
     * until it is done. */
    store_lock();
    if (base_id && !lc_file_is_directory(cfg_global.rootfs).value)
        die2("Error: there is no base snapshot ", base_id);
    /* A link to a container of --net proxy would be a way out of it. The
     * firewall drops what the bridge would switch to or from one, whatever
     * links name it; one that is there already is refused here. */
    for (int i = 0; i < cfg->nlinks; i++) {
        static container_config peer;
        char peer_dir[MAX_PATH];
        container_dir_path(peer_dir, cfg->links[i]);
        if (lc_file_exists(peer_dir).value && container_config_load(cfg->links[i], &peer) == NULL && peer.net == NET_PROXY)
            die2("Error: --link names a container of --net proxy, which reaches its proxy and nothing else: ",
                 cfg->links[i]);
    }
    char ip[IPV4_TEXT_MAX] = "";
    if (cfg->net != NET_NONE)
        choose_address(&net, name, address_given ? &asked : NULL, ip);
    if (create_checked) {
        print_str(STDOUT, "This host can make the container '");
        print_str(STDOUT, name);
        print_str(STDOUT, "'\n");
        return;
    }
    if (cfg->userns) {
        const char *why = userns_allocate(&cfg->uid_start, &cfg->gid_start);
        if (why) {
            print_str(STDERR, "Error: no range of host ids for the container's user namespace: ");
            print_str(STDERR, why);
            print_str(STDERR, "\nAdd one of at least 65536 ids for " USERNS_OWNER " to both " SUBUID_FILE " and " SUBGID_FILE
                              ", such as:\n  " USERNS_OWNER ":2147483647:2147483648\n");
            lc_kernel_exit(failure_status);
        }
    }

    print_str(STDOUT, create_image ? "Importing container '" : "Creating container '");
    print_str(STDOUT,name);
    if (create_image) {
        print_str(STDOUT, "' from ");
        print_str(STDOUT, create_image->dir);
        print_str(STDOUT, "...\n");
    } else {
        print_str(STDOUT,"'...\n");
    }

    const char *create_err = NULL;
    bool created_dir = false;
    /* with import: what the image's layers were unpacked to, and the
     * snapshot this command took for them, if it took one */
    image_unpacked unpacked = { 0 };
    char taken_base[BASE_ID_TEXT] = "";
    const char *former = create_image ? create_image->name : NULL;

    /* create container directory and copy rootfs into it */
    if (lc_kernel_mkdirat(AT_FDCWD, cdir, MODE_PRIVATE_DIR) < 0) {
        create_err = "failed to create container dir";
        goto fail_create;
    }
    created_dir = true;
    /* Nobody starts or removes it while it is half made: not while this
     * command works on it, which the lock sees to, and not after this
     * command was killed half way, which the mark says for as long as the
     * directory is there. */
    container_lock(name);
    /* A container that was removed by hand, and not by rm, leaves the
     * records of its last run. They are not this container's. */
    container_forget_run(name);
    char creating[MAX_PATH];
    container_creating_path(creating, name);
    if (write_text(creating, "", MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error) {
        create_err = "failed to mark the container as being created";
        goto fail_create;
    }
    if (create_runner[0]) {
        char runner[MAX_PATH];
        container_runner_path(runner, name);
        if (write_text(runner, create_runner, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error) {
            create_err = "failed to write which run the box is of";
            goto fail_create;
        }
    }
    static char resolv[RESOLV_TEXT_MAX];
    create_err = make_resolv(cfg, given.dns, given.ndns, resolv);
    if (create_err)
        goto fail_create;

    /*
     * The container's root. An overlay of a snapshot of the base: the
     * container's own files are its rootfs/, the upper layer, and the
     * snapshot is shared by every container of that base. Where an overlay
     * cannot be mounted, and with --copy, a copy of the base.
     */
    bool overlay_here = !full_copy && overlay_mounts_here(name, cfg->userns ? cfg : NULL);
    if (!full_copy && cfg->userns && !overlay_here)
        goto fail_create;           /* said: nothing falls back to a copy */
    if (overlay_here && create_image) {
        /*
         * An image of two layers is a container as export writes one: the
         * first is its snapshot, and the second its own files, with the
         * marks of what it took out of the first. Any other image is all
         * snapshot. The snapshot is one that is here already, where one is
         * those layers; otherwise the layers are unpacked into a new one,
         * which is put in place when it is whole.
         */
        int own = create_image->lightbox && create_image->nlayers == 2 ? 1 : 0;
        int under = create_image->nlayers - own;
        bool took = false;
        if (image_base(create_image, under, cfg->base, &took, &unpacked) != 0) {
            create_err = "the image's base was not unpacked, and no snapshot of it is kept";
            goto fail_create;
        }
        if (took)
            lc_bytes_copy(taken_base, cfg->base, sizeof(taken_base));
        /* its own files are its root's on the host, as the overlay has them */
        if (own && (lc_kernel_mkdirat(AT_FDCWD, root, 0755) < 0 ||
                    (cfg->userns && lc_kernel_fchownat(AT_FDCWD, root, cfg->uid_start, cfg->gid_start, 0) < 0) ||
                    image_unpack(create_image, under, own, root, TAR_INTO_UPPER, cfg->userns ? cfg->uid_start : 0,
                                 cfg->userns ? cfg->gid_start : 0, &unpacked) != 0)) {
            create_err = "the container's own files were not unpacked";
            goto fail_create;
        }
        int written = overlay_etc(name, cfg, ip, resolv, former);
        if (written == OVERLAY_CANNOT_MOUNT) {
            /* a copy after all, as said: of the image, with no snapshot */
            cfg->base[0] = '\0';
            unpacked = (image_unpacked){ 0 };
            if (taken_base[0])
                base_discard(taken_base);
            taken_base[0] = '\0';
        } else if (written != 0) {
            create_err = "failed to write the container's files in /etc";
            goto fail_create;
        }
    } else if (overlay_here) {
        bool took = false;
        if (base_id) {
            lc_bytes_copy(cfg->base, base_id, BASE_ID_TEXT);
        } else if (base_snapshot_for(cfg_global.rootfs, cfg->base, &took) != 0) {
            create_err = "failed to take a snapshot of the base";
            goto fail_create;
        }
        int written = overlay_etc(name, cfg, ip, resolv, NULL);
        if (written == OVERLAY_CANNOT_MOUNT) {
            cfg->base[0] = '\0';
        } else if (written != 0) {
            create_err = "failed to write the container's files in /etc";
            goto fail_create;
        }
    }
    if (!cfg->base[0]) {
        /* Copy what is in the base ("<base>/."), not the path itself: given a
         * link to the base, copying the path would make the container's rootfs
         * that link, and everything written to it would land in the base. A
         * reflink where the filesystem has them. */
        char base_contents[MAX_PATH + 4];
        if (lc_path_join(base_contents, sizeof(base_contents), cfg_global.rootfs, ".").error) {
            create_err = "the path of the base is too long";
            goto fail_create;
        }
        if (lc_file_exists(root).value)
            require_rm_rf(root);
        /* a copy for a container with --userns is idmapped when it starts:
         * the filesystem has to have idmapped mounts, which is looked at
         * before anything is copied */
        if (cfg->userns) {
            lc_sysret pid = lc_kernel_fork();
            if (pid == 0)
                lc_kernel_exit(lc_kernel_unshare(CLONE_NEWNS) == 0 &&
                               lc_kernel_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0 &&
                               idmap_in_place(cdir, cfg->uid_start, cfg->gid_start, false) == 0 ? 0 : 1);
            lc_wait_status status;
            if (pid < 0 || wait_child((int32_t)pid, &status) < 0 || lc_wait_status_exit_code(&status) != 0)
                goto fail_create;   /* said */
        }
        const char *reflink[] = { "cp", "-a", "--reflink=auto", base_contents, root, NULL };
        const char *plain[] = { "cp", "-a", base_contents, root, NULL };
        if (create_image) {
            /* every layer into one tree, one over the other: a mark takes
             * out what it names. The ids are the image's, from 0, as a copy
             * of a base has them. */
            if (lc_kernel_mkdirat(AT_FDCWD, root, 0755) < 0 ||
                image_unpack(create_image, 0, create_image->nlayers, root, TAR_INTO_TREE, 0, 0, &unpacked) != 0) {
                create_err = "the image was not unpacked";
                goto fail_create;
            }
        } else if (run_cmd_quiet(tool_path_cp(), reflink) != 0) {
            if (lc_file_exists(root).value)
                require_rm_rf(root);
            if (run_cmd(tool_path_cp(), plain) != 0) {
                create_err = "failed to copy rootfs";
                goto fail_create;
            }
        }
        create_err = write_etc_files(root, name, ip, resolv, former);
        if (create_err)
            goto fail_create;
        /* what it is of, for fleet plan to compare: nothing holds the
         * snapshot for a copy, and base rm takes it */
        if (base_id)
            lc_bytes_copy(cfg->copied, base_id, BASE_ID_TEXT);
    }

    /* store IP: none for --net none */
    char ip_path[MAX_PATH];
    container_ip_path(ip_path, name);
    if (ip[0] && write_text(ip_path, ip, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error) {
        create_err = "failed to write IP metadata";
        goto fail_create;
    }

    /* what it was given to ask for names, for reset to write again */
    char resolv_path[MAX_PATH];
    container_resolv_path(resolv_path, name);
    if (write_text(resolv_path, resolv, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error) {
        create_err = "failed to keep what the container's resolv.conf says";
        goto fail_create;
    }

    /* the login of --proxy-login, before the .conf that says it has one */
    if (cfg->proxy_login) {
        char login_path[MAX_PATH];
        static char line[PROXY_LOGIN_B64 + 2];
        container_login_path(login_path, name);
        bool cut = false;
        size_t at = str_append(line, 0, login, sizeof(line), &cut);
        (void)str_append(line, at, "\n", sizeof(line), &cut);
        bool failed = cut || write_text(login_path, line, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error;
        secret_wipe(line, sizeof(line));
        secret_wipe(login, sizeof(login));
        if (failed) {
            create_err = "failed to keep the login of --proxy-login";
            goto fail_create;
        }
    }

    /* write config, with the id the audit log knows the box by */
    if (lc_random_hex(cfg->id, BOX_ID_LEN).error) {
        create_err = "cannot draw an id for the container";
        goto fail_create;
    }
    cfg->id[BOX_ID_LEN] = '\0';
    create_err = container_config_save(name, cfg);
    if (create_err)
        goto fail_create;
    /* the generation the image is, of its line, is the container's: an image
     * that continues it may be put in its place (ROADMAP I.10) */
    if (create_image && create_image->gen.lineage[0] && generation_keep(name, &create_image->gen) != 0) {
        create_err = "failed to keep which generation of its line the container is";
        goto fail_create;
    }

    /* a new upper directory, which lightbox's overlay alone ever wrote into */
    if (cfg->base[0] && upper_whole_keep(name) != 0) {
        create_err = "failed to record that the container's own files are whole";
        goto fail_create;
    }

    /* made: and with no runtime record, stopped */
    if (lc_file_remove_durable(creating).error) {
        create_err = "failed to mark the container as created";
        goto fail_create;
    }
    print_str(STDOUT,"Container '");
    print_str(STDOUT,name);
    print_str(STDOUT, create_image ? "' imported" : "' created");
    if (ip[0]) {
        print_str(STDOUT, " (ip=");
        print_str(STDOUT, ip);
        print_str(STDOUT, ")\n");
    } else {
        print_str(STDOUT, " (no network)\n");
    }
    if (create_image)
        say_imported(create_image, cfg, &unpacked, taken_base);
    return;

fail_create:
    if (create_err) {
        print_str(STDERR, "Error: ");
        print_str(STDERR, create_err);
        lc_print_char(STDERR, '\n');
    }
    if (created_dir)
        require_rm_rf(cdir);
    /* a snapshot this import took is nobody's: no container was made on it */
    if (taken_base[0])
        base_discard(taken_base);
    lc_kernel_exit(failure_status);
}

/*
 * import <dir> <name> [<ip>] [options] (ROADMAP I.6): a container made of an
 * image, as create makes one of a base, with create's options. The image is
 * read first, all of it, and held to the digests it names itself by: what is
 * no image ends the command before anything is made, and before it asks for
 * root, so that anyone can ask whether a directory is one. Unpacking is
 * root's: the process that does it makes the directory it fills its root.
 */
static void import_replace(const image *img, const char *name, bool force);

static void cmd_import(int argc, char **argv) {
    static image img;
    if (argc < 2 || argv[0][0] == '-')
        die(argc > 0 && argv[0][0] == '-' ? "Error: import takes the image's directory first, and then the name"
                                          : "Usage: lightbox import <dir> <name> [<ip>] [options] | import <dir> <name> --replace [--force]");
    validate_name(argv[1]);
    /* --replace: the image in the place of a container that is there, which
     * keeps its address and its settings, so that no other option goes with it */
    bool replace = false, force = false;
    for (int i = 2; i < argc; i++) {
        if (streq(argv[i], "--replace"))
            replace = true;
        else if (streq(argv[i], "--force"))
            force = true;
    }
    if (force && !replace)
        die("Error: --force goes with --replace: import <dir> <name> --replace --force");
    if (replace)
        for (int i = 2; i < argc; i++)
            if (!streq(argv[i], "--replace") && !streq(argv[i], "--force"))
                die2("Error: import --replace puts the image in the place of a container, which keeps its address\n"
                     "and its settings; nothing goes with it but --force, and this does not: ", argv[i]);
    image_open(argv[0], &img);
    require_root("import");
    if (replace) {
        import_replace(&img, argv[1], force);
        return;
    }
    create_image = &img;
    cmd_create(argc - 1, argv + 1);
}

/* ─── Starting: what the command and init say to each other ─────────────── */

/*
 * A container's init is a clone of the command that starts it, and the two
 * talk over two pipes.
 *
 *   go      command to init, one byte at a time. The first says that the
 *           cgroup and the network are in place and init may build the
 *           container. The second says that init is on record and may run
 *           the image's hook.
 *   report  init to command, one struct start_report at a time: START_READY
 *           when the container is built, START_HOOK_DONE when the hook ended.
 *
 * Each side takes the other's pipe closing as the other being gone. An init
 * that does not get its byte exits, so a command that was killed leaves
 * nothing running that no record names. A command whose pipe closes before
 * the report it waits for undoes the start.
 */
enum { START_READY = 1, START_HOOK_DONE = 2 };

struct start_report {
    int32_t what;
    int32_t status;     /* START_HOOK_DONE: the hook's exit status, as a shell gives it */
};

/* A volume on its way into a container. */
struct volume_mount {
    int32_t tree;               /* a clone of the source's mount, attached nowhere yet */
    bool    is_dir;
    bool    ro;
    const char *dst;            /* where it goes, in the configuration it is from */
};

struct child_args {
    int32_t      go_rd, go_wr;              /* init reads the first */
    int32_t      report_rd, report_wr;      /* init writes the second */
    int32_t      starter_signals;           /* the command's signalfd, or -1 */
    int32_t      null_fd, log_fd;           /* init's standard streams once it is built; -1: the command's */
    /* With a monitor, the box's output is a pipe that the monitor writes the
     * log from (ROADMAP M.3), and log_fd is init's to write the log with only
     * where the monitor is gone. relay_fd is the monitor's own descriptor of
     * the log, read-write, at log_path; -1: no relay, and init's streams are
     * log_fd. The pipes' ends are filled in by init_spawn_monitored. */
    int32_t      relay_fd;
    const char  *log_path;
    uint64_t     log_half;                  /* the most console.log holds, half the box's log_size; 0: no cap */
    int32_t      out_rd, out_wr;            /* the pipe the box writes into; -1: none */
    int32_t      life_rd, life_wr;          /* the monitor holds the second: the first hangs up when it is gone */
    int32_t      exit_fd;                   /* where init says how it ended; -1: nowhere */
    const char  *name;
    const container_config *config;         /* read by the command, before the clone */
    const struct lb_dev_row *dev_rows;      /* the numbers of config's devices, as start found them */
    const int32_t *dev_trees;               /* and their nodes' mounts, cloned, attached nowhere yet */
    int          ndev_groups;               /* with --userns: how many devices' groups its gid map has */
    const nvidia_files *nvidia;             /* --gpu: NVIDIA's libraries, with nnvidia of them taken */
    const int32_t *nvidia_trees;            /* and their files' mounts, cloned, attached nowhere yet */
    int          nnvidia;
    const char  *root;
    const char  *overlay;                   /* the options of the overlay init mounts; NULL: none */
    bool         userns;                    /* in a user namespace of its own, whose maps the command writes */
    const struct volume_mount *volumes;     /* taken by the command, nvolumes of them; NULL: init takes them */
    int          nvolumes;
    const char  *hook;                      /* the script init runs when it is ready */
    uint32_t     address;                   /* eth0's, on the network of prefix bits */
    int          prefix;
    uint32_t     gateway;                   /* the bridge's, eth0's default route */
    bool         has6;                      /* --ipv6: eth0 has address6/64 too, and the route through gateway6 */
    uint8_t      address6[16];
    uint8_t      gateway6[16];
    /* the boxes of its links that have an address, as permanent neighbours,
     * of IPv6 too with has6 (ROADMAP N.4) */
    uint32_t     peers[MAX_LINKS];
    uint8_t      peers6[MAX_LINKS][16];
    int          npeers;
    int          stop_grace;                /* seconds the container gets to end, unless a stop says otherwise */
    /* The mount namespace start was run in, where start made the root of a
     * --userns box in one of its own: the monitor goes back to it once init
     * is cloned (M.2); -1: start has no other. */
    int32_t      host_mnt_fd;
    bool         can_restart;               /* the monitor holds restart_fd, a sealed copy of lightbox (M.2) */
    int32_t      restart_fd;
    int          restarts;                  /* the restarts in a row this start is the last of */
    int          privileged;
    int          read_only;
    bool         seccomp_allow;             /* the allow-list profile; false: the deny-list */
};

static uint64_t sigmask_from_signal(int signum) {
    return (signum > 0 && signum <= 64) ? (1ULL << (uint64_t)(signum - 1)) : 0;
}

/* The signals init reads from its signalfd. */
static uint64_t supervisor_signal_mask(void) {
    return sigmask_from_signal(SIGHUP) |
           sigmask_from_signal(SIGINT) |
           sigmask_from_signal(SIGQUIT) |
           sigmask_from_signal(SIGTERM) |
           sigmask_from_signal(SIGCHLD);
}

/* One byte from the command. Anything else: it is gone, or has given up. */
static bool go_received(int32_t fd) {
    char byte;
    return lc_kernel_read_retry(fd, &byte, 1) == 1;
}

static bool report_to_starter(int32_t fd, int32_t what, int32_t status) {
    struct start_report report = { .what = what, .status = status };
    return lc_kernel_write_bytes(fd, &report, sizeof(report)) == (lc_sysret)sizeof(report);
}

/*
 * Close every descriptor from 3 up but the ones listed; -1 lists none. One
 * close_range call for each stretch between them.
 */
static void close_all_but(const int32_t *keep, size_t count) {
    uint32_t from = 3;
    for (;;) {
        /* the lowest listed descriptor that is not below from */
        int32_t next = -1;
        for (size_t i = 0; i < count; i++) {
            if (keep[i] >= (int32_t)from && (next < 0 || keep[i] < next))
                next = keep[i];
        }
        uint32_t last = next < 0 ? ~0U : (uint32_t)next - 1;
        if (last >= from && lc_kernel_close_range(from, last, 0) < 0) {
            /* no close_range here: one at a time, as far as descriptors
             * usually go */
            for (uint32_t fd = from; fd <= last && fd < 4096; fd++)
                lc_kernel_close_file((int32_t)fd);
        }
        if (next < 0)
            return;
        from = (uint32_t)next + 1;
    }
}

/*
 * Every signal's action back to its default, but SIGKILL's and SIGSTOP's,
 * which none can change. An ignored signal is the one action that outlives
 * execve, and whoever ran lightbox may have ignored some: nohup ignores
 * SIGHUP, and a CI runner may ignore SIGPIPE, under which `yes | head` does
 * not end. A box's programs start as they would on a host of their own.
 */
static void signals_to_default(void) {
    for (int32_t sig = 1; sig <= 64; sig++)
        if (sig != LC_SIGKILL && sig != LC_SIGSTOP)
            (void)lc_kernel_reset_signal(sig);
}

/*
 * The first thing init does.
 *
 * Its signals are blocked from here on and read from a signalfd later, each
 * with its default action, whatever the command that started it ignored. The
 * kernel drops a signal sent to a namespace's init that init neither blocks
 * nor handles, and one that arrives while the container is being built, or
 * while its hook runs, has to be acted on. SIGPIPE is blocked so that writing
 * to a command that is gone is an error to act on and nothing else.
 *
 * It leaves the session and the process group of the command that started
 * it. The terminal that command runs on is then not init's: Ctrl-C there, or
 * the terminal closing, signals the command's group and not the container.
 *
 * And it closes what it inherited: every descriptor but its ends of the two
 * pipes, what becomes its standard streams, and for now the command's
 * standard streams, where it reports a container that cannot be built.
 *
 * Then init waits for the command's first byte.
 */
static void init_begin(const struct child_args *ca) {
    uint64_t blocked = supervisor_signal_mask() | sigmask_from_signal(LC_SIGPIPE);
    if (lc_kernel_set_signal_mask(LC_SIG_SETMASK, &blocked, NULL) < 0)
        die("Error: failed to block init's signals");
    signals_to_default();

    /* Init holds descriptors of files on the host: its log, and the record
     * of how it ends. They are init's alone, and a process in the container
     * must not get at them by way of init. Not dumpable, init is nobody's to
     * trace or to look into under /proc but the host's root. Programs that
     * init starts are dumpable again once they are executed. */
    if (lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        die("Error: failed to close init to the processes it will start");

    if (lc_kernel_create_session() < 0)
        die("Error: failed to give init a session of its own");

    /* The command's ends of the pipes and its signalfd first, by name: init
     * would never see the go pipe close while it held the other end itself. */
    lc_kernel_close_file(ca->go_wr);
    lc_kernel_close_file(ca->report_rd);
    if (ca->starter_signals >= 0)
        lc_kernel_close_file(ca->starter_signals);
    /* and the volumes the command took, which build_container attaches */
    /* with a monitor, the pipe the box writes into, which it reads where the
     * monitor is gone, and the pipe that says so (ROADMAP M.3) */
    int32_t keep[8 + MAX_VOLS + MAX_DEVICES + NVIDIA_FILES_MAX] = { ca->go_rd, ca->report_wr, ca->null_fd, ca->log_fd,
                                                                    ca->exit_fd, ca->out_rd, ca->out_wr, ca->life_rd };
    size_t nkeep = 8;
    for (int i = 0; ca->volumes && i < ca->nvolumes; i++)
        keep[nkeep++] = ca->volumes[i].tree;
    /* and the devices', which build_container attaches */
    for (int i = 0; ca->config && ca->dev_trees && i < ca->config->ndevs; i++)
        keep[nkeep++] = ca->dev_trees[i];
    for (int i = 0; ca->nvidia_trees && i < ca->nnvidia; i++)
        keep[nkeep++] = ca->nvidia_trees[i];
    close_all_but(keep, nkeep);

    if (!go_received(ca->go_rd))
        lc_kernel_exit(failure_status);
}

/* Reap every child that has ended. True when the hook was one of them, with
 * how it ended in *hook_status. */
static bool reap_children(int32_t hook_pid, lc_wait_status *hook_status) {
    bool hook_ended = false;
    for (;;) {
        lc_wait_status status;
        lc_result reaped = lc_process_wait_pid(-1, LC_WAIT_NOHANG, &status);
        if (reaped.error || reaped.value <= 0)
            break;
        int32_t pid = (int32_t)reaped.value;
        if (hook_pid > 0 && pid == hook_pid) {
            hook_ended = true;
            *hook_status = status;
        }
    }
    return hook_ended;
}

static void say_with_number(const char *before, int number, const char *after) {
    char digits[16];
    fmt_int(digits, number);
    print_str(STDERR, before);
    print_str(STDERR, digits);
    print_str(STDERR, after);
}

/*
 * --net proxy (ROADMAP 8.6): where its proxy is, for the programs of the
 * init hook and of exec, as HTTP_PROXY, HTTPS_PROXY and NO_PROXY in both
 * spellings, as programs read one or the other. How many it wrote in vars:
 * PROXY_ENV_COUNT, or 0 for another --net. Only where they connect to is
 * the firewall's to keep them to; the variables tell them where that is.
 */
#define PROXY_ENV_COUNT 6
#define PROXY_VAR_MAX   48      /* "HTTPS_PROXY=http://255.255.255.255:65535" and its NUL */
static int proxy_environment(const container_config *config, uint32_t gateway,
                             char vars[PROXY_ENV_COUNT][PROXY_VAR_MAX]) {
    if (!config || config->net != NET_PROXY)
        return 0;
    char url[32] = "http://", address[IPV4_TEXT_MAX], port[8];
    bool cut = false;
    format_ipv4(address, gateway);
    if (config->proxy_login)            /* its relay, on its loopback (ROADMAP N.8) */
        cut = !str_copy(address, "127.0.0.1", sizeof(address));
    else if (config->proxy_addr[0])     /* proxy:<address>:<port> (ROADMAP N.7) */
        cut = !str_copy(address, config->proxy_addr, sizeof(address));
    fmt_int(port, config->proxy_port);
    size_t pos = str_append(url, 7, address, sizeof(url), &cut);
    pos = str_append(url, pos, ":", sizeof(url), &cut);
    str_append(url, pos, port, sizeof(url), &cut);
    static const char *const names[PROXY_ENV_COUNT] = {
        "HTTP_PROXY=", "HTTPS_PROXY=", "http_proxy=", "https_proxy=", "NO_PROXY=", "no_proxy=",
    };
    for (int i = 0; i < PROXY_ENV_COUNT; i++) {
        pos = str_append(vars[i], 0, names[i], PROXY_VAR_MAX, &cut);
        str_append(vars[i], pos, i < 4 ? url : "localhost,127.0.0.1,::1", PROXY_VAR_MAX, &cut);
    }
    return cut ? 0 : PROXY_ENV_COUNT;
}

/*
 * The PATH of the programs of the hook and of exec: Docker's, in its order,
 * with /usr/local, where what is installed from an archive, by pip or by
 * npm -g lands, so that an image made for Docker finds its programs here as
 * it does there (ROADMAP R.6). The host's tools have TOOL_ENV's, which
 * nothing of a container's is in.
 *
 * --gpu with NVIDIA's libraries (ROADMAP G.3): where they are, for the
 * programs of the hook and of exec, as LD_LIBRARY_PATH, and nvidia-smi at
 * the end of PATH; where the start gave them, as NVIDIA_DIR/lib is there.
 */
#define BOX_PATH_ENV     "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#define NVIDIA_PATH_ENV  BOX_PATH_ENV ":" NVIDIA_DIR "/bin"
#define NVIDIA_LIB_ENV   "LD_LIBRARY_PATH=" NVIDIA_DIR "/lib"
static bool nvidia_given(bool gpu) {
    return gpu && lc_file_is_directory(NVIDIA_DIR "/lib").value;
}

/*
 * Run the image's hook as a child of init: its PID, or -1 once the failure
 * has been reported. Like every program lightbox starts it begins with no
 * signal blocked. Init's own descriptors are close-on-exec and do not reach
 * it. Its environment is PATH, HOME and TERM, and where the proxy of a
 * container of --net proxy is.
 */
static bool same_variable(const char *a, const char *b);

static int32_t start_hook(const char *script, const container_config *config, uint32_t gateway) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) {
        say_with_number("Error: cannot start the init hook (fork failed, errno ", (int)-pid, ")\n");
        return -1;
    }
    if (pid == 0) {
        uint64_t no_signals = 0;
        lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);

        const char *a[] = { "/bin/sh", script, NULL };
        static char proxy[PROXY_ENV_COUNT][PROXY_VAR_MAX];
        bool nvidia = nvidia_given(config && config->gpu);
        const char *own[4 + PROXY_ENV_COUNT] = { nvidia ? NVIDIA_PATH_ENV : BOX_PATH_ENV, "HOME=/root", "TERM=xterm" };
        int nown = 3;
        if (nvidia)
            own[nown++] = NVIDIA_LIB_ENV;
        int nproxy = proxy_environment(config, gateway, proxy);
        for (int i = 0; i < nproxy; i++)
            own[nown++] = proxy[i];
        /* lightbox's, but for what the box's create --env replaces, and
         * then the box's (ROADMAP N.6) */
        const char *e[4 + PROXY_ENV_COUNT + MAX_BOX_ENV + 1];
        int n = 0;
        int nbox = config ? config->nenv : 0;
        for (int i = 0; i < nown; i++) {
            bool replaced = false;
            for (int j = 0; j < nbox; j++) {
                if (same_variable(own[i], config->env[j]))
                    replaced = true;
            }
            if (!replaced)
                e[n++] = own[i];
        }
        for (int i = 0; i < nbox; i++)
            e[n++] = config->env[i];
        e[n] = NULL;
        lc_sysret failed = exec_program("/bin/sh", a, e);
        say_with_number("Error: cannot execute /bin/sh for the init hook (errno ", (int)-failed, ")\n");
        lc_kernel_exit(127);
    }
    return (int32_t)pid;
}

static void cleanup_old_root_or_die(void) {
    if (lc_kernel_umount("/.old_root", MNT_DETACH) < 0)
        die("Error: failed to unmount /.old_root");
    if (lc_kernel_unlinkat(AT_FDCWD, "/.old_root", AT_REMOVEDIR) < 0)
        die("Error: failed to remove /.old_root");
    if (lc_file_exists("/.old_root").value)
        die("Error: /.old_root is still reachable after cleanup");
}

/*
 * Where the box's output goes when its monitor is gone (ROADMAP M.3). The
 * monitor writes the log from the pipe that the box writes into, and holds
 * the write end of a pipe whose read end init holds. When that pipe hangs
 * up, the monitor was killed, as root can: init writes the log from then on,
 * from the same pipe, stamped as the monitor wrote it but without its cap,
 * so that the box never waits on a pipe nobody reads. Init's own lines go
 * into the log directly from then on, unstamped, so that init never waits on
 * a pipe that it alone reads.
 */
static struct {
    int32_t life_rd;            /* -1: none, or the monitor is gone */
    int32_t out_rd;             /* -1: none, or at its end */
    int32_t log_fd;
    bool taken;                 /* init writes the log */
    struct log_writer log;
} init_relay = { .life_rd = -1, .out_rd = -1, .log_fd = -1 };

static void init_take_relay(void) {
    lc_kernel_close_file(init_relay.life_rd);
    init_relay.life_rd = -1;
    init_relay.taken = true;
    (void)lc_kernel_duplicate_fd(init_relay.log_fd, STDOUT, 0);
    (void)lc_kernel_duplicate_fd(init_relay.log_fd, STDERR, 0);
    /* where the monitor's last line ended is not known to init, which cannot
     * read the log: its note begins a line of its own */
    init_relay.log = (struct log_writer){ .fd = init_relay.log_fd, .at_line_start = false };
    log_say(&init_relay.log, "the container's monitor is gone; init writes its log from here on, without its cap");
}

static void init_relay_step(void) {
    if (init_relay.taken && init_relay.out_rd >= 0 && log_relay(&init_relay.log, init_relay.out_rd) == LOG_RELAY_END) {
        lc_kernel_close_file(init_relay.out_rd);
        init_relay.out_rd = -1;
    }
}

/* Init's wait: true when its signalfd has something to read, false when ms
 * have gone by first (ms < 0: no limit). The box's output is written
 * meanwhile, where init writes it. */
static bool init_wait(int32_t sfd, int64_t ms) {
    int64_t until = ms >= 0 ? lc_time_monotonic_ms() + ms : 0;
    for (;;) {
        lc_pollfd fds[2] = { { .fd = sfd, .events = POLLIN, .revents = 0 }, { .fd = -1, .events = POLLIN, .revents = 0 } };
        if (init_relay.life_rd >= 0)
            fds[1].fd = init_relay.life_rd;
        else if (init_relay.taken)
            fds[1].fd = init_relay.out_rd;
        lc_timespec wait = { 0, 0 };
        if (ms >= 0) {
            int64_t left = until - lc_time_monotonic_ms();
            if (left > 0)
                wait = (lc_timespec){ .seconds = left / 1000, .nanoseconds = (left % 1000) * 1000000 };
        }
        lc_sysret ready = lc_kernel_ppoll(fds, 2, ms >= 0 ? &wait : NULL, NULL, 0);
        if (ready == -LC_ERR_INTR)
            continue;
        if (ready < 0)
            die("Error: failed to wait for init's signals");
        if (fds[1].revents) {
            if (fds[1].fd == init_relay.life_rd)
                init_take_relay();
            else
                init_relay_step();
        }
        if (fds[0].revents)
            return true;
        if (ms >= 0 && lc_time_monotonic_ms() >= until)
            return false;
    }
}

/*
 * End everything in the container, and return when it has ended or when the
 * grace period is over.
 *
 * kill(-1) reaches every process of the PID namespace but init: the services,
 * what they started, and commands that exec put there. SIGCONT goes with it,
 * so that a stopped process gets to see the SIGTERM. Then init reaps, and
 * asks with the null signal whether anyone is left: its own children end
 * with a SIGCHLD, but a command put there by exec is someone else's child,
 * so init also looks every tenth of a second.
 *
 * Whatever is left when init returns from here dies with it: the kernel kills
 * a PID namespace whose init exits.
 */
static void shut_down(int32_t sfd, int grace_seconds) {
    /* Only ever as the init of a PID namespace, where "every process" is the
     * container. Anywhere else it would be every process of the host that
     * this one may signal. */
    if (lc_kernel_get_process_id() != 1)
        return;

    lc_kernel_send_signal(-1, SIGTERM);
    lc_kernel_send_signal(-1, LC_SIGCONT);

    int64_t deadline = lc_time_monotonic_ms() + (int64_t)grace_seconds * 1000;
    for (;;) {
        lc_wait_status unused;
        (void)reap_children(0, &unused);
        if (lc_kernel_send_signal(-1, 0) == -LC_ERR_SRCH)
            return;

        int64_t left = deadline - lc_time_monotonic_ms();
        if (left <= 0) {
            say_with_number("lightbox: not everything in the container ended within ", grace_seconds,
                            " s of SIGTERM; killing what is left\n");
            return;
        }
        if (init_wait(sfd, left < 100 ? left : 100)) {
            /* a child ended, or someone asks again: either way, look again */
            lc_signal_info si;
            (void)lc_kernel_read_retry(sfd, &si, sizeof(si));
        }
    }
}

/*
 * Init's life: read its signals, reap what dies, and leave when asked to.
 *
 * The hook is one child among the others. Init is here before the hook
 * starts, so a hook that takes long, or never returns, does not leave the
 * container without anyone to reap its processes or to hear a stop. When the
 * hook ends init tells the command how. A hook that fails ends the container,
 * whenever it does.
 *
 * Asked to leave, it first gives the container time to end by itself:
 * stop_grace seconds, or as many as a stop sends along with its SIGTERM.
 *
 * hook_pid is 0 when there is no hook; report_fd is then not used.
 */
/*
 * Init's loop: reap, see the hook end, and shut down when asked or, with
 * --ttl, at the deadline (0: none), when it returns INIT_EXPIRED. Init is
 * what keeps the lifetime: no process of the container can send it a signal
 * it does not handle, trace it or set the clock it reads. It is in the
 * container all the same, and only the host could keep a lifetime from it.
 */
static int supervisor_loop(int32_t sfd, int32_t report_fd, int32_t hook_pid, int stop_grace, int64_t deadline) {
    for (;;) {
        int64_t wait_ms = -1;
        if (deadline) {
            wait_ms = deadline - lc_time_boottime_ms();
            if (wait_ms <= 0) {
                print_str(STDERR, "lightbox: the container's --ttl is over; it stops\n");
                shut_down(sfd, stop_grace);
                return INIT_EXPIRED;
            }
        }
        if (!init_wait(sfd, wait_ms))
            continue;
        lc_signal_info si;
        lc_sysret n = lc_kernel_read_retry(sfd, &si, sizeof(si));
        if (n != (lc_sysret)sizeof(si))
            die("Error: failed to read signalfd");

        switch (si.signal) {
            case SIGCHLD: {
                lc_wait_status hook_status = { 0 };
                if (!reap_children(hook_pid, &hook_status))
                    break;
                hook_pid = 0;

                int code = lc_wait_status_exit_code(&hook_status);
                bool heard = report_to_starter(report_fd, START_HOOK_DONE, code);
                lc_kernel_close_file(report_fd);
                if (code != 0) {
                    /* the command says it when it is still there to be told */
                    if (!heard)
                        say_with_number("lightbox: the init hook failed with exit status ", code,
                                        "; the container stops\n");
                    return 1;
                }
                break;
            }
            case SIGHUP:
            case SIGINT:
            case SIGQUIT:
            case SIGTERM: {
                int grace = stop_grace;
                if (si.signal == SIGTERM && si.code == SI_QUEUE &&
                    si.int_val >= 0 && si.int_val <= SECONDS_MAX)
                    grace = si.int_val;
                shut_down(sfd, grace);
                return 0;
            }
            default:
                break;
        }
    }
}

/*
 * What init does once the container is built: confine itself, tell the
 * command, wait to be put on record, run the hook, and stay as the process
 * everything else in the container descends from.
 */
static int init_main(const struct child_args *ca) {
    /* The sandbox goes on before the hook, so that the hook and everything
     * it starts run inside it. Init itself needs little after this: it runs
     * the hook, reads its signals, reaps and exits. A hook that mounts or
     * configures the network needs a privileged container. */
    if (!ca->privileged)
        apply_sandbox(ca->seccomp_allow);
    /* a lifetime counts from the moment the container is built, on the boot
     * clock, which counts the time suspended too */
    int64_t deadline = ca->config && ca->config->ttl_ms ? lc_time_boottime_ms() + ca->config->ttl_ms : 0;

    uint64_t mask = supervisor_signal_mask();
    lc_sysret sfd = lc_kernel_create_signal_fd(-1, &mask, SFD_CLOEXEC);
    if (sfd < 0)
        die("Error: failed to create signalfd");

    /* Everything that could not be done has been said on the command's
     * stderr. From here on init, and with it the hook and every service, has
     * nothing to read and writes to the container's log: the command's
     * terminal or pipe is the command's again, and a shell that captures its
     * output gets it when the command ends, not when the container does.
     * With a monitor the log is written by the monitor, from a pipe, and no
     * process of the box but init holds the file (ROADMAP M.3). */
    if (ca->out_wr >= 0 && ca->log_fd >= 0 && ca->null_fd >= 0) {
        if (lc_kernel_duplicate_fd(ca->null_fd, STDIN, 0) < 0 ||
            lc_kernel_duplicate_fd(ca->out_wr, STDOUT, 0) < 0 ||
            lc_kernel_duplicate_fd(ca->out_wr, STDERR, 0) < 0)
            die("Error: failed to send the container's output to its log");
        lc_kernel_close_file(ca->null_fd);
        lc_kernel_close_file(ca->out_wr);
        init_relay.life_rd = ca->life_rd;
        init_relay.out_rd = ca->out_rd;
        init_relay.log_fd = ca->log_fd;
    } else if (ca->log_fd >= 0 && ca->null_fd >= 0) {
        if (lc_kernel_duplicate_fd(ca->null_fd, STDIN, 0) < 0 ||
            lc_kernel_duplicate_fd(ca->log_fd, STDOUT, 0) < 0 ||
            lc_kernel_duplicate_fd(ca->log_fd, STDERR, 0) < 0)
            die("Error: failed to send the container's output to its log");
        lc_kernel_close_file(ca->null_fd);
        lc_kernel_close_file(ca->log_fd);
    }

    /* Without a command to hear this, or without its answer, no record names
     * this container: it must not run anything. */
    if (!report_to_starter(ca->report_wr, START_READY, 0) || !go_received(ca->go_rd))
        lc_kernel_exit(failure_status);
    lc_kernel_close_file(ca->go_rd);

    int32_t hook_pid = 0;
    if (ca->hook && lc_file_exists(ca->hook).value) {
        hook_pid = start_hook(ca->hook, ca->config, ca->gateway);
        if (hook_pid < 0) {
            (void)report_to_starter(ca->report_wr, START_HOOK_DONE, 126);
            return 1;
        }
    } else {
        (void)report_to_starter(ca->report_wr, START_HOOK_DONE, 0);
        lc_kernel_close_file(ca->report_wr);
    }

    int code = supervisor_loop((int32_t)sfd, ca->report_wr, hook_pid, ca->stop_grace, deadline);
    init_relay_step();      /* what is in the pipe when init writes the log and ends */
    return code;
}

static int open_target_path(int target_pid, const char *suffix) {
    char path[64];
    if (!proc_pid_path(path, sizeof(path), target_pid, suffix))
        return -1;
    return (int)lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0);
}

/*
 * IPv6 in the network namespace of a process, for the interfaces it has and
 * the ones it gets, before eth0 is there.
 *
 * Off, for a box without --ipv6: it gets an IPv4 address and IPv4 firewall
 * rules; left on, IPv6 would give its interface a link-local address by
 * itself, and a way to its neighbours that none of those rules cover.
 *
 * On, for a box of --ipv6 (ROADMAP N.3): the address init gives eth0 and
 * nothing else. No router advertisement is taken, so no other box, nor one
 * of --privileged, can give it a route or a prefix; no address is made of a
 * prefix or a temporary one; no redirect is taken; none is solicited; and
 * no duplicate detection, which lightbox's addresses need none of and which
 * would hold an address back for a second.
 *
 * And of IPv4, for every box: no redirect taken, as of IPv6, so that a box
 * that it is linked to cannot send its packets another way in the gateway's
 * name (ROADMAP N.4). The kernel takes a redirect where either the setting of
 * all or that of the interface is on: both off, eth0's by default's.
 *
 * The settings are read and written through /proc/sys of whoever asks, so a
 * child joins the namespace and writes them there. 0, or -1.
 */
static int netns_ipv6(int target_pid, bool on) {
    lc_sysret child = lc_kernel_fork();
    if (child < 0)
        return -1;

    if (child == 0) {
        int fd = open_target_path(target_pid, "/ns/net");
        if (fd < 0 || lc_kernel_setns(fd, CLONE_NEWNET) < 0)
            lc_kernel_exit(failure_status);
        if (write_text("/proc/sys/net/ipv4/conf/all/accept_redirects", "0", 0, LC_FILE_WRITE_EXISTING).error ||
            write_text("/proc/sys/net/ipv4/conf/default/accept_redirects", "0", 0, LC_FILE_WRITE_EXISTING).error)
            lc_kernel_exit(failure_status);
        if (!lc_file_exists("/proc/sys/net/ipv6/conf").value)
            lc_kernel_exit(on ? failure_status : 0);   /* without IPv6 there is nothing to switch off */
        static const char *const off[] = { "disable_ipv6=1" };
        static const char *const settings[] = {
            "accept_ra=0", "autoconf=0", "accept_redirects=0", "router_solicitations=0", "accept_dad=0",
            "use_tempaddr=0", "disable_ipv6=0",
        };
        const char *const *list = on ? settings : off;
        size_t count = on ? sizeof(settings) / sizeof(settings[0]) : 1;
        for (int which = 0; which < 2; which++) {
            for (size_t i = 0; i < count; i++) {
                char path[96], value[4];
                size_t eq = 0;
                while (list[i][eq] != '=')
                    eq++;
                bool cut = false;
                size_t pos = str_append(path, 0, which ? "/proc/sys/net/ipv6/conf/default/"
                                                       : "/proc/sys/net/ipv6/conf/all/", sizeof(path), &cut);
                if (pos + eq >= sizeof(path))
                    lc_kernel_exit(failure_status);
                lc_bytes_copy(path + pos, list[i], eq);
                path[pos + eq] = '\0';
                str_append(value, 0, list[i] + eq + 1, sizeof(value), &cut);
                if (cut || write_text(path, value, 0, LC_FILE_WRITE_EXISTING).error)
                    lc_kernel_exit(failure_status);
            }
        }
        lc_kernel_exit(0);
    }

    lc_wait_status status;
    if (wait_child((int32_t)child, &status) < 0)
        return -1;
    return lc_wait_status_exit_code(&status) == 0 ? 0 : -1;
}

static void require_setns_fd(int fd, int nstype, const char *name) {
    if (lc_kernel_setns(fd, nstype) < 0)
        die2("Error: failed to join namespace: ", name);
}

/* ─── exec: who the command runs as ─────────────────────────────────────── */

#define USER_NAME_MAX     255
#define MAX_EXEC_GROUPS   64
#define MAX_EXEC_ENV      64
/* An account file is read to its end, but not without end. */
#define ACCOUNT_FILE_MAX  (16u * 1024 * 1024)

enum exec_as { AS_ROOT, AS_NAME, AS_ID };

/* What exec was asked for. */
struct exec_request {
    enum exec_as as;
    const char  *user;                  /* AS_NAME */
    const char  *user_text;             /* --user as given, or NULL */
    int          uid, gid;              /* AS_ID; gid is -1 when only a uid was given */
    const char  *env[MAX_EXEC_ENV];     /* --env, in the order given */
    int          nenv;
    const char  *workdir;               /* --workdir, the box's workdir=, or NULL */
    const char  *workdir_text;          /* --workdir as given, or NULL */
    int64_t      timeout_ms;            /* --timeout, or 0 */
    const char  *timeout_text;          /* as it was given */
    int64_t      keeper_deadline;       /* with --timeout: when the worker ends it, the caller failing */
    int32_t      caller_fd;             /* with --timeout: a pidfd of the process that ran exec */
    const char  *term;                  /* the caller's TERM, or NULL */
    const char  *proxy[PROXY_ENV_COUNT];    /* --net proxy: where its proxy is */
    int          nproxy;
    const char  *box_env[MAX_BOX_ENV];      /* create's --env: the box's own, which --env replaces */
    int          nbox_env;
    bool         gpu;                       /* --gpu: NVIDIA's libraries named where the start gave them */
    const char *const *argv;            /* the command, NULL at its end */
};

/* Who the command runs as, once the container's own files have been asked. */
struct identity {
    int      uid, gid;
    char     name[USER_NAME_MAX + 1];   /* empty: no account has this uid */
    char     home[MAX_PATH];
    uint32_t groups[MAX_EXEC_GROUPS];
    int      ngroups;
};

/* A uid or a gid as text: digits and nothing else, and a number that a
 * process can have. "0x10" is not 0, "1000:" has no gid, and eleven nines
 * are not whatever they wrap around to. */
static bool parse_id(const char *text, size_t len, int *out) {
    if (len == 0 || len > 10)
        return false;
    int64_t value = 0;
    for (size_t i = 0; i < len; i++) {
        if (text[i] < '0' || text[i] > '9')
            return false;
        value = value * 10 + (text[i] - '0');
    }
    if (value > INT32_MAX)
        return false;
    *out = (int)value;
    return true;
}

/* --user: uid, uid:gid, or a name. A value that begins with a digit is
 * numbers and must be nothing but numbers. */
static bool parse_user_spec(const char *spec, struct exec_request *req) {
    size_t len = lc_string_length(spec);
    if (len == 0)
        return false;

    if (spec[0] >= '0' && spec[0] <= '9') {
        size_t uid_len = 0;
        while (uid_len < len && spec[uid_len] != ':')
            uid_len++;
        req->gid = -1;
        if (!parse_id(spec, uid_len, &req->uid))
            return false;
        if (uid_len < len && !parse_id(spec + uid_len + 1, len - uid_len - 1, &req->gid))
            return false;
        req->as = AS_ID;
        return true;
    }

    if (len > USER_NAME_MAX)
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)spec[i];
        if (c <= ' ' || c == 127 || c == ':' || c == '/')
            return false;
    }
    req->as = AS_NAME;
    req->user = spec;
    return true;
}

/* A file read a byte at a time, through a buffer. */
struct reader {
    int32_t  fd;
    size_t   len, pos;
    uint64_t total;
    char     buf[4096];
};

/*
 * Open one of a container's account files. The container decides what is at
 * that path, so only a regular file will do: a pipe would never end, and a
 * device could say anything for ever.
 */
static bool reader_open(struct reader *r, const char *path) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0);
    if (fd < 0)
        return false;
    lc_file_info stx;
    if (lc_file_stat_fd((int32_t)fd, &stx).error ||
        stx.type != LC_DT_REG) {
        lc_kernel_close_file((int32_t)fd);
        return false;
    }
    r->fd = (int32_t)fd;
    r->len = r->pos = 0;
    r->total = 0;
    return true;
}

/* The next byte, or -1 at the end of the file or of what will be read of it. */
static int reader_next(struct reader *r) {
    if (r->pos == r->len) {
        if (r->total >= ACCOUNT_FILE_MAX)
            return -1;
        lc_sysret n = lc_kernel_read_retry(r->fd, r->buf, sizeof(r->buf));
        if (n <= 0)
            return -1;
        r->len = (size_t)n;
        r->pos = 0;
        r->total += (uint64_t)n;
    }
    return (unsigned char)r->buf[r->pos++];
}

/* One field of the line being read: kept while it fits, and marked when it
 * does not, so that a field that was cut is never taken for a shorter one. */
struct field {
    char  *buf;
    size_t size, len;
    bool   cut;
};

static void field_add(struct field *f, int c) {
    if (f->len + 1 < f->size)
        f->buf[f->len++] = (char)c;
    else
        f->cut = true;
}

struct account {
    char name[USER_NAME_MAX + 1];
    int  uid, gid;
    char home[MAX_PATH];
};

/*
 * The first line of a passwd file with this name or, when want_name is NULL,
 * this uid: name:password:uid:gid:comment:home[:shell]. The file is read to
 * its end, a line of any length is one line, and a line that is short of a
 * field, or whose numbers are not numbers, is not an account.
 */
static bool find_account(const char *passwd_path, const char *want_name, int want_uid,
                         struct account *out) {
    struct reader r;
    if (!reader_open(&r, passwd_path))
        return false;

    bool found = false;
    char uid_text[12], gid_text[12];
    for (bool more = true; more && !found; ) {
        struct field name = { out->name, sizeof(out->name), 0, false };
        struct field uid  = { uid_text, sizeof(uid_text), 0, false };
        struct field gid  = { gid_text, sizeof(gid_text), 0, false };
        struct field home = { out->home, sizeof(out->home), 0, false };
        int index = 0;
        for (;;) {
            int c = reader_next(&r);
            if (c < 0) {
                more = false;
                break;
            }
            if (c == '\n')
                break;
            if (c == ':') {
                index++;
                continue;
            }
            switch (index) {
                case 0: field_add(&name, c); break;
                case 2: field_add(&uid, c); break;
                case 3: field_add(&gid, c); break;
                case 5: field_add(&home, c); break;
                default: break;
            }
        }
        if (index < 5 || name.len == 0 || name.cut || uid.cut || gid.cut || home.cut)
            continue;
        out->name[name.len] = '\0';
        out->home[home.len] = '\0';
        if (!parse_id(uid_text, uid.len, &out->uid) || !parse_id(gid_text, gid.len, &out->gid))
            continue;
        found = want_name ? streq(out->name, want_name) : out->uid == want_uid;
    }
    lc_kernel_close_file(r.fd);
    return found;
}

/*
 * The groups a group file lists this user in, other than the primary one:
 * name:password:gid:member,member,... The members are compared as they are
 * read, so a group may have any number of them. How many groups, or -1 when
 * they are more than max.
 */
static int find_groups(const char *group_path, const char *user, int primary_gid,
                       uint32_t *out, int max) {
    struct reader r;
    if (!reader_open(&r, group_path))
        return 0;

    size_t user_len = lc_string_length(user);
    int count = 0;
    char gid_text[12];
    for (bool more = true; more; ) {
        struct field gid = { gid_text, sizeof(gid_text), 0, false };
        int index = 0;
        size_t at = 0;              /* how much of the member being read has matched */
        bool differs = false, member = false;
        for (;;) {
            int c = reader_next(&r);
            if (c < 0) {
                more = false;
                break;
            }
            if (c == '\n')
                break;
            if (c == ':' && index < 3) {
                index++;
                continue;
            }
            if (index == 2) {
                field_add(&gid, c);
            } else if (index == 3) {
                if (c == ',') {
                    if (!differs && at == user_len)
                        member = true;
                    at = 0;
                    differs = false;
                } else {
                    if (at >= user_len || user[at] != (char)c)
                        differs = true;
                    at++;
                }
            }
        }
        if (index == 3 && !differs && at == user_len)
            member = true;          /* the last name on the line */

        int id;
        if (!member || gid.cut || !parse_id(gid_text, gid.len, &id) || id == primary_gid)
            continue;
        bool listed = false;
        for (int i = 0; i < count; i++) {
            if (out[i] == (uint32_t)id)
                listed = true;
        }
        if (listed)
            continue;
        if (count == max) {
            count = -1;
            break;
        }
        out[count++] = (uint32_t)id;
    }
    lc_kernel_close_file(r.fd);
    return count;
}

/*
 * Who the command runs as: the request, completed from the container's own
 * passwd and group files. Called with the container's root as this process's
 * root, so the two paths, and any link in them, stay inside the container.
 *
 * The supplementary groups are always decided here: the ones the container
 * gives the user, and none for a uid it has no account for. What groups the
 * person who typed the command is in on the host has nothing to do with it.
 */
static void resolve_identity(const struct exec_request *req, const char *passwd_path,
                             const char *group_path, struct identity *id) {
    struct account account;
    bool known = false;

    switch (req->as) {
        case AS_NAME:
            known = find_account(passwd_path, req->user, 0, &account);
            if (!known)
                die2("Error: user not found in container: ", req->user);
            id->uid = account.uid;
            id->gid = account.gid;
            break;
        case AS_ID:
            known = find_account(passwd_path, NULL, req->uid, &account);
            id->uid = req->uid;
            id->gid = req->gid >= 0 ? req->gid : (known ? account.gid : req->uid);
            break;
        case AS_ROOT:
        default:
            known = find_account(passwd_path, NULL, 0, &account);
            id->uid = 0;
            id->gid = known ? account.gid : 0;
            break;
    }

    id->name[0] = '\0';
    id->home[0] = '\0';
    id->ngroups = 0;
    if (known) {
        if (!str_copy(id->name, account.name, sizeof(id->name)) ||
            !str_copy(id->home, account.home, sizeof(id->home)))
            die("Error: the account's name or home directory is too long");
        id->ngroups = find_groups(group_path, id->name, id->gid, id->groups, MAX_EXEC_GROUPS);
        if (id->ngroups < 0)
            die2("Error: the container lists more than " STRINGIFY(MAX_EXEC_GROUPS) " groups for user ", id->name);
    }
}

/* Take the identity on: the groups first, while there is the right to. */
static void become(const struct identity *id) {
    if (lc_kernel_setgroups((size_t)id->ngroups, id->groups) < 0)
        die("Error: failed to set supplementary groups for exec");
    if (lc_kernel_setgid(id->gid) < 0)
        die("Error: failed to setgid for exec");
    if (lc_kernel_setuid(id->uid) < 0)
        die("Error: failed to setuid for exec");
}

/* ─── exec: the command and its environment ─────────────────────────────── */

/* Do two "KEY=VALUE" strings set the same variable? */
static bool same_variable(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] && a[i] != '=' && a[i] == b[i])
        i++;
    return a[i] == '=' && b[i] == '=';
}

[[noreturn]] static void exec_failed(const char *before, const char *what, int exit_code) {
    print_str(STDERR, "Error: ");
    print_str(STDERR, before);
    print_str(STDERR, what);
    lc_print_char(STDERR, '\n');
    lc_kernel_exit(exit_code);
}

/*
 * Execute a command as a shell would find it: a name with a slash is a path,
 * and any other is looked for in each directory of PATH. Does not return: on
 * failure it says why and exits with what a shell exits with, 127 for a
 * command that is not there and 126 for one that cannot be run.
 */
[[noreturn]] static void exec_command(const char *const argv[], const char *const envp[]) {
    const char *command = argv[0];

    bool is_path = false;
    for (const char *p = command; *p; p++) {
        if (*p == '/')
            is_path = true;
    }
    if (is_path) {
        lc_sysret failed = exec_program(command, argv, envp);
        exec_failed(failed == -LC_ERR_NOENT || failed == -LC_ERR_NOTDIR ? "no such command: " : "cannot execute: ",
                    command, failed == -LC_ERR_NOENT || failed == -LC_ERR_NOTDIR ? 127 : 126);
    }

    const char *path = "";
    for (int i = 0; envp[i]; i++) {
        if (same_variable(envp[i], "PATH="))
            path = envp[i] + 5;
    }

    bool was_there = false;         /* found somewhere, and not allowed or not a program */
    size_t command_len = lc_string_length(command);
    for (const char *dir = path; *dir; ) {
        size_t dir_len = 0;
        while (dir[dir_len] && dir[dir_len] != ':')
            dir_len++;

        char candidate[MAX_PATH];
        /* an empty entry would mean the directory the command is run from:
         * not something to look in on a container's behalf */
        if (dir_len > 0 && dir_len + 1 + command_len < sizeof(candidate)) {
            lc_bytes_copy(candidate, dir, dir_len);
            candidate[dir_len] = '/';
            lc_bytes_copy(candidate + dir_len + 1, command, command_len + 1);
            lc_sysret failed = exec_program(candidate, argv, envp);
            if (failed != -LC_ERR_NOENT && failed != -LC_ERR_NOTDIR)
                was_there = true;
        }

        dir += dir_len;
        if (*dir == ':')
            dir++;
    }
    exec_failed(was_there ? "cannot execute: " : "command not found: ", command, was_there ? 126 : 127);
}

/*
 * Run the command of a request as the identity that was resolved for it: its
 * environment, its directory, and the command itself. Does not return.
 *
 * The environment is PATH, HOME, TERM, and USER and LOGNAME for a uid that
 * has a name, and with --net proxy where its proxy is; --env adds to it and
 * replaces what it names, the later of two for the same variable winning.
 */
[[noreturn]] static void run_command(const struct exec_request *req, const struct identity *id) {
    bool cut = false;
    char home_env[MAX_PATH + 6] = "HOME=";
    if (id->home[0])
        str_append(home_env, 5, id->home, sizeof(home_env), &cut);
    else
        str_append(home_env, 5, id->uid > 0 ? "/" : "/root", sizeof(home_env), &cut);

    char user_env[USER_NAME_MAX + 6] = "USER=";
    char logname_env[USER_NAME_MAX + 9] = "LOGNAME=";
    const char *name = id->name[0] ? id->name : (id->uid == 0 ? "root" : "");
    str_append(user_env, 5, name, sizeof(user_env), &cut);
    str_append(logname_env, 8, name, sizeof(logname_env), &cut);

    char term_env[80] = "TERM=";
    str_append(term_env, 5, req->term ? req->term : "xterm", sizeof(term_env), &cut);
    if (cut)
        die("Error: the command's environment does not fit");

    const char *base[6 + PROXY_ENV_COUNT];
    int nbase = 0;
    bool nvidia = nvidia_given(req->gpu);
    base[nbase++] = nvidia ? NVIDIA_PATH_ENV : BOX_PATH_ENV;
    if (nvidia)
        base[nbase++] = NVIDIA_LIB_ENV;
    base[nbase++] = home_env;
    base[nbase++] = term_env;
    if (name[0]) {
        base[nbase++] = user_env;
        base[nbase++] = logname_env;
    }
    for (int i = 0; i < req->nproxy; i++)
        base[nbase++] = req->proxy[i];

    /* lightbox's own, then the box's of create --env, then this exec's
     * --env: a later one of a variable replaces an earlier (ROADMAP N.6) */
    const char *envp[6 + PROXY_ENV_COUNT + MAX_BOX_ENV + MAX_EXEC_ENV + 1];
    int n = 0;
    for (int i = 0; i < nbase; i++) {
        bool replaced = false;
        for (int j = 0; j < req->nbox_env; j++) {
            if (same_variable(base[i], req->box_env[j]))
                replaced = true;
        }
        for (int j = 0; j < req->nenv; j++) {
            if (same_variable(base[i], req->env[j]))
                replaced = true;
        }
        if (!replaced)
            envp[n++] = base[i];
    }
    for (int i = 0; i < req->nbox_env; i++) {
        bool replaced = false;
        for (int j = 0; j < req->nenv; j++) {
            if (same_variable(req->box_env[i], req->env[j]))
                replaced = true;
        }
        if (!replaced)
            envp[n++] = req->box_env[i];
    }
    for (int i = 0; i < req->nenv; i++) {
        bool replaced = false;
        for (int j = i + 1; j < req->nenv; j++) {
            if (same_variable(req->env[i], req->env[j]))
                replaced = true;
        }
        if (!replaced)
            envp[n++] = req->env[i];
    }
    envp[n] = NULL;

    if (req->workdir && lc_kernel_chdir(req->workdir) < 0)
        exec_failed("cannot change to directory: ", req->workdir, 126);

    exec_command(req->argv, envp);
}

/*
 * exec's options, from argv[first] to where the command begins. Returns the
 * index of the command's first word, which is argc when there is none. Ends
 * the process on an option it does not know, a value that is missing, or one
 * that is malformed.
 */
static int parse_exec_options(int argc, char **argv, int first, struct exec_request *req) {
    int i = first;
    for (; i < argc; i++) {
        const char *arg = argv[i];
        if (streq(arg, "--"))
            return i + 1;
        if (arg[0] != '-')
            break;

        bool user = streq(arg, "--user") || streq(arg, "-u");
        bool env = streq(arg, "--env") || streq(arg, "-e");
        bool workdir = streq(arg, "--workdir") || streq(arg, "-w");
        bool timeout = streq(arg, "--timeout");
        if (!user && !env && !workdir && !timeout) {
            print_str(STDERR, "Error: unknown option: ");
            print_str(STDERR, arg);
            print_str(STDERR, "\nA command that begins with a dash goes after --.\n");
            lc_kernel_exit(failure_status);
        }
        const char *value = option_value(argc, argv, &i);

        if (timeout) {
            if (!parse_duration_ms(value, &req->timeout_ms))
                die2("Error: --timeout takes a duration above 0 and up to 365d, such as 30s, 5m or 1.5h: ", value);
            req->timeout_text = value;
        } else if (user) {
            if (!parse_user_spec(value, req))
                die2("Error: --user takes a name, a uid or uid:gid, and this is none of them: ", value);
            req->user_text = value;
        } else if (env) {
            size_t eq = 0;
            while (value[eq] && value[eq] != '=')
                eq++;
            if (eq == 0 || value[eq] != '=')
                die2("Error: --env takes KEY=VALUE: ", value);
            if (req->nenv == MAX_EXEC_ENV)
                die("Error: more than " STRINGIFY(MAX_EXEC_ENV) " --env options");
            req->env[req->nenv++] = value;
        } else {
            if (value[0] != '/')
                die2("Error: --workdir takes an absolute path: ", value);
            req->workdir = value;
            req->workdir_text = value;
        }
    }
    return i;
}

/* A TERM worth passing into a container: a short name of ordinary characters. */
static bool term_is_plain(const char *term) {
    size_t len = lc_string_length(term);
    if (len == 0 || len > 64)
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = term[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '_' || c == '.' || c == '+';
        if (!ok)
            return false;
    }
    return true;
}

/* ─── exec: a binary the container cannot write to ──────────────────────── */

/*
 * A process that enters a container is, to the container, one of its own:
 * until it executes the command, it is this binary, and a file that is being
 * executed can be reached by other processes through /proc/<pid>/exe. So exec
 * does not enter a container as the installed binary. It first executes
 * itself again from a copy that nothing can write to:
 *
 *   a sealed memfd    a copy in memory, whose seals forbid writing, growing
 *                     and shrinking, and forbid taking the seals off;
 *   a read-only mount where the kernel is set to refuse executable memfds
 *                     (vm.memfd_noexec = 2): the binary itself, seen through
 *                     a mount of its own that is read-only.
 *
 * runc has done the same since CVE-2019-5736. If neither can be had, exec
 * does not run.
 */
#define SELF_SEALS (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)

/* what main was given: exec passes it on when it executes itself again */
static char **caller_argv;
static char **caller_env;
/* --config's path among them, wherever it stood before the command, or NULL:
 * what a monitor starts its box again with */
static char *caller_config;

/* Does this process run from a file that cannot be written to? */
static bool runs_sealed(void) {
    lc_sysret fd = lc_kernel_open_file("/proc/self/exe", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return false;
    lc_sysret seals = lc_kernel_fcntl((int32_t)fd, F_GET_SEALS, 0);
    lc_kernel_close_file((int32_t)fd);
    if (seals >= 0 && (seals & SELF_SEALS) == SELF_SEALS)
        return true;

    /* or through a read-only mount: what the path of the running binary
     * says about its mount is what holds for anyone who reaches it there */
    lc_statfs fs;
    return lc_kernel_statfs("/proc/self/exe", &fs) >= 0 && (fs.flags & ST_RDONLY);
}

/* A sealed copy of this binary in memory: a descriptor to execute, or a
 * negative errno. */
static lc_sysret sealed_copy(void) {
    lc_sysret self = lc_kernel_open_file("/proc/self/exe", O_RDONLY | O_CLOEXEC, 0);
    if (self < 0)
        return self;

    lc_sysret copy = lc_kernel_memfd_create("lightbox", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC);
    if (copy == -LC_ERR_INVAL)     /* a kernel from before the flag */
        copy = lc_kernel_memfd_create("lightbox", MFD_CLOEXEC | MFD_ALLOW_SEALING);

    lc_sysret rc = copy;
    while (rc >= 0) {
        static char block[65536];
        lc_sysret n = lc_kernel_read_retry((int32_t)self, block, sizeof(block));
        if (n == 0)
            break;
        rc = n < 0 ? n : lc_kernel_write_all((int32_t)copy, block, (size_t)n);
        if (rc >= 0 && rc != n)
            rc = -LC_ERR_INVAL;
    }
    if (rc >= 0)
        rc = lc_kernel_fcntl((int32_t)copy, F_ADD_SEALS, SELF_SEALS);
    lc_kernel_close_file((int32_t)self);
    if (rc < 0) {
        if (copy >= 0)
            lc_kernel_close_file((int32_t)copy);
        return rc;
    }
    return copy;
}

/* This binary on a mount of its own, made read-only: a descriptor to
 * execute, or a negative errno. */
static lc_sysret readonly_clone(void) {
    lc_sysret tree = lc_kernel_open_tree(AT_FDCWD, "/proc/self/exe", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
    if (tree < 0)
        return tree;
    lc_mount_attr attr = { .set = MOUNT_ATTR_RDONLY };
    lc_sysret rc = lc_kernel_mount_setattr((int32_t)tree, "", AT_EMPTY_PATH, &attr, sizeof(attr));
    if (rc < 0) {
        lc_kernel_close_file((int32_t)tree);
        return rc;
    }
    return tree;
}

/*
 * Would executing this descriptor be refused for what it is? A memfd that is
 * not allowed to be executed is refused at execve, not before, so the only
 * way to know without executing is to ask the setting that decides.
 */
static bool memfd_exec_refused(void) {
    char value[8];
    return read_file("/proc/sys/vm/memfd_noexec", value, sizeof(value)) > 0 && value[0] == '2';
}

seal_method exec_seal_method(void) {
    lc_sysret fd = memfd_exec_refused() ? -LC_ERR_ACCES : sealed_copy();
    if (fd >= 0) {
        lc_kernel_close_file((int32_t)fd);
        return SEAL_MEMFD;
    }
    fd = readonly_clone();
    if (fd >= 0) {
        lc_kernel_close_file((int32_t)fd);
        return SEAL_READONLY;
    }
    return SEAL_NONE;
}

/* The mark, in the environment, of a process that has executed itself once. */
#define SEALED_MARK "LIGHTBOX_EXEC_SEALED=1"

/*
 * Make sure this process runs from a file that cannot be written to, by
 * executing itself again from one if it does not. Returns in the process
 * that does; ends the process when no such file can be had.
 */
static void run_sealed(void) {
    if (runs_sealed()) {
        /* executed through a descriptor, a process is named after the
         * descriptor's number: give it its name back */
        lc_kernel_prctl(PR_SET_NAME, (uint64_t)(uintptr_t)"lightbox", 0, 0, 0);
        return;
    }

    /* Once is enough: a second arrival here means that the copy was executed
     * and still does not look sealed, and trying again would not end. */
    if (env_get(caller_env, "LIGHTBOX_EXEC_SEALED"))
        die("Error: exec runs from a copy of lightbox, and cannot tell that the copy is one that cannot be written to");

    static char *env[256];
    size_t n = 0;
    for (; caller_env && caller_env[n] && n < 254; n++)
        env[n] = caller_env[n];
    static char mark[] = SEALED_MARK;
    env[n++] = mark;
    env[n] = NULL;

    lc_sysret failed = -LC_ERR_ACCES;
    if (!memfd_exec_refused()) {
        lc_sysret copy = sealed_copy();
        failed = copy;
        if (copy >= 0) {
            failed = lc_kernel_execveat((int32_t)copy, "", caller_argv, env, AT_EMPTY_PATH);
            lc_kernel_close_file((int32_t)copy);
        }
    }
    lc_sysret clone = readonly_clone();
    if (clone >= 0)
        failed = lc_kernel_execveat((int32_t)clone, "", caller_argv, env, AT_EMPTY_PATH);

    say_with_number("Error: exec enters a container only from a copy of lightbox that the container cannot\n"
                    "write to, and could not make one here (errno ", (int)-failed,
                    "). lightbox doctor says more.\n");
    lc_kernel_exit(failure_status);
}

/* ─── exec: the command's standard streams ──────────────────────────────── */

/*
 * A command in a container does not get a terminal of the host's. Whoever
 * holds a terminal can read what is typed on it and write what is shown on
 * it, and a container's command is not to have that over the terminal of the
 * person who started it. So what the command gets depends on what lightbox
 * itself was given:
 *
 *   stdin and stdout are both a terminal
 *       a terminal of its own: a pseudo-terminal of the container's devpts,
 *       as its controlling terminal and its three streams. The caller's
 *       terminal is put into raw mode, and lightbox carries the bytes both
 *       ways and passes on the window's size when it changes.
 *   some of the three are a terminal
 *       a pipe in the place of each that is, which lightbox reads or fills;
 *       the others as they are.
 *   none is
 *       all three as they are: files, pipes, /dev/null.
 *
 * In every case the command leads a session of its own, so no signal that a
 * terminal sends to lightbox's process group reaches it by itself. lightbox
 * passes on the ones that ask a command to end.
 */

/* One direction of what lightbox carries: from a descriptor to a descriptor,
 * with what has been read and not yet written in between. */
struct channel {
    int32_t from, to;
    bool    reading;            /* from has not come to its end */
    bool    close_at_end;       /* to is a pipe of the command's: its end is the command's end of input */
    size_t  have, sent;
    char    buf[4096];
};

struct exec_streams {
    int32_t command_fd[3];      /* what the command gets as 0, 1 and 2; -1: lightbox's own */
    int32_t terminal;           /* >= 0: the command's end of the pseudo-terminal */
    int32_t master;             /* >= 0: lightbox's end of it */
    int     nchannels;
    struct channel channels[3];
};

static bool is_terminal(int32_t fd) {
    lc_termios modes;
    return lc_kernel_device_control(fd, TCGETS, &modes) >= 0;
}

/* The modes of a terminal that passes every byte on as it is and leaves
 * every key to the other side: what cfmakeraw makes of them. */
static void make_raw(lc_termios *modes) {
    modes->input_flags &= ~(uint32_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR |
                                      ICRNL | IXON);
    modes->output_flags &= ~(uint32_t)OPOST;
    modes->local_flags &= ~(uint32_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    modes->control_flags &= ~(uint32_t)(CSIZE | PARENB);
    modes->control_flags |= CS8;
    modes->control_characters[VMIN] = 1;
    modes->control_characters[VTIME] = 0;
}

static void copy_window_size(int32_t from, int32_t to) {
    lc_winsize size;
    if (lc_kernel_device_control(from, TIOCGWINSZ, &size) >= 0)
        lc_kernel_device_control(to, TIOCSWINSZ, &size);
}

static void set_nonblocking(int32_t fd, bool on) {
    lc_sysret flags = lc_kernel_fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void)lc_kernel_fcntl(fd, F_SETFL, on ? ((uint64_t)flags | O_NONBLOCK) : ((uint64_t)flags & ~(uint64_t)O_NONBLOCK));
}

static struct channel *add_channel(struct exec_streams *st, int32_t from, int32_t to, bool close_at_end) {
    struct channel *c = &st->channels[st->nchannels++];
    c->from = from;
    c->to = to;
    c->reading = true;
    c->close_at_end = close_at_end;
    c->have = c->sent = 0;
    return c;
}

/*
 * Decide what the command gets, and make it. ptmx is the container's
 * /dev/pts/ptmx, by a path that is looked up with the container's root as
 * the root; the command's end of the pseudo-terminal is opened from the
 * descriptor of lightbox's end, by no path at all. The terminal is given to
 * the user the command runs as, the way a login gives a terminal to its user.
 */
static void prepare_streams(struct exec_streams *st, const char *ptmx, int uid, int gid) {
    st->command_fd[0] = st->command_fd[1] = st->command_fd[2] = -1;
    st->terminal = st->master = -1;
    st->nchannels = 0;

    bool tty[3] = { is_terminal(STDIN), is_terminal(STDOUT), is_terminal(STDERR) };

    if (tty[0] && tty[1]) {
        lc_sysret master = lc_kernel_open_file(ptmx, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC, 0);
        int unlocked = 0;
        if (master < 0 || lc_kernel_device_control((int32_t)master, TIOCSPTLCK, &unlocked) < 0)
            die2("Error: the container has no pseudo-terminals to give the command one from: ", ptmx);
        lc_sysret terminal = lc_kernel_device_control((int32_t)master, TIOCGPTPEER,
                                                      (void *)(uintptr_t)(O_RDWR | O_NOCTTY | O_CLOEXEC));
        if (terminal < 0)
            die("Error: failed to open the command's terminal");
        (void)lc_kernel_fchownat((int32_t)terminal, "", (uint32_t)uid, (uint32_t)gid, AT_EMPTY_PATH);
        copy_window_size(STDIN, (int32_t)master);

        st->master = (int32_t)master;
        st->terminal = (int32_t)terminal;
        st->command_fd[0] = st->command_fd[1] = st->command_fd[2] = (int32_t)terminal;
        add_channel(st, STDIN, (int32_t)master, false);
        add_channel(st, (int32_t)master, STDOUT, false);
        return;
    }

    for (int i = 0; i < 3; i++) {
        if (!tty[i])
            continue;
        int32_t ends[2];
        if (lc_kernel_create_pipe(ends, O_CLOEXEC) < 0)
            die("Error: failed to make a pipe for the command");
        if (i == STDIN) {
            /* typed on the terminal, read by the command */
            st->command_fd[i] = ends[0];
            set_nonblocking(ends[1], true);
            add_channel(st, STDIN, ends[1], true);
        } else {
            /* written by the command, shown on the terminal */
            st->command_fd[i] = ends[1];
            set_nonblocking(ends[0], true);
            add_channel(st, ends[0], i, false);
        }
    }
}

/*
 * In the command's process, before anything else: no signal held back or
 * ignored, a session of its own, the terminal if it gets one as its controlling
 * terminal, its three streams, and nothing else that was open in whoever ran
 * lightbox.
 */
static void take_streams(const struct exec_streams *st) {
    signals_to_default();
    uint64_t no_signals = 0;
    lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);

    if (lc_kernel_create_session() < 0)
        die("Error: failed to give the command a session of its own");
    if (st->terminal >= 0 && lc_kernel_device_control(st->terminal, TIOCSCTTY, NULL) < 0)
        die("Error: failed to make the terminal the command's own");
    for (int i = 0; i < 3; i++) {
        if (st->command_fd[i] >= 0 && lc_kernel_duplicate_fd(st->command_fd[i], i, 0) < 0)
            die("Error: failed to set up the command's standard streams");
    }
    close_all_but(NULL, 0);
}

/* In lightbox, once the command has its copies: its ends are the command's
 * alone, so that each pipe ends when the command is done with it. */
static void release_command_ends(struct exec_streams *st) {
    for (int i = 0; i < 3; i++) {
        int32_t fd = st->command_fd[i];
        if (fd < 0)
            continue;
        lc_kernel_close_file(fd);
        for (int j = i; j < 3; j++) {
            if (st->command_fd[j] == fd)
                st->command_fd[j] = -1;
        }
    }
    st->terminal = -1;
}

static void channel_end_of_input(struct channel *c) {
    c->reading = false;
    if (c->close_at_end && c->to >= 0 && c->have == c->sent) {
        lc_kernel_close_file(c->to);
        c->to = -1;
    }
}

/* Read what there is. An end of file, and an error that is not "nothing yet",
 * end the direction: a pseudo-terminal says EIO when its other end is gone. */
static void channel_read(struct channel *c) {
    lc_sysret n = lc_kernel_read_bytes(c->from, c->buf, sizeof(c->buf));
    if (n > 0) {
        c->have = (size_t)n;
        c->sent = 0;
    } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
        channel_end_of_input(c);
    }
}

/* Write what is waiting, or as much of it as is taken. A descriptor that can
 * no longer be written to ends the direction, and what was waiting is dropped. */
static void channel_write(struct channel *c) {
    lc_sysret n = c->to >= 0 ? lc_kernel_write_bytes(c->to, c->buf + c->sent, c->have - c->sent) : -1;
    if (n > 0) {
        c->sent += (size_t)n;
    } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
        c->sent = c->have;
        c->reading = false;
        if (c->close_at_end && c->to >= 0) {
            lc_kernel_close_file(c->to);
            c->to = -1;
        }
    }
    if (c->sent == c->have) {
        c->have = c->sent = 0;
        if (!c->reading)
            channel_end_of_input(c);
    }
}

/* The signals the process that carries a command's streams reads itself. */
static uint64_t relay_signal_mask(void) {
    return sigmask_from_signal(SIGCHLD) | sigmask_from_signal(LC_SIGWINCH) |
           sigmask_from_signal(SIGINT) | sigmask_from_signal(SIGTERM) |
           sigmask_from_signal(SIGHUP) | sigmask_from_signal(SIGQUIT);
}

/*
 * Carry the command's streams until the command has ended: its exit status,
 * as a shell gives it.
 *
 * A direction is read only when nothing of it is waiting to be written, and
 * written only when its descriptor takes something, so neither side can hold
 * up the other. A signal that asks to end is passed on to the command, and a
 * change of the window's size to its terminal. When the command has ended,
 * what it wrote last is still delivered; what something it left behind may
 * write later is not waited for.
 */
/*
 * exec --timeout is kept by two processes. The one that ran exec ends the
 * exec's cgroup at the deadline; its worker, which the container cannot
 * reach, keeps watch too, should that one not: when the process that ran
 * exec ends, killed or otherwise, while the command runs, the worker ends
 * everything in the cgroup at once, itself with it, and when that process
 * is held up, stopped for one, the worker does so EXEC_KEEPER_MARGIN_MS past
 * the deadline. Only root on the host, by killing both, can let a command
 * outlive its limit.
 */
#define EXEC_KEEPER_MARGIN_MS 1000

struct exec_keeper {
    int32_t kill_fd;        /* the exec's cgroup.kill, or -1 before Linux 5.14 */
    int32_t procs_fd;       /* its cgroup.procs */
    int32_t caller_fd;      /* a pidfd of the process that ran exec */
    int64_t deadline;       /* monotonic ms */
};

/* In the worker, on the host still: what it needs to end the exec's cgroup
 * with from inside the container. Ends the process when it cannot. */
static void keeper_open(struct exec_keeper *k, const char *cg, const struct exec_request *req) {
    char path[MAX_PATH];
    k->caller_fd = req->caller_fd;
    k->deadline = req->keeper_deadline;
    k->kill_fd = -1;
    if (!lc_path_join(path, sizeof(path), cg, "cgroup.kill").error) {
        lc_sysret fd = lc_kernel_open_file(path, O_WRONLY | O_CLOEXEC, 0);
        if (fd >= 0)
            k->kill_fd = (int32_t)fd;
    }
    lc_sysret procs = !lc_path_join(path, sizeof(path), cg, "cgroup.procs").error
                          ? lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0) : -1;
    if (procs < 0)
        die("Error: cannot open the cgroup.procs of the exec, to keep its --timeout with");
    k->procs_fd = (int32_t)procs;
}

static int keeper_self;

static void kill_unless_keeper(int pid) {
    if (pid != keeper_self)
        lc_kernel_send_signal(pid, SIGKILL);
}

/* End everything in the exec's cgroup, this worker last. */
[[noreturn]] static void keeper_end(const struct exec_keeper *k) {
    if (k->kill_fd >= 0)
        (void)lc_kernel_write_bytes(k->kill_fd, "1", 1);   /* this process with the rest */
    keeper_self = lc_kernel_get_process_id();
    int64_t until = lc_time_monotonic_ms() + CGROUP_EMPTY_MS;
    while (each_listed_pid_in(k->procs_fd, kill_unless_keeper) > 1 && lc_time_monotonic_ms() < until)
        lc_time_sleep_milliseconds(10);
    lc_kernel_send_signal(keeper_self, SIGKILL);
    lc_kernel_exit(EXEC_TIMED_OUT);
}

static int relay_until_exit(struct exec_streams *st, int32_t command, int32_t signal_fd,
                            const struct exec_keeper *keeper) {
    lc_wait_status status = { 0 };
    bool ended = false;

    while (!ended) {
        lc_pollfd fds[5];
        struct channel *of[5];
        bool writing[5];
        uint64_t count = 0;

        fds[count] = (lc_pollfd){ .fd = signal_fd, .events = POLLIN, .revents = 0 };
        of[count++] = NULL;
        /* the process that ran exec: readable once it has ended */
        lc_timespec left, *wait = NULL;
        if (keeper) {
            fds[count] = (lc_pollfd){ .fd = keeper->caller_fd, .events = POLLIN, .revents = 0 };
            writing[count] = false;
            of[count++] = NULL;
            int64_t ms = keeper->deadline - lc_time_monotonic_ms();
            if (ms <= 0)
                keeper_end(keeper);
            left.seconds = ms / 1000;
            left.nanoseconds = (ms % 1000) * 1000000;
            wait = &left;
        }
        for (int i = 0; i < st->nchannels; i++) {
            struct channel *c = &st->channels[i];
            if (c->have > c->sent && c->to >= 0) {
                fds[count] = (lc_pollfd){ .fd = c->to, .events = POLLOUT, .revents = 0 };
                writing[count] = true;
                of[count++] = c;
            } else if (c->reading) {
                fds[count] = (lc_pollfd){ .fd = c->from, .events = POLLIN, .revents = 0 };
                writing[count] = false;
                of[count++] = c;
            }
        }

        lc_sysret ready = lc_kernel_ppoll(fds, count, wait, NULL, 0);
        if (ready < 0 && ready != -LC_ERR_INTR)
            die("Error: failed to wait on the command's streams");
        if (ready <= 0)
            continue;
        if (keeper && fds[1].revents)
            keeper_end(keeper);

        if (fds[0].revents & POLLIN) {
            lc_signal_info si;
            if (lc_kernel_read_retry(signal_fd, &si, sizeof(si)) == (lc_sysret)sizeof(si)) {
                if (si.signal == SIGCHLD) {
                    if (child_ended(command, &status))
                        ended = true;
                } else if (si.signal == LC_SIGWINCH) {
                    if (st->master >= 0)
                        copy_window_size(STDIN, st->master);
                } else {
                    lc_kernel_send_signal(command, (int32_t)si.signal);
                }
            }
        }
        for (uint64_t i = keeper ? 2 : 1; i < count; i++) {
            if (!fds[i].revents)
                continue;
            if (writing[i])
                channel_write(of[i]);
            else
                channel_read(of[i]);
        }
    }

    /* what the command wrote before it ended */
    for (int i = 0; i < st->nchannels; i++) {
        struct channel *c = &st->channels[i];
        if (c->to != STDOUT && c->to != STDERR)
            continue;
        for (int rounds = 0; rounds < 256; rounds++) {
            if (c->have > c->sent)
                (void)lc_kernel_write_all(c->to, c->buf + c->sent, c->have - c->sent);
            c->have = c->sent = 0;
            lc_sysret n = lc_kernel_read_bytes(c->from, c->buf, sizeof(c->buf));
            if (n <= 0)
                break;
            c->have = (size_t)n;
        }
    }
    return lc_wait_status_exit_code(&status);
}

/*
 * In lightbox, with the command started: carry its streams until it ends.
 * With a terminal for the command, the caller's terminal is raw for that
 * time, and gets its modes back at the end; the process that ran exec keeps
 * them too and puts them back once more, in case this one is killed.
 */
static int serve_command(struct exec_streams *st, int32_t command, int32_t signal_fd,
                         const struct exec_keeper *keeper) {
    release_command_ends(st);

    lc_termios saved, raw;
    bool restore = st->master >= 0 && lc_kernel_device_control(STDIN, TCGETS, &saved) >= 0;
    if (restore) {
        raw = saved;
        make_raw(&raw);
        lc_kernel_device_control(STDIN, TCSETS, &raw);
    }

    int code = relay_until_exit(st, command, signal_fd, keeper);

    if (restore)
        lc_kernel_device_control(STDIN, TCSETS, &saved);
    return code;
}

/* Hold back the signals that a command's streams are carried around, and
 * the two that would otherwise end or stop the carrier at a bad moment: a
 * descriptor to read the first from, or -1. */
static int32_t hold_relay_signals(void) {
    uint64_t read_here = relay_signal_mask();
    uint64_t blocked = read_here | sigmask_from_signal(LC_SIGPIPE) | sigmask_from_signal(LC_SIGTTOU);
    if (lc_kernel_set_signal_mask(LC_SIG_BLOCK, &blocked, NULL) < 0)
        return -1;
    lc_sysret fd = lc_kernel_create_signal_fd(-1, &read_here, SFD_CLOEXEC);
    return fd < 0 ? -1 : (int32_t)fd;
}

/*
 * A worker killed past the deadline was ended for its time limit, by its own
 * keeper when this process was held up: *timed_out says so. Its exit status,
 * as a shell gives it.
 */
static int worker_code(const lc_wait_status *status, int64_t deadline, bool *timed_out) {
    if (deadline && status->state == LC_CHILD_KILLED && status->signal == SIGKILL &&
        lc_time_monotonic_ms() >= deadline)
        *timed_out = true;
    return lc_wait_status_exit_code(status);
}

/*
 * In the process that ran exec: wait for the worker, and pass on what asks
 * it to end. A signal that the terminal sent has reached the worker by
 * itself, since both are in the terminal's foreground, so only the ones a
 * process sent are passed on. At the deadline, when there is one, everything
 * in the exec's cgroup is ended, the worker with it, and *timed_out is set.
 * The worker's exit status, as a shell gives it.
 */
static int attend_worker(int32_t worker, int32_t signal_fd, const char *cg, int64_t deadline,
                         bool *timed_out) {
    lc_wait_status status;
    for (;;) {
        lc_timespec left, *wait = NULL;
        if (deadline && !*timed_out) {
            int64_t ms = deadline - lc_time_monotonic_ms();
            if (ms <= 0) {
                /* a command that ended just now has its own status */
                if (child_ended(worker, &status))
                    return worker_code(&status, deadline, timed_out);
                *timed_out = true;
                if (cg)
                    (void)cgroup_kill_all(cg);
                lc_kernel_send_signal(worker, SIGKILL);     /* whatever the cgroup's lists said */
                continue;
            }
            left.seconds = ms / 1000;
            left.nanoseconds = (ms % 1000) * 1000000;
            wait = &left;
        }
        lc_pollfd one = { .fd = signal_fd, .events = POLLIN, .revents = 0 };
        lc_sysret ready = lc_kernel_ppoll(&one, 1, wait, NULL, 0);
        if (ready < 0 && ready != -LC_ERR_INTR)
            die("Error: failed to wait for the exec worker");
        if (ready <= 0)
            continue;
        lc_signal_info si;
        if (lc_kernel_read_retry(signal_fd, &si, sizeof(si)) != (lc_sysret)sizeof(si))
            continue;
        if (si.signal == SIGCHLD) {
            if (child_ended(worker, &status))
                return worker_code(&status, deadline, timed_out);
        } else if (si.signal != LC_SIGWINCH && si.code <= 0) {
            lc_kernel_send_signal(worker, (int32_t)si.signal);
        }
    }
}

/*
 * The rest of what the process that ran exec does with its worker: attend to
 * it until the deadline, when there is one (0: none), put the terminal's
 * modes back as they were before the worker touched them, and give the exit
 * status the worker had. modes is NULL when stdin is no terminal; cg is the
 * exec's cgroup, or NULL for none.
 */
static int finish_exec(int32_t worker, int32_t signal_fd, const lc_termios *modes,
                       const char *cg, int64_t deadline, bool *timed_out) {
    *timed_out = false;
    int code = attend_worker(worker, signal_fd, cg, deadline, timed_out);
    if (modes) {
        lc_termios back = *modes;
        lc_kernel_device_control(STDIN, TCSETS, &back);
    }
    return code;
}

/* ─── exec: entering the container ──────────────────────────────────────── */

static int exec_inside_container(const char *cg, int target_pid, int privileged, bool userns,
                                 bool seccomp_allow, int oom_score, const struct exec_request *req) {
    /* From here to the command's execve this process, and the child it
     * forks, are lightbox inside a container. Not dumpable, their memory and
     * their descriptors are closed to the container's processes, whatever
     * uid those have. */
    if (lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        die("Error: failed to close the exec worker to other processes");

    int rootfd = open_target_path(target_pid, "/root");
    if (rootfd < 0)
        die("Error: failed to open target root");

    int userfd = userns ? open_target_path(target_pid, "/ns/user") : -1;
    /* the groups of its devices that its gid map has past its range (ROADMAP
     * G.2), read here on the host: every command holds them, whoever it runs as */
    uint32_t device_groups[MAX_DEVICES];
    int ndevice_groups = 0;
    if (userns) {
        char path[64], map[USERNS_MAP_TEXT_MAX + 64];
        if (proc_pid_path(path, sizeof(path), target_pid, "/gid_map") && read_file(path, map, sizeof(map)) > 0)
            ndevice_groups = gid_map_device_groups(map, device_groups, MAX_DEVICES);
    }
    if (userns && userfd < 0)
        die("Error: failed to open the container's user namespace");
    int mntfd = open_target_path(target_pid, "/ns/mnt");
    int utsfd = open_target_path(target_pid, "/ns/uts");
    int ipcfd = open_target_path(target_pid, "/ns/ipc");
    int netfd = open_target_path(target_pid, "/ns/net");
    int pidfd = open_target_path(target_pid, "/ns/pid");
    int cgroupfd = open_target_path(target_pid, "/ns/cgroup");
    if (mntfd < 0 || utsfd < 0 || ipcfd < 0 || netfd < 0 || pidfd < 0 || cgroupfd < 0)
        die("Error: failed to open target namespace fd");

    /* Join the exec's cgroup, below the container's, before switching mount
     * namespaces: what is forked from here on is in it. */
    cgroup_join_self(cg);
    /* and with --timeout, what keeps the limit should the process that ran
     * exec not, opened here on the host */
    static struct exec_keeper keeper;
    if (req->timeout_ms)
        keeper_open(&keeper, cg, req);
    /* and when memory runs short, be what the container's processes are to
     * the kernel, not what the caller of exec was */
    {
        char score[16];
        fmt_int(score, oom_score);
        if (write_text("/proc/self/oom_score_adj", score, 0, LC_FILE_WRITE_EXISTING).error)
            die("Error: failed to give the command the container's OOM score");
    }

    /* The cgroup namespace before the user namespace, as host root, who may
     * join it whichever user namespace owns it: the container's, or the
     * host's for a container that a lightbox before 0.11 started (ROADMAP
     * U.4). The exec's cgroup, joined above, is then below its root. */
    require_setns_fd(cgroupfd, CLONE_NEWCGROUP, "cgroup");

    /* The user namespace first, whose root then joins the others, which it
     * owns, as the container's root: what it makes there is the container's,
     * and the ids of its user are the container's ids. */
    if (userns) {
        require_setns_fd(userfd, CLONE_NEWUSER, "user");
        if (lc_kernel_setgroups(0, NULL) < 0 || lc_kernel_setgid(0) < 0 || lc_kernel_setuid(0) < 0)
            die("Error: failed to become the root of the container's user namespace");
    }
    require_setns_fd(mntfd, CLONE_NEWNS, "mount");
    require_setns_fd(utsfd, CLONE_NEWUTS, "uts");
    require_setns_fd(ipcfd, CLONE_NEWIPC, "ipc");
    require_setns_fd(netfd, CLONE_NEWNET, "net");

    if (lc_kernel_fchdir(rootfd) < 0)
        die("Error: failed to chdir to target root");
    if (lc_kernel_chroot(".") < 0)
        die("Error: failed to chroot into target root");
    if (lc_kernel_chdir("/") < 0)
        die("Error: failed to chdir to container root");

    /* The container's root is this process's root now: its account files
     * are read here, where no path in them leads out of the container. */
    struct identity id;
    resolve_identity(req, "/etc/passwd", "/etc/group", &id);
    for (int g = 0; g < ndevice_groups; g++) {
        bool held = false;
        for (int i = 0; i < id.ngroups && !held; i++)
            held = id.groups[i] == device_groups[g];
        if (held)
            continue;
        if (id.ngroups >= MAX_EXEC_GROUPS)
            die("Error: the command's groups and those of the container's devices are more than " STRINGIFY(MAX_EXEC_GROUPS));
        id.groups[id.ngroups++] = device_groups[g];
    }

    /* What the command gets in the place of a terminal of the caller's: made
     * here, where /dev/pts is the container's. */
    static struct exec_streams streams;
    prepare_streams(&streams, "/dev/pts/ptmx", id.uid, id.gid);

    require_setns_fd(pidfd, CLONE_NEWPID, "pid");

    /* held back before the fork, so that the command's end is never missed */
    int32_t signal_fd = hold_relay_signals();
    if (signal_fd < 0)
        die("Error: failed to take over the signals of an exec");

    lc_sysret child = lc_kernel_fork();
    if (child < 0)
        die("Error: exec helper fork failed");

    if (child == 0) {
        take_streams(&streams);

        if (!privileged)
            apply_sandbox(seccomp_allow);
        become(&id);
        run_command(req, &id);
    }

    return serve_command(&streams, (int32_t)child, signal_fd, req->timeout_ms ? &keeper : NULL);
}

/* ─── Starting: the command's side ──────────────────────────────────────── */

/* How long init may take to build a container, in seconds. It mounts and
 * pivots and runs nothing, so this is only ever reached by something stuck. */
#define START_SETUP_SECONDS 30

/* What the command holds of the init it cloned. */
struct init_link {
    int32_t pid;            /* -1: no init, or one that has been reaped */
    int32_t go_wr;          /* -1: closed */
    int32_t report_rd;      /* -1: closed */
    void   *stack;          /* MAP_FAILED: none */
    int32_t control_wr;     /* with a monitor: held until the command is done with init; -1: none */
    int32_t pidfd;          /* with a monitor, whose child init is: init's pidfd; -1: none */
    int32_t written_rd;     /* with a monitor that writes the log: where it says it wrote it (M.3); -1: none */
};
#define INIT_LINK_NONE { -1, -1, -1, MAP_FAILED, -1, -1, -1 }

/*
 * While a container is being started, SIGINT, SIGTERM and SIGHUP do not end
 * the command where it stands, which would leave an interface, a cgroup and
 * perhaps an init behind. They are held back and read from the descriptor
 * this returns, and the command then undoes the start. SIGPIPE is held back
 * as well: writing to an init that has died is an error to handle, not an end.
 * -1 when the signals could not be taken over.
 */
static int32_t hold_signals(void) {
    uint64_t read_here = sigmask_from_signal(SIGINT) | sigmask_from_signal(SIGTERM) |
                         sigmask_from_signal(SIGHUP);
    uint64_t blocked = read_here | sigmask_from_signal(LC_SIGPIPE);

    if (lc_kernel_set_signal_mask(LC_SIG_BLOCK, &blocked, NULL) < 0)
        return -1;
    lc_sysret fd = lc_kernel_create_signal_fd(-1, &read_here, SFD_CLOEXEC);
    return fd < 0 ? -1 : (int32_t)fd;
}

/*
 * Open what becomes a container's standard streams: /dev/null to read from,
 * and its log to append to. Both are close-on-exec here; init puts copies on
 * 0, 1 and 2 that are not. The log is never followed through a link. True, or
 * false with neither open.
 */
static bool open_container_streams(const char *log_path, int32_t *null_fd, int32_t *log_fd) {
    lc_sysret null = lc_kernel_open_file("/dev/null", O_RDONLY | O_CLOEXEC, 0);
    if (null < 0)
        return false;
    lc_sysret log = lc_kernel_open_file(log_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
                                        MODE_PRIVATE_FILE);
    if (log < 0) {
        lc_kernel_close_file((int32_t)null);
        return false;
    }
    *null_fd = (int32_t)null;
    *log_fd = (int32_t)log;
    return true;
}

/* The record init writes its exit status into: empty until it does. The
 * descriptor, or -1. */
static int32_t open_exit_record(const char *path) {
    lc_sysret fd = lc_kernel_open_file(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                                       MODE_PRIVATE_FILE);
    return fd < 0 ? -1 : (int32_t)fd;
}

static void close_container_streams(int32_t *null_fd, int32_t *log_fd) {
    if (*null_fd >= 0) {
        lc_kernel_close_file(*null_fd);
        *null_fd = -1;
    }
    if (*log_fd >= 0) {
        lc_kernel_close_file(*log_fd);
        *log_fd = -1;
    }
}

/*
 * Make the two pipes and clone init, which runs fn(ca) on a stack of its own
 * in the namespaces that flags names. The pipe ends in ca are filled in here.
 * NULL, or what failed; link then holds whatever exists, for init_abandon.
 * Init is the caller's child: the unit harness's, which waits for it, while
 * start has a monitor clone it (init_spawn_monitored, ROADMAP M.1).
 */
[[maybe_unused]] static const char *init_spawn(struct init_link *link, struct child_args *ca,
                                               int flags, int (*fn)(void *)) {
    int32_t go[2], report[2];

    if (lc_kernel_create_pipe(go, O_CLOEXEC) < 0)
        return "failed to create the pipe to the container's init";
    if (lc_kernel_create_pipe(report, O_CLOEXEC) < 0) {
        lc_kernel_close_file(go[0]);
        lc_kernel_close_file(go[1]);
        return "failed to create the pipe from the container's init";
    }
    link->go_wr = go[1];
    link->report_rd = report[0];
    ca->go_rd = go[0];
    ca->go_wr = go[1];
    ca->report_rd = report[0];
    ca->report_wr = report[1];
    /* without a monitor there is nobody to relay the box's output: init's
     * streams are log_fd */
    ca->out_rd = ca->out_wr = ca->life_rd = ca->life_wr = -1;

    const char *failed = NULL;
    link->stack = lc_kernel_map_memory(NULL, CHILD_STACK_SIZE, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (link->stack == MAP_FAILED) {
        failed = "failed to allocate the stack of the container's init";
    } else {
        /* lc_kernel_clone puts fn and ca on the child's stack before the
         * syscall, so the child never touches this stack frame */
        lc_sysret pid = lc_kernel_clone(flags | SIGCHLD, (char *)link->stack + CHILD_STACK_SIZE, fn, ca);
        if (pid < 0)
            failed = "clone failed";
        else
            link->pid = (int32_t)pid;
    }

    /* init's ends are init's alone now; without an init nobody needs them */
    lc_kernel_close_file(go[0]);
    lc_kernel_close_file(report[1]);
    return failed;
}

/* How a box's init ended, as its monitor saw it (ROADMAP M.1, M.2). */
struct monitor_end {
    const char *name;
    int32_t pid;                        /* init's */
    const char *started;                /* and its start time */
    const lc_wait_status *status;
    bool expired;                       /* the monitor ended it, past its --ttl */
    struct log_writer *log;             /* the box's log, which the monitor writes (M.3); its fd -1: none */
    const container_config *config;
    bool can_restart;                   /* with a sealed copy to restart from (M.2) */
    int restarts;                       /* in a row, before this start; and after, when one is due */
    int64_t ran_ms;                     /* since the start was done */
    int64_t wait_ms;                    /* before the restart, when one is due */
};

/* What a monitor does when init ended: true when the box is to be started
 * again, as end->wait_ms and end->restarts then say. */
typedef bool (*init_ended_fn)(struct monitor_end *end);

/* The mark in the environment of a start that a monitor runs (ROADMAP M.2):
 * the monitor's pid. Such a start starts the box only where the record says
 * that this monitor waits to restart it. */
#define RESTART_MARK "LIGHTBOX_RESTART_BY="

/* Is this process, by its pid and start time, the monitor that the record
 * says waits to restart the box? */
static bool restart_waiter_is(const char *name, int pid) {
    char ended[16];
    return container_restart_monitor(name, ended) == pid;
}

/* "lightbox: <what> again in <n> s, restart <m> in a row of its --restart <policy>", in the box's log */
static void say_restart(struct log_writer *log, const char *what, const struct monitor_end *end) {
    char policy[RESTART_TEXT_MAX], line[256];
    restart_policy_text(policy, end->config->restart, end->config->restart_tries);
    if (!LC_FORMAT(line, sizeof(line), what, " again in ", end->wait_ms / 1000, " s, restart ", end->restarts,
                   " in a row of its --restart ", policy).error)
        log_say(log, line);
}

/*
 * Run the start of a restart, with what it says going into the box's log
 * (ROADMAP M.3), stamped: through a pipe that the monitor reads until the
 * start has ended, and then empties of what is in it. What the start left
 * running, as the relay of the box's ports, has nothing of the pipe's, or
 * gets an end that nobody reads no longer than that. True when it started
 * the box.
 */
static bool monitor_run_start(const struct child_args *ca, struct log_writer *log, char **argv, char **env) {
    int32_t out[2] = { -1, -1 };
    if (log->fd >= 0 && lc_kernel_create_pipe(out, O_CLOEXEC) < 0)
        out[0] = out[1] = -1;
    lc_sysret child = lc_kernel_fork();
    if (child == 0) {
        if (out[1] >= 0) {
            (void)lc_kernel_duplicate_fd(out[1], STDOUT, 0);
            (void)lc_kernel_duplicate_fd(out[1], STDERR, 0);
        }
        (void)lc_kernel_execveat(ca->restart_fd, "", argv, env, AT_EMPTY_PATH);
        lc_kernel_exit(failure_status);
    }
    if (out[1] >= 0)
        lc_kernel_close_file(out[1]);
    if (child < 0) {
        if (out[0] >= 0)
            lc_kernel_close_file(out[0]);
        return false;
    }
    lc_sysret pidfd = lc_kernel_pidfd_open((int32_t)child, 0);
    if (out[0] >= 0) {
        lc_sysret flags = lc_kernel_fcntl(out[0], F_GETFL, 0);
        if (flags >= 0)
            (void)lc_kernel_fcntl(out[0], F_SETFL, (uint64_t)flags | O_NONBLOCK);
        for (;;) {
            lc_pollfd fds[2] = { { .fd = out[0], .events = POLLIN, .revents = 0 },
                                 { .fd = (int32_t)pidfd, .events = POLLIN, .revents = 0 } };
            lc_sysret ready = lc_kernel_ppoll(fds, 2, NULL, NULL, 0);
            if (ready == -LC_ERR_INTR)
                continue;
            if (ready < 0)
                break;
            if (fds[0].revents && log_relay(log, out[0]) == LOG_RELAY_END)
                break;
            if (fds[1].revents) {
                (void)log_relay(log, out[0]);
                break;
            }
        }
        lc_kernel_close_file(out[0]);
    }
    if (pidfd >= 0)
        lc_kernel_close_file((int32_t)pidfd);
    lc_wait_status status;
    return wait_child((int32_t)child, &status) == 0 && lc_wait_status_exit_code(&status) == 0;
}

/*
 * A monitor whose box is to be started again (ROADMAP M.2): it waits, and
 * then runs start of the box from the sealed copy of the binary that started
 * the box, so that what runs as root then is what root ran, whatever became
 * of the file since; with the configuration and the environment that start
 * had, and the mark of this monitor. A start that did not start the box is
 * tried again after the next wait, while the policy lets it and the record
 * still names this monitor. A stop, an rm or a start ends the wait with a
 * SIGTERM, which this process does not hold back, and takes the record
 * away, under the box's lock: a start that this monitor ran after that finds
 * the record gone, and leaves the box as that command left it.
 */
/* The settings a restart is run with, --config's and LIGHTBOX_CONFIG's,
 * made absolute against the directory start was run in, which the monitor
 * leaves (ROADMAP M.4); empty: as given. */
static char restart_config[MAX_PATH];
static char restart_config_env[sizeof("LIGHTBOX_CONFIG=") + MAX_PATH];

/* Before the monitor goes to /: a relative path of the settings is made one
 * from /, by the directory it leaves. One that cannot be is left as it was
 * given, and the restart then says it cannot read the settings. */
static void monitor_settings_from_root(void) {
    const char *given = caller_config;
    const char *from_env = env_get(caller_env, "LIGHTBOX_CONFIG");
    if ((!given || given[0] == '/') && (!from_env || !from_env[0] || from_env[0] == '/'))
        return;
    char cwd[MAX_PATH];
    lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, "/proc/self/cwd", cwd, sizeof(cwd) - 1);
    if (n <= 0 || cwd[0] != '/')
        return;
    cwd[n] = '\0';
    /* joined as written, .. too, which the kernel then resolves from cwd */
    char path[MAX_PATH];
    if (given && given[0] != '/' && !LC_FORMAT(path, sizeof(path), cwd, "/", given).error)
        (void)str_copy(restart_config, path, sizeof(restart_config));
    if (from_env && from_env[0] && from_env[0] != '/' && !LC_FORMAT(path, sizeof(path), cwd, "/", from_env).error &&
        LC_FORMAT(restart_config_env, sizeof(restart_config_env), "LIGHTBOX_CONFIG=", path).error)
        restart_config_env[0] = '\0';
}

[[noreturn]] static void monitor_restart(const struct child_args *ca, struct monitor_end *end) {
    static char *argv[6], *env[256];
    static char mark[sizeof(RESTART_MARK) + 16];
    static char lightbox[] = "lightbox", config_option[] = "--config", start[] = "start";
    int self = lc_kernel_get_process_id();
    int a = 0;
    argv[a++] = lightbox;
    if (caller_config) {
        argv[a++] = config_option;
        argv[a++] = restart_config[0] ? restart_config : caller_config;
    }
    argv[a++] = start;
    argv[a++] = (char *)(uintptr_t)end->name;
    argv[a] = NULL;
    size_t n = 0, head = sizeof(RESTART_MARK) - 1, config_head = sizeof("LIGHTBOX_CONFIG=") - 1;
    for (size_t i = 0; caller_env && caller_env[i] && n < 254; i++) {
        size_t len = lc_string_length(caller_env[i]);
        if (lc_string_starts_with(caller_env[i], len, RESTART_MARK, head))
            continue;
        env[n++] = restart_config_env[0] && lc_string_starts_with(caller_env[i], len, "LIGHTBOX_CONFIG=", config_head)
                   ? restart_config_env : caller_env[i];
    }
    if (LC_FORMAT(mark, sizeof(mark), RESTART_MARK, self).error)
        lc_kernel_exit(failure_status);
    env[n++] = mark;
    env[n] = NULL;

    for (;;) {
        lc_time_sleep_milliseconds(end->wait_ms);
        if (monitor_run_start(ca, end->log, argv, env))
            lc_kernel_exit(0);      /* started, with a monitor of its own; or taken over by a command */

        /* a start that did not start the box: once more, while the policy
         * lets it and no command took the box over */
        for (;;) {
            if (!restart_waiter_is(end->name, self))
                lc_kernel_exit(0);
            int32_t lock = container_lock_try(end->name);
            if (lock < 0) {
                char dir[MAX_PATH];
                container_dir_path(dir, end->name);
                if (!lc_file_is_directory(dir).value)
                    lc_kernel_exit(0);      /* removed: nothing is left to start */
                lc_time_sleep_milliseconds(20);
                continue;
            }
            if (!restart_waiter_is(end->name, self)) {
                lc_kernel_close_file(lock);
                lc_kernel_exit(0);
            }
            end->restarts = container_restarts(end->name);
            int got = restart_backoff(end->config, true, false, 0, &end->restarts, &end->wait_ms);
            if (got == 0 && container_record_restart(end->name, self, "failed", end->restarts + 1) == 0 &&
                record_container_state(end->name, "restarting\n") == 0) {
                end->restarts++;
                say_restart(end->log, "the start did not start the container; its monitor tries", end);
                lc_kernel_close_file(lock);
                break;
            }
            container_forget_restart(end->name);
            (void)record_container_state(end->name, "failed\n");
            log_say(end->log, got == -2 ? "the start did not start the container, and its "
                                          "--restart has no tries left; it stays stopped"
                                        : "the start did not start the container, and its "
                                          "monitor cannot record another restart; it stays stopped");
            lc_kernel_close_file(lock);
            lc_kernel_exit(0);
        }
    }
}

/*
 * The monitor of a container (ROADMAP M.1): a process of the host's, forked
 * by start, that clones init, so that init is its child and the kernel tells
 * it how init ended, however it ends; and then does what ended says of it,
 * once start is done with init, which it says by closing the control pipe.
 * Until then init is not reaped, and its pid is init's for start to use. It
 * keeps nothing of start's but the container's log, and for a box with a
 * --restart the sealed copy of lightbox a restart runs from (ROADMAP M.2):
 * no lock, no descriptor of a volume or a device, no terminal. It is a
 * session of its own, not dumpable, and holds no signal back, so that a
 * SIGTERM ends it; the container then goes on, and the next command clears
 * away what it leaves, as before the monitor.
 *
 * It writes the box's log (ROADMAP M.3): what the box writes into its pipe,
 * stamped, and rotated at half of its log_size. Until start is done, a byte
 * LOG_FLUSH on the control pipe asks it to write what is in the pipe now,
 * and it answers with a byte on the pipe it said init's pid on. It holds the
 * log locked from before init is cloned until it has written all the box
 * wrote, once init has ended: a command that reads the log, or stop, waits
 * for that (log_wait_written). Killed, it leaves the log to init.
 */

/* How long past its --ttl and its grace the monitor lets init go on before
 * it ends it from the host; init ends the container at the deadline itself. */
#define MONITOR_TTL_MARGIN_MS 3000

/* What the monitor says in the place of init's pid where it could not go
 * into its cgroup, followed by the errno. */
#define MONITOR_NO_CGROUP 0

/* start's byte on the control pipe: write what the box has written. */
#define LOG_FLUSH 'F'
/* How long start waits for the monitor to have written it. */
#define LOG_FLUSH_WAIT_MS   2000
/* How long the monitor reads the box's pipe once init has ended: what is
 * left of the box is ending with it. */
#define MONITOR_DRAIN_MS    2000

/* The pipe the box writes into, as the monitor reads it */
struct monitor_relay {
    struct log_writer log;
    int32_t out_rd;             /* -1: none, or at its end */
};

static enum log_relay_result monitor_relay_step(struct monitor_relay *relay) {
    if (relay->out_rd < 0)
        return LOG_RELAY_END;
    enum log_relay_result got = log_relay(&relay->log, relay->out_rd);
    if (got == LOG_RELAY_END) {
        lc_kernel_close_file(relay->out_rd);
        relay->out_rd = -1;
    }
    return got;
}

/* What is in the pipe now; a box that writes without end gets a few
 * megabytes of it written. */
static void monitor_relay_flush(struct monitor_relay *relay) {
    for (int i = 0; i < 4 && monitor_relay_step(relay) == LOG_RELAY_MORE; i++)
        ;
}

/* Until start is done with init, which it says by closing the control pipe:
 * what the box writes is written, and start's LOG_FLUSH answered. */
static void monitor_until_start_done(struct monitor_relay *relay, int32_t control_rd, int32_t written_wr) {
    for (;;) {
        lc_pollfd fds[2] = { { .fd = control_rd, .events = POLLIN, .revents = 0 },
                             { .fd = relay->out_rd, .events = POLLIN, .revents = 0 } };
        lc_sysret ready = lc_kernel_ppoll(fds, 2, NULL, NULL, 0);
        if (ready == -LC_ERR_INTR)
            continue;
        if (ready < 0)
            break;
        if (fds[1].revents)
            (void)monitor_relay_step(relay);
        if (!fds[0].revents)
            continue;
        char byte;
        if (lc_kernel_read_retry(control_rd, &byte, 1) <= 0)
            return;
        if (byte == LOG_FLUSH && written_wr >= 0) {
            monitor_relay_flush(relay);
            (void)lc_kernel_write_bytes(written_wr, "W", 1);
        }
    }
    /* the wait cannot be polled: start is waited for alone */
    char byte;
    while (lc_kernel_read_retry(control_rd, &byte, 1) > 0)
        ;
}

[[noreturn]] static void monitor_main(struct child_args *ca, int flags, int (*fn)(void *), init_ended_fn ended,
                                      const char *cgroup, int32_t pid_wr, int32_t control_rd, const int32_t ends[4]) {
    (void)lc_kernel_create_session();
    /* out of the cgroup of what ran start, before init is cloned there */
    lc_sysret entered = cgroup ? cgroup_enter(cgroup) : 0;
    if (entered < 0) {
        const int32_t said[2] = { MONITOR_NO_CGROUP, (int32_t)-entered };
        (void)lc_kernel_write_all(pid_wr, said, sizeof(said));
        lc_kernel_exit(failure_status);
    }
    /* the log is held until all the box wrote is in it: from before there
     * is a box */
    if (ca->relay_fd >= 0) {
        while (lc_kernel_flock(ca->relay_fd, LOCK_EX) == -LC_ERR_INTR)
            ;
    }
    void *stack = lc_kernel_map_memory(NULL, CHILD_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    lc_sysret pid = stack == MAP_FAILED ? -LC_ERR_NOMEM
                                        : lc_kernel_clone(flags | SIGCHLD, (char *)stack + CHILD_STACK_SIZE, fn, ca);
    int32_t said = (int32_t)pid;
    (void)lc_kernel_write_all(pid_wr, &said, sizeof(said));
    if (pid < 0)
        lc_kernel_exit(failure_status);
    /* its start time, which with its pid is the identity of init on record */
    static char started[32];
    if (proc_starttime((int)pid, started, sizeof(started)) < 0)
        started[0] = '\0';
    lc_sysret pidfd = lc_kernel_pidfd_open((int32_t)pid, 0);

    /* Init is cloned: the monitor goes back to the mount namespace start was
     * run in. A --userns box's root is made in one of start's own, which
     * init's is a copy of: a restart run from there would find the root
     * idmapped already, which the kernel does not idmap again (M.2), and the
     * monitor would hold the box's mounts there as long as it runs. And it
     * goes to /, where it holds no file system busy (M.4), as setns puts it
     * there in any case: the settings a restart reads are found from there. */
    if (ca->can_restart)
        monitor_settings_from_root();
    bool left_start_ns = true;
    if (ca->host_mnt_fd >= 0) {
        left_start_ns = lc_kernel_setns(ca->host_mnt_fd, CLONE_NEWNS) >= 0;
        lc_kernel_close_file(ca->host_mnt_fd);
    }
    (void)lc_kernel_chdir("/");

    /* its standard streams nobody's, and of start's descriptors the control
     * pipe and the container's log alone: its own of the log, with the read
     * end of the box's pipe and the pipe whose end init holds; init's
     * descriptor of the log is init's */
    lc_sysret null = lc_kernel_open_file("/dev/null", O_RDWR, 0);
    for (int32_t i = 0; null >= 0 && i < 3; i++)
        (void)lc_kernel_duplicate_fd((int32_t)null, i, 0);
    for (int i = 0; i < 4; i++)
        lc_kernel_close_file(ends[i]);
    int32_t keep[10] = { 0, 1, 2, control_rd };
    size_t nkeep = 4;
    if (pidfd >= 0)
        keep[nkeep++] = (int32_t)pidfd;
    if (ca->relay_fd >= 0) {
        keep[nkeep++] = ca->relay_fd;
        keep[nkeep++] = ca->out_rd;
        keep[nkeep++] = ca->life_wr;
        keep[nkeep++] = pid_wr;
    }
    if (ca->can_restart)
        keep[nkeep++] = ca->restart_fd;
    close_all_but(keep, nkeep);
    static struct monitor_relay relay = { .out_rd = -1 };
    if (ca->relay_fd >= 0) {
        log_writer_open(&relay.log, ca->relay_fd, ca->log_path, ca->log_half);
        relay.out_rd = ca->out_rd;
    } else {
        relay.log = (struct log_writer){ .fd = -1, .at_line_start = true };
    }
    if (!left_start_ns)
        log_say(&relay.log, "the container's monitor cannot leave the mount namespace of its start: "
                            "a restart of it will not find its root");
    uint64_t no_signals = 0;
    lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);
    (void)lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    (void)lc_kernel_prctl(PR_SET_NAME, (uint64_t)(uintptr_t)"lightbox-mon", 0, 0, 0);

    /* until start is done with init */
    monitor_until_start_done(&relay, control_rd, ca->relay_fd >= 0 ? pid_wr : -1);
    lc_kernel_close_file(control_rd);
    if (ca->relay_fd >= 0)
        lc_kernel_close_file(pid_wr);
    int64_t start_done = lc_time_monotonic_ms();

    /* --ttl, kept from the host as well: init ends the container at its
     * deadline, and where init has not ended its grace and a margin after
     * that, as one that something stopped would not, the monitor ends it,
     * where nothing in the container can keep it from that. Counted from
     * here, when start is done, which is after init began to count. */
    bool expired = false;
    int64_t deadline = ca->config && ca->config->ttl_ms && pidfd >= 0
                       ? lc_time_boottime_ms() + ca->config->ttl_ms + (int64_t)ca->stop_grace * 1000 + MONITOR_TTL_MARGIN_MS : 0;
    while (pidfd >= 0 && (deadline || relay.out_rd >= 0)) {
        lc_timespec wait = { 0, 0 };
        if (deadline) {
            int64_t left = deadline - lc_time_boottime_ms();
            if (left <= 0) {
                (void)lc_kernel_pidfd_send_signal((int32_t)pidfd, SIGKILL, NULL, 0);
                expired = true;
                break;
            }
            wait = (lc_timespec){ .seconds = left / 1000, .nanoseconds = (left % 1000) * 1000000 };
        }
        lc_pollfd fds[2] = { { .fd = (int32_t)pidfd, .events = POLLIN, .revents = 0 },
                             { .fd = relay.out_rd, .events = POLLIN, .revents = 0 } };
        lc_sysret ready = lc_kernel_ppoll(fds, 2, deadline ? &wait : NULL, NULL, 0);
        if (ready == -LC_ERR_INTR)
            continue;
        if (ready < 0)
            break;                      /* the wait cannot go on: init is waited for below */
        if (fds[1].revents)
            (void)monitor_relay_step(&relay);
        if (fds[0].revents)
            break;                      /* init ended */
    }

    /* init's pidfd is held until init is reaped, with a --ttl or not: what
     * the monitor holds is the same for all of init's life */
    lc_wait_status status;
    int waited = wait_child((int32_t)pid, &status);
    if (pidfd >= 0)
        lc_kernel_close_file((int32_t)pidfd);
    if (waited != 0)
        lc_kernel_exit(failure_status);

    /* What the box wrote before it ended: the kernel ends the rest of the
     * box with init, and the pipe's last writers with it. Then what init
     * could not say itself; and the log is all written. */
    if (relay.out_rd >= 0) {
        int64_t until = lc_time_monotonic_ms() + MONITOR_DRAIN_MS;
        for (int64_t left = MONITOR_DRAIN_MS; relay.out_rd >= 0 && left > 0; left = until - lc_time_monotonic_ms()) {
            if (readable_within(relay.out_rd, left))
                (void)monitor_relay_step(&relay);
        }
        if (relay.out_rd >= 0) {
            lc_kernel_close_file(relay.out_rd);
            relay.out_rd = -1;
        }
    }
    if (ca->relay_fd >= 0)
        lc_kernel_close_file(ca->life_wr);
    int killed_by = status.state == LC_CHILD_KILLED ? status.signal : 0;
    if (expired) {
        log_say(&relay.log, "the container was still running past its --ttl and its grace; its monitor ended it");
    } else if (killed_by) {
        char line[96];
        if (!LC_FORMAT(line, sizeof(line), "the container's init was killed by signal ", killed_by,
                       "; its monitor clears away what it left").error)
            log_say(&relay.log, line);
    }
    if (ca->relay_fd >= 0)
        (void)lc_kernel_flock(ca->relay_fd, LOCK_UN);

    struct monitor_end end = {
        .name = ca->name,
        .pid = (int32_t)pid,
        .started = started,
        .status = &status,
        .expired = expired,
        .log = &relay.log,
        .config = ca->config,
        .can_restart = ca->can_restart,
        .restarts = ca->restarts,
        .ran_ms = lc_time_monotonic_ms() - start_done,
    };
    if (ended(&end) && ca->can_restart)
        monitor_restart(ca, &end);
    lc_kernel_exit(0);
}

static bool reconcile(const char *name);

/*
 * What a container's monitor does once its init has ended, however it ended
 * (ROADMAP M.1): says so in the container's log when a signal ended it, which
 * init could not say itself, and clears away what the container left as soon
 * as the container is its to touch, which a command that works on it says
 * by its lock. A stop clears away all of it itself, and the monitor then
 * finds nothing; a container that was removed meanwhile ends the monitor at
 * its lock. Without the monitor this waited for the next lightbox command.
 *
 * A box that ended by itself, and was not stopped, is then started again
 * where its --restart says so (ROADMAP M.2): it is "restarting" on record,
 * with this monitor, under the same lock, and true is returned. One that
 * came to the end of its --ttl is not, and is not started at boot either.
 */
static bool monitor_cleanup(struct monitor_end *end) {
    const char *name = end->name;
    /* Only while the record says this init and no command has cleared it
     * away: a stop, an rm or a start after it does, under the lock, and then
     * the monitor takes none, which the next command would find taken and
     * wait for. A start that was cut short before init was on record left
     * its state at starting. The lock is tried, and the record looked at
     * again, until one of the two settles it. */
    for (;;) {
        char recorded[32], state[32];
        int on_record = get_container_pid(name);
        if (on_record > 0 && (on_record != end->pid || get_container_pid_starttime(name, recorded, sizeof(recorded)) < 0 ||
                              !streq(recorded, end->started)))
            return false;               /* another init's, since */
        if (on_record <= 0) {
            get_container_state(name, state, sizeof(state));
            if (!streq(state, "starting") && !streq(state, "running") && !streq(state, "stopping"))
                return false;           /* cleared away by a command */
        }
        int32_t lock = container_lock_try(name);
        if (lock >= 0) {
            /* what init would have said, had it ended the container itself */
            int said;
            char path[MAX_PATH];
            if (end->expired && !container_exit_report(name, &said)) {
                container_exit_path(path, name);
                (void)write_text(path, STRINGIFY(INIT_EXPIRED) "\n", MODE_PRIVATE_FILE, WRITE_RECORD);
            }
            /* running, and not starting or stopping, which a command that
             * died there left: it ended by itself */
            char before[32], after[32];
            get_container_state(name, before, sizeof(before));
            bool cleared = reconcile(name);
            get_container_state(name, after, sizeof(after));
            bool restart = false;
            if (streq(after, "expired")) {
                container_boot_path(path, name);
                lc_kernel_unlinkat(AT_FDCWD, path, 0);
            }
            if (cleared && streq(before, "running") && end->config) {
                int got = restart_backoff(end->config, streq(after, "failed"), streq(after, "expired"),
                                          end->ran_ms, &end->restarts, &end->wait_ms);
                if (got == -2) {
                    char policy[RESTART_TEXT_MAX], line[160];
                    restart_policy_text(policy, end->config->restart, end->config->restart_tries);
                    if (!LC_FORMAT(line, sizeof(line), "the container failed again, and its --restart ", policy,
                                   " has no tries left; it stays stopped").error)
                        log_say(end->log, line);
                } else if (got == 0 && !end->can_restart) {
                    log_say(end->log, "the container is not started again: its start could not "
                                      "make the sealed copy of lightbox a restart runs from");
                } else if (got == 0) {
                    int self = lc_kernel_get_process_id();
                    restart = container_record_restart(name, self, after, end->restarts + 1) == 0 &&
                              record_container_state(name, "restarting\n") == 0;
                    if (restart) {
                        end->restarts++;
                        say_restart(end->log, "the container ended by itself; its monitor starts it", end);
                    } else {
                        container_forget_restart(name);
                        (void)record_container_state(name, streq(after, "exited") ? "exited\n" : "failed\n");
                        log_say(end->log, "the container is not started again: its monitor cannot record the restart");
                    }
                }
            }
            lc_kernel_close_file(lock);
            return restart;
        }
        lc_timespec moment = { .seconds = 0, .nanoseconds = 20000000 };
        lc_kernel_sleep(&moment);
    }
}

static void close_pair(int32_t pair[2]) {
    for (int i = 0; i < 2; i++) {
        if (pair[i] >= 0)
            lc_kernel_close_file(pair[i]);
        pair[i] = -1;
    }
}

/* init_spawn with a monitor between the command and init: init is the
 * monitor's child, and link has its pidfd and the control pipe's end. The
 * monitor goes into cgroup first, where one is given. */
static const char *init_spawn_monitored(struct init_link *link, struct child_args *ca, int flags, int (*fn)(void *),
                                        init_ended_fn ended, const char *cgroup) {
    int32_t go[2], report[2], pids[2] = { -1, -1 }, control[2] = { -1, -1 };
    /* With a log to relay to (ROADMAP M.3): the pipe the box writes into,
     * whose read end does not wait, for the monitor, and init where the
     * monitor is gone; and the pipe whose read end hangs up when it is. */
    int32_t out[2] = { -1, -1 }, life[2] = { -1, -1 };
    if (ca->relay_fd >= 0) {
        if (lc_kernel_create_pipe(out, O_CLOEXEC) < 0)
            return "failed to create the pipe of the container's output";
        if (lc_kernel_create_pipe(life, O_CLOEXEC) < 0) {
            lc_kernel_close_file(out[0]);
            lc_kernel_close_file(out[1]);
            return "failed to create the pipe of the container's output";
        }
        /* room for a burst; root may make it larger than pipe-max-size */
        (void)lc_kernel_fcntl(out[1], F_SETPIPE_SZ, LOG_PIPE_SIZE);
        lc_sysret fl = lc_kernel_fcntl(out[0], F_GETFL, 0);
        if (fl < 0 || lc_kernel_fcntl(out[0], F_SETFL, (uint64_t)fl | O_NONBLOCK) < 0) {
            close_pair(out);
            close_pair(life);
            return "failed to create the pipe of the container's output";
        }
    }
    ca->out_rd = out[0];
    ca->out_wr = out[1];
    ca->life_rd = life[0];
    ca->life_wr = life[1];
    if (lc_kernel_create_pipe(go, O_CLOEXEC) < 0) {
        close_pair(out);
        close_pair(life);
        return "failed to create the pipe to the container's init";
    }
    if (lc_kernel_create_pipe(report, O_CLOEXEC) < 0) {
        close_pair(go);
        close_pair(out);
        close_pair(life);
        return "failed to create the pipe from the container's init";
    }
    if (lc_kernel_create_pipe(pids, O_CLOEXEC) < 0 || lc_kernel_create_pipe(control, O_CLOEXEC) < 0) {
        close_pair(go);
        close_pair(report);
        close_pair(pids);
        close_pair(out);
        close_pair(life);
        return "failed to create the pipes of the container's monitor";
    }
    link->go_wr = go[1];
    link->report_rd = report[0];
    ca->go_rd = go[0];
    ca->go_wr = go[1];
    ca->report_rd = report[0];
    ca->report_wr = report[1];

    lc_sysret monitor = lc_kernel_fork();
    if (monitor == 0) {
        lc_kernel_close_file(pids[0]);
        lc_kernel_close_file(control[1]);
        const int32_t ends[4] = { go[0], go[1], report[0], report[1] };
        monitor_main(ca, flags, fn, ended, cgroup, pids[1], control[0], ends);
    }
    /* init's ends are init's and the monitor's */
    lc_kernel_close_file(go[0]);
    lc_kernel_close_file(report[1]);
    lc_kernel_close_file(pids[1]);
    lc_kernel_close_file(control[0]);
    close_pair(out);
    close_pair(life);
    link->control_wr = control[1];
    if (monitor < 0) {
        lc_kernel_close_file(pids[0]);
        return "failed to fork the container's monitor";
    }
    int32_t pid = -1, err = 0;
    lc_sysret got = lc_kernel_read_retry(pids[0], &pid, sizeof(pid));
    if (got == (lc_sysret)sizeof(pid) && pid == MONITOR_NO_CGROUP && cgroup &&
        lc_kernel_read_retry(pids[0], &err, sizeof(err)) == (lc_sysret)sizeof(err)) {
        lc_kernel_close_file(pids[0]);
        static char failed[MAX_PATH + 96];
        char digits[16];
        fmt_int(digits, err);
        bool cut = false;
        size_t at = str_append(failed, 0, "the container's monitor cannot go into the cgroup ", sizeof(failed), &cut);
        at = str_append(failed, at, cgroup, sizeof(failed), &cut);
        at = str_append(failed, at, " (errno ", sizeof(failed), &cut);
        at = str_append(failed, at, digits, sizeof(failed), &cut);
        (void)str_append(failed, at, ")", sizeof(failed), &cut);
        return failed;
    }
    /* where the monitor says, on start's asking, that it has written what
     * the box wrote; without a relay it says nothing more */
    if (ca->relay_fd >= 0)
        link->written_rd = pids[0];
    else
        lc_kernel_close_file(pids[0]);
    if (got != (lc_sysret)sizeof(pid) || pid <= 0)
        return "clone failed";
    link->pid = pid;
    lc_sysret pidfd = lc_kernel_pidfd_open(pid, 0);
    if (pidfd < 0) {
        link->pid = -1;
        return "cannot open the pidfd of the container's init";
    }
    link->pidfd = (int32_t)pidfd;
    return NULL;
}

/* One byte for init to go on with. */
static bool init_go(const struct init_link *link) {
    return lc_kernel_write_bytes(link->go_wr, "x", 1) == 1;
}

/* Have the monitor write what the box has written so far, and wait for it
 * a little (ROADMAP M.3): what the hook said is in the log when start says
 * how it ended. */
static void init_log_written(const struct init_link *link) {
    if (link->control_wr < 0 || link->written_rd < 0)
        return;
    char flush = LOG_FLUSH, answer;
    if (lc_kernel_write_bytes(link->control_wr, &flush, 1) == 1 && readable_within(link->written_rd, LOG_FLUSH_WAIT_MS))
        (void)lc_kernel_read_retry(link->written_rd, &answer, 1);
}

/* Close the command's ends of the pipes and free the stack init was cloned
 * on. Each is marked, so this can be called at any point, and again. */
static void init_link_close(struct init_link *link) {
    if (link->written_rd >= 0) {
        lc_kernel_close_file(link->written_rd);
        link->written_rd = -1;
    }
    /* the monitor's: from here on init is its own to wait for */
    if (link->control_wr >= 0) {
        lc_kernel_close_file(link->control_wr);
        link->control_wr = -1;
    }
    if (link->pidfd >= 0) {
        lc_kernel_close_file(link->pidfd);
        link->pidfd = -1;
    }
    if (link->go_wr >= 0) {
        lc_kernel_close_file(link->go_wr);
        link->go_wr = -1;
    }
    if (link->report_rd >= 0) {
        lc_kernel_close_file(link->report_rd);
        link->report_rd = -1;
    }
    if (link->stack != MAP_FAILED) {
        lc_kernel_unmap_memory(link->stack, CHILD_STACK_SIZE);
        link->stack = MAP_FAILED;
    }
}

/*
 * Undo a start from the command's side. Init is killed first, which takes
 * every process of its PID namespace with it, and waited for; the pipes are
 * closed only then, so init never sees them close and reads that as a reason
 * to go on.
 */
static void init_abandon(struct init_link *link) {
    if (link->pid > 0 && link->pidfd >= 0) {
        /* the monitor's child, which it reaps only once the control pipe
         * closes, so that the pid is init's until then: ended through its
         * pidfd, and seen to end there */
        (void)lc_kernel_pidfd_send_signal(link->pidfd, SIGKILL, NULL, 0);
        lc_pollfd one = { .fd = link->pidfd, .events = POLLIN, .revents = 0 };
        lc_timespec limit = { .seconds = 10, .nanoseconds = 0 };
        while (lc_kernel_ppoll(&one, 1, &limit, NULL, 0) == -LC_ERR_INTR)
            ;
        link->pid = -1;
    } else if (link->pid > 0) {
        lc_wait_status status;
        lc_kernel_send_signal(link->pid, SIGKILL);
        (void)wait_child(link->pid, &status);
        link->pid = -1;
    }
    init_link_close(link);
}

enum await_result {
    AWAIT_REPORT,       /* *report is filled in */
    AWAIT_CLOSED,       /* init closed its end: it is gone, or going */
    AWAIT_TIMEOUT,
    AWAIT_SIGNAL,       /* a held-back signal arrived; *signal is its number */
    AWAIT_FAILED,       /* the waiting itself failed */
};

/*
 * Wait for init's next report, for at most the given seconds. A signal that
 * hold_signals holds back ends the wait, and comes first when both are there:
 * someone asked for the start to stop. report_fd or signal_fd may be -1, and
 * is then not waited on.
 */
static enum await_result await_report(int32_t report_fd, int32_t signal_fd, int seconds,
                                      struct start_report *report, int *signal) {
    int64_t deadline = lc_time_monotonic_ms() + (int64_t)seconds * 1000;

    for (;;) {
        int64_t left = deadline - lc_time_monotonic_ms();
        if (left < 0)
            left = 0;
        lc_timespec limit = { .seconds = left / 1000, .nanoseconds = (left % 1000) * 1000000 };
        lc_pollfd fds[2] = {
            { .fd = signal_fd, .events = POLLIN, .revents = 0 },
            { .fd = report_fd, .events = POLLIN, .revents = 0 },
        };

        lc_sysret n = lc_kernel_ppoll(fds, 2, &limit, NULL, 0);
        if (n == -LC_ERR_INTR)
            continue;
        if (n < 0)
            return AWAIT_FAILED;
        if (n == 0)
            return AWAIT_TIMEOUT;

        if (fds[0].revents & POLLIN) {
            lc_signal_info si;
            if (lc_kernel_read_retry(signal_fd, &si, sizeof(si)) != (lc_sysret)sizeof(si))
                return AWAIT_FAILED;
            *signal = (int)si.signal;
            return AWAIT_SIGNAL;
        }
        if (fds[1].revents & (POLLIN | POLLHUP)) {
            lc_sysret got = lc_kernel_read_retry(report_fd, report, sizeof(*report));
            return got == (lc_sysret)sizeof(*report) ? AWAIT_REPORT : AWAIT_CLOSED;
        }
        return AWAIT_FAILED;    /* a descriptor in a state this does not know */
    }
}

/*
 * The host's permanent neighbours of a box that is gone, which its start
 * pinned on the bridge (ROADMAP N.4): every entry there at its MAC address,
 * of IPv4 and IPv6, whatever its addresses were then. Left, an entry would
 * send what the host has for the address to a MAC address that no port has,
 * which the bridge sends out by every port that floods. 0; or -1, said.
 */
static int forget_host_neighbours(const char *name) {
    char ip[IPV4_TEXT_MAX];
    uint32_t addr = 0;
    if (read_container_ip(name, ip, sizeof(ip)) != 0 || !parse_ipv4(ip, &addr))
        return 0;                   /* of --net none, or never given one */
    rtnl nl;
    int rc = rtnl_open(&nl);
    if (rc == 0) {
        int bridge = rtnl_link_get(&nl, cfg_global.bridge, NULL, 0);
        uint8_t mac[MAC_LEN];
        mac_of(addr, mac);
        rc = bridge == -LC_ERR_NODEV ? 0 : bridge < 0 ? bridge : rtnl_neigh_forget(&nl, bridge, mac);
        rtnl_close(&nl);
    }
    if (rc == 0)
        return 0;
    char digits[16];
    fmt_int(digits, -rc);
    print_str(STDERR, "Error: cannot take the container's addresses out of the host's neighbours, ");
    print_str(STDERR, name);
    print_str(STDERR, " (errno ");
    print_str(STDERR, digits);
    print_str(STDERR, ")\n");
    return -1;
}

/*
 * The bridge's index, the bridge with lightbox's MAC address, the gateway's
 * (ROADMAP N.4), which it is given where an earlier lightbox made it with
 * another: under the store's lock, as setup gives it, so that no two starts
 * both set it, as the kernel forgets the bridge's neighbours each time, the
 * ones a start has just pinned too. Or minus an errno.
 */
static int bridge_with_mac(rtnl *nl, uint32_t gateway) {
    uint8_t want[MAC_LEN], has[MAC_LEN];
    mac_of(gateway, want);
    int bridge = rtnl_link_address(nl, cfg_global.bridge, has);
    if (bridge < 0 || lc_bytes_compare(has, want, MAC_LEN) == 0)
        return bridge;
    bool mine = !store_lock_held();
    int32_t lock = mine ? store_lock() : -1;
    bridge = rtnl_link_address(nl, cfg_global.bridge, has);
    if (bridge >= 0 && lc_bytes_compare(has, want, MAC_LEN) != 0) {
        int rc = rtnl_link_set_address(nl, bridge, want);
        if (rc < 0) {
            bridge = rc;
        } else {
            char text[MAC_TEXT_MAX];
            format_mac(text, want);
            print_str(STDOUT, "The bridge ");
            print_str(STDOUT, cfg_global.bridge);
            print_str(STDOUT, " now has lightbox's MAC address, ");
            print_str(STDOUT, text);
            print_str(STDOUT, "\n");
        }
    }
    if (mine)
        store_unlock(lock);
    return bridge;
}

/* What a start that failed leaves behind, removed. Init is gone by now. */
static void cleanup_start_failure(const char *name, const char *port, bool port_made) {
    /* One this start made goes, whatever its alias: the kernel does not take
     * an alias with an interface's creation, and a start that failed before
     * it gave the interface one has left it without. */
    if (port_made) {
        rtnl nl;
        if (rtnl_open(&nl) == 0) {
            (void)rtnl_link_delete(&nl, port);      /* clean-up: best effort */
            rtnl_close(&nl);
        }
    } else if (port && port[0])
        (void)remove_own_port(port, name);          /* clean-up: best effort */

    (void)cgroup_destroy(name);     /* it has said so if it could not */
    (void)firewall_remove_links(name);
    (void)firewall_remove_egress(name);
    (void)forget_host_neighbours(name);

    container_forget_pid(name);
    (void)record_container_state(name, "failed\n");
}

/*
 * Take away what a container whose init has ended still has on the host:
 * whatever is left in its cgroup and the cgroup itself, the firewall rules
 * of its links, and the host's end of its interface. True when all of it is
 * gone; otherwise what is left has been said.
 */
static bool release_container(const char *name) {
    bool clean = true;

    if (cgroup_destroy(name) != 0)
        clean = false;

    /* its link rules: what the record of them names, whatever its
     * configuration says or whether it can be read */
    if (firewall_remove_links(name) != 0)
        clean = false;
    if (firewall_remove_egress(name) != 0)
        clean = false;

    /* the host's end of the container's interface, if the kernel has not
     * removed it with the container's network namespace already */
    {
        char port[IFNAME_TEXT_MAX];
        host_port_name(name, port);
        if (remove_own_port(port, name) < 0) {
            print_str(STDERR, "Error: cannot remove the interface ");
            print_str(STDERR, port);
            lc_print_char(STDERR, '\n');
            clean = false;
        }
    }
    if (forget_host_neighbours(name) != 0)
        clean = false;
    return clean;
}

/*
 * A container that ended without a stop: cleared away, and its end put on
 * record. Called with the container's lock held, by the commands that change
 * a container, before they do anything else.
 *
 * Such a container is one whose init is on record and gone, because it was
 * killed, or told to stop by something other than lightbox, or because its
 * hook failed after the start had returned. It is also one whose record
 * says that a command was in the middle of starting or stopping it: with the
 * lock held no command is, so that command died there.
 *
 * What it left is taken away as a stop takes it away. Its state becomes
 * "exited" when init said that it ended with status 0, which is what it does
 * when it is asked to stop, and "failed" when it said anything else or
 * nothing at all. True when there was something to clear away.
 */
static bool reconcile(const char *name) {
    container_liveness live = container_probe(name);
    if (live == CONTAINER_RUNNING)
        return false;

    char state[32];
    get_container_state(name, state, sizeof(state));
    /* waiting to be started again by a monitor that is gone (ROADMAP M.2):
     * the box is as it ended */
    char ended[16];
    if (streq(state, "restarting")) {
        if (container_restart_monitor(name, ended) > 0)
            return false;
        container_forget_restart(name);
        (void)record_container_state(name, streq(ended, "exited") ? "exited\n" : "failed\n");
        print_str(STDERR, "Note: container '");
        print_str(STDERR, name);
        print_str(STDERR, "' was to be started again by a monitor that is gone; it stays stopped\n");
        return true;
    }
    bool cut_short = streq(state, "starting") || streq(state, "running") || streq(state, "stopping");
    if (live != CONTAINER_DEAD && !cut_short)
        return false;

    int status = 0;
    bool reported = container_exit_report(name, &status);
    bool ended_well = reported && status == 0;
    bool expired = reported && status == INIT_EXPIRED;

    (void)release_container(name);      /* it has said what it could not remove */
    container_forget_pid(name);
    (void)record_container_state(name, expired ? "expired\n" : ended_well ? "exited\n" : "failed\n");

    print_str(STDERR, "Note: container '");
    print_str(STDERR, name);
    print_str(STDERR, expired ? "' came to the end of its --ttl; what it left has been cleared away\n"
                      : ended_well ? "' had stopped by itself; what it left has been cleared away\n"
                                   : "' had ended without a stop; what it left has been cleared away\n");
    return true;
}

/*
 * Clone the mount of a volume's source: a copy of it that hangs nowhere, and
 * that stays good when the host's filesystems are taken out of the
 * container's sight. Ends the process when the volume cannot be had.
 */
static void open_volume(const volume_spec *vol, struct volume_mount *out) {
    lc_sysret tree = lc_kernel_open_tree(AT_FDCWD, vol->src, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
    if (tree == -LC_ERR_NOENT)
        die2("Error: volume source does not exist: ", vol->src);
    lc_file_info stx;
    if (tree < 0 || lc_file_stat_fd((int32_t)tree, &stx).error) {
        say_with_number("Error: cannot take the volume's source (errno ", (int)(tree < 0 ? -tree : 0), "): ");
        print_str(STDERR, vol->src);
        lc_print_char(STDERR, '\n');
        lc_kernel_exit(failure_status);
    }

    out->tree = (int32_t)tree;
    out->is_dir = stx.type == LC_DT_DIR;
    out->ro = vol->ro;
    out->dst = vol->dst;
}

/* The volumes a container is configured with, cloned: how many. */
static int open_volumes(const container_config *config, struct volume_mount *out) {
    for (int i = 0; i < config->nvols; i++)
        open_volume(&config->vols[i], &out[i]);
    return config->nvols;
}

/* "<before><errno><after><path>", for start_err */
static const char *volume_failure(const char *before, int rc, const char *after, const char *path) {
    static char text[MAX_PATH + 160];
    char digits[16];
    fmt_int(digits, rc < 0 ? -rc : rc);
    bool cut = false;
    size_t pos = str_append(text, 0, before, sizeof(text), &cut);
    pos = str_append(text, pos, digits, sizeof(text), &cut);
    pos = str_append(text, pos, after, sizeof(text), &cut);
    str_append(text, pos, path, sizeof(text), &cut);
    return text;
}

/*
 * A volume of a container with --userns, taken by the command, as host root
 * and before init is cloned: init could not make it, as an idmapped mount
 * needs CAP_SYS_ADMIN over the source's filesystem, which a user namespace
 * never has. The clone of the source's mount is idmapped to the source's
 * owner and group, which the container's root then stands for, and no other
 * id is mapped (ROADMAP 8.2). A source of host root's, uid 0 or gid 0, is
 * cloned as it is: its files are nobody's to the container, which makes
 * nothing there that is root's on the host. NULL, or why not.
 */
static const char *open_userns_volume(const volume_spec *vol, uint32_t uid_start, uint32_t gid_start,
                                      struct volume_mount *out) {
    lc_sysret tree = lc_kernel_open_tree(AT_FDCWD, vol->src, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
    if (tree == -LC_ERR_NOENT) {
        static char missing[MAX_PATH + 48];
        bool cut = false;
        str_append(missing, str_append(missing, 0, "volume source does not exist: ", sizeof(missing), &cut),
                   vol->src, sizeof(missing), &cut);
        return missing;
    }
    lc_file_info stx = {0};
    lc_sysret rc = tree < 0 ? tree
                 : -lc_file_stat_fd((int32_t)tree, &stx).error;
    if (rc < 0 || (stx.mask & (LC_STATX_TYPE | LC_STATX_UID | LC_STATX_GID)) != (LC_STATX_TYPE | LC_STATX_UID | LC_STATX_GID)) {
        if (tree >= 0)
            lc_kernel_close_file((int32_t)tree);
        return volume_failure("cannot take the volume's source (errno ", (int)rc, "): ", vol->src);
    }

    lc_id_range uids, gids;
    if (volume_maps(stx.uid, stx.gid, uid_start, gid_start, &uids, &gids)) {
        int ns = userns_fd_mapped(&uids, &gids);
        if (ns < 0) {
            lc_kernel_close_file((int32_t)tree);
            return volume_failure("cannot make a user namespace for the volume's owner (errno ", ns, "): ", vol->src);
        }
        lc_mount_attr attr = {
            .set = MOUNT_ATTR_IDMAP | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID,
            .userns_fd = (uint64_t)ns,
        };
        rc = lc_kernel_mount_setattr((int32_t)tree, "", AT_EMPTY_PATH, &attr, sizeof(attr));
        lc_kernel_close_file(ns);
        if (rc < 0) {
            lc_kernel_close_file((int32_t)tree);
            return volume_failure("the kernel or the filesystem cannot idmap the volume (mount_setattr, errno ", (int)rc,
                                  "); a volume of a container with --userns needs a filesystem with idmapped mounts: ",
                                  vol->src);
        }
    }

    out->tree = (int32_t)tree;
    out->is_dir = stx.type == LC_DT_DIR;
    out->ro = vol->ro;
    out->dst = vol->dst;
    return NULL;
}

static void close_volumes(const struct volume_mount *vols, int count) {
    for (int i = 0; i < count; i++)
        lc_kernel_close_file(vols[i].tree);
}

/* Every volume of a container with --userns, so, config->nvols of them; on a
 * failure none is left open. NULL, or why not. */
static const char *open_userns_volumes(const container_config *config, struct volume_mount *out) {
    for (int i = 0; i < config->nvols; i++) {
        const char *wrong = open_userns_volume(&config->vols[i], config->uid_start, config->gid_start, &out[i]);
        if (wrong) {
            close_volumes(out, i);
            return wrong;
        }
    }
    return NULL;
}

/*
 * Attach the cloned volumes, in the container.
 *
 * This runs after the pivot and after the host's root has been taken away, so
 * every destination is looked up with the container's root as the root: a
 * link in the image leads where the container sees it lead, and nothing made
 * here, directory or file, can be anywhere but in the container. It also
 * runs after /tmp and /run have been mounted, so a volume below them is on
 * top of them and not hidden beneath.
 */
static void attach_volumes(const struct volume_mount *vols, int count) {
    for (int i = 0; i < count; i++) {
        const char *dst = vols[i].dst;

        /* something to mount on, of the kind the source is */
        if (vols[i].is_dir) {
            if (make_dirs(dst) != 0)
                lc_kernel_exit(failure_status);
        } else {
            char parent[MAX_PATH];
            if (lc_path_parent(parent, sizeof(parent), dst).error)
                die2("Error: invalid path: ", dst);
            if (make_dirs(parent) != 0)
                lc_kernel_exit(failure_status);
            lc_sysret fd = lc_kernel_open_file(dst, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            if (fd < 0)
                die2("Error: failed to create volume target file: ", dst);
            lc_kernel_close_file((int32_t)fd);
        }

        lc_sysret rc = lc_kernel_move_mount(vols[i].tree, "", AT_FDCWD, dst,
                                         MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_SYMLINKS);
        if (rc < 0) {
            say_with_number("Error: cannot mount the volume (errno ", (int)-rc, ") at ");
            print_str(STDERR, dst);
            lc_print_char(STDERR, '\n');
            lc_kernel_exit(failure_status);
        }
        lc_kernel_close_file(vols[i].tree);

        uint64_t flags = MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV;
        if (vols[i].ro)
            flags |= MS_RDONLY;
        require_mount(NULL, dst, NULL, flags, NULL);
    }
}

/*
 * Build the container around init: its volumes, its /dev, its own root, and
 * the filesystems that go into it. Every step that fails ends the process
 * with the reason on stderr; the command then sees init's pipe close.
 */
static void build_container(const struct child_args *ca) {
    /* A cgroup namespace of its own, whose root is the container's cgroup,
     * which the command put init in before its first byte: the container
     * sees its cgroup as / and nothing of the host's paths above it
     * (ROADMAP U.4). What init starts is in it, and exec joins it. */
    if (lc_kernel_unshare(CLONE_NEWCGROUP) < 0)
        die("Error: failed to give the container a cgroup namespace of its own");

    /* make all mounts private — prevents host mount events (including
     * the host's /proc) from propagating into the container */
    require_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

    /* the root: an overlay of the base's snapshot and the container's own
     * files, in this mount namespace only */
    if (ca->overlay)
        require_mount("overlay", ca->root, "overlay", MS_NODEV | (ca->privileged ? 0 : MS_NOSUID), ca->overlay);

    /* set hostname */
    lc_kernel_sethostname(ca->name, lc_string_length(ca->name));

    /* The volumes: taken now, while the host's paths mean what they mean on
     * the host, and attached later, when the container's paths mean what
     * they mean in the container. With --userns the command took them, as
     * host root, and init has its copies of them. */
    struct volume_mount own_volumes[MAX_VOLS];
    const struct volume_mount *volumes = ca->volumes;
    int nvolumes = ca->nvolumes;
    if (!volumes) {
        nvolumes = open_volumes(ca->config, own_volumes);
        volumes = own_volumes;
    }

    /* The root, bound onto itself: a mount of this namespace's own, which
     * pivot_root takes, where one that a user namespace got with its copy of
     * the host's mounts is locked to its place and is not. A device node
     * inside the image is not a device here: the devices a container may use
     * are the ones bound into its /dev, which is a mount of its own. Without
     * privileges, setuid bits in the image mean nothing either, as
     * no_new_privs already has it. From here on the root is a descriptor,
     * and the paths below are of it: the path to it may be closed to the
     * container's root. */
    require_mount(ca->root, ca->root, NULL, MS_BIND | MS_REC, NULL);
    require_mount(NULL, ca->root, NULL,
                  MS_REMOUNT | MS_BIND | MS_NODEV | (ca->privileged ? 0 : MS_NOSUID), NULL);
    lc_sysret rootfd = lc_kernel_open_file(ca->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (rootfd < 0)
        die2("Error: cannot open the container's root: ", ca->root);

    /* In a user namespace of its own, init is the container's root from
     * here on, uid and gid 0 there and the first of its range on the host,
     * and what it makes is the container's root's. */
    /* and holds the groups of the devices it is given that only their group
     * opens, which its gid map has past its range (ROADMAP G.2), and no other */
    uint32_t device_groups[MAX_DEVICES];
    for (int g = 0; g < ca->ndev_groups; g++)
        device_groups[g] = USERNS_DEVICE_GID + (uint32_t)g;
    if (ca->userns && (lc_kernel_setgroups((size_t)ca->ndev_groups, device_groups) < 0 || lc_kernel_setgid(0) < 0 ||
                       lc_kernel_setuid(0) < 0))
        die("Error: failed to become the root of the container's user namespace");
    if (lc_kernel_fchdir((int32_t)rootfd) < 0)
        die2("Error: chdir to rootfs failed: ", ca->root);
    lc_kernel_close_file((int32_t)rootfd);

    /* /dev: the host's devices, bound one by one onto empty files */
    {
        const char *dev_path = "dev";
        lc_kernel_mkdirat(AT_FDCWD, dev_path, 0755);   /* a minimal image may not have it */
        require_mount("tmpfs", dev_path, "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755");

        /* the nodes of LB_DEV_BOUND, which the device program lets a
         * container open as they are bound here */
#define LB_DEV_BIND(name, major, minor, mode, access) { #name, mode, (access) == LB_DEV_R },
        static const struct { const char *name; int mode; bool read_only; } devs[] = {
            LB_DEV_BOUND(LB_DEV_BIND)
        };
#undef LB_DEV_BIND

        for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
            char host_dev[32], cont_dev[MAX_PATH];
            path_join_or_die(host_dev, sizeof(host_dev), "/dev", devs[i].name);
            path_join_or_die(cont_dev, MAX_PATH, dev_path, devs[i].name);
            /* create empty file as mount point */
            lc_sysret fd = lc_kernel_open_file(cont_dev, O_WRONLY | O_CREAT, devs[i].mode);
            if (fd >= 0) lc_kernel_close_file((int32_t)fd);
            require_mount(host_dev, cont_dev, NULL, MS_BIND, NULL);
            if (!ca->privileged) {
                uint64_t dev_flags = MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NOEXEC;
                if (devs[i].read_only)
                    dev_flags |= MS_RDONLY;
                require_mount(NULL, cont_dev, NULL, dev_flags, NULL);
            }
        }

        /* The devices it is given (ROADMAP G.1): the mount of each node that
         * start took, at its path under /dev, read-only with :ro, as those
         * of every container are bound; and what is there then is looked at
         * once more, as the device program lets the container open the
         * numbers start found and no others. */
        for (int d = 0; ca->config && ca->dev_trees && d < ca->config->ndevs; d++) {
            const device_spec *dev = &ca->config->devs[d];
            const char *in_root = dev->path + 1;        /* "dev/...", from the root */
            char dir[MAX_PATH];
            for (size_t at = 4; in_root[at]; at++)
                if (in_root[at] == '/') {
                    lc_bytes_copy(dir, in_root, at);
                    dir[at] = '\0';
                    (void)lc_kernel_mkdirat(AT_FDCWD, dir, 0755);
                }
            lc_sysret fd = lc_kernel_open_file(in_root, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            if (fd < 0)
                die2("Error: cannot make the place of a device in the container: ", dev->path);
            lc_kernel_close_file((int32_t)fd);
            if (attach_tree(ca->dev_trees[d], in_root) < 0)
                die2("Error: cannot put a device in the container: ", dev->path);
            lc_kernel_close_file(ca->dev_trees[d]);
            if (!ca->privileged)
                require_mount(NULL, in_root, NULL, MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NOEXEC | (dev->ro ? MS_RDONLY : 0),
                              NULL);
            lc_file_info bound;
            if (lc_file_stat_at(AT_FDCWD, in_root, AT_SYMLINK_NOFOLLOW, &bound).error ||
                bound.type != LC_DT_CHR || bound.rdev_major != ca->dev_rows[d].major_first ||
                bound.rdev_minor != ca->dev_rows[d].minor_first)
                die2("Error: the device bound into the container is not the one start looked at: ", dev->host);
        }

        /* pts and shm */
        char pts[MAX_PATH], shm[MAX_PATH];
        path_join_or_die(pts, MAX_PATH, dev_path, "pts");
        path_join_or_die(shm, MAX_PATH, dev_path, "shm");
        lc_kernel_mkdirat(AT_FDCWD, pts, 0755);
        lc_kernel_mkdirat(AT_FDCWD, shm, 0755);
    }

    /* pivot_root, into the root this process is in */
    lc_kernel_mkdirat(AT_FDCWD, ".old_root", 0755);
    if (lc_kernel_pivot_root(".", ".old_root") < 0)
        die("Error: pivot_root failed");
    lc_kernel_chdir("/");

    /* Ensure standard mountpoints exist inside the container rootfs. */
    lc_kernel_mkdirat(AT_FDCWD, "/proc", 0555);
    lc_kernel_mkdirat(AT_FDCWD, "/sys", 0555);
    lc_kernel_mkdirat(AT_FDCWD, "/tmp", 01777);
    lc_kernel_mkdirat(AT_FDCWD, "/run", 0755);
    lc_kernel_mkdirat(AT_FDCWD, "/var", 0755);
    lc_kernel_mkdirat(AT_FDCWD, "/var/tmp", 01777);

    /* proc and sys, while the host's are there under /.old_root: in a user
     * namespace the kernel mounts them only where the host's are seen */
    require_mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

    require_mount("sysfs", "/sys", "sysfs", MS_RDONLY, NULL);
    /* the container's own cgroup and what is below it, through its cgroup
     * namespace: to read its limits and its use, and read-only, so that no
     * process of it changes a limit; a privileged container may */
    require_mount("cgroup2", "/sys/fs/cgroup", "cgroup2",
                  MS_NOSUID | MS_NODEV | MS_NOEXEC | (ca->privileged ? 0 : MS_RDONLY), NULL);
    cleanup_old_root_or_die();

    /* devpts and shm inside container */
    require_mount("devpts", "/dev/pts", "devpts",
                  MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666");
    require_mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

    /* symlinks in /dev */
    lc_kernel_symlinkat("/proc/self/fd", AT_FDCWD, "/dev/fd");
    lc_kernel_symlinkat("/proc/self/fd/0", AT_FDCWD, "/dev/stdin");
    lc_kernel_symlinkat("/proc/self/fd/1", AT_FDCWD, "/dev/stdout");
    lc_kernel_symlinkat("/proc/self/fd/2", AT_FDCWD, "/dev/stderr");
    lc_kernel_symlinkat("pts/ptmx", AT_FDCWD, "/dev/ptmx");

    /* tmpfs for /tmp and /run, so that the hook and its services find them
     * as they stay. /tmp is for everyone; /run is for root's services to
     * share with them. */
    require_mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, NULL);
    require_mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=755");
    /* NVIDIA's libraries of its module's version, where start took them
     * (ROADMAP G.3): read-only at NVIDIA_DIR/lib with the host's links to
     * them, and nvidia-smi at NVIDIA_DIR/bin; not noexec, as a library is
     * mapped to be run. */
    if (ca->nnvidia > 0) {
        static const char *const dirs[] = { "/run/lightbox", NVIDIA_DIR, NVIDIA_DIR "/lib", NVIDIA_DIR "/bin" };
        for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
            if (lc_kernel_mkdirat(AT_FDCWD, dirs[i], 0755) < 0 && !lc_file_is_directory(dirs[i]).value)
                die2("Error: cannot make the directory of NVIDIA's libraries: ", dirs[i]);
        for (int i = 0; i < ca->nnvidia; i++) {
            char at[MAX_PATH];
            path_join_or_die(at, sizeof(at), ca->nvidia->files[i].bin ? NVIDIA_DIR "/bin" : NVIDIA_DIR "/lib",
                             ca->nvidia->files[i].name);
            lc_sysret fd = lc_kernel_open_file(at, O_WRONLY | O_CREAT | O_CLOEXEC, ca->nvidia->files[i].bin ? 0755 : 0644);
            if (fd < 0 || attach_tree(ca->nvidia_trees[i], at) < 0)
                die2("Error: cannot put one of NVIDIA's libraries in the container: ", at);
            lc_kernel_close_file((int32_t)fd);
            lc_kernel_close_file(ca->nvidia_trees[i]);
            require_mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
        }
        for (int i = 0; i < ca->nvidia->nlinks; i++) {
            char at[MAX_PATH];
            path_join_or_die(at, sizeof(at), NVIDIA_DIR "/lib", ca->nvidia->links[i].name);
            if (lc_kernel_symlinkat(ca->nvidia->links[i].target, AT_FDCWD, at) < 0)
                die2("Error: cannot make a link of NVIDIA's libraries in the container: ", at);
        }
    }
    if (ca->read_only)
        require_mount("tmpfs", "/var/tmp", "tmpfs", MS_NOSUID | MS_NODEV, NULL);

    /* the volumes, on top of all of the above and before the root may close */
    attach_volumes(volumes, nvolumes);

    /* mask sensitive /proc paths (unless privileged) */
    if (!ca->privileged) {
        mask_proc_paths(MASK_PLACE);
    }

    /* read-only rootfs */
    if (ca->read_only) {
        require_mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_BIND, NULL);
    }

    /* Bring up loopback, and eth0, which the start put here: nothing enters
     * the namespace from the host for it. From the pivot to the hook nothing
     * of the image is run: its tools are not needed, and not trusted with
     * what init may do. */
    if (loopback_up() != 0 ||
        (ca->address && container_interface_up(ca->address, ca->prefix, ca->gateway, ca->has6 ? ca->address6 : NULL,
                                                ca->gateway6, ca->peers, ca->peers6, ca->npeers) != 0))
        lc_kernel_exit(failure_status);
}

/* What the clone that becomes a container's init runs. */
/*
 * The last thing init does: say how it ends. Its exit status goes into the
 * record that was opened for it before the container was built, where the
 * next command that changes this container finds it: 0 after it was asked
 * to stop, by lightbox or by a signal from anywhere, and something else
 * after the hook failed. An init that is killed says nothing, and that is
 * told from this.
 */
static int init_ends(const struct child_args *ca, int status) {
    if (ca->exit_fd >= 0) {
        char text[16];
        size_t len = (size_t)fmt_int(text, status);
        text[len++] = '\n';
        (void)lc_kernel_write_all(ca->exit_fd, text, len);
    }
    return status;
}

static int container_child(void *arg) {
    const struct child_args *ca = (const struct child_args *)arg;

    init_begin(ca);
    build_container(ca);
    return init_ends(ca, init_main(ca));
}

/* ─── cmd_start ─────────────────────────────────────────────────────────── */

/* ─── Several containers at once ────────────────────────────────────────── */

/*
 * The names among a command's arguments, moved to its front, and -t or
 * --timeout with its seconds wherever it is, when the command takes one.
 * Anything else is an error, named. How many names there are.
 */
static int names_and_seconds(int argc, char **argv, int *seconds, bool *force) {
    int count = 0;
    for (int i = 0; i < argc; i++) {
        if (force && (streq(argv[i], "-f") || streq(argv[i], "--force"))) {
            *force = true;
        } else if (seconds && (streq(argv[i], "-t") || streq(argv[i], "--timeout"))) {
            if (i + 1 >= argc)
                die2("Error: option needs a number of seconds: ", argv[i]);
            if (!parse_seconds(argv[++i], seconds))
                die2("Error: not a number of seconds from 0 to " STRINGIFY(SECONDS_MAX) ": ", argv[i]);
        } else if (argv[i][0] == '-') {
            die2("Error: unknown option: ", argv[i]);
        } else {
            argv[count++] = argv[i];
        }
    }
    for (int i = 0; i < count; i++)
        validate_name(argv[i]);
    return count;
}

typedef void (*per_container)(const char *name, int seconds);

/*
 * start, stop and rm of several containers, as Docker's: each in a process
 * of its own, one after the other, so that what ends the command for one
 * ends it for that one only. The exit status is the first that was not 0,
 * and the ones that were not done are named at the end.
 */
[[noreturn]] static void each_container(const char *not_done, int count, char **names, per_container one, int seconds) {
    if (count == 1) {
        one(names[0], seconds);
        lc_kernel_exit(0);
    }
    int first = 0;
    static char failed[4096];
    size_t pos = 0;
    bool cut = false;
    for (int i = 0; i < count; i++) {
        lc_sysret pid = lc_kernel_fork();
        if (pid < 0)
            die("Error: cannot make a process for the next container");
        if (pid == 0) {
            one(names[i], seconds);
            lc_kernel_exit(0);
        }
        lc_wait_status status;
        int code = wait_child((int32_t)pid, &status) == 0 ? lc_wait_status_exit_code(&status) : 1;
        if (code != 0) {
            if (!first)
                first = code;
            pos = str_append(failed, pos, pos ? ", " : "", sizeof(failed), &cut);
            pos = str_append(failed, pos, names[i], sizeof(failed), &cut);
        }
    }
    if (first) {
        print_str(STDERR, "Error: ");
        print_str(STDERR, not_done);
        print_str(STDERR, ": ");
        print_str(STDERR, failed);
        print_str(STDERR, cut ? " and more\n" : "\n");
    }
    lc_kernel_exit(first);
}

/*
 * A container that overlays a snapshot is mounted with OVERLAY_WHOLE_OPTIONS
 * since 0.10 (ROADMAP I.14). One made before, on a host whose overlays
 * moved a directory of the snapshot by a mark in the upper directory, or
 * kept a file's bytes there, would show such a directory empty and such a
 * file as holes. Its rootfs/ is looked through once, at its first start, and
 * a container in which an entry is so is not started; one that is whole is
 * on record as such in .overlay-whole, as is every container that create,
 * import and reset make the upper directory of.
 */
static bool upper_whole_path(char out[MAX_PATH], const char *name) {
    char cdir[MAX_PATH];
    container_dir_path(cdir, name);
    return !lc_path_join(out, MAX_PATH, cdir, ".overlay-whole").error;
}

static int upper_whole_keep(const char *name) {
    char path[MAX_PATH];
    if (!upper_whole_path(path, name))
        return -1;
    return write_text(path, "", MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error ? -1 : 0;
}

static void require_upper_whole(const char *name, const char *root) {
    char path[MAX_PATH], found[MAX_PATH];
    if (!upper_whole_path(path, name))
        die2("Error: the path of the container's directory is too long: ", name);
    if (lc_file_exists(path).value)
        return;
    int whole = overlay_upper_whole(root, found, sizeof(found));
    if (whole < 0)
        die2("Error: cannot read through the container's own files, to see that they are all there: ", name);
    if (whole == 0) {
        print_str(STDERR, "Error: container '");
        print_str(STDERR, name);
        print_str(STDERR, "' has in its own files what an overlay leaves when it moves a directory of the\n"
                          "snapshot by a mark or keeps a file's bytes there, which lightbox's overlays no longer do:\n  ");
        print_str(STDERR, lc_string_has_control(found, lc_string_length(found)) ? "(a name with control characters)" : found);
        print_str(STDERR, "\nMounted as lightbox mounts it now, that would be empty or holes, so it is not started.\n"
                          "It was made by a lightbox before 0.10 on a host with redirect_dir or metacopy on; copy\n"
                          "out what it has with a lightbox of that version, or create it again.\n");
        lc_kernel_exit(failure_status);
    }
    if (upper_whole_keep(name) != 0)
        print_str(STDERR, "Warning: could not record that the container's own files are whole; the next start looks again\n");
}

/* Whether the container's root has musl's loader: its own files, and the
 * snapshot's under them where it is an overlay of one (ROADMAP G.3). */
static bool gpu_root_is_musl(const char *name, const container_config *config) {
    char root[MAX_PATH], base[MAX_PATH];
    container_root(root, name);
    return root_has_musl(root) || (config->base[0] && base_rootfs_path(base, config->base) && root_has_musl(base));
}

/* ─── The box's published ports (ROADMAP N.1) ───────────────────────────── */

/* The cgroup of the relay of a box's ports, below the box's: a name with a
 * dot, which no exec's has. */
#define RELAY_CGROUP "lightbox.relay"
/* How long start waits for the relay to say that it is confined. */
#define RELAY_READY_MS 5000

/* The relay's cgroup, which a start that failed may have left */
static bool relay_cgroup_made(const char *cg) {
    lc_sysret rc = lc_kernel_mkdirat(AT_FDCWD, cg, 0755);
    return rc == 0 || rc == -LC_ERR_EXIST;
}

/* A socket of the host's that listens on a port the box publishes, or is
 * bound to one of UDP's, as root: NULL with it in *fd, or why not. */
static const char *port_listen(const port_spec *port, int32_t *fd) {
    static char why[PORT_TEXT_MAX + 120];
    char text[PORT_TEXT_MAX], addr[IPV4_TEXT_MAX], digits[16];
    port_spec_text(text, port);
    format_ipv4(addr, port->addr);
    lc_sysret rc = relay_listen(port->addr, port->host_port, port->udp);
    if (rc >= 0) {
        *fd = (int32_t)rc;
        return NULL;
    }
    bool cut = false;
    size_t at = 0;
    if (rc == -LC_ERR_ADDRINUSE) {
        at = str_append(why, at, "the host's port of -p ", sizeof(why), &cut);
        at = str_append(why, at, text, sizeof(why), &cut);
        (void)str_append(why, at, " is in use", sizeof(why), &cut);
    } else if (rc == -LC_ERR_ADDRNOTAVAIL) {
        at = str_append(why, at, addr, sizeof(why), &cut);
        at = str_append(why, at, ", of -p ", sizeof(why), &cut);
        at = str_append(why, at, text, sizeof(why), &cut);
        (void)str_append(why, at, ", is no address of this host", sizeof(why), &cut);
    } else {
        fmt_int(digits, (int)-rc);
        at = str_append(why, at, "cannot listen on the host's port of -p ", sizeof(why), &cut);
        at = str_append(why, at, text, sizeof(why), &cut);
        at = str_append(why, at, " (errno ", sizeof(why), &cut);
        at = str_append(why, at, digits, sizeof(why), &cut);
        (void)str_append(why, at, ")", sizeof(why), &cut);
    }
    return why;
}

/*
 * The relay of the box's ports (lightbox_relay.c): forked into the cgroup
 * lightbox.relay below the box's, where the box's limits hold for it and
 * whatever ends the box ends it; a session of its own, so that the signals
 * of start's terminal do not reach it; with the listeners, the box's network
 * namespace and the pipe it says it is ready on, and nothing else of
 * start's. start's own copies of the listeners are closed. NULL once it is
 * confined, or why not.
 */
static const char *relay_start(const char *name, int pid, const container_config *config, int32_t *listeners) {
    char cg[MAX_PATH], relay_cg[MAX_PATH];
    int32_t ready[2] = { -1, -1 };
    const char *failed = NULL;
    int netns = -1;
    if (!cgroup_path(cg, name) || lc_path_join(relay_cg, sizeof(relay_cg), cg, RELAY_CGROUP).error)
        failed = "the path of the cgroup of the box's relay is too long";
    else if (!relay_cgroup_made(relay_cg))
        failed = "cannot make the cgroup of the relay of the box's ports";
    else if ((netns = open_target_path(pid, "/ns/net")) < 0)
        failed = "cannot open the box's network namespace for the relay of its ports";
    else if (lc_kernel_create_pipe(ready, O_CLOEXEC) < 0)
        failed = "cannot make the pipe of the relay of the box's ports";
    lc_sysret relay = failed ? -1 : lc_kernel_fork();
    if (relay == 0) {
        (void)lc_kernel_create_session();
        /* its standard streams nobody's, opened before the box's device
         * filter holds for it */
        lc_sysret null = lc_kernel_open_file("/dev/null", O_RDWR, 0);
        for (int32_t i = 0; null >= 0 && i < 3; i++)
            (void)lc_kernel_duplicate_fd((int32_t)null, i, 0);
        if (cgroup_enter(relay_cg) < 0)
            lc_kernel_exit(1);
        int32_t keep[MAX_PORTS + 2];
        int nkeep = 0;
        for (int i = 0; i < config->nports; i++)
            keep[nkeep++] = listeners[i];
        keep[nkeep++] = netns;
        keep[nkeep++] = ready[1];
        close_all_but(keep, (size_t)nkeep);
        relay_run(listeners, config->ports, config->nports, netns, ready[1], NULL);
    }
    if (relay < 0 && !failed)
        failed = "cannot fork the relay of the box's ports";
    for (int i = 0; i < config->nports; i++)
        lc_kernel_close_file(listeners[i]);
    if (netns >= 0)
        lc_kernel_close_file(netns);
    if (ready[1] >= 0)
        lc_kernel_close_file(ready[1]);
    char said = 0;
    if (!failed && (!readable_within(ready[0], RELAY_READY_MS) || lc_kernel_read_bytes(ready[0], &said, 1) != 1 || said != 'R'))
        failed = "the relay of the box's ports could not be confined";
    if (ready[0] >= 0)
        lc_kernel_close_file(ready[0]);
    return failed;
}

/*
 * The relay of the box's login at its proxy (lightbox_relay.c, ROADMAP N.8):
 * forked as the relay of the ports is, into its cgroup. In the box's network
 * namespace it listens on the box's loopback, on the proxy's port, as root,
 * before anything of the box's has run, and is then confined, as that relay
 * is. The login is read here, once the box's init is there: init is a copy
 * of start, and never held it, nor does exec, whose process goes into the
 * box. start's copy is written over once the relay has its own. NULL once it
 * is confined, or why not.
 */
static const char *login_relay_start(const char *name, int pid, const container_config *config, uint32_t gateway) {
    char cg[MAX_PATH], relay_cg[MAX_PATH], path[MAX_PATH];
    static char login[PROXY_LOGIN_B64 + 3];
    int32_t ready[2] = { -1, -1 };
    const char *failed = NULL;
    int netns = -1;
    uint32_t to = gateway;
    container_login_path(path, name);
    int got = read_file(path, login, sizeof(login));
    if (got > 0 && login[got - 1] == '\n')
        login[--got] = '\0';
    if (got <= 0 || got > PROXY_LOGIN_B64 || !proxy_login_b64_ok(login))
        failed = "the container's .proxy-login does not hold the login of --proxy-login";
    else if (config->proxy_addr[0] && !parse_ipv4(config->proxy_addr, &to))
        failed = "the address of the container's proxy cannot be read";
    else if (!cgroup_path(cg, name) || lc_path_join(relay_cg, sizeof(relay_cg), cg, RELAY_CGROUP).error)
        failed = "the path of the cgroup of the box's relay is too long";
    else if (!relay_cgroup_made(relay_cg))
        failed = "cannot make the cgroup of the relay of the box's login";
    else if ((netns = open_target_path(pid, "/ns/net")) < 0)
        failed = "cannot open the box's network namespace for the relay of its login";
    else if (lc_kernel_create_pipe(ready, O_CLOEXEC) < 0)
        failed = "cannot make the pipe of the relay of the box's login";
    lc_sysret relay = failed ? -1 : lc_kernel_fork();
    if (relay == 0) {
        (void)lc_kernel_create_session();
        lc_sysret null = lc_kernel_open_file("/dev/null", O_RDWR, 0);
        for (int32_t i = 0; null >= 0 && i < 3; i++)
            (void)lc_kernel_duplicate_fd((int32_t)null, i, 0);
        if (cgroup_enter(relay_cg) < 0)
            lc_kernel_exit(1);
        int32_t keep[2] = { netns, ready[1] };
        close_all_but(keep, 2);
        /* the box's network, for the socket it listens on and every one it
         * makes */
        if (lc_kernel_setns(netns, CLONE_NEWNET) < 0)
            lc_kernel_exit(1);
        lc_kernel_close_file(netns);
        lc_sysret listener = relay_listen(LC_INADDR_LOOPBACK, (uint16_t)config->proxy_port, false);
        if (listener < 0)
            lc_kernel_exit(1);
        proxy_relay_run((int32_t)listener, to, (uint16_t)config->proxy_port, login, ready[1]);
    }
    secret_wipe(login, sizeof(login));
    if (relay < 0 && !failed)
        failed = "cannot fork the relay of the box's login";
    if (netns >= 0)
        lc_kernel_close_file(netns);
    if (ready[1] >= 0)
        lc_kernel_close_file(ready[1]);
    char said = 0;
    if (!failed && (!readable_within(ready[0], RELAY_READY_MS) || lc_kernel_read_bytes(ready[0], &said, 1) != 1 || said != 'R'))
        failed = "the relay of the box's login could not be confined";
    if (ready[0] >= 0)
        lc_kernel_close_file(ready[0]);
    return failed;
}

/*
 * End the wait of a monitor that is to start the box again (ROADMAP M.2), for
 * a command that takes the box over, with its lock held: the monitor is sent
 * SIGTERM, through a pidfd opened before its start time is looked at, and
 * the record of the wait is taken away, with the box's state as it ended.
 * True when a monitor waited.
 */
static bool end_restart_wait(const char *name) {
    int pid;
    char started[32], ended[16], now[32];
    if (!container_restart_waiter(name, &pid, started, ended)) {
        container_forget_restart(name);     /* a record that is not one */
        return false;
    }
    lc_sysret pidfd = lc_kernel_pidfd_open(pid, 0);
    if (pidfd >= 0) {
        if (proc_starttime(pid, now, sizeof(now)) == 0 && streq(now, started))
            (void)lc_kernel_pidfd_send_signal((int32_t)pidfd, SIGTERM, NULL, 0);
        lc_kernel_close_file((int32_t)pidfd);
    }
    container_forget_restart(name);
    (void)record_container_state(name, streq(ended, "exited") ? "exited\n" : "failed\n");
    return true;
}

static void start_one(const char *name, int hook_wait) {
    require_root("start");

    /* from here to the end, no other command works on this container */
    container_lock(name);

    /* a create that was killed half way left it with half a root filesystem,
     * or with none */
    {
        char creating[MAX_PATH];
        container_creating_path(creating, name);
        if (lc_file_exists(creating).value)
            die2("Error: the container was not created completely; remove it and create it again: ", name);
    }

    char root[MAX_PATH];
    container_root(root, name);
    if (!lc_file_exists(root).value) die2("Error: container does not exist: ", name);

    /* A monitor that waits to start it again (ROADMAP M.2): this is the
     * start that monitor runs, which goes on only while the record names
     * that monitor; or another, which ends the wait and takes the box over. */
    int restarts = 0;
    const char *restart_by = env_get(caller_env, "LIGHTBOX_RESTART_BY");
    if (restart_by) {
        int monitor;
        if (!parse_int_in(restart_by, 1, PIDS_LIMIT_MAX, &monitor) || !restart_waiter_is(name, monitor)) {
            print_str(STDOUT, "Note: no monitor waits to start container '");
            print_str(STDOUT, name);
            print_str(STDOUT, "' again: a command took it over\n");
            lc_kernel_exit(0);
        }
        restarts = container_restarts(name);
    } else {
        (void)end_restart_wait(name);
    }

    if (is_running(name)) die2("Error: container is already running: ", name);
    /* cgroup v2 at cgroup_root, which a reboot took where setup mounted it;
     * a container of any network needs it, and so does what reconcile
     * clears away */
    ensure_cgroup2_for_start();
    static char monitor_cg[MAX_PATH];
    monitor_cgroup_make(monitor_cg);
    (void)reconcile(name);          /* an earlier run that ended without a stop */
    container_forget_pid(name);     /* and whatever else one left on record */

    /* What the container is configured with: read here, once, for the whole
     * start. Init gets it with the memory it is cloned with. */
    static container_config config;
    container_config_load_or_die(name, &config);
    bool privileged = config.privileged;

    /* The devices it is given, as the host has them now (ROADMAP G.1): each
     * node's mount, cloned here as host root, where a box of --userns could
     * not reach the node's path, and attached by init as it is, so that
     * what the container gets is the very node looked at. The kernel may have
     * given one other numbers since the last start; the device program goes
     * by these. One that is refused now is said before anything of the start
     * is made. */
    /* --gpu: the host's GPUs as they are now (ROADMAP G.3), each one more of
     * the devices it is given, in this start alone and never in .conf */
    if (config.gpu) {
        static device_spec found[MAX_DEVICES];
        int n = gpu_devices("", found, MAX_DEVICES);
        if (n < 0)
            die("Error: this host has more GPU nodes than the " STRINGIFY(MAX_DEVICES) " devices a container may have");
        if (n == 0)
            die("Error: the container was created with --gpu, and this host has no GPU for it: no render node in "
                "/dev/dri, no NVIDIA node in /dev and no /dev/kfd");
        print_str(STDOUT, "The host's GPU:");
        for (int i = 0; i < n; i++) {
            bool given = false;
            for (int d = 0; d < config.ndevs && !given; d++)
                given = streq(config.devs[d].path, found[i].path);
            if (!given && config_add_device(&config, &found[i]) != NULL)
                die("Error: the container's devices and the host's GPU nodes are more than " STRINGIFY(MAX_DEVICES));
            lc_print_char(STDOUT, ' ');
            print_str(STDOUT, found[i].path);
        }
        lc_print_char(STDOUT, '\n');
    }
    /* and NVIDIA's libraries, where its module is loaded (ROADMAP G.3): each
     * file's mount cloned here, as host root, and attached by init */
    static nvidia_files nvidia;
    static int32_t nvidia_trees[NVIDIA_FILES_MAX];
    int nnvidia = 0;
    if (config.gpu) {
        int found = nvidia_libraries("", &nvidia);
        if (found < 0) {
            print_str(STDERR, "Warning: NVIDIA's kernel module ");
            print_str(STDERR, nvidia.version);
            print_str(STDERR, " is loaded, and its ");
            print_str(STDERR, nvidia.missing);
            print_str(STDERR, " is in none of the host's directories of libraries: the container has the GPU's nodes, "
                              "and not NVIDIA's libraries\n");
        } else if (found > 0 && gpu_root_is_musl(name, &config)) {
            print_str(STDOUT, "Note: NVIDIA's libraries are built for glibc, and the container's root has musl's loader: "
                              "it has the GPU's nodes, and not NVIDIA's libraries\n");
        } else if (found > 0) {
            for (int i = 0; i < nvidia.nfiles; i++) {
                lc_sysret tree = lc_kernel_open_tree(AT_FDCWD, nvidia.files[i].host, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
                lc_file_info stx;
                if (tree < 0 || lc_file_stat_fd((int32_t)tree, &stx).error ||
                    stx.type != LC_DT_REG)
                    die2("Error: cannot take one of NVIDIA's libraries: ", nvidia.files[i].host);
                nvidia_trees[nnvidia++] = (int32_t)tree;
            }
            print_str(STDOUT, "NVIDIA's libraries of ");
            print_str(STDOUT, nvidia.version);
            print_str(STDOUT, ": at " NVIDIA_DIR "/lib, and LD_LIBRARY_PATH names them\n");
        }
    }
    static struct lb_dev_row dev_rows[MAX_DEVICES];
    static int32_t dev_trees[MAX_DEVICES];
    /* and with --userns, the host's groups of those only their group may
     * open, which its gid map and its processes get (ROADMAP G.2) */
    static uint32_t dev_groups[MAX_DEVICES];
    int ndev_groups = 0;
    for (int d = 0; d < config.ndevs; d++) {
        const device_spec *dev = &config.devs[d];
        lc_sysret tree = lc_kernel_open_tree(AT_FDCWD, dev->host, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
        lc_file_info stx;
        if (tree == -LC_ERR_NOENT) {
            print_str(STDERR, "Error: a device of the container's cannot be given: ");
            print_str(STDERR, dev->host);
            print_str(STDERR, " is not there\n");
            lc_kernel_exit(failure_status);
        }
        if (tree < 0 || lc_file_stat_fd((int32_t)tree, &stx).error) {
            say_with_number("Error: cannot take a device of the container's (errno ", (int)(tree < 0 ? -tree : 0), "): ");
            print_str(STDERR, dev->host);
            lc_print_char(STDERR, '\n');
            lc_kernel_exit(failure_status);
        }
        const char *refused = device_refused(dev->host, &stx, config.profile == PROFILE_AGENT);
        lc_statfs sfs;
        if (!refused && lc_kernel_fstatfs((int32_t)tree, &sfs) == 0 && (sfs.flags & ST_NODEV))
            refused = device_on_nodev(dev->host);
        uint32_t group = 0;
        if (!refused && config.userns)
            refused = device_userns_group(dev->host, &stx, dev->ro, &group);
        if (refused)
            die2("Error: a device of the container's cannot be given: ", refused);
        bool have = group == 0;
        for (int g = 0; g < ndev_groups && !have; g++)
            have = dev_groups[g] == group;
        if (!have)
            dev_groups[ndev_groups++] = group;
        dev_trees[d] = (int32_t)tree;
        dev_rows[d] = (struct lb_dev_row){ stx.rdev_major, stx.rdev_major, stx.rdev_minor,
                                           stx.rdev_minor, dev->ro ? LB_DEV_R : LB_DEV_RW };
    }
    /* --net none: loopback, and no address, interface or rule (ROADMAP 8.5) */
    bool networked = config.net != NET_NONE;

    /* The bridge, the firewall rules and forwarding, made again when a
     * reboot took them. What makes them takes the store's lock; teardown,
     * which holds that, never waits for a container's. */
    if (networked)
        ensure_host_network(name);

    /* The container's address, which has to be one of the network as it is
     * set now: with another subnet since the container was created, it would
     * start and reach nothing. */
    char ip[IPV4_TEXT_MAX] = "";
    container_network net = {0};
    uint32_t addr = 0;
    if (networked) {
        container_network_load_or_die(&net);
        if (read_container_ip(name, ip, sizeof(ip)) < 0 || !parse_ipv4(ip, &addr))
            die2("Error: the container has no address on record; remove it and create it again: ", name);
        const char *why = address_unusable(&net, addr);
        if (why)
            die_about_address(ip, why);
    }
    /* --ipv6 (ROADMAP N.3): its address is its IPv4 one's in subnet6 */
    bool has6 = networked && config.ipv6;
    uint8_t address6[16] = { 0 }, gateway6[16] = { 0 };
    if (has6) {
        const char *why6 = ipv6_unusable();
        if (why6) {
            print_str(STDERR, "Error: container '");
            print_str(STDERR, name);
            print_str(STDERR, "' has --ipv6, and IPv6 cannot be given it here: ");
            print_str(STDERR, why6);
            lc_print_char(STDERR, '\n');
            lc_kernel_exit(failure_status);
        }
        address6_of(&net, addr, address6);
        address6_of(&net, net.gateway, gateway6);
    }
    /* the boxes of its links, by the addresses they have now: one not
     * created yet, or of --net none, has none, and none is pinned for it */
    uint32_t peers[MAX_LINKS];
    uint8_t peers6[MAX_LINKS][16];
    int npeers = 0;
    for (int i = 0; networked && i < config.nlinks && npeers < MAX_LINKS; i++) {
        char peer_ip[IPV4_TEXT_MAX];
        uint32_t peer = 0;
        if (streq(config.links[i], name) || read_container_ip(config.links[i], peer_ip, sizeof(peer_ip)) != 0 ||
            !parse_ipv4(peer_ip, &peer) || address_unusable(&net, peer) != NULL || peer == addr)
            continue;
        bool again = false;
        for (int j = 0; j < npeers && !again; j++)
            again = peers[j] == peer;
        if (again)
            continue;
        peers[npeers] = peer;
        if (has6)
            address6_of(&net, peer, peers6[npeers]);
        npeers++;
    }

    /* --net outside and proxy are lightbox's firewall rules, which it is not
     * started without */
    if (net_has_rules(config.net) && !cfg_global.firewall) {
        char mode[NET_MODE_TEXT_MAX];
        config_net_text(mode, &config);
        print_str(STDERR, "Error: container '");
        print_str(STDERR, name);
        print_str(STDERR, "' has --net ");
        print_str(STDERR, mode);
        print_str(STDERR, ", and firewall = false in lightbox.conf. Only\n");
        print_str(STDERR, config.net == NET_PROXY ? "lightbox's rules keep it to its proxy, so it is not started without them\n"
                                                  : "lightbox's rules keep it to the internet and its name servers, so it is not\n"
                                                    "started without them\n");
        lc_kernel_exit(failure_status);
    }
    bool read_only = config.read_only;
    int oom_score = config.oom_score;

    /* One that overlays a snapshot has its root where init mounts the
     * overlay; the snapshot has to be there. */
    static char overlay[3 * MAX_PATH + 48];
    char merged[MAX_PATH];
    const char *start_root = root;
    if (config.base[0]) {
        char lower[MAX_PATH], work[MAX_PATH];
        if (!base_rootfs_path(lower, config.base) || !lc_file_is_directory(lower).value)
            die2("Error: the base snapshot that the container overlays is not there: ", config.base);
        if (!overlay_dirs(name, work, merged) || !overlay_options(overlay, sizeof(overlay), config.base, root, work))
            die2("Error: the paths of the container's overlay cannot go into its options: ", name);
        start_root = merged;
        require_upper_whole(name, root);
    }

    /* A container without links gets an isolated port on the bridge: it
     * reaches the host and, through it, the outside, and no other container.
     * One with links has to share the bridge with the containers it is linked
     * to, and then the firewall is all that keeps it to those. iptables sees
     * what the bridge switches only with br_netfilter, so without that such a
     * container is not started; nftables sees it at the bridge itself.
     * Decided before anything is set up. */
    bool linked = config.nlinks > 0;
    if (linked && !cfg_global.firewall) {
        print_str(STDERR, "Error: container '");
        print_str(STDERR, name);
        print_str(STDERR, "' has links, and firewall = false in lightbox.conf. A linked container\n"
                          "shares the bridge with the others, and only lightbox's rules keep it to its\n"
                          "links, so it is not started without them\n");
        lc_kernel_exit(failure_status);
    }
    bool nftables = cfg_global.firewall_backend == FIREWALL_NFTABLES;
    bool ruled = linked || net_has_rules(config.net);
    if (ruled && nftables)
        require_tool("nft", tool_path_nft());
    else if (ruled)
        require_tool("iptables-restore", tool_path_iptables_restore());
    if (linked && !nftables && !bridge_traffic_is_filtered()) {
        print_str(STDERR, "Error: container '");
        print_str(STDERR, name);
        print_str(STDERR,
            "' has links, and on this host bridged traffic does not pass\n"
            "through iptables. A linked container shares the bridge with the others, and\n"
            "only the firewall keeps it to its links. Let the firewall see that traffic,\n"
            "then start the container again:\n"
            "  modprobe br_netfilter && sysctl -w net.bridge.bridge-nf-call-iptables=1\n"
            "or set firewall_backend = nftables in lightbox.conf, which needs no br_netfilter\n");
        lc_kernel_exit(failure_status);
    }
    /* and with ipv6 = true, IPv6 through ip6tables: its port reaches the
     * boxes of --ipv6 too, those without links among them (ROADMAP N.3) */
    if (linked && !nftables && ipv6_unmakeable() == NULL && !bridge_ipv6_traffic_is_filtered()) {
        print_str(STDERR, "Error: container '");
        print_str(STDERR, name);
        print_str(STDERR,
            "' has links, and ipv6 = true in lightbox.conf, and on this host\n"
            "bridged IPv6 does not pass through ip6tables. A linked container shares the\n"
            "bridge with the others, the boxes of --ipv6 among them, and only the firewall\n"
            "keeps it to its links. Let the firewall see that traffic, then start the\n"
            "container again:\n"
            "  modprobe br_netfilter && sysctl -w net.bridge.bridge-nf-call-ip6tables=1\n"
            "or set firewall_backend = nftables in lightbox.conf, which needs no br_netfilter\n");
        lc_kernel_exit(failure_status);
    }

    int32_t signal_fd = hold_signals();
    if (signal_fd < 0)
        die("Error: failed to take over the signals that would interrupt the start");

    print_str(STDOUT,"Starting container '");
    print_str(STDOUT,name);
    print_str(STDOUT,"'...\n");
    set_container_state(name, "starting\n");

    /*
     * From here to the end of this function nothing ends the process where it
     * stands: every failure goes to fail_start, which undoes what was done.
     * tests/unit_cases.sh reads this function to see that it stays that way.
     */
    const char *start_err = NULL;
    char err_buf[96];
    int exit_code = 1;
    bool hook_failed = false;
    int32_t null_fd = -1, log_fd = -1, exit_fd = -1, relay_fd = -1, host_mnt_fd = -1;
    struct init_link init = INIT_LINK_NONE;
    struct start_report report = { 0, 0 };
    int stop_signal = 0;

    /* The end of the container's interface on the host, by a name made from
     * its own. One that is there already is cleared away when lightbox made
     * it for this container; when not, it is left alone and the start ends. */
    char port[IFNAME_TEXT_MAX] = "", port_err[128];
    bool port_made = false;
    if (networked) {
        host_port_name(name, port);
        port_owner owner = host_port_owner(port, name);
        if (owner == PORT_FOREIGN) {
            bool cut = false;
            size_t pos = str_append(port_err, 0, "this host has an interface ", sizeof(port_err), &cut);
            pos = str_append(port_err, pos, port, sizeof(port_err), &cut);
            str_append(port_err, pos, " that lightbox did not make for this container; it is left alone",
                       sizeof(port_err), &cut);
            start_err = port_err;
            port[0] = '\0';         /* and nothing goes on to remove it */
            goto fail_start;
        }
        if (owner == PORT_UNKNOWN) {
            start_err = "failed to look for what an earlier run left of the container's interface";
            port[0] = '\0';
            goto fail_start;
        }
        if (owner == PORT_OURS && remove_own_port(port, name) != 0) {
            start_err = "failed to remove what an earlier run left of the container's interface";
            goto fail_start;
        }
    }

    /* what the container reads from and writes to, once it is built: a
     * pipe, from which its monitor writes the log, with a descriptor of its
     * own, and holds it to the box's log_size (ROADMAP M.3) */
    char log_path[MAX_PATH];
    container_log_path(log_path, name);
    uint64_t log_cap = 0;
    const char *log_size = config.log_size[0] ? config.log_size : cfg_global.log_size;
    if (!log_size[0] || !parse_log_size(log_size, &log_cap)) {
        start_err = "log_size in lightbox.conf cannot be used, and the container has no --log-size of its own";
        goto fail_start;
    }
    if (!open_container_streams(log_path, &null_fd, &log_fd)) {
        start_err = "failed to open the container's log";
        goto fail_start;
    }
    {
        lc_sysret fd = lc_kernel_open_file(log_path, O_RDWR | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0);
        if (fd < 0) {
            start_err = "failed to open the container's log";
            goto fail_start;
        }
        relay_fd = (int32_t)fd;
    }
    /* and where init says how it ended, for the command that comes after */
    {
        char exit_path[MAX_PATH];
        container_exit_path(exit_path, name);
        exit_fd = open_exit_record(exit_path);
        if (exit_fd < 0) {
            start_err = "failed to open the record of how the container ends";
            goto fail_start;
        }
    }

    /* With --userns the root is made here, in a mount namespace of this
     * command's own, which init's is copied from: the snapshot, or the copy,
     * idmapped to the container's ids, which host root alone can do, and the
     * overlay on it. Init finds it mounted; nothing changes on the host. */
    if (config.userns) {
        char lower[MAX_PATH];
        /* the one it was run in, for the monitor to go back to */
        lc_sysret mnt = lc_kernel_open_file("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC, 0);
        if (mnt < 0) {
            start_err = "failed to open the start's mount namespace";
            goto fail_start;
        }
        host_mnt_fd = (int32_t)mnt;
        if (lc_kernel_unshare(CLONE_NEWNS) < 0 || lc_kernel_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
            start_err = "failed to give the start a mount namespace of its own";
            goto fail_start;
        }
        if (config.base[0] && !base_rootfs_path(lower, config.base)) {
            start_err = "the path of the container's base snapshot is too long";
            goto fail_start;
        }
        if (idmap_in_place(config.base[0] ? lower : root, config.uid_start, config.gid_start, privileged) != 0) {
            start_err = "failed to idmap the container's root to its ids";
            goto fail_start;
        }
        if (config.base[0] &&
            do_mount("overlay", merged, "overlay", MS_NODEV | (privileged ? 0 : MS_NOSUID), overlay) != 0) {
            start_err = "failed to mount the container's overlay on its idmapped snapshot";
            goto fail_start;
        }
    }

    /* and its volumes, each idmapped to its source's owner; init has copies
     * of them when it is cloned, and these go then */
    static struct volume_mount userns_volumes[MAX_VOLS];
    int nuserns_volumes = 0;
    if (config.userns) {
        start_err = open_userns_volumes(&config, userns_volumes);
        if (start_err)
            goto fail_start;
        nuserns_volumes = config.nvols;
    }

    /* A container of a line, one that was exported or imported, is on
     * record as started from here on: an image is not put in the place of
     * what it does from now (ROADMAP I.10). */
    if (generation_started(name) != 0) {
        start_err = "failed to record that the container is started since its generation was written";
        goto fail_start;
    }

    /* --restart (ROADMAP M.2): the sealed copy of lightbox that the monitor
     * starts the box again from, which it holds as long as it runs */
    lc_sysret restart_copy = -1;
    if (config.restart != RESTART_NO) {
        restart_copy = memfd_exec_refused() ? -LC_ERR_ACCES : sealed_copy();
        if (restart_copy < 0)
            say_with_number("Warning: this start of the container is not followed by a restart: lightbox cannot "
                            "make the\nsealed copy of itself a restart runs from (errno ", (int)-restart_copy,
                            "); lightbox doctor says why\n");
    }

    /* clone init; it waits for its first byte */
    struct child_args ca = {
        .starter_signals = signal_fd,
        .null_fd = null_fd,
        .log_fd = log_fd,
        .relay_fd = relay_fd,
        .host_mnt_fd = host_mnt_fd,
        .log_path = log_path,
        .log_half = log_cap == UINT64_MAX ? 0 : log_cap / 2,
        .exit_fd = exit_fd,
        .name = name,
        .config = &config,
        .dev_rows = dev_rows,
        .dev_trees = dev_trees,
        .ndev_groups = ndev_groups,
        .nvidia = &nvidia,
        .nvidia_trees = nvidia_trees,
        .nnvidia = nnvidia,
        .root = start_root,
        .overlay = config.base[0] && !config.userns ? overlay : NULL,
        .userns = config.userns,
        .volumes = config.userns ? userns_volumes : NULL,
        .nvolumes = nuserns_volumes,
        .hook = "/init.sh",
        .address = addr,
        .prefix = net.prefix,
        .gateway = net.gateway,
        .has6 = has6,
        .stop_grace = cfg_global.stop_timeout,
        .can_restart = restart_copy >= 0,
        .restart_fd = (int32_t)restart_copy,
        .restarts = restarts,
        .privileged = privileged,
        .read_only = read_only,
        .seccomp_allow = config.seccomp_allow,
    };
    lc_bytes_copy(ca.address6, address6, sizeof(ca.address6));
    lc_bytes_copy(ca.gateway6, gateway6, sizeof(ca.gateway6));
    lc_bytes_copy(ca.peers, peers, sizeof(peers[0]) * (size_t)npeers);
    lc_bytes_copy(ca.peers6, peers6, sizeof(peers6[0]) * (size_t)npeers);
    ca.npeers = npeers;
    int clone_flags = CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET |
                      (config.userns ? CLONE_NEWUSER : 0);

    start_err = init_spawn_monitored(&init, &ca, clone_flags, container_child, monitor_cleanup, monitor_cg);
    if (restart_copy >= 0)
        lc_kernel_close_file((int32_t)restart_copy);     /* the monitor's alone */
    close_container_streams(&null_fd, &log_fd);     /* init has its own copies */
    lc_kernel_close_file(relay_fd);                 /* and the monitor its own */
    relay_fd = -1;
    if (host_mnt_fd >= 0) {
        lc_kernel_close_file(host_mnt_fd);          /* the monitor's alone */
        host_mnt_fd = -1;
    }
    close_volumes(userns_volumes, nuserns_volumes);
    lc_kernel_close_file(exit_fd);
    exit_fd = -1;
    if (start_err)
        goto fail_start;
    int child_pid = (int)init.pid;

    /* The host's ports the box publishes (ROADMAP N.1), as root, here: init
     * and its monitor have their descriptors already, and have none of
     * these; and a port that is in use ends the start before anything of
     * the box has run. */
    static int32_t port_fds[MAX_PORTS];
    for (int i = 0; i < config.nports; i++) {
        start_err = port_listen(&config.ports[i], &port_fds[i]);
        if (start_err)
            goto fail_start;
    }

    /*
     * Set up cgroup, networking, and OOM score before init gets its first
     * byte. While it waits for that byte it is certainly there, so everything
     * that names its PID or its network namespace has something to name.
     */

    /* its ids: uid and gid 0 there are the first of its range here */
    if (config.userns && userns_write_maps_with(child_pid, config.uid_start, config.gid_start, dev_groups,
                                                (size_t)ndev_groups) != 0) {
        start_err = "failed to write the maps of the container's user namespace";
        goto fail_start;
    }

    /* set up cgroup */
    start_err = cgroup_create(name, child_pid, &config, dev_rows);
    if (start_err)
        goto fail_start;

    /* before the namespace has an interface that could come up with it */
    if (netns_ipv6(child_pid, config.ipv6 && networked) != 0) {
        start_err = config.ipv6 && networked ? "failed to set IPv6 up in the container"
                                             : "failed to switch IPv6 off in the container";
        goto fail_start;
    }

    /* The pair: the host's end, on the bridge with lightbox's alias; and the
     * container's, made in the container's namespace as eth0, so that no end
     * of it is on the host under a name of the container's. The kernel takes
     * no alias with the pair, so the host's end gets it as it joins the
     * bridge, and until then only this start knows the interface is its own.
     * Init brings eth0 up and gives it its address once it has its first
     * byte. A container of --net none has none. */
    if (networked) {
        rtnl nl;
        int rc = rtnl_open(&nl);
        if (rc < 0) {
            start_err = text_with_number(err_buf, sizeof(err_buf),
                                         "no netlink socket for the container's interface (errno ", -rc, ")");
            goto fail_start;
        }
        const char *failed = NULL;
        char alias[64];
        bool cut = false;
        str_append(alias, str_append(alias, 0, "lightbox:", sizeof(alias), &cut), name, sizeof(alias), &cut);
        /* the box's MAC address and the bridge's are lightbox's, so that
         * the neighbours pinned on either side are known without asking
         * (ROADMAP N.4) */
        uint8_t box_mac[MAC_LEN];
        mac_of(addr, box_mac);
        int bridge = bridge_with_mac(&nl, net.gateway);
        if (bridge < 0) {
            rc = bridge;
            failed = "failed to find the bridge, or to give it its MAC address (errno ";
        } else if ((rc = rtnl_veth_add(&nl, port, CONTAINER_IFNAME, child_pid, box_mac)) < 0) {
            failed = "failed to create the container's interface (errno ";
        } else {
            port_made = true;
            if (cut)
                rc = -LC_ERR_INVAL;
            else
                rc = rtnl_link_attach(&nl, port, alias, bridge);
            if (rc < 0) {
                failed = "failed to attach the container's interface to the bridge (errno ";
            } else if (!linked && (rc = rtnl_port_isolate(&nl, port)) < 0) {
                /* isolated ports do not reach each other, whatever the firewall does */
                failed = "failed to isolate the container's port on the bridge (errno ";
            } else if ((rc = rtnl_port_pin(&nl, port, box_mac)) < 0) {
                /* no box takes the bridge's way to another (ROADMAP N.4) */
                failed = "failed to pin the container's MAC address to its port (errno ";
            } else if ((rc = rtnl_link_up(&nl, port)) < 0) {
                failed = "failed to bring the container's interface up on the host (errno ";
            } else {
                /* and no box the host's (ROADMAP N.4) */
                uint8_t v4[4] = { (uint8_t)(addr >> 24), (uint8_t)(addr >> 16), (uint8_t)(addr >> 8), (uint8_t)addr };
                if ((rc = rtnl_neigh_pin(&nl, bridge, false, v4, box_mac)) == 0 && has6)
                    rc = rtnl_neigh_pin(&nl, bridge, true, address6, box_mac);
                if (rc < 0)
                    failed = "failed to pin the container's addresses as the host's neighbours (errno ";
            }
        }
        rtnl_close(&nl);
        if (failed) {
            start_err = text_with_number(err_buf, sizeof(err_buf), failed, -rc, ")");
            goto fail_start;
        }
    }

    /* set OOM score */
    {
        char oom_path[64], oom_buf[16];
        fmt_int(oom_buf, oom_score);
        if (!proc_pid_path(oom_path, sizeof(oom_path), child_pid, "/oom_score_adj") ||
            write_text(oom_path, oom_buf, 0, LC_FILE_WRITE_EXISTING).error) {
            start_err = "failed to set oom_score_adj";
            goto fail_start;
        }
    }

    /* First byte: init builds the container, and says when it is built. */
    if (!init_go(&init)) {
        start_err = "the container's init is gone";
        goto fail_start;
    }
    switch (await_report(init.report_rd, signal_fd, START_SETUP_SECONDS, &report, &stop_signal)) {
        case AWAIT_REPORT:
            if (report.what == START_READY)
                break;
            start_err = "the container's init sent a report that makes no sense";
            goto fail_start;
        case AWAIT_CLOSED:
            start_err = "the container's init gave up while it was setting up";
            goto fail_start;
        case AWAIT_TIMEOUT:
            start_err = "the container was not set up within " STRINGIFY(START_SETUP_SECONDS) " seconds";
            goto fail_start;
        case AWAIT_SIGNAL:
            goto interrupted;
        case AWAIT_FAILED:
        default:
            start_err = "failed to wait for the container's init";
            goto fail_start;
    }

    /* The container is built and nothing of the image has run. Init goes on
     * record before it runs the hook, so that there is no moment at which
     * the image's programs run in a container that stop and ls cannot find. */
    if (container_record_pid(name, child_pid) != 0) {
        start_err = "failed to record the container's init";
        goto fail_start;
    }
    if (firewall_add_rules(name, ip, &config) != 0) {
        start_err = "failed to put in the firewall rules of the container's links or --net";
        goto fail_start;
    }
    /* and its ports' relay, before the hook, so that what the hook starts is
     * reached as soon as it listens */
    if (config.nports > 0 && (start_err = relay_start(name, child_pid, &config, port_fds)) != NULL)
        goto fail_start;
    /* and the relay of its login at its proxy, for the hook too (ROADMAP N.8) */
    if (config.net == NET_PROXY && config.proxy_login &&
        (start_err = login_relay_start(name, child_pid, &config, net.gateway)) != NULL)
        goto fail_start;

    /* Second byte: init runs the hook, and says how it ended. */
    if (!init_go(&init)) {
        start_err = "the container's init is gone";
        goto fail_start;
    }
    bool hook_still_running = false;
    if (hook_wait > 0) {
        enum await_result awaited = await_report(init.report_rd, signal_fd, hook_wait, &report, &stop_signal);
        /* what the hook said is in the log by the time this says how it went */
        if (awaited != AWAIT_SIGNAL && awaited != AWAIT_FAILED)
            init_log_written(&init);
        switch (awaited) {
            case AWAIT_REPORT:
                if (report.what != START_HOOK_DONE) {
                    start_err = "the container's init sent a report that makes no sense";
                    goto fail_start;
                }
                if (report.status != 0) {
                    start_err = text_with_number(err_buf, sizeof(err_buf),
                                                 "the init hook /init.sh failed with exit status ",
                                                 report.status, "");
                    hook_failed = true;
                    goto fail_start;
                }
                break;
            case AWAIT_CLOSED:
                /* No stop did this: a stop waits for this command to be done
                 * with the container. Init was ended from somewhere else. */
                start_err = "the container stopped while its init hook was running";
                goto fail_start;
            case AWAIT_TIMEOUT:
                hook_still_running = true;
                break;
            case AWAIT_SIGNAL:
                goto interrupted;
            case AWAIT_FAILED:
            default:
                start_err = "failed to wait for the container's init";
                goto fail_start;
        }
    }

    if (record_container_state(name, "running\n") != 0) {
        start_err = "failed to record the container as running";
        goto fail_start;
    }
    init_link_close(&init);
    /* the restart, if this was one, is done; with --restart always the box
     * is started at boot, until a stop (ROADMAP M.2) */
    container_forget_restart(name);
    if (config.restart == RESTART_ALWAYS) {
        char boot[MAX_PATH];
        container_boot_path(boot, name);
        lc_sysret mark = lc_kernel_open_file(boot, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, MODE_PRIVATE_FILE);
        if (mark < 0)
            print_str(STDERR, "Warning: the container is not started at boot: cannot record that it runs\n");
        else
            lc_kernel_close_file((int32_t)mark);
    }

    print_str(STDOUT,"Container '");
    print_str(STDOUT,name);
    print_str(STDOUT,"' started (pid=");
    lc_print_unsigned(STDOUT, (uint64_t)child_pid);
    print_str(STDOUT,", ip=");
    print_str(STDOUT,ip);
    print_str(STDOUT,")\n");
    for (int i = 0; i < config.nports; i++) {
        char on[IPV4_TEXT_MAX];
        bool udp = config.ports[i].udp;
        format_ipv4(on, config.ports[i].addr);
        print_str(STDOUT, udp ? "UDP port " : "Port ");
        print_str(STDOUT, on);
        lc_print_char(STDOUT, ':');
        lc_print_unsigned(STDOUT, config.ports[i].host_port);
        print_str(STDOUT, udp ? " of the host reaches its UDP port " : " of the host reaches its port ");
        lc_print_unsigned(STDOUT, config.ports[i].box_port);
        lc_print_char(STDOUT, '\n');
    }
    print_str(STDOUT,"Attach with: lightbox exec ");
    print_str(STDOUT,name);
    print_str(STDOUT," /bin/sh\n");
    if (hook_still_running)
        say_with_number("Note: /init.sh is still running after ", hook_wait,
                        " s. The container is started, and this command no\n"
                        "longer waits for the hook. start -t <seconds> sets how long it waits; 0 does not\n"
                        "wait at all.\n");
    return;

interrupted:
    start_err = text_with_number(err_buf, sizeof(err_buf), "interrupted by signal ", stop_signal,
                                 "; the start was undone");
    exit_code = 128 + stop_signal;

fail_start:
    init_abandon(&init);
    close_container_streams(&null_fd, &log_fd);
    if (relay_fd >= 0)
        lc_kernel_close_file(relay_fd);
    if (host_mnt_fd >= 0)
        lc_kernel_close_file(host_mnt_fd);
    if (exit_fd >= 0)
        lc_kernel_close_file(exit_fd);
    if (start_err) {
        print_str(STDERR, "Error: ");
        print_str(STDERR, start_err);
        lc_print_char(STDERR, '\n');
    }
    if (hook_failed) {
        print_str(STDERR, "What the hook printed is in the container's log: lightbox logs ");
        print_str(STDERR, name);
        lc_print_char(STDERR, '\n');
    }
    cleanup_start_failure(name, port, port_made);
    lc_kernel_exit(exit_code);
}

static void cmd_start(int argc, char **argv) {
    /* how long each waits for the init hook */
    int hook_wait = cfg_global.start_timeout;
    int count = names_and_seconds(argc, argv, &hook_wait, NULL);
    if (count == 0)
        die("Usage: lightbox start <name>... [-t <seconds>]");
    require_root("start");
    each_container("not started", count, argv, start_one, hook_wait);
}

/* ─── cmd_stop ──────────────────────────────────────────────────────────── */

/* What init gets beyond its own limit before stop ends it by force. */
#define STOP_MARGIN_MS 2000

/*
 * Ask a container's init to stop: SIGTERM through its pidfd, with the seconds
 * it may take sent along as the signal's value. False when init is gone.
 */
static bool ask_init_to_stop(int32_t pidfd, int seconds) {
    lc_queued_signal info = {
        .signal = SIGTERM,
        .code = SI_QUEUE,
        .pid = lc_kernel_get_process_id(),
        .uid = (uint32_t)lc_kernel_getuid(),
        .value = (uint64_t)seconds,
    };
    lc_sysret rc = lc_kernel_pidfd_send_signal(pidfd, SIGTERM, &info, 0);
    if (rc < 0 && rc != -LC_ERR_SRCH)
        rc = lc_kernel_pidfd_send_signal(pidfd, SIGTERM, NULL, 0);   /* without the value, then */
    return rc >= 0;
}

/* A box of restart=always is not started at boot once a command stopped it
 * (ROADMAP M.2). */
static void forget_boot(const char *name) {
    char boot[MAX_PATH];
    container_boot_path(boot, name);
    lc_kernel_unlinkat(AT_FDCWD, boot, 0);
}

static void stop_one(const char *name, int seconds) {
    require_root("stop");
    container_lock(name);
    forget_boot(name);

    /* one that waits to be started again stays stopped (ROADMAP M.2) */
    if (end_restart_wait(name)) {
        print_str(STDOUT, "Container '");
        print_str(STDOUT, name);
        print_str(STDOUT, "' stopped: it was waiting to be started again\n");
        return;
    }
    if (!is_running(name)) {
        (void)reconcile(name);      /* one that ended without a stop is cleared away here */
        die2("Error: container is not running: ", name);
    }

    /* A descriptor for init, taken before looking once more whether the
     * record is init's: from here on it is that process and no other,
     * whatever becomes of the number. It reads as ready when init has ended. */
    int pid = get_container_pid(name);
    lc_sysret pidfd = lc_kernel_pidfd_open(pid, 0);
    if (pidfd < 0 || !is_running(name)) {
        if (pidfd >= 0)
            lc_kernel_close_file((int32_t)pidfd);
        (void)reconcile(name);
        die2("Error: container is not running: ", name);
    }

    print_str(STDOUT,"Stopping container '");
    print_str(STDOUT,name);
    print_str(STDOUT,"'...\n");
    set_container_state(name, "stopping\n");

    /* Init passes the SIGTERM on to everything in the container and exits
     * when it has all ended, or after the seconds it was given. Only if it
     * is still there after that, and a margin, is it killed. */
    bool ended = !ask_init_to_stop((int32_t)pidfd, seconds) ||
                 readable_within((int32_t)pidfd, (int64_t)seconds * 1000 + STOP_MARGIN_MS);
    if (!ended) {
        print_str(STDERR, "Warning: the container's init did not stop when asked; killing it\n");
        (void)lc_kernel_pidfd_send_signal((int32_t)pidfd, SIGKILL, NULL, 0);
        ended = readable_within((int32_t)pidfd, CGROUP_EMPTY_MS);
    }
    lc_kernel_close_file((int32_t)pidfd);
    /* what the box said as it ended is in its log when stop is done */
    if (ended) {
        char log_path[MAX_PATH];
        container_log_path(log_path, name);
        (void)log_wait_written(log_path, LOG_WRITTEN_WAIT_MS);
    }

    bool clean = ended;
    if (!ended)
        print_str(STDERR, "Error: the container's init is still there\n");

    /* what is still in its cgroup, the cgroup, its rules and its interface */
    if (!release_container(name))
        clean = false;

    /* with no runtime record it is stopped */
    container_forget_run(name);

    if (!clean) {
        print_str(STDERR, "Error: container '");
        print_str(STDERR, name);
        print_str(STDERR, "' is stopped, but not everything of it could be removed\n");
        lc_kernel_exit(failure_status);
    }
    print_str(STDOUT,"Container '");
    print_str(STDOUT,name);
    print_str(STDOUT,"' stopped\n");
}

static void cmd_stop(int argc, char **argv) {
    /* how long each container gets to end by itself */
    int seconds = cfg_global.stop_timeout;
    int count = names_and_seconds(argc, argv, &seconds, NULL);
    if (count == 0)
        die("Usage: lightbox stop <name>... [-t <seconds>]");
    require_root("stop");
    each_container("not stopped", count, argv, stop_one, seconds);
}

/* A container that runs, stopped in a process of its own, as stop does it:
 * true when it does not run afterwards. */
static bool stop_if_running(const char *name, int seconds) {
    if (!is_running(name))
        return true;
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0)
        die("Error: cannot make a process to stop the container in");
    if (pid == 0) {
        stop_one(name, seconds);
        lc_kernel_exit(0);
    }
    lc_wait_status status;
    return wait_child((int32_t)pid, &status) == 0 && lc_wait_status_exit_code(&status) == 0;
}

/* restart: stopped, with -t as stop has it, if it runs, and started. */
static void restart_one(const char *name, int seconds) {
    require_root("restart");
    if (!stop_if_running(name, seconds))
        lc_kernel_exit(failure_status);
    start_one(name, cfg_global.start_timeout);
}

static void cmd_restart(int argc, char **argv) {
    int seconds = cfg_global.stop_timeout;
    int count = names_and_seconds(argc, argv, &seconds, NULL);
    if (count == 0)
        die("Usage: lightbox restart <name>... [-t <seconds>]");
    require_root("restart");
    each_container("not restarted", count, argv, restart_one, seconds);
}

/* ─── reset ─────────────────────────────────────────────────────────────── */

/*
 * reset <name>... [-t <seconds>] (ROADMAP 8.8): the root filesystem of a
 * container that overlays a snapshot made its base's again, without a copy:
 * its upper layer, rootfs/, and the overlay's work directory are replaced by
 * empty ones, and the /etc files that create wrote are written through the
 * overlay again. Its volumes, configuration, address and log are not
 * touched. One that runs is stopped first, as stop stops it. A container
 * that is a copy of its base has nothing to be reset to and is refused.
 *
 * While its layer is replaced the container is marked as one that create has
 * not finished: a reset cut short leaves it half made, not started by start,
 * and a reset again makes it whole, or rm removes it.
 */
/* What a container's resolv.conf said when it was made, which create kept;
 * for one made before create kept it, what create would write now, with the
 * name servers of --net outside as they are on record. */
static void kept_resolv(const char *name, const container_config *cfg, char resolv[RESOLV_TEXT_MAX]) {
    char resolv_path[MAX_PATH];
    container_resolv_path(resolv_path, name);
    if (read_file(resolv_path, resolv, RESOLV_TEXT_MAX) > 0)
        return;
    static container_config again;
    again = *cfg;
    char dns[MAX_DNS][16];
    const char *failed = make_resolv(&again, dns, 0, resolv);
    if (failed)
        die2("Error: ", failed);
    print_str(STDERR, "Note: the container was made before lightbox kept its resolv.conf: it gets the one\n"
                      "create would write now\n");
}

static void reset_one(const char *name, int seconds) {
    require_root("reset");
    static container_config cfg;
    container_config_load_or_die(name, &cfg);
    if (!cfg.base[0])
        die2("Error: the container is a copy of its base, and not an overlay of a snapshot, so it has\n"
             "nothing to be reset to; remove it and create it again: ", name);
    if (!stop_if_running(name, seconds))
        lc_kernel_exit(failure_status);

    container_lock(name);
    if (is_running(name))
        die2("Error: the container was started again before it could be reset: ", name);
    if (end_restart_wait(name))     /* it stays stopped, as stop leaves it (ROADMAP M.2) */
        forget_boot(name);
    (void)reconcile(name);      /* one that ended without a stop is cleared away first */
    container_config_load_or_die(name, &cfg);
    if (!cfg.base[0])
        die2("Error: the container is a copy of its base, and has nothing to be reset to: ", name);
    char lower[MAX_PATH];
    if (!base_rootfs_path(lower, cfg.base) || !lc_file_is_directory(lower).value)
        die2("Error: the base snapshot that the container overlays is not there: ", cfg.base);
    /* nothing is taken away before an overlay is known to mount */
    if (!overlay_mounts_here(name, cfg.userns ? &cfg : NULL))
        die2("Error: no overlay can be mounted here, and the container is left as it was: ", name);

    char ip[IPV4_TEXT_MAX] = "";
    if (cfg.net != NET_NONE && read_container_ip(name, ip, sizeof(ip)) < 0)
        die2("Error: the container's address is not on record: ", name);
    static char resolv[RESOLV_TEXT_MAX];
    kept_resolv(name, &cfg, resolv);

    char creating[MAX_PATH], root[MAX_PATH], work[MAX_PATH], merged[MAX_PATH];
    container_creating_path(creating, name);
    container_root(root, name);
    if (!overlay_dirs(name, work, merged))
        die2("Error: the paths of the container's overlay are too long: ", name);
    print_str(STDOUT, "Resetting container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "'...\n");
    if (write_text(creating, "", MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error)
        die("Error: failed to mark the container as being reset");
    const char *dirs[] = { root, work, merged };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        if (lc_file_exists(dirs[i]).value)
            require_rm_rf(dirs[i]);
    if (overlay_etc(name, &cfg, ip, resolv, NULL) != 0)
        die2("Error: failed to write the container's files in /etc; it is left half made, and reset\n"
             "makes it whole: ", name);
    container_forget_run(name);
    if (upper_whole_keep(name) != 0)
        print_str(STDERR, "Warning: could not record that the container's own files are whole; the next start looks again\n");
    /* it is not what its generation was written of any more (ROADMAP I.10) */
    if (generation_started(name) != 0)
        print_str(STDERR, "Warning: could not record that the container was reset since its generation was written\n");
    if (lc_file_remove_durable(creating).error)
        die("Error: failed to mark the container as reset");
    print_str(STDOUT, "Container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "' reset: its root filesystem is its base's again\n");
}

/* "<number>" of a generation, for a message */
static const char *generation_said(char out[24], uint32_t number) {
    int at = 23;
    out[at] = '\0';
    do { out[--at] = (char)('0' + number % 10); number /= 10; } while (number);
    return out + at;
}

/* A replace that failed after the container's files were taken out of their
 * place: said, with where they are, and the end. */
[[noreturn]] static void replace_failed(const char *what, const char *name) {
    print_str(STDERR, "Error: ");
    print_str(STDERR, what);
    print_str(STDERR, "; the container is left half made, with the files it had in .rootfs.old in\nits directory: ");
    print_str(STDERR, name);
    lc_print_char(STDERR, '\n');
    lc_kernel_exit(failure_status);
}

/*
 * import <dir> <name> --replace [--force] (ROADMAP I.10): the image in the
 * place of a container that is there and not running. A container that goes
 * back and forth between two machines is two copies, and the image of the
 * one may only take the place of the other where nothing is lost by it:
 * where the image continues the generation the container is, and the
 * container was not started since that was written. Otherwise what the two
 * are to each other is said, and both are left; --force replaces all the
 * same. The container keeps its name, its address, its id, its limits and
 * every setting: what it may do on this host was said here, and the image
 * brings files. The files are unpacked beside the container's own first, and
 * put in their place when they are whole.
 */
static void import_replace(const image *img, const char *name, bool force) {
    store_lock();
    container_lock(name);
    char creating[MAX_PATH], cdir[MAX_PATH], root[MAX_PATH], fresh[MAX_PATH], old[MAX_PATH], work[MAX_PATH], merged[MAX_PATH];
    container_creating_path(creating, name);
    container_dir_path(cdir, name);
    container_root(root, name);
    if (lc_file_exists(creating).value)
        die2("Error: the container was not created completely, and no image is put in its place; remove it with rm: ", name);
    if (is_running(name))
        die2("Error: container is running (stop it first): ", name);
    (void)reconcile(name);
    static container_config cfg;
    container_config_load_or_die(name, &cfg);
    if (!lc_file_is_directory(root).value)
        die2("Error: the container has no root filesystem to put an image in the place of: ", name);

    /* what the two are to each other */
    static generation here;
    bool of_a_line = generation_read(name, &here), changed = generation_changed(name);
    const generation *there = &img->gen;
    char ours[24], theirs[24];
    const char *mine = generation_said(ours, here.number), *its = generation_said(theirs, there->number);
    generation_relation relation = of_a_line && there->lineage[0] ? generation_compare(&here, there) : GENERATION_OF_ANOTHER_LINE;
    if (!force) {
        const char *why[6] = { NULL };
        if (!there->lineage[0]) {
            why[0] = "the image names no generation of a container's, so that nothing says it continues this one";
        } else if (!of_a_line) {
            why[0] = "the container was never exported or imported, so that nothing says the image continues it";
        } else if (relation == GENERATION_OF_ANOTHER_LINE) {
            why[0] = "the image is generation ", why[1] = its, why[2] = " of another container's line than this one is of";
        } else if (relation == GENERATION_THE_SAME && !changed) {
            print_str(STDOUT, "Container '");
            print_str(STDOUT, name);
            print_str(STDOUT, "' is generation ");
            print_str(STDOUT, mine);
            print_str(STDOUT, " of its line already, as the image is, and was not started since: nothing was replaced\n");
            return;
        } else if (relation == GENERATION_THE_SAME) {
            why[0] = "the container was started since generation ", why[1] = mine,
            why[2] = ", which the image is: the container is the newer, and the image would take away what it did since";
        } else if (relation == GENERATION_CONTINUED && changed) {
            why[0] = "the container was started since generation ", why[1] = mine, why[2] = ", and the image is generation ",
            why[3] = its, why[4] = ", which continues generation ", why[5] = mine;
        } else if (relation == GENERATION_CONTINUES) {
            why[0] = "the container is generation ", why[1] = mine, why[2] = ", which continues generation ", why[3] = its,
            why[4] = ", the image's: the container is the newer";
        } else if (relation == GENERATION_APART) {
            why[0] = "the container is generation ", why[1] = mine, why[2] = " and the image generation ", why[3] = its,
            why[4] = " of one line, and neither continues the other: each has what the other has not";
        }
        if (why[0]) {
            print_str(STDERR, "Error: container '");
            print_str(STDERR, name);
            print_str(STDERR, "' is not replaced: ");
            for (size_t i = 0; i < sizeof(why) / sizeof(why[0]) && why[i]; i++)
                print_str(STDERR, why[i]);
            if (relation == GENERATION_CONTINUED)
                print_str(STDERR, " too: each has what the other has not");
            print_str(STDERR, "\nBoth are left as they are. --force puts the image in its place all the same; lightbox export ");
            print_str(STDERR, name);
            print_str(STDERR, " <dir>\nkeeps the container first.\n");
            lc_kernel_exit(failure_status);
        }
    }

    /* what create kept, which the new files are written with */
    char ip[IPV4_TEXT_MAX] = "";
    if (cfg.net != NET_NONE && read_container_ip(name, ip, sizeof(ip)) < 0)
        die2("Error: the container's address is not on record: ", name);
    static char resolv[RESOLV_TEXT_MAX];
    kept_resolv(name, &cfg, resolv);
    bool overlay = cfg.base[0] != '\0';
    /* nothing is taken away before an overlay is known to mount */
    if (overlay && !overlay_mounts_here(name, cfg.userns ? &cfg : NULL))
        die2("Error: no overlay can be mounted here, and the container is left as it was: ", name);
    if (!overlay_dirs(name, work, merged) || lc_path_join(fresh, sizeof(fresh), cdir, ".rootfs.new").error ||
        lc_path_join(old, sizeof(old), cdir, ".rootfs.old").error)
        die2("Error: the paths of the container are too long: ", name);
    /* what a replace that was killed left: files that were no container's yet, or no longer */
    if (lc_file_exists(fresh).value)
        require_rm_rf(fresh);
    if (lc_file_exists(old).value)
        require_rm_rf(old);

    print_str(STDOUT, "Replacing container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "' with the image in ");
    print_str(STDOUT, img->dir);
    print_str(STDOUT, "...\n");

    /* The image's files, beside the container's: as import unpacks them for
     * a container of this kind, an overlay of a snapshot or a copy. */
    image_unpacked unpacked = { 0 };
    char base[BASE_ID_TEXT] = "", taken_base[BASE_ID_TEXT] = "";
    bool unpacked_whole = lc_kernel_mkdirat(AT_FDCWD, fresh, 0755) == 0;
    if (unpacked_whole && overlay) {
        int own = img->lightbox && img->nlayers == 2 ? 1 : 0;
        int under = img->nlayers - own;
        bool took = false;
        unpacked_whole = image_base(img, under, base, &took, &unpacked) == 0;
        if (unpacked_whole && took)
            lc_bytes_copy(taken_base, base, sizeof(taken_base));
        unpacked_whole = unpacked_whole &&
            (!cfg.userns || lc_kernel_fchownat(AT_FDCWD, fresh, cfg.uid_start, cfg.gid_start, 0) == 0) &&
            (!own || image_unpack(img, under, own, fresh, TAR_INTO_UPPER, cfg.userns ? cfg.uid_start : 0,
                                  cfg.userns ? cfg.gid_start : 0, &unpacked) == 0);
    } else if (unpacked_whole) {
        unpacked_whole = image_unpack(img, 0, img->nlayers, fresh, TAR_INTO_TREE, 0, 0, &unpacked) == 0;
    }
    if (!unpacked_whole) {
        if (lc_file_exists(fresh).value)
            require_rm_rf(fresh);
        if (taken_base[0])
            base_discard(taken_base);
        die2("Error: the image was not unpacked, and the container is as it was: ", name);
    }

    /* and in their place: from here to the end the container is half made */
    if (write_text(creating, "", MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error) {
        require_rm_rf(fresh);
        if (taken_base[0])
            base_discard(taken_base);
        die("Error: failed to mark the container as being replaced; it is as it was");
    }
    const char *dirs[] = { work, merged };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        if (lc_file_exists(dirs[i]).value)
            require_rm_rf(dirs[i]);
    if (lc_kernel_renameat2(AT_FDCWD, root, AT_FDCWD, old, 0) < 0 || lc_kernel_renameat2(AT_FDCWD, fresh, AT_FDCWD, root, 0) < 0)
        replace_failed("failed to put the image's files in the place of the container's", name);
    if (overlay ? !streq(cfg.base, base) : cfg.copied[0] != '\0') {
        lc_bytes_copy(cfg.base, base, sizeof(cfg.base));
        cfg.copied[0] = '\0';       /* a copy of this image, and of that snapshot no more */
        const char *wrong = container_config_save(name, &cfg);
        if (wrong)
            replace_failed("failed to write which snapshot the container is of", name);
    }
    if (overlay ? overlay_etc(name, &cfg, ip, resolv, img->name) != 0
                : write_etc_files(root, name, ip, resolv, img->name) != NULL)
        replace_failed("failed to write the container's files in /etc", name);
    if (there->lineage[0] ? generation_keep(name, there) != 0 : (generation_forget(name), false))
        replace_failed("failed to keep which generation of its line the container is now", name);
    generation_unchanged(name);
    container_forget_run(name);
    if (overlay && upper_whole_keep(name) != 0)
        replace_failed("failed to record that the container's own files are whole", name);
    if (lc_file_remove_durable(creating).error)
        die("Error: failed to mark the container as replaced");
    require_rm_rf(old);

    print_str(STDOUT, "Container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "' replaced");
    if (there->lineage[0]) {
        print_str(STDOUT, ": generation ");
        print_str(STDOUT, its);
        if (of_a_line && relation != GENERATION_OF_ANOTHER_LINE) {
            print_str(STDOUT, " in the place of generation ");
            print_str(STDOUT, mine);
            print_str(STDOUT, changed ? ", which was started since" : "");
        }
    }
    print_str(STDOUT, "\nImage sha256:");
    print_str(STDOUT, img->manifest);
    say_count(": ", (uint64_t)img->nlayers, img->nlayers == 1 ? " layer" : " layers");
    if (overlay) {
        print_str(STDOUT, taken_base[0] ? ", on the new base snapshot " : ", on the base snapshot ");
        print_str(STDOUT, cfg.base);
        print_str(STDOUT, taken_base[0] ? "\n" : ", which was here\n");
    } else {
        print_str(STDOUT, ", as a copy\n");
    }
    print_str(STDOUT, "Its address, its limits and its settings are as they were\n");
    image_notes(img, &unpacked);
}

static void cmd_reset(int argc, char **argv) {
    int seconds = cfg_global.stop_timeout;
    int count = names_and_seconds(argc, argv, &seconds, NULL);
    if (count == 0)
        die("Usage: lightbox reset <name>... [-t <seconds>]");
    require_root("reset");
    each_container("not reset", count, argv, reset_one, seconds);
}

/* ─── cmd_update ────────────────────────────────────────────────────────── */

/*
 * update <name> --mem/--pids/--cpu: the limits in the container's
 * configuration, which every start reads, and in the cgroup of a container
 * that runs. The configuration is changed first; a running container that
 * does not take a limit has it from its next start, and that is said.
 */
static void cmd_update(int argc, char **argv) {
    static container_config given;
    container_config_init(&given);
    given.mem[0] = given.pids[0] = given.cpu[0] = '\0';
    const char *name = NULL;
    for (int i = 0; i < argc; i++) {
        if (limit_option(argc, argv, &i, &given))
            continue;
        if (argv[i][0] == '-')
            die2("Error: unknown option: ", argv[i]);
        if (name)
            die2("Error: unexpected argument: ", argv[i]);
        name = argv[i];
    }
    if (!name || (!given.mem[0] && !given.pids[0] && !given.cpu[0]))
        die("Usage: lightbox update <name> [--mem <limit>] [--pids <limit>] [--cpu <num>]");
    validate_name(name);
    require_root("update");
    container_lock(name);

    static container_config config;
    container_config_load_or_die(name, &config);
    if (given.mem[0])  lc_bytes_copy(config.mem, given.mem, sizeof(config.mem));
    if (given.pids[0]) lc_bytes_copy(config.pids, given.pids, sizeof(config.pids));
    if (given.cpu[0])  lc_bytes_copy(config.cpu, given.cpu, sizeof(config.cpu));
    const char *wrong = container_config_save(name, &config);
    if (wrong)
        die_about("Error: container ", wrong, name);
    print_str(STDOUT, "Container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "' updated\n");
    if (!is_running(name)) {
        print_str(STDOUT, "It is not running: it has them from its next start\n");
        return;
    }

    char cg[MAX_PATH], cpu_max[32];
    if (!cgroup_path(cg, name))
        die("Error: the path of the container's cgroup is too long");
    const struct { const char *file, *value, *what; } live[] = {
        { "memory.max", given.mem, "memory limit" },
        { "pids.max", given.pids, "process limit" },
        { "cpu.max", given.cpu[0] && cpu_max_text(given.cpu, cpu_max, sizeof(cpu_max)) ? cpu_max : "", "CPU limit" },
    };
    int failed = 0;
    for (size_t i = 0; i < sizeof(live) / sizeof(live[0]); i++) {
        if (!live[i].value[0])
            continue;
        if (cgroup_write(cg, live[i].file, live[i].value) < 0) {
            print_str(STDERR, "Error: the running container did not take the new ");
            print_str(STDERR, live[i].what);
            print_str(STDERR, " (");
            print_str(STDERR, live[i].file);
            print_str(STDERR, "); it has it from its next start\n");
            failed++;
        }
    }
    if (failed)
        lc_kernel_exit(failure_status);
}

static void cmd_add_vol(int argc, char **argv) {
    if (argc < 2) die("Usage: lightbox add-vol <name> <src:dst[:ro]>");
    if (argc > 2) die2("Error: unexpected argument: ", argv[2]);
    const char *name = argv[0];
    validate_name(name);

    volume_spec vol = {0};
    parse_volume_spec_or_die(argv[1], &vol);

    /* read, add and write back as one step: a second add-vol waits for it */
    container_lock(name);

    if (!lc_file_exists(vol.src).value)
        die2("Error: volume source does not exist: ", vol.src);

    static container_config config;
    container_config_load_or_die(name, &config);

    /* the same volume again is nothing to do, and no error */
    int at = config_volume_at(&config, vol.dst);
    if (at >= 0 && streq(config.vols[at].src, vol.src) && config.vols[at].ro == vol.ro) {
        print_str(STDOUT, "Volume already present for container '");
        print_str(STDOUT, name);
        print_str(STDOUT, "'\n");
        return;
    }

    const char *wrong = config_add_volume(&config, &vol);
    if (!wrong)
        wrong = container_config_save(name, &config);
    if (wrong)
        die_about("Error: container ", wrong, name);

    print_str(STDOUT, "Added volume to container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "': ");
    print_str(STDOUT, vol.src);
    print_str(STDOUT, " -> ");
    print_str(STDOUT, vol.dst);
    if (vol.ro)
        print_str(STDOUT, " (ro)");
    lc_print_char(STDOUT, '\n');

    if (is_running(name)) {
        print_str(STDOUT, "Restart the container for the new volume to take effect\n");
    }
}

/*
 * rm-vol <name> <dst>: take the volume at a destination out of a container's
 * configuration. The destination is given as it is in the container, and is
 * read as a volume's destination is, so /data/ and /data are the same place.
 */
static void cmd_rm_vol(int argc, char **argv) {
    if (argc < 2) die("Usage: lightbox rm-vol <name> <dst>");
    if (argc > 2) die2("Error: unexpected argument: ", argv[2]);
    const char *name = argv[0];
    validate_name(name);

    char dst[MAX_PATH];
    const char *wrong = parse_volume_destination(argv[1], dst);
    if (wrong)
        die_about("Error: ", wrong, argv[1]);

    container_lock(name);

    static container_config config;
    container_config_load_or_die(name, &config);
    if (config_remove_volumes_at(&config, dst) == 0)
        die_about("Error: container ", "has no volume at that destination", name);

    wrong = container_config_save(name, &config);
    if (wrong)
        die_about("Error: container ", wrong, name);

    print_str(STDOUT, "Removed the volume at ");
    print_str(STDOUT, dst);
    print_str(STDOUT, " from container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "'\n");

    if (is_running(name))
        print_str(STDOUT, "It stays mounted until the container is restarted\n");
}

/* ─── cmd_rm ────────────────────────────────────────────────────────────── */

static void rm_one(const char *name, int force) {
    /* with --force, one that runs is killed first, as docker rm -f does */
    if (force && !stop_if_running(name, 0))
        lc_kernel_exit(failure_status);
    container_lock(name);

    if (is_running(name)) die2("Error: container is running (stop it first): ", name);
    (void)end_restart_wait(name);   /* one that waits to be started again is not (ROADMAP M.2) */

    /* one that ended without a stop still has a cgroup and firewall rules:
     * cleared away, and the rules of a command that was cut short with them */
    (void)reconcile(name);
    if (firewall_remove_links(name) != 0)
        die2("Error: the container is not removed while the firewall rules of its links are there: ", name);
    if (firewall_remove_egress(name) != 0)
        die2("Error: the container is not removed while the firewall rules of its --net are there: ", name);

    char cdir[MAX_PATH];
    container_dir_path(cdir, name);

    print_str(STDOUT,"Removing container '");
    print_str(STDOUT,name);
    print_str(STDOUT,"'...\n");

    (void)cgroup_destroy(name);

    /* remove entire container directory (rootfs + metadata) */
    require_rm_rf(cdir);
    container_forget_run(name);

    print_str(STDOUT,"Container '");
    print_str(STDOUT,name);
    print_str(STDOUT,"' removed\n");
}

static void cmd_rm(int argc, char **argv) {
    require_tool("rm", tool_path_rm());
    bool force = false;
    int count = names_and_seconds(argc, argv, NULL, &force);
    if (count == 0)
        die("Usage: lightbox rm [-f] <name>...");
    each_container("not removed", count, argv, rm_one, force);
}

/* ─── cmd_exec ──────────────────────────────────────────────────────────── */

/* The caller's TERM goes with the command, when it is a plain name. */
static void request_term(struct exec_request *req) {
    const char *term = env_get(caller_env, "TERM");
    if (term && term_is_plain(term))
        req->term = term;
}

/*
 * The audit log (ROADMAP 8.9, lightbox_audit.c): a line as the command is
 * about to start, and one when it has ended, which a failure in between
 * writes too. An exec whose start cannot be recorded does not run; one whose
 * end cannot be says so and exits as it would have.
 */
static const char *exec_via = "exec";       /* "run" in the exec of a run, "cp", "fleet" */
static bool fleet_execs;        /* an exec of fleet exec, whose via is "fleet" too, and which changes nothing */
static struct audit_end exec_audit;
static int64_t exec_audit_started;

static void audit_failed(const char *what, int rc) {
    char path[MAX_PATH], digits[16];
    audit_log_path(path);
    fmt_int(digits, -rc);
    print_str(STDERR, what);
    print_str(STDERR, path);
    print_str(STDERR, " (errno ");
    print_str(STDERR, digits);
    print_str(STDERR, ")");
}

static void exec_audit_end(int status, bool timed_out) {
    on_failure(NULL);
    exec_audit.status = status;
    exec_audit.duration_ms = lc_time_monotonic_ms() - exec_audit_started;
    exec_audit.timed_out = timed_out;
    int rc = audit_record_end(&exec_audit);
    if (rc < 0) {
        audit_failed(streq(exec_via, "fleet") && !fleet_execs ? "Warning: the end of this change is not in the audit log "
                                              : "Warning: the end of this exec is not in the audit log ", rc);
        lc_print_char(STDERR, '\n');
    }
}

static void exec_audit_failed(void) {
    exec_audit_end(failure_status, false);
}

/* The start, and from then on a failure records an end: false if the start
 * is not in the log. */
static bool exec_audit_start(const char *name, const container_config *config, const char *cg,
                             const struct exec_request *req, int64_t started) {
    /* the exec's cgroup is EXEC_CGROUP_PREFIX<pid>-<start time> */
    const char *exec_id = cg;
    for (const char *c = cg; *c; c++) {
        if (*c == '/')
            exec_id = c + 1;
    }
    exec_id += lc_string_length(EXEC_CGROUP_PREFIX);

    struct audit_start a = {
        .box = name, .box_id = config->id, .exec_id = exec_id, .via = exec_via,
        .uid = (int64_t)(uint32_t)lc_kernel_getuid(), .loginuid = audit_loginuid(),
        .user = req->user_text, .workdir = req->workdir_text, .timeout = req->timeout_text,
        .env = req->env, .nenv = req->nenv, .argv = req->argv,
    };
    int rc = audit_record_start(&a);
    if (rc < 0) {
        audit_failed("Error: cannot write to the audit log ", rc);
        print_str(STDERR, streq(exec_via, "fleet") && !fleet_execs ? ", and a change that it does not record is not made\n"
                                                   : ", and an exec that it does not record is not run\n");
        return false;
    }
    exec_audit = (struct audit_end){ .box = name, .box_id = config->id, .exec_id = exec_id };
    exec_audit_started = started;
    on_failure(exec_audit_failed);
    return true;
}

static void cmd_exec(int argc, char **argv) {
    /* from the first moment the time limit can be counted from */
    int64_t started = lc_time_monotonic_ms();
    if (argc < 1)
        die("Usage: lightbox exec <name> [--user <name|uid[:gid]>] [--env KEY=VALUE]... [--workdir <dir>] [--timeout <duration>] [--] [cmd [args...]]");
    const char *name = argv[0];
    validate_name(name);

    run_sealed();

    static const char *const shell[] = { "/bin/sh", NULL };
    struct exec_request req = { .as = AS_ROOT, .gid = -1 };
    int command = parse_exec_options(argc, argv, 1, &req);
    /* the kernel ends argv with a NULL, so the command's words are passed on
     * as they are, however many */
    req.argv = command < argc ? (const char *const *)(uintptr_t)(argv + command) : shell;
    request_term(&req);

    require_root("exec");

    if (!is_running(name)) die2("Error: container is not running: ", name);

    /* what the command may do in the container is what the container may:
     * without its configuration, nothing is run in it */
    static container_config config;
    container_config_load_or_die(name, &config);
    /* a box with a workspace runs every command there that names no other
     * (ROADMAP 8.10) */
    if (!req.workdir && config.workdir[0])
        req.workdir = config.workdir;
    int pid = get_container_pid(name);
    bool privileged = config.privileged;
    req.gpu = config.gpu;
    /* where its proxy is: the gateway that it started with, as lightbox.conf
     * has it, which start sees to */
    static char proxy[PROXY_ENV_COUNT][PROXY_VAR_MAX];
    if (config.net == NET_PROXY) {
        container_network net;
        container_network_load_or_die(&net);
        req.nproxy = proxy_environment(&config, net.gateway, proxy);
        for (int i = 0; i < req.nproxy; i++)
            req.proxy[i] = proxy[i];
    }
    for (int i = 0; i < config.nenv; i++)
        req.box_env[i] = config.env[i];
    req.nbox_env = config.nenv;

    /* The terminal's modes as they are now. The worker makes the terminal
     * raw while a command has a terminal of its own, and puts the modes back;
     * this process puts them back as well, because the worker is in the
     * container's cgroup and ends without a word when the container is
     * stopped. */
    lc_termios modes;
    bool restore = lc_kernel_device_control(STDIN, TCGETS, &modes) >= 0;

    static char cg[MAX_PATH];
    exec_cgroup_make(name, cg);
    if (req.timeout_ms) {
        lc_sysret self = lc_kernel_pidfd_open(lc_kernel_get_process_id(), 0);
        if (self < 0) {
            exec_cgroup_end(name, cg, false);
            die("Error: --timeout needs a pidfd (Linux 5.3), for the worker to keep the limit with");
        }
        req.caller_fd = (int32_t)self;
        req.keeper_deadline = started + req.timeout_ms + EXEC_KEEPER_MARGIN_MS;
    }

    int32_t signal_fd = hold_relay_signals();
    if (signal_fd < 0) {
        exec_cgroup_end(name, cg, false);
        die("Error: failed to take over the signals of an exec");
    }

    if (!exec_audit_start(name, &config, cg, &req, started)) {
        exec_cgroup_end(name, cg, false);
        lc_kernel_exit(failure_status);
    }

    lc_sysret worker = lc_kernel_fork();
    if (worker < 0) {
        exec_cgroup_end(name, cg, false);
        die("Error: failed to fork exec worker");
    }

    if (worker == 0) {
        /* the end of the exec is the caller's to record, never the worker's,
         * whose PID in the container's namespace says nothing */
        on_failure(NULL);
        lc_kernel_close_file(signal_fd);
        lc_kernel_exit(exec_inside_container(cg, pid, privileged, config.userns, config.seccomp_allow,
                                             config.oom_score, &req));
    }

    bool timed_out;
    int code = finish_exec((int32_t)worker, signal_fd, restore ? &modes : NULL, cg,
                           req.timeout_ms ? started + req.timeout_ms : 0, &timed_out);
    exec_cgroup_end(name, cg, req.timeout_ms != 0);
    if (timed_out) {
        print_str(STDERR, "Error: the command ran past its time limit, --timeout ");
        print_str(STDERR, req.timeout_text);
        print_str(STDERR, ", and it and all it started were ended\n");
        code = EXEC_TIMED_OUT;
    }
    exec_audit_end(code, timed_out);
    lc_kernel_exit(code);
}

/* ─── cmd_cp (ROADMAP C.1) ──────────────────────────────────────────────── */

/*
 * lightbox cp: a file, a link or a tree between the host and a box, as a
 * tar archive that I.2's writer writes and I.3's reader unpacks, in a
 * process of its own whose root is the directory it unpacks into. Nothing of
 * the box's is resolved on the host: the box's side of a copy is a process
 * that joins a running box as exec does, its cgroup, user and mount
 * namespaces and its root (C.1), or mounts the root of one that does not
 * run as start mounts it, in a mount namespace of its own, under the box's
 * lock, and takes its ids (C.2); it finds names there, where a link of the
 * box's leads nowhere but into the box. Into a box what is copied is its
 * root's, with -a its owners'; out of one it is the owner's of the directory
 * it goes into; no setuid or setgid bit goes either way, and no device is
 * made.
 */
struct cp_end {
    bool in_box;
    char box[NAME_MAX_LEN + 1];
    char path[MAX_PATH];        /* as given, with no slash at its end */
    bool contents;              /* <dir>/.: what is in it, and not it */
    char dir[MAX_PATH];         /* the directory the entry is in; with contents, the directory itself */
    char name[MAX_PATH];        /* the entry's name in dir; empty with contents */
};

static void cp_end_parse(const char *arg, struct cp_end *e) {
    *e = (struct cp_end){ 0 };
    const char *path = arg;
    const char *colon = NULL;
    for (const char *c = arg; *c && !colon; c++)
        if (*c == ':')
            colon = c;
    if (colon && colon > arg && (size_t)(colon - arg) <= NAME_MAX_LEN && colon[1] == '/') {
        char box[NAME_MAX_LEN + 1];
        lc_bytes_copy(box, arg, (size_t)(colon - arg));
        box[colon - arg] = '\0';
        if (name_is_valid(box)) {
            e->in_box = true;
            lc_bytes_copy(e->box, box, sizeof(box));
            path = colon + 1;
        }
    }
    if (!path[0] || lc_string_has_control(path, lc_string_length(path)) || !str_copy(e->path, path, sizeof(e->path)))
        die2("Error: cp takes a path of the host's, or <box>:<absolute path>, not: ", arg);
    size_t len = lc_string_length(e->path);
    while (len > 1 && e->path[len - 1] == '/')
        e->path[--len] = '\0';
    /* <dir>/., and / itself: what is in it */
    if (streq(e->path, "/") || streq(e->path, ".") || (len >= 2 && streq(e->path + len - 2, "/."))) {
        e->contents = true;
        if (len >= 2 && streq(e->path + len - 2, "/."))
            e->path[len - 2 == 0 ? 1 : len - 2] = '\0';
        str_copy_or_die(e->dir, e->path, sizeof(e->dir), "a path of cp");
        return;
    }
    const char *slash = NULL;
    for (const char *c = e->path; *c; c++)
        if (*c == '/')
            slash = c;
    const char *base = slash ? slash + 1 : e->path;
    if (streq(base, ".") || streq(base, ".."))
        die2("Error: cp takes a file, a link or a directory by its name, or <dir>/. for what is in it, not: ", arg);
    str_copy_or_die(e->name, base, sizeof(e->name), "a path of cp");
    if (!slash)
        str_copy_or_die(e->dir, ".", sizeof(e->dir), "a path of cp");
    else if (slash == e->path)
        str_copy_or_die(e->dir, "/", sizeof(e->dir), "a path of cp");
    else {
        size_t dlen = (size_t)(slash - e->path);
        lc_bytes_copy(e->dir, e->path, dlen);
        e->dir[dlen] = '\0';
    }
}

/* Where a copy goes, in the namespace this process is in: into dst where
 * it is a directory, under the source's name, which *top then is; else as
 * dst, in the directory above it, under dst's own name. With contents, into
 * dst, made where it is not there. The directory's descriptor, or -1 once
 * said; st has what that directory is. */
static int32_t cp_target(const struct cp_end *dst, const struct cp_end *src, const char **top, lc_file_info *st) {
    lc_file_info at;
    bool is_dir = !lc_file_stat_at(AT_FDCWD, dst->path, 0, &at).error && at.type == LC_DT_DIR;
    const char *into = dst->path;
    *top = src->name;
    if (src->contents && !is_dir && !dst->contents) {
        /* made as its parent's owner's, as what goes into it will be */
        lc_file_info parent;
        if (lc_file_stat_at(AT_FDCWD, dst->dir, 0, &parent).error ||
            parent.type != LC_DT_DIR || lc_kernel_mkdirat(AT_FDCWD, dst->path, 0755) < 0 ||
            lc_kernel_fchownat(AT_FDCWD, dst->path, parent.uid, parent.gid, AT_SYMLINK_NOFOLLOW) < 0) {
            print_str(STDERR, "Error: cp cannot make the directory to copy into: ");
            print_str(STDERR, dst->path);
            lc_print_char(STDERR, '\n');
            return -1;
        }
    } else if (!is_dir) {
        if (dst->contents) {
            print_str(STDERR, "Error: cp copies into a directory that is there: ");
            print_str(STDERR, dst->path);
            lc_print_char(STDERR, '\n');
            return -1;
        }
        into = dst->dir;
        *top = dst->name;
    }
    lc_sysret fd = lc_kernel_open_file(into, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0 || lc_file_stat_fd((int32_t)fd, st).error) {
        print_str(STDERR, "Error: cp has no directory to copy into: ");
        print_str(STDERR, into);
        lc_print_char(STDERR, '\n');
        if (fd >= 0)
            lc_kernel_close_file((int32_t)fd);
        return -1;
    }
    return (int32_t)fd;
}

/* The directory a source entry is in, and that the entry is there: its
 * descriptor, or -1 once said. */
static int32_t cp_source_dir(const struct cp_end *src) {
    lc_sysret fd = lc_kernel_open_file(src->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    lc_file_info st;
    if (fd < 0 || (!src->contents && lc_file_stat_at((int32_t)fd, src->name, AT_SYMLINK_NOFOLLOW, &st).error)) {
        print_str(STDERR, "Error: cp has nothing to copy at ");
        print_str(STDERR, src->path);
        lc_print_char(STDERR, '\n');
        if (fd >= 0)
            lc_kernel_close_file((int32_t)fd);
        return -1;
    }
    return (int32_t)fd;
}

/* This process into a running box, as exec's worker goes into one: the
 * exec's cgroup, the box's cgroup, user and mount namespaces, as its root,
 * and the box's root as its own. Ends the process when it cannot. */
static void cp_join(const char *cg, int target_pid, bool userns) {
    if (lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        die("Error: failed to close the copy to the box's processes");
    int rootfd = open_target_path(target_pid, "/root");
    int userfd = userns ? open_target_path(target_pid, "/ns/user") : -1;
    int mntfd = open_target_path(target_pid, "/ns/mnt");
    int cgroupfd = open_target_path(target_pid, "/ns/cgroup");
    if (rootfd < 0 || mntfd < 0 || cgroupfd < 0 || (userns && userfd < 0))
        die("Error: failed to open the box's root and namespaces");
    cgroup_join_self(cg);
    require_setns_fd(cgroupfd, CLONE_NEWCGROUP, "cgroup");
    if (userns) {
        require_setns_fd(userfd, CLONE_NEWUSER, "user");
        if (lc_kernel_setgroups(0, NULL) < 0 || lc_kernel_setgid(0) < 0 || lc_kernel_setuid(0) < 0)
            die("Error: failed to become the root of the box's user namespace");
    }
    require_setns_fd(mntfd, CLONE_NEWNS, "mount");
    if (lc_kernel_fchdir(rootfd) < 0 || lc_kernel_chroot(".") < 0 || lc_kernel_chdir("/") < 0)
        die("Error: failed to take the box's root as the copy's");
    lc_kernel_close_file(rootfd);
    lc_kernel_close_file(mntfd);
    lc_kernel_close_file(cgroupfd);
    if (userfd >= 0)
        lc_kernel_close_file(userfd);
}

/*
 * This process into a box that does not run (ROADMAP C.2), with its root as
 * start mounts it, in a mount namespace of its own: its snapshot with its
 * own files over it, or its copy, and for --userns idmapped to its range;
 * then, for --userns, the root of a user namespace of that range, and the
 * box's root as its own. Ends the process when it cannot. The mounts go
 * with the namespace, when the copy has ended.
 */
static void cp_enter_stopped(const char *name, const container_config *config) {
    if (lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        die("Error: failed to close the copy to other processes");
    char root[MAX_PATH], at[MAX_PATH];
    container_root(root, name);
    str_copy_or_die(at, root, sizeof(at), "the container's root");
    if (lc_kernel_unshare(CLONE_NEWNS) < 0 || lc_kernel_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
        die("Error: failed to give the copy a mount namespace of its own");
    if (config->base[0]) {
        static char overlay[3 * MAX_PATH + 48];
        char lower[MAX_PATH], work[MAX_PATH];
        if (!base_rootfs_path(lower, config->base) || !overlay_dirs(name, work, at) ||
            !overlay_options(overlay, sizeof(overlay), config->base, root, work))
            die2("Error: the paths of the container's overlay cannot go into its options: ", name);
        if (config->userns && idmap_in_place(lower, config->uid_start, config->gid_start, false) != 0)
            lc_kernel_exit(failure_status);
        if (do_mount("overlay", at, "overlay", MS_NODEV | MS_NOSUID, overlay) != 0)
            die("Error: failed to mount the container's overlay for the copy");
    } else if (config->userns && idmap_in_place(root, config->uid_start, config->gid_start, false) != 0) {
        lc_kernel_exit(failure_status);
    }
    lc_sysret rootfd = lc_kernel_open_file(at, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (rootfd < 0)
        die("Error: failed to open the container's root");
    if (config->userns) {
        int ns = userns_fd_with(config->uid_start, config->gid_start);
        if (ns < 0 || lc_kernel_setns(ns, CLONE_NEWUSER) < 0 || lc_kernel_setgroups(0, NULL) < 0 ||
            lc_kernel_setgid(0) < 0 || lc_kernel_setuid(0) < 0)
            die("Error: failed to become the root of the box's user namespace");
        lc_kernel_close_file(ns);
    }
    if (lc_kernel_fchdir((int32_t)rootfd) < 0 || lc_kernel_chroot(".") < 0 || lc_kernel_chdir("/") < 0)
        die("Error: failed to take the box's root as the copy's");
    lc_kernel_close_file((int32_t)rootfd);
}

static bool cp_same_file(const lc_file_info *a, const lc_file_info *b) {
    return a->inode == b->inode && a->dev_major == b->dev_major && a->dev_minor == b->dev_minor;
}

/* What start mounts over a box's root, under which a copy of a box that
 * does not run would reach the box's own files, hidden once it runs: its
 * volumes, and the filesystems init mounts of its own. */
struct cp_covered {
    const char *at;             /* the mount point, in the box */
    const char *volume;         /* the host's directory of a volume; NULL: init's own */
};
#define CP_COVERED_MAX (MAX_VOLS + 6)

static int cp_covered_list(const container_config *config, struct cp_covered out[CP_COVERED_MAX]) {
    static const char *const init_own[] = { "/dev", "/proc", "/sys", "/tmp", "/run" };
    int n = 0;
    for (size_t i = 0; i < sizeof(init_own) / sizeof(init_own[0]); i++)
        out[n++] = (struct cp_covered){ init_own[i], NULL };
    if (config->read_only)
        out[n++] = (struct cp_covered){ "/var/tmp", NULL };
    for (int i = 0; i < config->nvols && n < CP_COVERED_MAX; i++)
        out[n++] = (struct cp_covered){ config->vols[i].dst, config->vols[i].src };
    return n;
}

/*
 * Which of them a copy reaches, in the box's root as this process has it:
 * the entry name in dirfd, where it is a mount point, or dirfd or a
 * directory above it; links followed where the copy follows them, as init
 * follows them to a mount point. Its index, or -1.
 */
static int cp_covered_reached(const struct cp_covered *list, int n, int32_t dirfd, const char *name, bool follow) {
    static lc_file_info points[CP_COVERED_MAX];
    bool there[CP_COVERED_MAX];
    for (int i = 0; i < n; i++)
        there[i] = !lc_file_stat_at(AT_FDCWD, list[i].at, 0, &points[i]).error;
    lc_file_info top, entry;
    if (lc_file_stat_at(AT_FDCWD, "/", 0, &top).error)
        return 0;                       /* cannot be told: as if it were */
    lc_sysret cur = -1;
    if (name && name[0] && !lc_file_stat_at(dirfd, name, follow ? 0 : AT_SYMLINK_NOFOLLOW, &entry).error) {
        for (int i = 0; i < n; i++)
            if (there[i] && cp_same_file(&entry, &points[i]))
                return i;
        if (entry.type == LC_DT_DIR)
            cur = lc_kernel_open_file_at(dirfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW), 0);
    }
    if (cur < 0)
        cur = lc_kernel_open_file_at(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    int found = -1;
    for (int depth = 0; cur >= 0 && found < 0 && depth < 4096; depth++) {
        lc_file_info dir;
        if (lc_file_stat_fd((int32_t)cur, &dir).error)
            break;
        for (int i = 0; i < n && found < 0; i++)
            if (there[i] && cp_same_file(&dir, &points[i]))
                found = i;
        if (found >= 0 || cp_same_file(&dir, &top))
            break;
        lc_sysret up = lc_kernel_open_file_at((int32_t)cur, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        lc_kernel_close_file((int32_t)cur);
        cur = up;
    }
    if (cur >= 0)
        lc_kernel_close_file((int32_t)cur);
    return found;
}

/* Which of them a path of the box's is at or under, by its words, where
 * they can be folded: its index, or -1. */
static int cp_covered_named(const struct cp_covered *list, int n, const char *path) {
    char normal[MAX_PATH], point[MAX_PATH];
    if (lc_path_normalize(normal, sizeof(normal), path).error)
        return -1;                      /* a .., which the box's root resolves: looked at there */
    size_t len = lc_string_length(normal);
    for (int i = 0; i < n; i++) {
        if (lc_path_normalize(point, sizeof(point), list[i].at).error)
            continue;
        size_t plen = lc_string_length(point);
        if (lc_string_starts_with(normal, len, point, plen) && (normal[plen] == '\0' || normal[plen] == '/'))
            return i;
    }
    return -1;
}

static void cp_say_covered(const struct cp_covered *c) {
    print_str(STDERR, "Error: the box does not run, and cp would reach ");
    print_str(STDERR, c->at);
    if (c->volume) {
        print_str(STDERR, ", where its volume ");
        print_str(STDERR, c->volume);
        print_str(STDERR, " is mounted while it runs:\n"
                          "copy into or out of that directory on the host, or start the box\n");
    } else {
        print_str(STDERR, ", where lightbox mounts a filesystem of the box's own while it\n"
                          "runs: start the box to copy there\n");
    }
}

/* In the box's root, before anything is made or read: where a copy reaches
 * one of them, it is said, and the process ends. */
static void cp_refuse_covered(const container_config *config, int32_t dirfd, const char *name, bool follow) {
    static struct cp_covered list[CP_COVERED_MAX];
    int n = cp_covered_list(config, list);
    int at = cp_covered_reached(list, n, dirfd, name, follow);
    if (at >= 0) {
        cp_say_covered(&list[at]);
        lc_kernel_exit(failure_status);
    }
}

/*
 * What a copy of a box that does not run needs before it begins: the box's
 * lock, for all of the copy, so that no start mounts its root meanwhile; a
 * box that is whole, and that still does not run; a root that is not
 * read-only for a copy into it; a path in nothing start mounts over the
 * root; and a snapshot that is there and an upper layer start would take.
 * Ends the process otherwise.
 */
static void cp_settle_stopped(const char *name, const container_config *config, const char *path, bool into) {
    container_lock(name);
    if (is_running(name))
        die2("Error: the box was started while cp waited for it; run cp again to copy as it runs: ", name);
    char creating[MAX_PATH], root[MAX_PATH], lower[MAX_PATH];
    container_creating_path(creating, name);
    if (lc_file_exists(creating).value)
        die2("Error: the container was not created completely; remove it and create it again: ", name);
    if (into && config->read_only)
        die2("Error: the box's root is read-only (--read-only), as start mounts it: cp copies out of it, "
             "and not into it: ", name);
    static struct cp_covered list[CP_COVERED_MAX];
    int n = cp_covered_list(config, list);
    int at = cp_covered_named(list, n, path);
    if (at >= 0) {
        cp_say_covered(&list[at]);
        lc_kernel_exit(failure_status);
    }
    container_root(root, name);
    if (!lc_file_is_directory(root).value)
        die2("Error: container does not exist: ", name);
    if (config->base[0]) {
        if (!base_rootfs_path(lower, config->base) || !lc_file_is_directory(lower).value)
            die2("Error: the base snapshot that the container overlays is not there: ", config->base);
        require_upper_whole(name, root);
    }
}

/* When one side of a copy fails the other does too, the writer at a pipe
 * with no reader and the reader at an archive cut short: the side that
 * failed first says why, and the other says nothing. */
static bool cp_pipe_broke;

static int cp_sink(void *to, const void *data, size_t len) {
    if (lc_kernel_write_all(*(const int32_t *)to, data, len) == (lc_sysret)len)
        return 0;
    cp_pipe_broke = true;
    return -1;
}

static int64_t cp_source(void *from, void *data, size_t len) {
    return lc_kernel_read_retry(*(const int32_t *)from, data, len);
}

/* A tar archive of the source, in dirfd, into fd: 0; 1 once said; or
 * CP_PIPE_BROKE, said by nobody, where the reader went away first. dirfd is
 * closed. */
#define CP_PIPE_BROKE 2
static int cp_write(int32_t fd, int32_t dirfd, const struct cp_end *src, const char *top, bool owners_root) {
    static int32_t sink_fd;
    sink_fd = fd;
    static tar_writer w;
    w = (tar_writer){ .sink = cp_sink, .to = &sink_fd, .plain = true, .owners_root = owners_root, .no_setid = true };
    int rc = src->contents ? tar_write_tree(&w, dirfd) : tar_write_one(&w, dirfd, src->name, top);
    lc_kernel_close_file(dirfd);
    if (rc != 0 && cp_pipe_broke)
        return CP_PIPE_BROKE;
    if (rc != 0) {
        print_str(STDERR, "Error: cp could not send what is at ");
        print_str(STDERR, w.failed_at[0] ? w.failed_at : src->path);
        print_str(STDERR, ": it ");
        print_str(STDERR, w.failure ? w.failure : "failed");
        lc_print_char(STDERR, '\n');
        return 1;
    }
    return 0;
}

/* The archive on fd unpacked into dirfd: 0, or 1, said where say is. */
static tar_reader cp_reader;

static void cp_say_read(void) {
    print_str(STDERR, "Error: cp could not make ");
    print_str(STDERR, cp_reader.failed_at[0] ? cp_reader.failed_at : "what it was sent");
    print_str(STDERR, ": ");
    print_str(STDERR, cp_reader.failure ? cp_reader.failure : "it failed");
    lc_print_char(STDERR, '\n');
}

static int cp_read(int32_t fd, int32_t dirfd, bool owner_given, uint32_t uid, uint32_t gid, bool say) {
    static int32_t source_fd;
    source_fd = fd;
    tar_reader *r = &cp_reader;
    *r = (tar_reader){ .source = cp_source, .from = &source_fd, .source_fd = fd, .into = TAR_INTO_COPY, .no_setid = true,
                      .owner_given = owner_given, .owner_uid = uid, .owner_gid = gid };
    if (tar_read_tree(r, dirfd) != 0) {
        if (say)
            cp_say_read();
        return 1;
    }
    if (r->devices)
        say_with_number("Note: cp made none of the ", (int)r->devices, " devices it was sent; a box's devices are lightbox's to give\n");
    return 0;
}

static void cmd_cp(int argc, char **argv) {
    bool archive = false;
    const char *args[2];
    int nargs = 0;
    for (int i = 0; i < argc; i++) {
        if (streq(argv[i], "-a") || streq(argv[i], "--archive"))
            archive = true;
        else if (argv[i][0] == '-' && argv[i][1])
            die2("Error: unknown option: ", argv[i]);
        else if (nargs < 2)
            args[nargs++] = argv[i];
        else
            die2("Error: unexpected argument: ", argv[i]);
    }
    if (nargs != 2)
        die("Usage: lightbox cp [-a] <host path> <box>:<path> | lightbox cp [-a] <box>:<path> <host path>");
    static struct cp_end src, dst;
    cp_end_parse(args[0], &src);
    cp_end_parse(args[1], &dst);
    if (src.in_box == dst.in_box)
        die("Error: cp copies between the host and a box: one of the two is <box>:<path>");
    const struct cp_end *box_end = src.in_box ? &src : &dst;
    if (box_end->path[0] != '/')
        die2("Error: a path in a box is absolute: ", box_end->path);
    const char *name = box_end->box;
    require_root("cp");
    static container_config config;
    container_config_load_or_die(name, &config);
    /* one that does not run is mounted for the copy, under its lock (C.2) */
    bool running = is_running(name);
    if (!running)
        cp_settle_stopped(name, &config, box_end->path, !src.in_box);
    int pid = running ? get_container_pid(name) : -1;

    /* out of the box: where it goes is the host's, and settled first */
    const char *top = src.name;
    int32_t target = -1;
    lc_file_info owner;
    if (dst.in_box == false && (target = cp_target(&dst, &src, &top, &owner)) < 0)
        lc_kernel_exit(failure_status);
    /* into it: what is copied is the host's, and there before anything */
    int32_t source = -1;
    if (!src.in_box && (source = cp_source_dir(&src)) < 0)
        lc_kernel_exit(failure_status);

    /* the archive; where the copy goes, from the box's side of a copy into
     * it; and from the host's side, whether it was what failed first */
    int32_t data[2], answer[2], verdict[2];
    if (lc_kernel_create_pipe(data, O_CLOEXEC) < 0 || lc_kernel_create_pipe(answer, O_CLOEXEC) < 0 ||
        lc_kernel_create_pipe(verdict, O_CLOEXEC) < 0)
        die("Error: cp cannot make its pipes");
    /* a reader that ends early ends the writing with EPIPE, not the command */
    uint64_t pipe_signal = sigmask_from_signal(LC_SIGPIPE);
    lc_kernel_set_signal_mask(LC_SIG_BLOCK, &pipe_signal, NULL);

    /* a running box's copy is in a cgroup of an exec's below the box's; one
     * that does not run has none, and the copy is the command's */
    static char cg[MAX_PATH];
    if (running)
        exec_cgroup_make(name, cg);
    else
        exec_entry_name(cg);
    exec_via = "cp";
    const char *words[] = { "cp", args[0], args[1], NULL };
    struct exec_request req = { .argv = words };
    if (!exec_audit_start(name, &config, cg, &req, lc_time_monotonic_ms())) {
        if (running)
            exec_cgroup_end(name, cg, true);
        lc_kernel_exit(failure_status);
    }

    lc_sysret helper = lc_kernel_fork();
    if (helper < 0) {
        print_str(STDERR, "Error: cp cannot fork the process that goes into the box\n");
        if (running)
            exec_cgroup_end(name, cg, true);
        exec_audit_end(failure_status, false);
        lc_kernel_exit(failure_status);
    }
    if (helper == 0) {
        on_failure(NULL);
        lc_kernel_close_file(answer[0]);
        lc_kernel_close_file(verdict[1]);
        /* nothing of the host's goes into the box but the pipes: not the
         * host's side of the copy, nor the box's lock */
        if (source >= 0)
            lc_kernel_close_file(source);
        if (target >= 0)
            lc_kernel_close_file(target);
        const int32_t keep[] = { data[0], data[1], answer[1], verdict[0] };
        close_all_but(keep, sizeof(keep) / sizeof(keep[0]));
        if (running)
            cp_join(cg, pid, config.userns);
        else
            cp_enter_stopped(name, &config);
        if (src.in_box) {
            /* out: the box's side writes; where the box does not run, of
             * nothing start mounts over its root, there or not */
            lc_kernel_close_file(data[0]);
            if (!running) {
                lc_sysret above = lc_kernel_open_file(src.dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (above >= 0) {
                    cp_refuse_covered(&config, (int32_t)above, src.contents ? NULL : src.name, false);
                    lc_kernel_close_file((int32_t)above);
                }
            }
            int32_t from = cp_source_dir(&src);
            lc_kernel_exit(from < 0 ? failure_status : cp_write(data[1], from, &src, top, false));
        }
        /* in: the box's side settles where it goes, says it, and unpacks;
         * where the box does not run, nowhere start mounts over its root,
         * before anything is made */
        lc_kernel_close_file(data[1]);
        if (!running) {
            lc_sysret above = lc_kernel_open_file(dst.dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
            if (above >= 0) {
                cp_refuse_covered(&config, (int32_t)above, dst.contents ? NULL : dst.name, true);
                lc_kernel_close_file((int32_t)above);
            }
        }
        lc_file_info at;
        int32_t into = cp_target(&dst, &src, &top, &at);
        char said = into < 0 ? 'E' : top == src.name ? 'S' : 'D';
        (void)lc_kernel_write_all(answer[1], &said, 1);
        lc_kernel_close_file(answer[1]);
        if (into < 0)
            lc_kernel_exit(failure_status);
        if (cp_read(data[0], into, false, 0, 0, false) == 0)
            lc_kernel_exit(0);
        /* the host's writer let go of first, then its word on what failed */
        lc_kernel_close_file(data[0]);
        char word = 0;
        if (lc_kernel_read_retry(verdict[0], &word, 1) != 1 || word != 'W')
            cp_say_read();
        lc_kernel_exit(failure_status);
    }

    lc_kernel_close_file(answer[1]);
    lc_kernel_close_file(verdict[0]);
    int rc = 0;
    if (src.in_box) {
        lc_kernel_close_file(data[1]);
        lc_kernel_close_file(answer[0]);
        rc = cp_read(data[0], target, true, owner.uid, owner.gid, false);
        lc_kernel_close_file(data[0]);
        lc_kernel_close_file(target);
    } else {
        lc_kernel_close_file(data[0]);
        char said = 'E';
        if (lc_kernel_read_retry(answer[0], &said, 1) != 1)
            said = 'E';
        lc_kernel_close_file(answer[0]);
        if (said != 'E')
            rc = cp_write(data[1], source, &src, said == 'S' ? src.name : dst.name, !archive);
        else
            lc_kernel_close_file(source);
        if (rc != 0 && !cp_pipe_broke)
            (void)lc_kernel_write_all(verdict[1], "W", 1);
        lc_kernel_close_file(data[1]);
    }
    lc_kernel_close_file(verdict[1]);
    lc_wait_status status;
    int helper_code = wait_child((int32_t)helper, &status) == 0 ? lc_wait_status_exit_code(&status) : failure_status;
    /* out of it: the host's reader says why where it failed first */
    if (src.in_box && rc != 0 && (helper_code == 0 || helper_code == CP_PIPE_BROKE))
        cp_say_read();
    int code = rc != 0 || helper_code != 0 ? failure_status : 0;
    /* nothing of a copy outlives it */
    if (running)
        exec_cgroup_end(name, cg, true);
    exec_audit_end(code, false);
    if (code == 0) {
        print_str(STDOUT, "Copied ");
        print_str(STDOUT, args[0]);
        print_str(STDOUT, " to ");
        print_str(STDOUT, args[1]);
        lc_print_char(STDOUT, '\n');
    }
    lc_kernel_exit(code);
}

/* ─── run ───────────────────────────────────────────────────────────────── */

/*
 * run [create options] [exec options] [--] [cmd [args...]] (ROADMAP 8.8): a
 * box for one command. It is created under a name of its own, run- and 12
 * hex digits, started, the command run in it as exec runs it, and removed,
 * and run exits as exec does: with the command's status, or 124 to 127.
 * Each step is a child of run's, so that one that ends its process when it
 * fails does not keep the box from being removed, and what the steps print
 * but their errors is put away: what run prints is the command's.
 *
 * SIGINT, SIGTERM and SIGHUP for run go on to the command as exec passes
 * them on, and to a start, which undoes itself; a create is let finish. The
 * box is then removed: once the command has ended, or when it has not within
 * stop_timeout. The removal has a session of its own, so that a terminal's
 * keys do not cut it short. A box whose run was killed outright stays: its
 * .runner has that run's PID and start time, and the next run removes it.
 */
#define RUN_NAME_PREFIX "run-"
#define RUN_ARGV_MAX    65536

enum run_step { RUN_CREATE, RUN_START, RUN_EXEC, RUN_REMOVE };
enum run_pass { PASS_NONE, PASS_ALL, PASS_SENT };

struct run_box {
    char   name[NAME_MAX_LEN + 1];
    char **create_argv;
    int    create_argc;
    char **exec_argv;
    int    exec_argc;
    int32_t sfd;
};

bool run_box_name(const char *name) {
    const size_t at = sizeof(RUN_NAME_PREFIX) - 1;
    if (!lc_string_starts_with(name, lc_string_length(name), RUN_NAME_PREFIX, at))
        return false;
    size_t digits = 0;
    while ((name[at + digits] >= '0' && name[at + digits] <= '9') || (name[at + digits] >= 'a' && name[at + digits] <= 'f'))
        digits++;
    return digits == 12 && !name[at + digits];
}

static bool in_list(const char *arg, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (streq(arg, list[i]))
            return true;
    return false;
}

const char *create_option_of(const char *name, bool *takes_value) {
    const size_t nvalue = sizeof(create_value_options) / sizeof(create_value_options[0]);
    const size_t nflag = sizeof(create_flag_options) / sizeof(create_flag_options[0]);
    for (size_t i = 0; i < nvalue + nflag; i++) {
        const char *option = i < nvalue ? create_value_options[i] : create_flag_options[i - nvalue];
        if (option[1] != '-' || !streq(option + 2, name))
            continue;
        *takes_value = i < nvalue;
        return option;
    }
    return NULL;
}

int container_name_servers(const char *name, char out[MAX_DNS][16]) {
    char path[MAX_PATH];
    container_resolv_path(path, name);
    return name_servers_of(path, out);
}

/*
 * run's arguments as create's, which go into create_argv after the name, and
 * exec's, which go into exec_argv after it with "--" and the command. Ends
 * the process on an option that neither takes and on a value that is missing.
 */
static void run_split(int argc, char **argv, struct run_box *box) {
    static char *create_argv[2 * (sizeof(create_value_options) / sizeof(create_value_options[0]) +
                                  sizeof(create_flag_options) / sizeof(create_flag_options[0])) + RUN_ARGV_MAX];
    static char *exec_argv[RUN_ARGV_MAX + 8];
    static char dashdash[] = "--";
    int c = 1, e = 1, i = 0;
    for (; i < argc; i++) {
        char *arg = argv[i];
        if (streq(arg, "--")) {
            i++;
            break;
        }
        if (arg[0] != '-')
            break;
        bool for_exec = streq(arg, "--user") || streq(arg, "-u") || streq(arg, "--env") || streq(arg, "-e") ||
                        streq(arg, "--workdir") || streq(arg, "-w") || streq(arg, "--timeout");
        bool takes_value = for_exec || in_list(arg, create_value_options,
                                               sizeof(create_value_options) / sizeof(create_value_options[0]));
        /* its box is removed when its command ends, and is not started again */
        if (streq(arg, "--restart"))
            die("Error: run removes its box when its command ends, and takes no --restart");
        if (!takes_value && !in_list(arg, create_flag_options, sizeof(create_flag_options) / sizeof(create_flag_options[0]))) {
            print_str(STDERR, "Error: unknown option: ");
            print_str(STDERR, arg);
            print_str(STDERR, "\nA command that begins with a dash goes after --.\n");
            lc_kernel_exit(failure_status);
        }
        if (c >= RUN_ARGV_MAX || e >= RUN_ARGV_MAX)
            die("Error: run takes no more than " STRINGIFY(RUN_ARGV_MAX) " words");
        char **into = for_exec ? exec_argv : create_argv;
        int *at = for_exec ? &e : &c;
        into[(*at)++] = arg;
        if (takes_value)
            into[(*at)++] = (char *)(uintptr_t)option_value(argc, argv, &i);
    }
    exec_argv[e++] = dashdash;
    for (; i < argc; i++) {
        if (e >= RUN_ARGV_MAX)
            die("Error: run takes no more than " STRINGIFY(RUN_ARGV_MAX) " words");
        exec_argv[e++] = argv[i];
    }
    create_argv[c] = NULL;
    exec_argv[e] = NULL;
    box->create_argv = create_argv;
    box->create_argc = c;
    box->exec_argv = exec_argv;
    box->exec_argc = e;
}

/* A name no container has had: run- and 12 hex digits from the kernel. */
static void run_name(char out[NAME_MAX_LEN + 1]) {
    size_t at = lc_string_length(RUN_NAME_PREFIX);
    lc_bytes_copy(out, RUN_NAME_PREFIX, at);
    if (lc_random_hex(out + at, 12).error)
        die("Error: cannot draw a name for the box");
    out[at + 12] = '\0';
}

/* One step of run, in a child: the child's PID. All but exec's have /dev/null
 * for stdin and stdout; the removal has a session of its own. */
static lc_sysret run_fork(enum run_step step, const struct run_box *box, const char *name) {
    lc_sysret pid = lc_kernel_fork();
    if (pid != 0)
        return pid;
    lc_kernel_close_file(box->sfd);
    if (step != RUN_EXEC) {
        lc_sysret null = lc_kernel_open_file("/dev/null", O_RDWR | O_CLOEXEC, 0);
        if (null < 0 || lc_kernel_duplicate_fd((int32_t)null, STDIN, 0) < 0 ||
            lc_kernel_duplicate_fd((int32_t)null, STDOUT, 0) < 0)
            die("Error: cannot put away what a step of run prints");
    }
    if (step == RUN_REMOVE || step == RUN_CREATE)
        (void)lc_kernel_create_session();
    switch (step) {
        case RUN_CREATE:
            cmd_create(box->create_argc, box->create_argv);
            break;
        case RUN_START:
            start_one(name, cfg_global.start_timeout);
            break;
        case RUN_EXEC:
            exec_via = "run";
            cmd_exec(box->exec_argc, box->exec_argv);
            break;
        case RUN_REMOVE:
            rm_one(name, 1);
            break;
    }
    lc_kernel_exit(0);
}

/*
 * Wait for a step's child: its exit status. A signal for run is noted in
 * *asked, the first, and passed on as pass says: to all of them, or to those
 * a process sent, as one from the terminal has reached the child by itself.
 * With give_up, -1 once stop_timeout has passed since the first, the child
 * still there.
 */
static int run_wait(lc_sysret child, int32_t sfd, enum run_pass pass, int *asked, bool give_up) {
    int64_t deadline = 0;
    for (;;) {
        lc_wait_status status;
        if (child_ended((int32_t)child, &status))
            return lc_wait_status_exit_code(&status);
        lc_timespec left, *wait = NULL;
        if (deadline) {
            int64_t ms = deadline - lc_time_monotonic_ms();
            if (ms <= 0)
                return -1;
            left.seconds = ms / 1000;
            left.nanoseconds = (ms % 1000) * 1000000;
            wait = &left;
        }
        lc_pollfd one = { .fd = sfd, .events = POLLIN, .revents = 0 };
        lc_sysret ready = lc_kernel_ppoll(&one, 1, wait, NULL, 0);
        if (ready < 0 && ready != -LC_ERR_INTR)
            die("Error: failed to wait for a step of run");
        if (ready <= 0)
            continue;
        lc_signal_info si;
        if (lc_kernel_read_retry(sfd, &si, sizeof(si)) != (lc_sysret)sizeof(si) || si.signal == SIGCHLD)
            continue;
        if (!*asked)
            *asked = (int)si.signal;
        if (pass == PASS_ALL || (pass == PASS_SENT && si.code <= 0))
            lc_kernel_send_signal((int32_t)child, (int32_t)si.signal);
        if (give_up && !deadline)
            deadline = lc_time_monotonic_ms() + (int64_t)cfg_global.stop_timeout * 1000;
    }
}

/* Remove a box, saying so when it could not be: true when it is gone. */
static bool run_remove(const struct run_box *box, const char *name) {
    int ignored = 0;
    lc_sysret pid = run_fork(RUN_REMOVE, box, name);
    int code = pid < 0 ? -1 : run_wait(pid, box->sfd, PASS_NONE, &ignored, false);
    char cdir[MAX_PATH];
    container_dir_path(cdir, name);
    if (code == 0 && !lc_file_exists(cdir).value)
        return true;
    print_str(STDERR, "Error: the box '");
    print_str(STDERR, name);
    print_str(STDERR, "' could not be removed; the next run removes it, or lightbox rm -f does\n");
    return false;
}

/* Is the run that .runner names still there: its PID, with that start time? */
static bool runner_alive(const char *text) {
    int64_t pid = 0;
    size_t i = 0;
    for (; text[i] >= '0' && text[i] <= '9'; i++) {
        pid = pid * 10 + (text[i] - '0');
        if (pid > INT32_MAX)
            return false;
    }
    if (i == 0 || pid == 0 || text[i] != ' ')
        return false;
    char started[32], now[32];
    size_t n = 0;
    for (i++; text[i] >= '0' && text[i] <= '9' && n + 1 < sizeof(started); i++)
        started[n++] = text[i];
    started[n] = '\0';
    return n > 0 && proc_starttime((int)pid, now, sizeof(now)) == 0 && streq(now, started);
}

/* The boxes of runs that are gone, removed. */
static void run_sweep(const struct run_box *box) {
    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    bool more = false;
    int count = list_containers(names, MAX_LISTED, &more);
    for (int i = 0; i < count; i++) {
        char path[MAX_PATH], text[48];
        container_runner_path(path, names[i]);
        if (read_file(path, text, sizeof(text)) <= 0 || runner_alive(text))
            continue;
        print_str(STDERR, "Note: removing the box '");
        print_str(STDERR, names[i]);
        print_str(STDERR, "', whose run is gone\n");
        (void)run_remove(box, names[i]);
    }
}

static void cmd_run(int argc, char **argv) {
    /* the whole of it from a sealed copy, which its exec then is */
    run_sealed();

    static struct run_box box;
    run_split(argc, argv, &box);
    /* exec's options looked at before anything is made: the name is put in
     * its place later */
    {
        static char placeholder[] = "run-";
        struct exec_request req = { .as = AS_ROOT, .gid = -1 };
        box.exec_argv[0] = placeholder;
        (void)parse_exec_options(box.exec_argc, box.exec_argv, 1, &req);
    }
    require_root("run");

    uint64_t asked_set = sigmask_from_signal(SIGINT) | sigmask_from_signal(SIGTERM) | sigmask_from_signal(SIGHUP);
    uint64_t held = asked_set | sigmask_from_signal(SIGCHLD);
    if (lc_kernel_set_signal_mask(LC_SIG_BLOCK, &held, NULL) < 0)
        die("Error: failed to take over run's signals");
    lc_sysret sfd = lc_kernel_create_signal_fd(-1, &held, SFD_CLOEXEC);
    if (sfd < 0)
        die("Error: failed to take over run's signals");
    box.sfd = (int32_t)sfd;

    run_sweep(&box);

    run_name(box.name);
    box.create_argv[0] = box.name;
    box.exec_argv[0] = box.name;
    {
        char self[16], started[32];
        int pid = lc_kernel_get_process_id();
        fmt_int(self, pid);
        if (proc_starttime(pid, started, sizeof(started)) < 0)
            die("Error: cannot read the start time of run, for its box");
        bool cut = false;
        size_t at = str_append(create_runner, 0, self, sizeof(create_runner), &cut);
        at = str_append(create_runner, at, " ", sizeof(create_runner), &cut);
        at = str_append(create_runner, at, started, sizeof(create_runner), &cut);
        (void)str_append(create_runner, at, "\n", sizeof(create_runner), &cut);
        if (cut)
            die("Error: the record of run does not fit");
    }

    int asked = 0;
    char cdir[MAX_PATH];
    container_dir_path(cdir, box.name);
    lc_sysret step = run_fork(RUN_CREATE, &box, box.name);
    int code = step < 0 ? -1 : run_wait(step, box.sfd, PASS_NONE, &asked, false);
    if (code != 0) {
        if (lc_file_exists(cdir).value)
            (void)run_remove(&box, box.name);
        lc_kernel_exit(asked ? 128 + asked : EXEC_FAILED);
    }
    if (!asked) {
        step = run_fork(RUN_START, &box, box.name);
        code = step < 0 ? -1 : run_wait(step, box.sfd, PASS_ALL, &asked, false);
    }
    if (code != 0 || asked) {
        (void)run_remove(&box, box.name);
        lc_kernel_exit(asked ? 128 + asked : EXEC_FAILED);
    }

    step = run_fork(RUN_EXEC, &box, box.name);
    if (step < 0) {
        (void)run_remove(&box, box.name);
        die("Error: cannot make a process for the command of run");
    }
    code = run_wait(step, box.sfd, PASS_SENT, &asked, true);
    if (code < 0) {
        /* asked to end, and the command has not: the box goes with it */
        (void)run_remove(&box, box.name);
        lc_wait_status status;
        code = wait_child((int32_t)step, &status) == 0 ? lc_wait_status_exit_code(&status) : 128 + asked;
    } else {
        (void)run_remove(&box, box.name);
    }
    lc_kernel_exit(code);
}

/* ─── cmd_ls ────────────────────────────────────────────────────────────── */

/* ─── cmd_boot ──────────────────────────────────────────────────────────── */

/*
 * boot (ROADMAP M.2): start every box of restart=always that was started and
 * that no stop stopped since, as a host's init system asks at boot, once a
 * reboot emptied run_dir. Each as start starts it, in a process of its own,
 * one after the other; one that fails is named at the end, and the others
 * are started all the same. One that runs is left as it is. start makes the
 * host network again, so that boot needs no setup before it.
 */
static void cmd_boot(int argc, char **argv) {
    if (argc > 0)
        die2(argv[0][0] == '-' ? "Error: unknown option: " : "Error: unexpected argument: ", argv[0]);
    require_root("boot");
    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    static char *chosen[MAX_LISTED];
    bool more = false;
    int count = list_containers(names, MAX_LISTED, &more);
    if (more)
        print_str(STDERR, "Warning: there are more containers than boot can look at; it starts the first "
                          STRINGIFY(MAX_LISTED) " by name\n");
    int n = 0;
    for (int i = 0; i < count; i++) {
        static container_config config;
        char boot[MAX_PATH];
        container_boot_path(boot, names[i]);
        if (!lc_file_exists(boot).value || container_config_load(names[i], &config) != NULL ||
            config.restart != RESTART_ALWAYS || is_running(names[i]))
            continue;
        chosen[n++] = names[i];
    }
    if (n == 0) {
        print_str(STDOUT, "No container of --restart always is to be started\n");
        lc_kernel_exit(0);
    }
    (void)LC_PRINT_LINE(STDOUT, "Starting ", n, n == 1 ? " container" : " containers", " of --restart always");
    each_container("not started at boot", n, chosen, start_one, cfg_global.start_timeout);
}

/* ─── setup --teardown ──────────────────────────────────────────────────── */

/*
 * setup --teardown: what setup made taken away, once no container runs.
 * With the store's lock nothing is created, set up or made again by a start
 * meanwhile; a container that a command is working on, or that runs, ends
 * it. What a container that ended without a stop left is cleared away first.
 */
static void cmd_teardown(void) {
    require_root("setup --teardown");
    (void)store_lock();

    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    bool more = false;
    int count = list_containers(names, MAX_LISTED, &more);
    if (more)
        die("Error: there are more containers than setup --teardown can look at");
    int busy = 0;
    for (int i = 0; i < count; i++) {
        int32_t lock = container_lock_try(names[i]);
        bool running = lock < 0 || is_running(names[i]);
        /* a monitor that waits to start one again is in the monitors' cgroup,
         * which goes with the host network (ROADMAP M.2) */
        char ended[16];
        bool waiting = !running && container_restart_monitor(names[i], ended) > 0;
        if (running || waiting) {
            print_str(STDERR, lock < 0 ? "Error: a lightbox command is working on container '"
                                       : "Error: container '");
            print_str(STDERR, names[i]);
            print_str(STDERR, lock < 0 ? "'\n" : waiting ? "' is waiting to be started again; stop it\n"
                                                         : "' is running\n");
            busy++;
        } else {
            (void)reconcile(names[i]);
        }
        if (lock >= 0)
            lc_kernel_close_file(lock);
    }
    if (busy)
        die("Error: setup --teardown takes lightbox's host network away only when no container runs");
    teardown_host();
    lc_kernel_exit(0);
}

/* ─── Usage ─────────────────────────────────────────────────────────────── */

/* Each command's lines of the usage, as `lightbox <command> --help` prints
 * them; more, where they do not fit in one string as C has it. */
static const struct { const char *name; const char *text; const char *more; } command_help[] = {
    { "create",
        "  create <name> [<ip>] [options]\n"
        "                                Create a new container; without <ip>, the lowest free address\n"
        "         --mem  <limit>         Memory limit: <number>[K|M|G|T] or max (default: 256M)\n"
        "         --swap <limit>         Swap it may use: 0, <number>[K|M|G|T] or max (default: 0)\n"
        "         --pids <limit>         Max processes, or max (default: 128)\n"
        "         --cpu  <num>           CPUs, such as 2 or 0.5 (default: 1)\n"
        "         --io-max <limit>       I/O limit for one disk: \"8:0 wbps=10485760\", with rbps, wbps,\n"
        "                                riops or wiops (default: none)\n"
        "         --vol  <src:dst[:ro]>  Bind mount (repeatable)\n"
        "         --gpu                  The host's GPUs for compute, found at each start: its render\n"
        "                                nodes, NVIDIA's and /dev/kfd, each as --device gives one\n"
        "         --device <host>[:<path>][:ro]\n"
        "                                A character device of the host's at <path> under /dev, or at its\n"
        "                                own path, read alone with :ro (repeatable); never a block device\n"
        "                                or one that gives the host away, and to --profile agent a GPU's\n"
        "                                compute nodes alone\n"
        "         --rootfs <path>        The base it is made from (default: $LIGHTBOX_ROOTFS or lightbox.conf)\n"
        "         --base <id>            The snapshot it is made from, as base ls shows it, in the place\n"
        "                                of a base: the one base import unpacked an image into\n"
        "         --userns               A user namespace of its own: its root is an unprivileged uid\n"
        "                                on the host, from the range of /etc/subuid; as root\n"
        "         --read-only            Read-only root filesystem\n"
        "         --copy                 A copy of the base, and not an overlay of its snapshot\n"
        "         --privileged           Disable security sandbox\n"
        "         --seccomp allow|deny   The seccomp profile: the allow-list, or the deny-list\n"
        "                                (default: allow)\n"
        "         --net <mode>           What it may reach: outside, the internet and its name servers\n"
        "                                only (the default); nat, the network as before 0.8; none,\n"
        "                                nothing; proxy:<port>, that port of the gateway, where a\n"
        "                                proxy listens, and nothing else; proxy:<address>:<port>, of a\n"
        "                                proxy on another machine, reached as the host\n"
        "         --ipv6                 IPv6 too, with --net outside or nat: an address of subnet6 of\n"
        "                                lightbox.conf, under the same rules; needs ipv6 = true there\n"
        "         --oom-score <n>        OOM score adjustment (default: 500)\n",
        /* more */
        "         --ttl <duration>       How long it may run from each start, such as 30m or 8h; then\n"
        "                                it stops as stop stops it, and is expired\n"
        "         --restart <policy>     When its monitor starts it again after it ended by itself:\n"
        "                                no (default); on-failure[:<n>], after a failure, n times in a\n"
        "                                row (default: 5); always, after any end, and at boot unless\n"
        "                                stop stopped it. Never after its --ttl\n"
        "         --log-size <size>      How much of its log is kept, 1M or more, or max (default: 16M)\n"
        "         --link <name>          Allow network to another container\n"
        "         --dns <address>        A name server for the container (up to 3; default: the host's)\n"
        "         -p, --publish [<address>:]<host port>:<box port>[/udp]\n"
        "                                A TCP port of the host's, or a UDP one, that reaches the box's\n"
        "                                port, relayed to its loopback; on 127.0.0.1 unless an address\n"
        "                                is given, and 0.0.0.0 for every address (repeatable)\n"
        "         --profile <name>       agent: a user namespace, the allow-list, an overlay, and the\n"
        "                                network of --net none unless --net outside or proxy:<port> is\n"
        "                                given, with the limits and lifetime of the agent_* settings. As\n"
        "                                root; it refuses --privileged, --link, --net nat, --seccomp deny,\n"
        "                                -p, --ipv6 and --copy\n"
        "         --workspace <dir>      The directory at /workspace, where every exec runs\n"
        "         --env <KEY=VALUE>      A variable for its hook and every exec, whose own --env wins\n"
        "                                (repeatable, up to 32; run's --env is its command's)\n"
        "         --proxy-login <file>   With --net proxy: a relay of its own puts the login of the file,\n"
        "                                <user>:<password>, on what it sends its proxy, and the box\n"
        "                                never has it; the file is its owner's alone, and read once\n" },
    { "start",
        "  start  <name>... [-t <seconds>]  Start stopped containers, one after the other\n"
        "         -t <seconds>            How long to wait for /init.sh (default: 30, 0: do not wait)\n", NULL },
    { "stop",
        "  stop   <name>... [-t <seconds>]  Stop running containers, one after the other\n"
        "         -t <seconds>            How long their processes get to end (default: 10)\n", NULL },
    { "add-vol",
        "  add-vol <name> <src:dst[:ro]> Add a volume to an existing container\n", NULL },
    { "rm-vol",
        "  rm-vol <name> <dst>           Remove the volume at a destination\n", NULL },
    { "restart",
        "  restart <name>... [-t <seconds>]  Stop containers that run, as stop does, and start them\n", NULL },
    { "reset",
        "  reset  <name>... [-t <seconds>]  Make the root filesystem of containers their base's again,\n"
        "                                without a copy; one that runs is stopped first. Volumes are kept\n", NULL },
    { "update",
        "  update <name> [--mem <limit>] [--pids <limit>] [--cpu <num>]\n"
        "                                Change a container's limits, live if it runs and from its next\n"
        "                                start in any case\n", NULL },
    { "rm",
        "  rm     [-f] <name>...         Remove containers; -f kills one that runs first\n", NULL },
    { "exec",
        "  exec   <name> [options] [--] [cmd [args...]]  Run a command in a running container\n"
        "         --user <name|uid[:gid]> Who to run it as (default: root)\n"
        "         --env <KEY=VALUE>       Set a variable in its environment (repeatable)\n"
        "         --workdir <dir>         The directory to run it in (default: /)\n"
        "         --timeout <duration>    End it, and all it started, after this long, such as 30s,\n"
        "                                 5m or 1.5h; exec then exits with 124\n"
        "         exec exits with the command's status, or 128 plus the signal that ended it; with\n"
        "         125 when lightbox failed, 126 when the command could not be run, 127 when not found\n", NULL },
    { "cp",
        "  cp     [-a] <host path> <box>:<path>  Copy a file, a link or a directory into a box, or out\n"
        "  cp     [-a] <box>:<path> <host path>  of one: into <path> where it is a directory, and else\n"
        "                                as <path>; <dir>/. copies what is in <dir>. What goes in is\n"
        "                                the box's root's, with -a its owners'; what comes out is the\n"
        "                                owner's of the directory it goes into. No setuid or setgid bit\n"
        "                                and no device either way. A box that does not run has its\n"
        "                                root mounted for the copy, without its volumes, /tmp, /run,\n"
        "                                /dev, /proc or /sys\n", NULL },
    { "run",
        "  run    [create options] [exec options] [--] [cmd [args...]]\n"
        "                                Create a box, start it, run a command in it as exec runs it,\n"
        "                                and remove it; run exits as exec does. A box whose run was\n"
        "                                killed is removed by the next run\n", NULL },
    { "logs",
        "  logs   <name> [-f] [--since <time>] [--timestamps] [--audit]\n"
        "                                Show what the container has printed; -f follows it. --audit\n"
        "                                shows what exec and run asked of it, kept after it is removed\n"
        "         --since <time>         The lines from a time on: 2026-12-04T22:00:00Z, a date, or a\n"
        "                                duration back from now, such as 10m\n"
        "         --timestamps           Each line with the time it was printed, in UTC\n", NULL },
    { "inspect",
        "  inspect <name> [--json]       Show a container's configuration and state; --json as JSON\n", NULL },
    { "doctor",
        "  doctor [--json] [--profile agent]\n"
        "                                Check what lightbox needs of this host, and say how to fix what\n"
        "                                is missing; --json as JSON. --profile agent checks what a box of\n"
        "                                that profile needs too\n", NULL },
    { "ls",
        "  ls [--json]                   List all containers\n", NULL },
    { "export",
        "  export <name> <dir>           Write a container that is not running as an image in <dir>,\n"
        "                                which is made, or holds the image of its export before: an OCI\n"
        "                                image layout, as skopeo and oras carry one to a registry\n", NULL },
    { "import",
        "  import <dir> <name> --replace [--force]\n"
        "                                Put the image in the place of a container that is there and not\n"
        "                                running, which keeps its address and settings: where the image\n"
        "                                continues the generation the container was exported or imported\n"
        "                                as, and it was not started since. --force: whatever they are\n"
        "  import <dir> <name> [<ip>] [options]\n"
        "                                Make a container of the image in <dir>, an OCI image layout, with\n"
        "                                the options of create but --rootfs and --base. Every blob is held to the\n"
        "                                digest it is named by first. The limits no option gives are the\n"
        "                                image's, where they are no more than lightbox.conf's; as root\n", NULL },
    { "base",
        "  base ls [--json]              List the snapshots of bases that containers overlay\n"
        "  base add <dir>                Take a new snapshot of a base, for the containers made after it\n"
        "  base import <dir>             Unpack the image in <dir>, an OCI image layout as skopeo copies\n"
        "                                one from a registry, into a snapshot, for create --base; as root\n"
        "  base import -                 The same of a tar archive of such a directory on standard input\n"
        "         --digest sha256:<hex>  Refuse an image whose manifest has another digest\n"
        "         --from <name>          The name it has in its registry, for base ls to show:\n"
        "                                docker://<registry>/<name>@sha256:<digest>\n"
        "  base rm <id>...               Remove snapshots that no container uses\n", NULL },
    { "setup",
        "  setup                         Setup host networking\n"
        "  setup --teardown              Take lightbox's host network away, when no container runs\n", NULL },
    { "reload",
        "  reload                        Put lightbox's firewall rules and bridge in again, and the links\n"
        "                                of running containers, after a firewall's reload took them\n", NULL },
    { "boot",
        "  boot                          Start the containers of --restart always that ran and that no\n"
        "                                stop stopped, as a host's init system asks at boot\n", NULL },
    { "fleet",
        "  fleet plan <file>             Say what would make the hosts in <file> have the boxes it names,\n"
        "                                each asked over ssh as you reach it, and change nothing\n"
        "  fleet apply <file>            Say it and do it, a box at a time, up to the first failure\n"
        "  fleet ls <file> [--json]      List the boxes of each host in <file>: whether each runs, its\n"
        "                                address, what it is of, and what the file says of it\n"
        "  fleet exec <file> <box> [--host <name>] [exec options] [--] <cmd> [args...]\n"
        "                                Run the command in the box on each host <file> puts it on, one\n"
        "                                after the other, each line of its output after the host's name;\n"
        "                                no terminal, and its standard input empty\n"
        "  fleet logs <file> <box> [--host <name>] [--since <time>] [--timestamps] [-f]\n"
        "                                Print the box's log from each of those hosts; -f with --host\n"
        "         --remake               Make a box again where the plan says so, without the files written\n"
        "                                in it; nothing is changed on any host without this\n"
        "         --prune                Remove the boxes of those hosts that <file> does not name\n"
        "         --prune-images         Remove the images that fleet apply brought to those hosts and\n"
        "                                that no box there is of any more\n", NULL },
};
#define COMMANDS (sizeof(command_help) / sizeof(command_help[0]))

static int help_index(const char *command) {
    for (size_t i = 0; i < COMMANDS; i++)
        if (streq(command_help[i].name, command))
            return (int)i;
    return -1;
}

static void print_help_of(int32_t fd, size_t i) {
    print_str(fd, command_help[i].text);
    if (command_help[i].more)
        print_str(fd, command_help[i].more);
}

static bool asks_for_help(const char *arg) {
    return streq(arg, "--help") || streq(arg, "-h");
}

/* The usage: of one command, or of all of them. */
static void print_usage(int32_t fd, const char *command) {
    print_str(fd, "Usage: lightbox [--config <path>] <command> [args]\n\n");
    if (command) {
        print_help_of(fd, (size_t)help_index(command));
        return;
    }
    print_str(fd, "Commands:\n");
    for (size_t i = 0; i < COMMANDS; i++)
        print_help_of(fd, i);
    print_str(fd,
        "\n"
        "  --config <path>                              The lightbox.conf to read (default:\n"
        "                                               $LIGHTBOX_CONFIG, else " CONFIG_ETC_FILE ")\n"
        "  --check                                      Before create: say whether this host can make\n"
        "                                               the container, and make nothing\n"
        "  --via fleet                                  What fleet apply runs a host's lightbox with:\n"
        "                                               a change is then in the audit log\n"
        "  --help, help [<command>], <command> --help   This text, or a command's part of it\n"
        "  --version                                    The version of lightbox, and of lightc\n");
}

/* Help that was asked for: on standard output, and no error. */
[[noreturn]] static void help(const char *command) {
    print_usage(STDOUT, command);
    lc_kernel_exit(0);
}

/* A command line that is not one: the usage on standard error, and an error. */
[[noreturn]] static void usage(void) {
    print_usage(STDERR, NULL);
    lc_kernel_exit(failure_status);
}

[[noreturn]] static void version(void) {
    char number[16];
    print_str(STDOUT, "lightbox " LIGHTBOX_VERSION " (lightc ");
    fmt_int(number, LC_VERSION_MAJOR);
    print_str(STDOUT, number);
    lc_print_char(STDOUT, '.');
    fmt_int(number, LC_VERSION_MINOR);
    print_str(STDOUT, number);
    lc_print_char(STDOUT, '.');
    fmt_int(number, LC_VERSION_PATCH);
    print_str(STDOUT, number);
    print_str(STDOUT, ")\n");
    lc_kernel_exit(0);
}

/* ─── --via fleet ───────────────────────────────────────────────────────── */

bool fleet_asks(void) {
    return streq(exec_via, "fleet");
}

/*
 * A command that fleet apply runs on a host (ROADMAP H.2): what changes a
 * box is in the host's audit log, a line before it is done and one with its
 * status after, as an exec's is, with via "fleet" and the command's words. A
 * change that cannot be recorded is not made. The command runs in a child,
 * which this returns in, as it may end its process wherever it stands.
 */
static void via_fleet(char **args, int nargs) {
    static const char *const asks[] = { "ls", "inspect" };
    static const char *const bases[] = { "ls", "import", "rm" };
    static const char *const changes[] = { "create", "start", "stop", "update", "rm" };
    /* a base is of no box: its lines have null for one */
    bool base = streq(args[0], "base") && nargs > 1 && in_list(args[1], bases, sizeof(bases) / sizeof(bases[0]));
    if (in_list(args[0], asks, sizeof(asks) / sizeof(asks[0])) || create_checked || (base && streq(args[1], "ls")))
        return;
    /* fleet exec (ROADMAP H.7): an exec, which records itself, with fleet
     * as its via */
    if (streq(args[0], "exec")) {
        exec_via = "fleet";
        fleet_execs = true;
        return;
    }
    if (!base && !in_list(args[0], changes, sizeof(changes) / sizeof(changes[0])))
        die2("Error: --via fleet is for ls, inspect, create, start, stop, update, rm, exec, base ls, base import and base rm, "
             "and not for ", args[0]);
    if (!base && (nargs < 2 || !name_is_valid(args[1]) || args[1][0] == '-'))
        die2("Error: with --via fleet the name of the box comes right after ", args[0]);
    /* one box a command, as a line of the log names one */
    if (!base && !streq(args[0], "create") && !streq(args[0], "update") && nargs > 2 && args[2][0] != '-')
        die2("Error: with --via fleet a command is for one box: ", args[2]);
    if (base && streq(args[1], "rm") && nargs > 3)
        die2("Error: with --via fleet a command is for one base: ", args[3]);
    const char *name = base ? NULL : args[1];
    static container_config config;
    if (base || container_config_load(name, &config) != NULL)
        config.id[0] = '\0';        /* not created yet, or not readable */

    static char entry[MAX_PATH];
    exec_entry_name(entry);
    exec_via = "fleet";
    /* as exec's --env is: a variable of create's by its name alone, as its
     * value is often a password, and the log is read by more than the box
     * is (ROADMAP N.6) */
    enum { LOGGED_MAX = 1024 };
    if (nargs > LOGGED_MAX)
        die("Error: with --via fleet a command has at most 1024 words");
    static const char *logged[LOGGED_MAX + 1];
    static char keys[MAX_BOX_ENV][BOX_ENV_MAX];
    int nkeys = 0;
    for (int i = 0; i < nargs; i++) {
        logged[i] = args[i];
        bool value = i > 0 && (streq(args[i - 1], "--env") || streq(args[i - 1], "-e"));
        if (value && streq(args[0], "create") && nkeys == MAX_BOX_ENV) {
            logged[i] = "";         /* one too many, which create refuses */
        } else if (value && streq(args[0], "create")) {
            size_t len = 0;
            while (args[i][len] && args[i][len] != '=' && len + 1 < BOX_ENV_MAX) len++;
            lc_bytes_copy(keys[nkeys], args[i], len);
            keys[nkeys][len] = '\0';
            logged[i] = keys[nkeys++];
        }
    }
    logged[nargs] = NULL;
    struct exec_request req = { .argv = logged };
    if (!exec_audit_start(name, &config, entry, &req, lc_time_monotonic_ms()))
        lc_kernel_exit(failure_status);
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0)
        die("Error: cannot make a process for the change");
    if (pid == 0) {
        on_failure(NULL);
        return;
    }
    lc_wait_status status;
    int code = wait_child((int32_t)pid, &status) == 0 ? lc_wait_status_exit_code(&status) : failure_status;
    if (!base && !config.id[0] && container_config_load(name, &config) != NULL)
        config.id[0] = '\0';
    exec_audit_end(code, false);
    lc_kernel_exit(code);
}

/* ─── main ──────────────────────────────────────────────────────────────── */

/*
 * A descriptor that lightbox opens must never be 0, 1 or 2: a message would
 * be written into whatever file that was, and a container would get it as a
 * standard stream. A caller can leave any of the three closed, so fill what
 * is missing with /dev/null before anything else is opened.
 */
static void reserve_standard_streams(void) {
    for (;;) {
        lc_sysret fd = lc_kernel_open_file("/dev/null", O_RDWR, 0);
        if (fd < 0)
            return;
        if (fd > STDERR) {
            lc_kernel_close_file((int32_t)fd);
            return;
        }
    }
}

int main(int argc, char **argv, char **envp) {
    reserve_standard_streams();
    caller_argv = argv;
    caller_env = envp;

    /* lightbox [--config <path>] [--via fleet] [--check] <command> [args] */
    const char *config = NULL;
    bool via = false;
    int first = 1;
    for (; first < argc; first++) {
        if (!config && streq(argv[first], "--config")) {
            if (first + 1 >= argc || !argv[first + 1][0])
                die("Error: --config needs the path of a lightbox.conf");
            config = caller_config = argv[++first];
        } else if (!via && streq(argv[first], "--via")) {
            if (first + 1 >= argc || !streq(argv[first + 1], "fleet"))
                die("Error: --via says what runs the command, which is fleet");
            via = true;
            first++;
        } else if (!create_checked && streq(argv[first], "--check")) {
            create_checked = true;
        } else {
            break;
        }
    }
    if (argc <= first) usage();
    char **args = argv + first;
    int nargs = argc - first;
    /* exec's status is its command's, and lightbox's own failures have
     * one of their own there, from here on */
    if (streq(args[0], "exec") || streq(args[0], "run"))
        failure_status = EXEC_FAILED;

    /* help and the version need no configuration, and get none of its warnings */
    if (asks_for_help(args[0]) || streq(args[0], "help")) {
        if (nargs == 1)
            help(NULL);
        if (nargs == 2 && help_index(args[1]) >= 0)
            help(args[1]);
        die2(nargs == 2 ? "Error: there is no such command: " : "Error: unexpected argument: ", args[nargs == 2 ? 1 : 2]);
    }
    if (streq(args[0], "--version")) {
        if (nargs > 1)
            die2("Error: unexpected argument: ", args[1]);
        version();
    }
    if (nargs > 1 && asks_for_help(args[1]) && help_index(args[0]) >= 0)
        help(args[0]);

    if (create_checked && !streq(args[0], "create"))
        die2("Error: --check is for create, and not for ", args[0]);

    /* boxes on other machines, each with a lightbox.conf of its own: the one
     * of this machine, if there is one, says nothing about them */
    if (streq(args[0], "fleet")) {
        if (config)
            die("Error: fleet reads no lightbox.conf, as each of its hosts has its own: no --config");
        if (via)
            die("Error: --via fleet is what fleet apply runs a host's lightbox with, and not for fleet itself");
        cfg_global_init();
        cmd_fleet(nargs - 1, args + 1, envp);
        return 0;
    }

    /* load configuration: built-in defaults → lightbox.conf → env vars */
    cfg_global_init();
    cfg_global_load(envp, config);

    if (via)
        via_fleet(args, nargs);

    const char *cmd = args[0];
    int sub_argc = nargs - 1;
    char **sub_argv = args + 1;

    if (streq(cmd, "setup")) {
        if (sub_argc == 0)
            cmd_setup();
        else if (sub_argc == 1 && streq(sub_argv[0], "--teardown"))
            cmd_teardown();
        else
            die("Usage: lightbox setup [--teardown]");
    }
    else if (streq(cmd, "create")) cmd_create(sub_argc, sub_argv);
    else if (streq(cmd, "start"))  cmd_start(sub_argc, sub_argv);
    else if (streq(cmd, "stop"))   cmd_stop(sub_argc, sub_argv);
    else if (streq(cmd, "restart")) cmd_restart(sub_argc, sub_argv);
    else if (streq(cmd, "reset"))  cmd_reset(sub_argc, sub_argv);
    else if (streq(cmd, "update")) cmd_update(sub_argc, sub_argv);
    else if (streq(cmd, "add-vol")) cmd_add_vol(sub_argc, sub_argv);
    else if (streq(cmd, "rm-vol")) cmd_rm_vol(sub_argc, sub_argv);
    else if (streq(cmd, "rm"))     cmd_rm(sub_argc, sub_argv);
    else if (streq(cmd, "exec"))   cmd_exec(sub_argc, sub_argv);
    else if (streq(cmd, "cp"))     cmd_cp(sub_argc, sub_argv);
    else if (streq(cmd, "run"))    cmd_run(sub_argc, sub_argv);
    else if (streq(cmd, "logs"))   cmd_logs(sub_argc, sub_argv);
    else if (streq(cmd, "inspect")) cmd_inspect(sub_argc, sub_argv);
    else if (streq(cmd, "doctor")) cmd_doctor(sub_argc, sub_argv);
    else if (streq(cmd, "ls"))     cmd_ls(sub_argc, sub_argv);
    else if (streq(cmd, "export")) cmd_export(sub_argc, sub_argv);
    else if (streq(cmd, "import")) cmd_import(sub_argc, sub_argv);
    else if (streq(cmd, "base"))   cmd_base(sub_argc, sub_argv);
    else if (streq(cmd, "reload")) cmd_reload(sub_argc, sub_argv);
    else if (streq(cmd, "boot"))   cmd_boot(sub_argc, sub_argv);
    else {
        print_str(STDERR, "Error: unknown command: ");
        print_str(STDERR, cmd);
        print_str(STDERR, "\n\n");
        usage();
    }

    return 0;
}
