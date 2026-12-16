#!/usr/bin/env bash
#
# Unit suite (ROADMAP 3.1 and 1.2). Unprivileged. The mount cases work in a
# temporary directory, inside a user and mount namespace of their own.
#
#   tests/unit_cases.sh <unit harness>
#   V=1 tests/unit_cases.sh ...            show the output of every case
#
# The harness is built from lightbox.c and calls lightbox's own helpers. For
# the one that runs a program, which every tool invocation goes through, it
# prints "result <n>": the program's exit status, or 256 when no child could be
# made, 257 when the program could not be executed, 258 when a signal ended it
# and 259 when it could not be waited for. For the ones that mount, make
# directories and bring up loopback, "result 0" or "result -1". The sandbox's
# helpers end the process when they fail, as they do in a container.
#
# "unit init" runs both sides of a start: a real init in a PID namespace of
# its own, and the code of the command that starts it. tests/unit.c says what
# it prints.
#
# The case runner (check, xfail, summary) is tests/lib.sh.

set -u

UNIT=${1:?usage: unit_cases.sh <unit harness>}
if [ ! -x "$UNIT" ]; then
    echo "unit: $UNIT is not an executable; run make test-unit" >&2
    exit 2
fi
UNIT=$(cd "$(dirname "$UNIT")" && pwd)/$(basename "$UNIT")
HERE=$(cd "$(dirname "$0")" && pwd)

. "$HERE/lib.sh"

# the files, not the shell's builtins of the same name
SH=$(type -P sh)
TRUE=$(type -P true)
ENV=$(type -P env)
CAT=$(type -P cat)

RUN_FORK_FAILED=256 RUN_EXEC_FAILED=257 RUN_SIGNALED=258

# the helper's verdict, from the harness's output
result_of() { printf '%s\n' "$1" | sed -n 's/^result //p'; }

# Run the harness and split what it wrote: sets $out (stdout) and $err (stderr).
# The programs used here do the same thing every time, so running twice is fine.
both() {
    out=$("$UNIT" "$@" 2>/dev/null)
    err=$("$UNIT" "$@" 2>&1 >/dev/null)
    echo "stdout: $out"
    echo "stderr: $err"
}

t_success() {
    both run "$TRUE"
    [ "$(result_of "$out")" = 0 ] && [ -z "$err" ]
}

t_exit_status() {
    both run "$SH" -c 'exit 7'
    [ "$(result_of "$out")" = 7 ] && [ -z "$err" ]
}

# The defect this replaces: only the exit byte was read, so a tool that a
# signal killed counted as a success.
t_killed_by_signal() {
    both run "$SH" -c 'kill -KILL $$'
    [ "$(result_of "$out")" = "$RUN_SIGNALED" ] &&
        printf '%s' "$err" | grep -q "^Error: $SH was killed (signal 9)\$"
}

t_missing_program() {
    both run /nonexistent/lightbox-unit-tool
    [ "$(result_of "$out")" = "$RUN_EXEC_FAILED" ] &&
        printf '%s' "$err" | grep -q '^Error: cannot execute /nonexistent/lightbox-unit-tool (errno 2)$'
}

t_not_executable() {
    both run /etc/passwd
    [ "$(result_of "$out")" = "$RUN_EXEC_FAILED" ] &&
        printf '%s' "$err" | grep -q '^Error: cannot execute /etc/passwd (errno 13)$'
}

# A process limit of 1 makes the helper's fork fail. Root is exempt from it.
t_fork_failure() {
    [ "$(id -u)" != 0 ] || { echo "root is exempt from the process limit"; return 77; }
    out=$( (ulimit -u 1 && exec "$UNIT" run "$TRUE") 2>/dev/null )
    err=$( (ulimit -u 1 && exec "$UNIT" run "$TRUE") 2>&1 >/dev/null )
    echo "stdout: $out"
    echo "stderr: $err"
    [ "$(result_of "$out")" = "$RUN_FORK_FAILED" ] &&
        printf '%s' "$err" | grep -q "^Error: cannot start $TRUE (fork failed, errno 11)\$"
}

t_output_passes_through() {
    both run "$SH" -c 'echo to-stdout; echo to-stderr >&2; exit 3'
    [ "$out" = "to-stdout
result 3" ] && [ "$err" = to-stderr ]
}

t_quiet_silences_both() {
    both quiet "$SH" -c 'echo to-stdout; echo to-stderr >&2; exit 3'
    [ "$out" = "result 3" ] && [ -z "$err" ]
}

# Quiet callers ask "does this exist?" and read a non-zero exit as "no". A
# tool that crashed or is missing is not a "no", and still has to be heard.
t_quiet_reports_abnormal_ends() {
    both quiet "$SH" -c 'echo noise; kill -TERM $$'
    [ "$out" = "result $RUN_SIGNALED" ] && [ "$err" = "Error: $SH was killed (signal 15)" ] || return 1
    both quiet /nonexistent/lightbox-unit-tool
    [ "$out" = "result $RUN_EXEC_FAILED" ] &&
        [ "$err" = "Error: cannot execute /nonexistent/lightbox-unit-tool (errno 2)" ]
}

t_capture() {
    both capture 64 "$SH" -c 'echo default via 10.1.2.3 dev eth7; echo unseen >&2'
    [ "$out" = "result 0
captured default via 10.1.2.3 dev eth7" ] && [ "$err" = unseen ]
}

# More output than the buffer holds: the helper keeps what fits and reads the
# rest away, so the program finishes and is not left blocked on a full pipe.
t_capture_overflow() {
    command -v timeout >/dev/null || { echo "no timeout(1) to guard against a hang"; return 77; }
    out=$(timeout 30 "$UNIT" capture 16 "$SH" -c 'i=0; while [ $i -lt 30000 ]; do echo 0123456789; i=$((i + 1)); done; exit 4')
    rc=$?
    echo "harness exit $rc, stdout: $out"
    [ $rc -eq 0 ] && [ "$out" = "result 4
captured 0123456789
0123" ]
}

t_capture_of_missing_program() {
    both capture 64 /nonexistent/lightbox-unit-tool
    [ "$out" = "result $RUN_EXEC_FAILED
captured " ]
}

# Tools get a fixed PATH and nothing of the caller's environment.
t_environment() {
    out=$(LIGHTBOX_UNIT_LEAK=1 "$UNIT" run "$ENV")
    echo "$out"
    [ "$out" = "PATH=/usr/bin:/bin:/usr/sbin:/sbin
result 0" ]
}

# A blocked signal in the caller is not blocked in the tool: the helper clears
# the mask. With SIGTERM blocked, the tool below would never end by its own
# signal and would exit 0.
t_signal_mask_cleared() {
    command -v python3 >/dev/null || { echo "no python3 to block a signal with"; return 77; }
    out=$(python3 -I -c '
import os, signal, sys
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
os.execv(sys.argv[1], sys.argv[1:])' "$UNIT" run "$SH" -c 'kill -TERM $$; exit 0' 2>/dev/null)
    echo "$out"
    [ "$(result_of "$out")" = "$RUN_SIGNALED" ]
}

# ─── do_mount ───────────────────────────────────────────────────────────────

# Run a script as root of a user namespace with a mount namespace of its own.
# The script gets the harness as $1 and an empty directory as $2, and these:
#   opts <mount point>         the mount's options, as /proc/self/mountinfo has them
#   has  <mount point> <flag>  whether they include the flag
#   m    <unit mount's arguments>   do_mount, which must succeed
in_mount_namespace() { # script
    unshare -r --mount true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    local dir rc
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    unshare -r --mount -- bash -c '
        opts() { awk -v m="$1" '"'"'$5 == m { o = $6 } END { print o }'"'"' /proc/self/mountinfo; }
        has()  { case ",$(opts "$1")," in *",$2,"*) return 0 ;; esac; return 1; }
        m()    { r=$("$UNIT" mount "$@" 2>&1); [ "$r" = "result 0" ] || { echo "mount $*: $r"; exit 1; }; }
        UNIT=$1; D=$2
        '"$1" _ "$UNIT" "$dir"
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

# The same in a user namespace with 65536 ids besides its root, from this
# user's range in /etc/subuid and /etc/subgid, for what needs more than one.
in_namespace_with_ids() { # script
    local who uids gids dir rc
    who=$(id -un)
    uids=$(awk -F: -v a="$who" -v b="$(id -u)" '($1 == a || $1 == b) && $3 >= 65536 { print $2; exit }' /etc/subuid 2>/dev/null)
    gids=$(awk -F: -v a="$who" -v b="$(id -g)" '($1 == a || $1 == b) && $3 >= 65536 { print $2; exit }' /etc/subgid 2>/dev/null)
    [ -n "$uids" ] && [ -n "$gids" ] && command -v newuidmap >/dev/null && command -v setpriv >/dev/null &&
        unshare --map-root-user --map-users="1:$uids:65536" --map-groups="1:$gids:65536" --mount true 2>/dev/null ||
        { echo "this user has no range of 65536 ids to map, or no newuidmap and setpriv"; return 77; }
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    unshare --map-root-user --map-users="1:$uids:65536" --map-groups="1:$gids:65536" --mount -- bash -c '
        m()    { r=$("$UNIT" mount "$@" 2>&1); [ "$r" = "result 0" ] || { echo "mount $*: $r"; exit 1; }; }
        UNIT=$1; D=$2
        '"$1" _ "$UNIT" "$dir"
    rc=$?
    # as that namespace's root once more: a directory of another of its ids,
    # with something in it, is not this user's to empty
    unshare --map-root-user --map-users="1:$uids:65536" --map-groups="1:$gids:65536" -- \
        find "$dir" -mindepth 1 -delete 2>/dev/null
    rm -rf -- "$dir"
    return $rc
}

t_mount_with_flags_and_data() {
    in_mount_namespace '
        mkdir "$D/t"
        m tmpfs "$D/t" tmpfs nosuid,noexec mode=750
        echo "options: $(opts "$D/t"), mode $(stat -c %a "$D/t")"
        has "$D/t" nosuid && has "$D/t" noexec && ! has "$D/t" nodev && ! has "$D/t" ro &&
        [ "$(stat -c %a "$D/t")" = 750 ]'
}

# Changing the flags of a mount replaces them all. lightbox only ever adds a
# restriction, so the ones the mount has must still be there afterwards.
t_mount_change_keeps_restrictions() {
    in_mount_namespace '
        mkdir "$D/src" "$D/dst"
        m tmpfs "$D/src" tmpfs nodev,noexec -
        m "$D/src" "$D/dst" - bind -
        echo "a bind of a nodev,noexec mount: $(opts "$D/dst")"
        m - "$D/dst" - remount,bind,nosuid,ro -
        echo "after asking for nosuid and ro:  $(opts "$D/dst")"
        has "$D/dst" ro && has "$D/dst" nosuid && has "$D/dst" nodev && has "$D/dst" noexec'
}

t_mount_file_over_file() {
    in_mount_namespace '
        : > "$D/file"
        m /dev/null "$D/file" - bind -
        m - "$D/file" - remount,bind,nosuid,noexec,ro -
        echo "options: $(opts "$D/file")"
        [ -c "$D/file" ] && has "$D/file" ro && has "$D/file" nosuid && has "$D/file" noexec'
}

t_mount_makes_private() {
    in_mount_namespace '
        mkdir "$D/t"
        m tmpfs "$D/t" tmpfs - -
        mount --make-shared "$D/t" || exit 77
        grep " $D/t " /proc/self/mountinfo | grep -q " shared:" || { echo "could not make a shared mount to begin with"; exit 77; }
        m - "$D/t" - rec,private -
        ! grep " $D/t " /proc/self/mountinfo | grep -q " shared:"'
}

# Needs no namespace: the target is looked up before the kernel asks who is calling.
t_mount_failure_is_reported() {
    both mount tmpfs /nonexistent/lightbox-unit-dir tmpfs - -
    [ "$out" = "result -1" ] && [ "$err" = "Error: mount failed: /nonexistent/lightbox-unit-dir (errno 2)" ]
}

# ─── make_dirs and loopback_up ──────────────────────────────────────────────

t_make_dirs() {
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    (
        umask 022
        both mkdirs "$dir/a/b/c"
        [ "$out" = "result 0" ] && [ -z "$err" ] && [ -d "$dir/a/b/c" ] || exit 1
        echo "modes: $(stat -c %a "$dir/a" "$dir/a/b" "$dir/a/b/c" | tr '\n' ' ')"
        [ "$(stat -c %a "$dir/a/b/c")" = 755 ] && [ "$(stat -c %a "$dir/a")" = 755 ] || exit 1
        # again, and with slashes to spare: what is there already is fine
        both mkdirs "$dir/a//b/c/"
        [ "$out" = "result 0" ] && [ -z "$err" ] || exit 1
        # a directory someone else made keeps its mode
        mkdir -m 700 "$dir/closed"
        both mkdirs "$dir/closed/inside"
        [ "$out" = "result 0" ] && [ "$(stat -c %a "$dir/closed")" = 700 ] && [ -d "$dir/closed/inside" ]
    )
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

t_make_dirs_stops_at_a_file() {
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    (
        : > "$dir/file"
        both mkdirs "$dir/file/below"
        [ "$out" = "result -1" ] && [ "$err" = "Error: cannot make directory: $dir/file/below (errno 20)" ] || exit 1
        both mkdirs "$dir/file"
        [ "$out" = "result -1" ] && [ "$err" = "Error: not a directory: $dir/file" ]
    )
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

# A network namespace starts with its loopback interface down.
t_loopback_up() {
    command -v ip >/dev/null 2>&1 || { echo "no ip to look at the interface with"; return 77; }
    unshare -r --net true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    unshare -r --net -- bash -c '
        before=$(ip -o link show lo)
        result=$("$1" loopback 2>&1)
        after=$(ip -o link show lo)
        echo "before: ${before%%>*}>"
        echo "$result"
        echo "after:  ${after%%>*}>"
        case $before in *"<LOOPBACK>"*) ;; *) echo "loopback was not down to begin with"; exit 77 ;; esac
        [ "$result" = "result 0" ] || exit 1
        case $after in *[\<,]UP[,\>]*) ;; *) exit 1 ;; esac
        # and once more: an interface that is up already stays up
        [ "$("$1" loopback 2>&1)" = "result 0" ]' _ "$UNIT"
}

# ─── The sandbox: capabilities, no_new_privs, seccomp, masked paths ─────────

ALLOWED_CAPS=00000000200405fb       # ALLOWED_CAPS of lightbox.c, as /proc/<pid>/status prints a set

field() { printf '%s\n' "$out" | awk -v k="$1:" '$1 == k { print $2 }'; }

# As root of a user namespace, which holds every capability there. Some hosts
# let an ordinary user make the namespace and give no capability in it; making
# a mount namespace inside tells the two apart.
t_capabilities_reduced() {
    unshare -r --mount true 2>/dev/null || { echo "user namespaces with capabilities are not available to this user"; return 77; }
    # with something in the two sets that are passed on, where this host's setpriv can put it there
    with=""
    if unshare -r setpriv --inh-caps +chown --ambient-caps +chown true 2>/dev/null; then
        with="setpriv --inh-caps +chown --ambient-caps +chown"
    fi
    before=$(unshare -r $with grep -E '^Cap(Inh|Prm|Eff|Bnd|Amb):' /proc/self/status | tr -s '\t\n' ' ')
    out=$(unshare -r $with "$UNIT" caps 2>&1)
    echo "before: $before"
    echo "after:  $(printf '%s\n' "$out" | tr -s '\t\n' ' ')"
    [ "$(field CapEff)" = "$ALLOWED_CAPS" ] && [ "$(field CapPrm)" = "$ALLOWED_CAPS" ] &&
    [ "$(field CapBnd)" = "$ALLOWED_CAPS" ] &&
    [ "$(field CapInh)" = 0000000000000000 ] && [ "$(field CapAmb)" = 0000000000000000 ]
}

# The whole sandbox, and a program run inside it: what it holds after the
# execve is the bounding set and no more, and it cannot gain privileges.
t_sandbox_covers_a_program() {
    unshare -r --mount true 2>/dev/null || { echo "user namespaces with capabilities are not available to this user"; return 77; }
    out=$(unshare -r "$UNIT" sandbox "$SH" -c 'grep -E "^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp):" /proc/self/status' 2>&1)
    printf '%s\n' "$out" | tr -s '\t\n' ' '; echo
    [ "$(field Seccomp)" = 2 ] && [ "$(field NoNewPrivs)" = 1 ] &&
    [ "$(field CapEff)" = "$ALLOWED_CAPS" ] && [ "$(field CapPrm)" = "$ALLOWED_CAPS" ] &&
    [ "$(field CapBnd)" = "$ALLOWED_CAPS" ] &&
    [ "$(field CapInh)" = 0000000000000000 ] && [ "$(field CapAmb)" = 0000000000000000 ]
}

# An ordinary user may not shrink the bounding set. The sandbox must then end
# the process: a container never runs with a step of it left out.
t_sandbox_fails_closed() {
    [ "$(id -u)" != 0 ] || { echo "root can apply the sandbox"; return 77; }
    out=$("$UNIT" sandbox "$SH" -c 'echo the program ran' 2>&1)
    rc=$?
    echo "exit $rc: $out"
    [ $rc -ne 0 ] && case $out in *'the program ran'*) false ;; *'Error: failed to drop a capability'*) true ;; *) false ;; esac
}

# The masks of /proc and /sys (ROADMAP U.9). A file's cover is an empty
# file of mode 0 on a read-only mount, which takes no write: /proc/keys is
# written to, which has nothing to take a write either way, and never
# sysrq-trigger. A directory's is empty. The place the cover was made in is
# gone, and its tmpfs with it.
t_paths_are_masked() {
    unshare -r --mount --pid --fork --mount-proc true 2>/dev/null ||
        { echo "user namespaces are not available to this user"; return 77; }
    local dir rc
    dir=$(mktemp -d) || return 1
    unshare -r --mount --pid --fork --mount-proc -- bash -c '
        is_mount() { awk -v m="$1" '"'"'$5 == m { found = 1 } END { exit !found }'"'"' /proc/self/mountinfo; }
        opts()     { awk -v m="$1" '"'"'$5 == m { o = $6 } END { print o }'"'"' /proc/self/mountinfo; }
        closed()   { case ",$(opts "$1")," in *,ro,*nosuid,*nodev,*noexec,*) ;; *) return 1 ;; esac; }
        said=$("$1" maskproc "$2" 2>&1) || { echo "mask_proc_paths ended the process: $said"; exit 1; }
        bad=0 seen=""
        for p in /proc/acpi /proc/asound /proc/dynamic_debug /proc/interrupts /proc/kcore /proc/key-users \
                 /proc/keys /proc/kpagecgroup /proc/kpagecount /proc/kpageflags /proc/latency_stats \
                 /proc/pagetypeinfo /proc/sched_debug /proc/scsi /proc/slabinfo /proc/sysrq-trigger \
                 /proc/timer_list /proc/timer_stats /proc/tty/driver /proc/vmallocinfo \
                 /sys/devices/virtual/powercap /sys/firmware; do
            [ -e "$p" ] || continue
            seen="$seen ${p#/*/}"
            is_mount "$p" || { echo "$p is not covered"; bad=1; continue; }
            if [ -d "$p" ]; then
                [ -z "$(ls -A "$p")" ] || { echo "$p is not empty"; bad=1; }
            else
                what=$(stat -c "%F %a %s" "$p")
                [ "$what" = "regular empty file 0 0" ] || { echo "$p is covered by: $what"; bad=1; }
                closed "$p" || { echo "$p is covered by a mount of: $(opts "$p")"; bad=1; }
                [ -z "$(head -c 1 "$p" 2>/dev/null)" ] || { echo "$p can be read"; bad=1; }
            fi
        done
        if [ -e /proc/keys ]; then
            wrote=$( { printf x >> /proc/keys; } 2>&1 ) && { echo "a write to /proc/keys was taken"; bad=1; }
            case $wrote in *"Read-only file system"*) ;; *) echo "a write to /proc/keys: $wrote"; bad=1 ;; esac
        fi
        for p in /proc/bus /proc/driver /proc/fs /proc/irq /proc/sys; do
            [ -d "$p" ] || continue
            seen="$seen ${p##*/}"
            closed "$p" || { echo "$p is not read-only, nosuid, nodev and noexec: $(opts "$p")"; bad=1; }
        done
        [ ! -e "$2" ] || { echo "the place of the cover is still there"; bad=1; }
        ! is_mount "$2" || { echo "the tmpfs of the cover is still mounted"; bad=1; }
        echo "covered here:$seen"
        exit $bad' _ "$UNIT" "$dir/place"
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

# ─── netns_disable_ipv6 ─────────────────────────────────────────────────────

# Another network namespace, held by a process. Afterwards it has no IPv6
# address and gives none to an interface it gets, and takes no redirect of
# IPv4 (ROADMAP N.4), and this one is as it was.
t_ipv6_switched_off() {
    [ -e /proc/sys/net/ipv6/conf ] || { echo "this kernel runs without IPv6"; return 77; }
    command -v ip >/dev/null 2>&1 && command -v nsenter >/dev/null 2>&1 || { echo "no ip and nsenter to look with"; return 77; }
    unshare -r --net true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    unshare -r --net -- bash -c '
        unshare --net -- sleep 60 >/dev/null 2>&1 </dev/null &
        holder=$!
        i=0
        until [ -n "$(readlink /proc/$holder/ns/net 2>/dev/null)" ] &&
              [ "$(readlink /proc/$holder/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
            i=$((i + 1)); [ $i -lt 50 ] || exit 1; sleep 0.1
        done
        there() { nsenter -t "$holder" -n "$@"; }
        there ip link set lo up
        before=$(there cat /proc/net/if_inet6)
        mine=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)
        result=$("$1" noipv6 "$holder" 2>&1)
        after=$(there cat /proc/net/if_inet6)
        all=$(there cat /proc/sys/net/ipv6/conf/all/disable_ipv6)
        default=$(there cat /proc/sys/net/ipv6/conf/default/disable_ipv6)
        still=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)
        redirects=$(there cat /proc/sys/net/ipv4/conf/all/accept_redirects /proc/sys/net/ipv4/conf/default/accept_redirects | paste -sd" ")
        kill "$holder"
        echo "addresses there before: $(printf "%s\n" "$before" | grep -c .); $result; after: $(printf "%s\n" "$after" | grep -c .)"
        echo "there: all=$all default=$default; here: $mine before, $still after; IPv4 redirects there: $redirects"
        [ -n "$before" ] && [ "$result" = "result 0" ] && [ -z "$after" ] &&
        [ "$all" = 1 ] && [ "$default" = 1 ] && [ "$still" = "$mine" ] && [ "$redirects" = "0 0" ]' _ "$UNIT"
}

# No process has this number, so there is no namespace to join. start must
# hear of it: a container is not to run with IPv6 left as it was.
t_ipv6_failure_is_an_error() {
    both noipv6 2147483600
    [ "$out" = "result -1" ]
}

# The same for a container of --ipv6 (ROADMAP N.3): IPv6 on, and nothing
# of it that the container's address does not come from. No router
# advertisement taken, no address made of a prefix, none temporary, no
# redirect, no solicitation, no duplicate detection, and no redirect of IPv4
# either (ROADMAP N.4); this namespace as it was.
t_ipv6_set_up() {
    [ -e /proc/sys/net/ipv6/conf ] || { echo "this kernel runs without IPv6"; return 77; }
    command -v nsenter >/dev/null 2>&1 || { echo "no nsenter to look with"; return 77; }
    unshare -r --net true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    unshare -r --net -- bash -c '
        unshare --net -- sleep 60 >/dev/null 2>&1 </dev/null &
        holder=$!
        i=0
        until [ -n "$(readlink /proc/$holder/ns/net 2>/dev/null)" ] &&
              [ "$(readlink /proc/$holder/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
            i=$((i + 1)); [ $i -lt 50 ] || exit 1; sleep 0.1
        done
        there() { nsenter -t "$holder" -n "$@"; }
        keys="accept_ra autoconf accept_redirects router_solicitations accept_dad use_tempaddr disable_ipv6"
        settings() { for k in $keys; do printf "%s=%s " "$k" "$($2 cat /proc/sys/net/ipv6/conf/$1/$k)"; done; }
        mine=$(settings all "")
        result=$("$1" ipv6on "$holder" 2>&1)
        all=$(settings all there)
        default=$(settings default there)
        redirects=$(there cat /proc/sys/net/ipv4/conf/all/accept_redirects /proc/sys/net/ipv4/conf/default/accept_redirects | paste -sd" ")
        kill "$holder"
        want="accept_ra=0 autoconf=0 accept_redirects=0 router_solicitations=0 accept_dad=0 use_tempaddr=0 disable_ipv6=0 "
        echo "$result; there, all: $all"
        echo "there, default: $default; IPv4 redirects: $redirects"
        [ "$result" = "result 0" ] && [ "$all" = "$want" ] && [ "$default" = "$want" ] && [ "$redirects" = "0 0" ] &&
            [ "$(settings all "")" = "$mine" ]' _ "$UNIT"
}

# ─── rtnetlink ──────────────────────────────────────────────────────────────

# A network namespace of a user namespace, where this user may make
# interfaces, and in it a process that holds another, a container's: what
# start does on the host's side and init on the container's, request by
# request, with ip and nsenter to look at what came of it. The script runs
# there with the harness as $U, the holder's pid as $holder, and there()
# running a command in the holder's namespace.
in_two_namespaces() { # script
    command -v ip >/dev/null 2>&1 && command -v nsenter >/dev/null 2>&1 || { echo "no ip and nsenter to look with"; return 77; }
    unshare -r --net true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    unshare -r --net -- bash -c 'ip link add lbt-try type bridge' 2>/dev/null ||
        { echo "a bridge cannot be made in a user namespace here"; return 77; }
    unshare -r --net -- bash -c '
        U=$1
        unshare --net -- sleep 60 >/dev/null 2>&1 </dev/null &
        holder=$!
        i=0
        until [ -n "$(readlink /proc/$holder/ns/net 2>/dev/null)" ] &&
              [ "$(readlink /proc/$holder/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
            i=$((i + 1)); [ $i -lt 50 ] || exit 1; sleep 0.1
        done
        there() { nsenter -t "$holder" -n "$@"; }
        eval "$2"
        rc=$?
        kill "$holder"
        exit $rc' _ "$UNIT" "$1"
}

# What setup and start ask for, and what init does in the container: the
# bridge with its address, and its MAC address of lightbox's, up; the pair
# with its peer as eth0 over there; the alias, the bridge as master, the
# isolated port, up; eth0 up with its address and the default route. Then
# the container reaches the bridge, whose MAC address init has pinned.
t_rtnl_makes_what_ip_made() {
    # shellcheck disable=SC2016     # the script is for the shell in the namespaces
    in_two_namespaces '
        bad=0
        step() { got=$("$U" rtnl "$@" 2>&1); [ "$got" = "result 0" ] || { echo "rtnl $*: $got"; bad=1; }; }
        step bridge lbt0 10.9.0.1 && step addr lbt0 10.9.0.1 24 && step up lbt0
        step veth vb-x eth0 "$holder" 10.9.0.2 && step attach vb-x lightbox:x lbt0 && step isolate vb-x && step up vb-x
        inside=$(there "$U" rtnl inside 10.9.0.2 24 10.9.0.1 2>&1)
        echo "the bridge: $(ip -o -4 addr show dev lbt0 | awk "{ print \$4 }"), $(ip -o link show dev lbt0 | grep -o "state [A-Z]*")"
        echo "the port: $(ip -d link show dev vb-x | grep -o "veth\|master lbt0\|state [A-Z]*\|isolated on\|alias .*" | paste -sd" ")"
        echo "init: $inside"
        echo "eth0 there: $(there ip -o -4 addr show dev eth0 | awk "{ print \$4 }"), $(there ip -o link show dev eth0 | grep -o "state [A-Z]*")"
        echo "routes there: $(there ip -4 route | paste -sd"|")"
        [ "$(ip -o -4 addr show dev lbt0 | awk "{ print \$4 }")" = 10.9.0.1/24 ] &&
            ip -o link show dev lbt0 | grep -q "[<,]UP[,>]" || { echo "the bridge is not as setup makes it"; bad=1; }
        ip -d link show dev vb-x | grep -q "^ *veth" && ip -d link show dev vb-x | grep -q " master lbt0 " &&
            ip -d link show dev vb-x | grep -q "isolated on" && ip -d link show dev vb-x | grep -q "^ *alias lightbox:x$" &&
            ip -o link show dev vb-x | grep -q "[<,]UP[,>]" || { echo "the port is not as start makes it"; bad=1; }
        ! ip link show dev eth0 >/dev/null 2>&1 || { echo "eth0 is on the host"; bad=1; }
        [ "$inside" = "result 0" ] && [ "$(there ip -o -4 addr show dev eth0 | awk "{ print \$4 }")" = 10.9.0.2/24 ] &&
            [ "$(there ip -4 route | paste -sd"|")" = "default via 10.9.0.1 dev eth0 |10.9.0.0/24 dev eth0 proto kernel scope link src 10.9.0.2 " ] ||
            { echo "eth0 is not as init makes it"; bad=1; }
        if command -v ping >/dev/null 2>&1; then
            there ping -c 1 -W 2 10.9.0.1 >/dev/null 2>&1 || { echo "the container does not reach the bridge"; bad=1; }
        fi
        exit $bad'
}

# A container of --ipv6: the bridge with its IPv6 address too, setup's
# ::1 of subnet6; init gives eth0 its own, the one that ends as its IPv4
# address does, with no duplicate detection, and the default route through
# the bridge. Then the container reaches the bridge over IPv6.
t_rtnl_gives_ipv6() {
    [ -e /proc/sys/net/ipv6/conf ] || { echo "this kernel runs without IPv6"; return 77; }
    # shellcheck disable=SC2016     # the script is for the shell in the namespaces
    in_two_namespaces '
        bad=0
        step() { got=$("$U" rtnl "$@" 2>&1); [ "$got" = "result 0" ] || { echo "rtnl $*: $got"; bad=1; }; }
        step bridge lbt0 10.9.0.1 && step addr lbt0 10.9.0.1 24 && step addr6 lbt0 fd3a:91c2:7e05::1 64 && step up lbt0
        on=$("$U" ipv6on "$holder" 2>&1)
        step veth vb-x eth0 "$holder" 10.9.0.124 && step attach vb-x lightbox:x lbt0 && step up vb-x
        inside=$(there "$U" rtnl inside 10.9.0.124 24 10.9.0.1 fd3a:91c2:7e05::7c fd3a:91c2:7e05::1 2>&1)
        global=$(there ip -o -6 addr show dev eth0 scope global | awk "{ print \$4 }")
        echo "the bridge: $(ip -o -6 addr show dev lbt0 scope global | awk "{ print \$4 }")"
        echo "ipv6on: $on; init: $inside"
        echo "eth0 there: $global, $(there ip -o -6 addr show dev eth0 scope global | grep -o "nodad\|tentative" | paste -sd" ")"
        echo "routes there: $(there ip -6 route show default | paste -sd"|")"
        [ "$(ip -o -6 addr show dev lbt0 scope global | awk "{ print \$4 }")" = fd3a:91c2:7e05::1/64 ] ||
            { echo "the bridge has not its IPv6 address"; bad=1; }
        [ "$on" = "result 0" ] && [ "$inside" = "result 0" ] && [ "$global" = fd3a:91c2:7e05::7c/64 ] &&
            there ip -o -6 addr show dev eth0 scope global | grep -q " nodad" &&
            ! there ip -o -6 addr show dev eth0 scope global | grep -q tentative &&
            [ "$(there ip -6 route show default | awk "{ print \$1, \$2, \$3, \$4, \$5 }")" = "default via fd3a:91c2:7e05::1 dev eth0" ] ||
            { echo "eth0 is not as init makes it for --ipv6"; bad=1; }
        # the IPv4 side as without --ipv6
        [ "$(there ip -o -4 addr show dev eth0 | awk "{ print \$4 }")" = 10.9.0.124/24 ] || { echo "eth0 has not its IPv4 address"; bad=1; }
        if command -v ping >/dev/null 2>&1; then
            there ping -6 -c 1 -W 2 fd3a:91c2:7e05::1 >/dev/null 2>&1 || { echo "the container does not reach the bridge over IPv6"; bad=1; }
        fi
        exit $bad'
}

# What start and init pin, so that no box takes what is another's at the
# bridge (ROADMAP N.4): the bridge's MAC address and the box's, lightbox's,
# 02:6c and the IPv4 address; the port with the box's as a static and sticky
# entry, no learning, no flooding of unknown addresses, and locked where the
# kernel has it; the host's neighbour of the box's addresses, permanent; in
# the box, the gateway's and its links', permanent, and eth0 taking no
# redirect. A ping each way changes none of it, and forget takes the host's
# out, of both families, and a second time finds nothing.
t_rtnl_pins_a_box() {
    command -v bridge >/dev/null 2>&1 || { echo "no bridge of iproute2 to look with"; return 77; }
    [ -e /proc/sys/net/ipv6/conf ] || { echo "this kernel runs without IPv6"; return 77; }
    # shellcheck disable=SC2016     # the script is for the shell in the namespaces
    in_two_namespaces '
        bad=0
        step() { got=$("$U" rtnl "$@" 2>&1); [ "$got" = "result 0" ] || { echo "rtnl $*: $got"; bad=1; }; }
        step bridge lbt0 10.9.0.1 && step addr lbt0 10.9.0.1 24 && step addr6 lbt0 fd3a:91c2:7e05::1 64 && step up lbt0
        on=$("$U" ipv6on "$holder" 2>&1)
        step veth vb-x eth0 "$holder" 10.9.0.2 && step attach vb-x lightbox:x lbt0 && step isolate vb-x &&
            step pin vb-x 10.9.0.2 && step up vb-x && step neigh lbt0 10.9.0.2 fd3a:91c2:7e05::2
        inside=$(there "$U" rtnl inside 10.9.0.2 24 10.9.0.1 fd3a:91c2:7e05::2 fd3a:91c2:7e05::1 peers 10.9.0.3 10.9.0.9 2>&1)
        echo "ipv6on: $on; init: $inside"
        echo "the bridge: $("$U" rtnl mac lbt0 | head -1)"
        port=$(bridge -d link show dev vb-x | tr -s " \n" " ")
        echo "the port: $(echo "$port" | grep -o "learning [a-z]*\|flood [a-z]*\|isolated [a-z]*\|locked [a-z]*" | paste -sd" ")"
        echo "its entries: $(bridge fdb show dev vb-x | grep -v " self \|permanent" | paste -sd"|")"
        host() { ip neigh show dev lbt0 | sort | paste -sd"|"; }
        box() { there ip neigh show dev eth0 | sort | paste -sd"|"; }
        echo "the host: $(host)"
        echo "the box: $(box); its MAC address $(there ip -o link show dev eth0 | grep -o "ether [0-9a-f:]*")"
        "$U" rtnl mac lbt0 | grep -qx "mac 02:6c:0a:09:00:01" || { echo "the bridge has not its MAC address"; bad=1; }
        for want in "learning off" "flood off" "isolated on"; do
            echo "$port" | grep -q " $want " || { echo "the port is not $want"; bad=1; }
        done
        # Linux 5.18 locks a port; an older kernel passes the setting over
        if echo "$port" | grep -q " locked "; then
            echo "$port" | grep -q " locked on " || { echo "the port is not locked"; bad=1; }
        fi
        # one entry without a VLAN, and where the kernel has VLANs on a bridge
        # one for each VLAN of the port too, as it adds one given with none
        # for each: all of the box MAC address, static and sticky
        entries=$(bridge fdb show dev vb-x | grep -v " self \|permanent" | tr -s " " | sed "s/ $//")
        [ "$(printf "%s\n" "$entries" | sed "s/ vlan [0-9]*//" | sort -u)" = "02:6c:0a:09:00:02 sticky master lbt0 static" ] &&
            [ "$(printf "%s\n" "$entries" | grep -vc " vlan ")" = 1 ] ||
            { echo "the port has not the box MAC address as its entry, static and sticky"; bad=1; }
        want_host="10.9.0.2 lladdr 02:6c:0a:09:00:02 PERMANENT |fd3a:91c2:7e05::2 lladdr 02:6c:0a:09:00:02 PERMANENT "
        want_box="10.9.0.1 lladdr 02:6c:0a:09:00:01 PERMANENT |10.9.0.3 lladdr 02:6c:0a:09:00:03 PERMANENT |10.9.0.9 lladdr 02:6c:0a:09:00:09 PERMANENT |fd3a:91c2:7e05::1 lladdr 02:6c:0a:09:00:01 PERMANENT |fd3a:91c2:7e05::3 lladdr 02:6c:0a:09:00:03 PERMANENT |fd3a:91c2:7e05::9 lladdr 02:6c:0a:09:00:09 PERMANENT "
        [ "$on" = "result 0" ] && [ "$inside" = "result 0" ] || bad=1
        [ "$(host)" = "$want_host" ] || { echo "the host has not the box as its permanent neighbour"; bad=1; }
        [ "$(box)" = "$want_box" ] || { echo "the box has not its permanent neighbours"; bad=1; }
        there ip -o link show dev eth0 | grep -q "ether 02:6c:0a:09:00:02 " || { echo "eth0 has not its MAC address"; bad=1; }
        [ "$(there cat /proc/sys/net/ipv4/conf/eth0/accept_redirects)" = 0 ] || { echo "eth0 takes redirects"; bad=1; }
        if command -v ping >/dev/null 2>&1; then
            there ping -c 1 -W 2 10.9.0.1 >/dev/null 2>&1 && there ping -6 -c 1 -W 2 fd3a:91c2:7e05::1 >/dev/null 2>&1 ||
                { echo "the box does not reach the bridge through its locked port"; bad=1; }
            [ "$(host)" = "$want_host" ] && [ "$(box)" = "$want_box" ] || { echo "the neighbours changed with traffic"; bad=1; }
        fi
        step forget lbt0 10.9.0.2
        [ -z "$(host)" ] || { echo "forget left: $(host)"; bad=1; }
        step forget lbt0 10.9.0.2
        step setmac lbt0 10.9.0.1
        exit $bad'
}

# What stop, rm and start look at and take away: an interface by its alias,
# its index and name, the default route''s interface; a pair goes with its
# peer; and what the kernel refuses comes back as its errno.
t_rtnl_reads_and_refuses() {
    # shellcheck disable=SC2016     # the script is for the shell in the namespaces
    in_two_namespaces '
        bad=0
        expect() { want=$1; shift; got=$("$U" "$@" 2>&1 | paste -sd"|"); [ "$got" = "$want" ] || { echo "$*: $got, expected $want"; bad=1; }; }
        expect "result 0" rtnl bridge lbt0
        expect "result 0" rtnl addr lbt0 10.9.0.1 24
        expect "result 0" rtnl up lbt0
        expect "result 0" rtnl veth vb-x eth0 "$holder"
        expect "alias |result 0" rtnl alias vb-x
        expect "absent" port owner vb-y x
        expect "foreign" port owner vb-x x
        expect "result 1" port remove vb-x x
        expect "result 0" rtnl attach vb-x lightbox:x lbt0
        expect "alias lightbox:x|result 0" rtnl alias vb-x
        expect "ours" port owner vb-x x
        expect "foreign" port owner vb-x xx
        idx=$(ip -o link show dev lbt0 | cut -d: -f1)
        expect "index $idx|result 0" rtnl index lbt0
        expect "name lbt0|result 0" rtnl name "$idx"
        expect "result -19" rtnl index nosuch
        expect "result -19" rtnl alias nosuch
        expect "result -19" rtnl name 2147483000
        expect "result -17" rtnl veth vb-x eth1 "$holder"
        expect "result -17" rtnl bridge lbt0
        expect "result -17" rtnl addr lbt0 10.9.0.1 24
        expect "result -19" rtnl attach vb-x lightbox:x nosuch
        ip link add lbt-v0 type veth peer name lbt-v1
        expect "result -95" rtnl attach lbt-v0 lightbox:v lbt-v1
        expect "result -95" rtnl isolate lbt-v0
        expect "result -95" rtnl pin lbt-v0 10.9.0.5
        expect "result -19" rtnl pin nosuch 10.9.0.5
        expect "result -19" rtnl neigh nosuch 10.9.0.5
        expect "result -19" rtnl forget nosuch 10.9.0.5
        expect "result 0" rtnl forget lbt-v0 10.9.0.5
        expect "result -19" rtnl mac nosuch
        expect "result -19" rtnl setmac nosuch 10.9.0.1
        expect "result -19" rtnl up nosuch
        ip route add default via 10.9.0.3 dev lbt0 onlink table 100    # not the main table: not the one
        expect "wan none|result 0" rtnl wan
        ip route add default via 10.9.0.2 dev lbt0
        expect "wan lbt0|result 0" rtnl wan
        expect "result -17" rtnl route 10.9.0.3 lbt0
        expect "result 0" port remove vb-x x
        expect "absent" port owner vb-x x
        there ip link show dev eth0 >/dev/null 2>&1 && { echo "eth0 stayed when its peer went"; bad=1; }
        expect "result 0" port remove vb-x x
        expect "result -19" rtnl delete vb-x
        # init without eth0, and with an address it has already
        expect "Error: cannot find eth0 in the container (errno 19)|result -1" rtnl inside 10.9.0.2 24 10.9.0.1
        expect "result 0" rtnl veth vb-x eth0 "$holder"
        got=$(there "$U" rtnl inside 10.9.0.2 24 10.9.0.1 2>&1)
        [ "$got" = "result 0" ] || { echo "init: $got"; bad=1; }
        got=$(there "$U" rtnl inside 10.9.0.2 24 10.9.0.1 2>&1 | paste -sd"|")
        [ "$got" = "Error: cannot give its address to eth0 in the container (errno 17)|result -1" ] || { echo "init again: $got"; bad=1; }
        exit $bad'
}

# ─── The start handshake ────────────────────────────────────────────────────

# Both sides of a start, without a container: "unit init" clones the init of
# lightbox.c into a PID namespace and plays the command that starts it. That
# takes the root of a user namespace. Each case gets an empty directory, $D,
# for its hook and for what the hook leaves; a hook runs with init's fixed
# environment, so its script names $D in full.
in_handshake_dir() { # function
    unshare -r --pid --fork true 2>/dev/null ||
        { echo "this user cannot make a PID namespace in a user namespace"; return 77; }
    local rc
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    ( "$1" )
    rc=$?
    rm -rf -- "$D"
    return $rc
}

# The command's side in the foreground, under a time limit: sets $out.
handshake() { # how, confined|open, seconds, hook | -, log | -
    out=$(timeout -k 2 30 unshare -r "$UNIT" init "$@" 2>&1)
    printf '%s\n' "$out"
}

# The same in the background, for a case that does something meanwhile. unshare
# runs the harness in its own place, so $command is the harness.
handshake_begins() { # how, confined|open, seconds, hook | -, log | -
    unshare -r "$UNIT" init "$@" > "$D/out" 2>&1 &
    command=$!
}
handshake_ends() { # sets $out
    local i=0
    while kill -0 "$command" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    if kill -0 "$command" 2>/dev/null; then
        echo "the command was still there after 10 seconds"
        kill -KILL "$command"
    fi
    wait "$command" 2>/dev/null
    out=$(cat "$D/out")
    printf '%s\n' "$out"
}

# What the command saw, on one line, without the PID of init.
story() { printf '%s\n' "$out" | sed 1d | paste -sd' ' -; }

wait_for() { # seconds, command...
    local limit=$(($1 * 10)) i=0
    shift
    until "$@"; do
        [ "$i" -lt "$limit" ] || return 1
        sleep 0.1
        i=$((i + 1))
    done
}

# Is "sleep <seconds>" running? The odd number of seconds is what tells a
# case's own sleep from every other process, so the whole command line has to
# be that and nothing else: a shell or an editor that merely names the number
# does not count. The number has this suite's process ID in it, so that two
# suites running on one machine do not take each other's sleep for their own.
NAP=31.$$
sleeping() {
    local f
    for f in /proc/[0-9]*/cmdline; do
        [ "$(tr '\0' ' ' < "$f" 2>/dev/null)" = "sleep $NAP " ] && return 0
    done
    return 1
}

t_init_reports_its_end() { in_handshake_dir h_init_reports_its_end; }

h_without_hook() {
    handshake whole confined 5 - -
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] || return 1
    # and without the sandbox, as in a privileged container
    handshake whole open 5 - -
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ]
}

# The first byte is what tells init that its cgroup and its network are in
# place. Until it comes init does nothing: here the command takes a second.
h_init_waits_for_its_first_byte() {
    printf ': > %s/ran\n' "$D" > "$D/hook"
    handshake late-first-byte confined 5 "$D/hook" -
    [ "$(story)" = "init waits ready hook 0 sent SIGTERM init-exit 0" ] && [ -e "$D/ran" ]
}

h_hook_runs_and_reports() {
    printf 'echo ran > %s/mark\n' "$D" > "$D/hook"
    handshake whole confined 5 "$D/hook" -
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] && [ "$(cat "$D/mark")" = ran ]
}

h_hook_failure() {
    printf 'exit 3\n' > "$D/hook"
    handshake whole confined 5 "$D/hook" -
    [ "$(story)" = "ready hook 3 init-exit 1" ] || return 1
    # a hook that a signal ends has failed as well
    printf 'kill -KILL $$\n' > "$D/hook"
    handshake whole confined 5 "$D/hook" -
    [ "$(story)" = "ready hook 137 init-exit 1" ]
}

# The report of a hook is the hook's own end, not the end of what it started.
h_hook_with_a_service() {
    printf 'sleep %s &\necho started > %s/mark\n' "$NAP" "$D" > "$D/hook"
    began=$SECONDS
    handshake whole confined 20 "$D/hook" -
    echo "took $((SECONDS - began)) s"
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] && [ -e "$D/mark" ] &&
    [ $((SECONDS - began)) -lt 10 ] || return 1
    # init took its PID namespace with it
    ! sleeping || { echo "the service is still running"; return 1; }
}

# The hook is still running when the command stops waiting, and init still
# hears SIGTERM: before, init sat in a wait for the hook and nothing reached it.
h_slow_hook() {
    printf ': > %s/started\nsleep %s\n: > %s/finished\n' "$D" "$NAP" "$D" > "$D/hook"
    began=$SECONDS
    handshake whole confined 1 "$D/hook" -
    echo "took $((SECONDS - began)) s"
    [ "$(story)" = "ready hook-timeout sent SIGTERM init-exit 0" ] && [ -e "$D/started" ] &&
    [ ! -e "$D/finished" ] && [ $((SECONDS - began)) -lt 10 ] || return 1
    ! sleeping || { echo "the hook is still running"; return 1; }
}

# SIGTERM for init while the command waits for the hook: init goes, and the
# command sees its pipe close.
h_init_stops_during_hook() {
    printf ': > %s/started\nsleep %s\n' "$D" "$NAP" > "$D/hook"
    handshake_begins whole confined 20 "$D/hook" -
    wait_for 5 test -e "$D/started" || { echo "the hook did not start"; handshake_ends; return 1; }
    init=$(sed -n 's/^init //p' "$D/out")
    kill -TERM "$init"
    handshake_ends
    [ "$(story)" = "ready closed init-exit 0" ] && ! sleeping
}

# SIGTERM for the command while it waits: it kills init and what init started.
h_interrupted_command() {
    printf ': > %s/started\nsleep %s\n' "$D" "$NAP" > "$D/hook"
    handshake_begins whole confined 20 "$D/hook" -
    wait_for 5 test -e "$D/started" || { echo "the hook did not start"; handshake_ends; return 1; }
    kill -TERM "$command"
    handshake_ends
    [ "$(story)" = "ready signal 15 abandoned" ] && ! sleeping
}

# A command that is gone, at each point where init looks: init exits, and the
# hook has not run.
h_command_gone() {
    printf ': > %s/ran\n' "$D" > "$D/hook"
    handshake no-first-byte confined 5 "$D/hook" -
    [ "$(story)" = "init-exit 1" ] || return 1
    handshake deaf confined 5 "$D/hook" -
    [ "$(story)" = "init-exit 1" ] || return 1
    handshake no-second-byte confined 5 "$D/hook" -
    [ "$(story)" = "ready init-exit 1" ] || return 1
    [ ! -e "$D/ran" ] || { echo "the hook ran"; return 1; }
}

# The hook gets three standard streams and nothing else: not init's pipes to
# the command, not its signalfd, not the record of how init ends, no blocked
# signal, and nothing that was open in the command, which here has a file on
# descriptor 9.
h_hook_inherits_nothing() {
    printf 'grep SigBlk: /proc/self/status > %s/blocked\nexec ls /proc/self/fd > %s/fds\n' "$D" "$D" > "$D/hook"
    : > "$D/open-in-the-command"
    UNIT_EXIT="$D/exit" handshake whole confined 5 "$D/hook" - 9< "$D/open-in-the-command"
    # ls itself has the directory it lists on 3
    echo "descriptors in the hook: $(tr '\n' ' ' < "$D/fds")"
    echo "blocked in the hook: $(cat "$D/blocked")"
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] &&
    [ "$(tr '\n' ' ' < "$D/fds")" = "0 1 2 3 " ] && [ "$(awk '{ print $2 }' "$D/blocked")" = 0000000000000000 ]
}

# With a log, init reads nothing and writes to the log, and so does the hook.
# Nothing the hook prints reaches the command's own output.
h_output_goes_to_the_log() {
    printf 'echo printed by the hook\necho complained by the hook >&2\nreadlink /proc/self/fd/0 > %s/stdin\n' "$D" > "$D/hook"
    handshake whole confined 5 "$D/hook" "$D/log"
    echo "the log:"; sed 's/^/  /' "$D/log"
    echo "the hook reads from: $(cat "$D/stdin")"
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] || return 1
    case $out in *'by the hook'*) echo "the hook's output reached the command"; return 1 ;; esac
    [ "$(cat "$D/log")" = "printed by the hook
complained by the hook" ] && [ "$(cat "$D/stdin")" -ef /dev/null ] || return 1
    [ "$(stat -c %a "$D/log")" = 600 ] || { echo "the log has mode $(stat -c %a "$D/log")"; return 1; }
    # a second start appends
    handshake whole confined 5 "$D/hook" "$D/log" >/dev/null
    [ "$(grep -c 'printed by the hook' "$D/log")" = 2 ]
}

# A start that worked ends and leaves init running. A shell that captures the
# command's output must get it then: init holds nothing of the command, is in
# a session and a process group of its own, and has only its three streams,
# its signalfd and the record of how it ends open, as after a real start.
#
# The command writes to a pipe here, as it does under $( ). What reads the
# pipe ends when nothing has it open any more, and is given ten seconds: an
# init that held on to the pipe must fail this case, not stall it.
h_command_returns_and_init_stays() {
    : > "$D/open-in-the-command"
    ( UNIT_EXIT="$D/exit" unshare -r "$UNIT" init leave confined 5 - "$D/log" 2>&1 9< "$D/open-in-the-command" | cat > "$D/out" ) &
    reader=$!
    i=0
    while kill -0 "$reader" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    out=$(cat "$D/out")
    printf '%s\n' "$out"
    init=$(sed -n 's/^init //p' "$D/out")
    bad=0
    if kill -0 "$reader" 2>/dev/null; then
        echo "the pipe the command wrote to is still open ten seconds later: init holds it"
        bad=1
    fi
    if [ -z "$init" ] || ! kill -0 "$init" 2>/dev/null; then
        echo "init is not running"
        kill "$reader" 2>/dev/null
        return 1
    fi
    [ "$(story)" = "ready hook 0 left" ] || bad=1
    read -r _ _ _ _ group session _ < "/proc/$init/stat"
    echo "init $init is in process group $group and session $session; this shell is $$"
    [ "$session" = "$init" ] && [ "$group" = "$init" ] || { echo "init does not lead a session of its own"; bad=1; }
    records=0
    for fd in "/proc/$init/fd"/*; do
        n=${fd##*/}
        to=$(readlink "$fd")
        echo "  descriptor $n: $to"
        # the same file, however its path is spelled
        if [ "$n" = 0 ] && [ "$fd" -ef /dev/null ]; then continue; fi
        if { [ "$n" = 1 ] || [ "$n" = 2 ]; } && [ "$fd" -ef "$D/log" ]; then continue; fi
        if [ "$n" -gt 2 ] && [ "$to" = 'anon_inode:[signalfd]' ]; then continue; fi
        if [ "$n" -gt 2 ] && [ "$fd" -ef "$D/exit" ]; then records=$((records + 1)); continue; fi
        echo "  init should not have that"
        bad=1
    done
    [ -e "/proc/$init/fd/0" ] && [ -e "/proc/$init/fd/1" ] && [ -e "/proc/$init/fd/2" ] || { echo "  init lacks a standard stream"; bad=1; }
    [ "$records" = 1 ] || { echo "  init has the record of how it ends open $records times, not once"; bad=1; }
    kill -KILL "$init"
    wait "$reader" 2>/dev/null
    return $bad
}

# ─── Stopping: init ends what runs in the container, and stop waits ─────────

# An init that goes on running after the command has left, as after a start
# that worked: sets $init. Its processes get $2 seconds when a SIGTERM comes
# without a number of its own.
init_with() { # hook | -, grace
    out=$(timeout -k 2 10 unshare -r "$UNIT" init leave confined 5 "$1" "$D/log" "$2" 2>&1)
    printf '%s\n' "$out"
    init=$(printf '%s\n' "$out" | sed -n 's/^init //p')
    [ "$(story)" = "ready hook 0 left" ] && [ -n "$init" ] && kill -0 "$init" 2>/dev/null
}

# What stop does to init, timed: sets $said and $ms.
stop_init() { # seconds
    local t0=${EPOCHREALTIME/[.,]/}
    said=$("$UNIT" stop "$init" "$1" 2>&1 | paste -sd' ' -)
    ms=$(((${EPOCHREALTIME/[.,]/} - t0) / 1000))
    echo "stop $1: $said, after $ms ms"
}

init_is_gone() {
    wait_for 5 eval '! kill -0 "$init" 2>/dev/null' || { echo "init $init is still there"; kill -KILL "$init"; return 1; }
}

# A service that does what a service should on SIGTERM, and one that will not.
service() { # polite | stubborn | stopped
    case $1 in
        polite)   printf 'trap "echo asked to stop > %s/stopped; exit 0" TERM\n: > %s/started\nwhile :; do sleep 1 & wait $!; done\n' "$D" "$D" ;;
        stubborn) printf 'trap "" TERM\n: > %s/started\nwhile :; do sleep %s; done\n' "$D" "$NAP" ;;
        stopped)  printf ': > %s/started\nkill -STOP $$\nsleep %s\n' "$D" "$NAP" ;;
    esac > "$D/service"
    printf '/bin/sh %s/service &\n' "$D" > "$D/hook"
}

h_stop_idle() {
    [ -n "${EPOCHREALTIME:-}" ] || { echo "this needs bash 5 or later, for its clock"; return 77; }
    init_with - 10 || return 1
    stop_init 5
    [ "$said" = "asked ended" ] && [ "$ms" -lt 1000 ] && init_is_gone
}

h_stop_lets_a_service_end() {
    [ -n "${EPOCHREALTIME:-}" ] || { echo "this needs bash 5 or later, for its clock"; return 77; }
    service polite
    init_with "$D/hook" 10 || return 1
    wait_for 5 test -e "$D/started" || { echo "the service did not start"; kill -KILL "$init"; return 1; }
    stop_init 5
    # the service had its say by the time stop returned, and nobody waited out the five seconds
    [ "$said" = "asked ended" ] && [ "$(cat "$D/stopped" 2>/dev/null)" = "asked to stop" ] && [ "$ms" -lt 3000 ] && init_is_gone
}

# stop -t 1 against an init whose own limit is 30 seconds: the number travels
# with the signal. The service is killed when the second is over, not before.
h_stop_kills_after_the_limit() {
    [ -n "${EPOCHREALTIME:-}" ] || { echo "this needs bash 5 or later, for its clock"; return 77; }
    service stubborn
    init_with "$D/hook" 30 || return 1
    wait_for 5 test -e "$D/started" || { echo "the service did not start"; kill -KILL "$init"; return 1; }
    stop_init 1
    echo "the log: $(cat "$D/log")"
    [ "$said" = "asked ended" ] && [ "$ms" -ge 1000 ] && [ "$ms" -lt 2900 ] && init_is_gone || return 1
    grep -q 'within 1 s of SIGTERM' "$D/log" || { echo "init does not say that it had to kill"; return 1; }
    ! sleeping || { echo "the service is still running"; return 1; }
}

# A SIGTERM that brings no number, as from kill: init's own limit holds.
h_plain_sigterm_uses_inits_limit() {
    [ -n "${EPOCHREALTIME:-}" ] || { echo "this needs bash 5 or later, for its clock"; return 77; }
    service stubborn
    init_with "$D/hook" 1 || return 1
    wait_for 5 test -e "$D/started" || { echo "the service did not start"; kill -KILL "$init"; return 1; }
    t0=${EPOCHREALTIME/[.,]/}
    kill -TERM "$init"
    init_is_gone || return 1
    ms=$(((${EPOCHREALTIME/[.,]/} - t0) / 1000))
    echo "init went $ms ms after a plain SIGTERM; the log: $(cat "$D/log")"
    [ "$ms" -ge 1000 ] && [ "$ms" -lt 4000 ] && ! sleeping
}

# A process that is stopped cannot act on SIGTERM until it is continued.
h_stop_wakes_a_stopped_process() {
    [ -n "${EPOCHREALTIME:-}" ] || { echo "this needs bash 5 or later, for its clock"; return 77; }
    service stopped
    init_with "$D/hook" 30 || return 1
    wait_for 5 test -e "$D/started" || { echo "the service did not start"; kill -KILL "$init"; return 1; }
    sleep 0.3
    stop_init 20
    [ "$said" = "asked ended" ] && [ "$ms" -lt 3000 ] && init_is_gone
}

# What exec puts into a container is in its PID namespace and is nobody's
# child there. Init sends it the SIGTERM with the rest and waits for it too:
# this one takes a moment over ending, and has ended when stop returns.
h_stop_ends_what_is_not_inits_child() {
    [ -n "${EPOCHREALTIME:-}" ] || { echo "this needs bash 5 or later, for its clock"; return 77; }
    command -v nsenter >/dev/null 2>&1 || { echo "no nsenter to put a process into the namespace with"; return 77; }
    init_with - 30 || return 1
    printf 'trap "sleep 0.4; echo ended in its own time > %s/guest.stopped; exit 0" TERM\n: > %s/guest.started\nwhile :; do sleep 1 & wait $!; done\n' "$D" "$D" > "$D/guest"
    nsenter --user --pid --preserve-credentials -t "$init" /bin/sh "$D/guest" >"$D/guest.out" 2>&1 &
    guest=$!
    wait_for 3 test -e "$D/guest.started" || { echo "nsenter could not put a process there: $(cat "$D/guest.out")"; kill -KILL "$init"; return 77; }
    stop_init 5
    [ "$said" = "asked ended" ] && [ "$ms" -ge 400 ] && [ "$ms" -lt 3000 ] && init_is_gone || return 1
    wait "$guest" 2>/dev/null
    [ "$(cat "$D/guest.stopped" 2>/dev/null)" = "ended in its own time" ] || { echo "init did not wait for the process that was put there"; return 1; }
}

# The list of a cgroup's processes is read whole, and a number is never cut
# where one read ends and the next begins: 3000 numbers are 18 891 bytes,
# which is more than four reads.
t_pid_list_is_read_whole() {
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    (
        seq 100001 103000 > "$dir/procs"
        out=$("$UNIT" pids "$dir/procs")
        echo "bytes in the list: $(wc -c < "$dir/procs"); numbers read: $(result_of "$out")"
        [ "$(result_of "$out")" = 3000 ] && [ "$(printf '%s\n' "$out" | sed '$d')" = "$(cat "$dir/procs")" ] || exit 1
        # a last line without its newline, an empty list, and a list that is not there
        printf '41\n42' > "$dir/short"
        [ "$("$UNIT" pids "$dir/short" | paste -sd' ' -)" = "41 42 result 2" ] || exit 1
        : > "$dir/empty"
        [ "$("$UNIT" pids "$dir/empty")" = "result 0" ] && [ "$("$UNIT" pids "$dir/missing")" = "result -1" ]
    )
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

t_stop_idle()                   { in_handshake_dir h_stop_idle; }
t_stop_graceful()               { in_handshake_dir h_stop_lets_a_service_end; }
t_stop_limit()                  { in_handshake_dir h_stop_kills_after_the_limit; }
t_stop_plain_sigterm()          { in_handshake_dir h_plain_sigterm_uses_inits_limit; }
t_stop_stopped_process()        { in_handshake_dir h_stop_wakes_a_stopped_process; }
t_stop_guest()                  { in_handshake_dir h_stop_ends_what_is_not_inits_child; }

t_handshake_without_hook()      { in_handshake_dir h_without_hook; }
t_handshake_first_byte()        { in_handshake_dir h_init_waits_for_its_first_byte; }
t_handshake_hook()              { in_handshake_dir h_hook_runs_and_reports; }
t_handshake_hook_failure()      { in_handshake_dir h_hook_failure; }
t_handshake_service()           { in_handshake_dir h_hook_with_a_service; }
t_handshake_slow_hook()         { in_handshake_dir h_slow_hook; }
t_handshake_stop_during_hook()  { in_handshake_dir h_init_stops_during_hook; }
t_handshake_interrupted()       { in_handshake_dir h_interrupted_command; }
t_handshake_command_gone()      { in_handshake_dir h_command_gone; }
t_handshake_hook_inherits()     { in_handshake_dir h_hook_inherits_nothing; }
t_handshake_log()               { in_handshake_dir h_output_goes_to_the_log; }
t_handshake_detached()          { in_handshake_dir h_command_returns_and_init_stays; }

# ─── Volumes ────────────────────────────────────────────────────────────────

t_volume_spec() {
    bad=0
    expect() { # spec, what parse_volume_spec makes of it
        got=$("$UNIT" volspec "$1")
        case $2 in
            invalid) case $got in invalid:*) ;; *) echo "'$1' -> $got, expected it to be refused"; bad=1 ;; esac ;;
            *) [ "$got" = "$2" ] || { echo "'$1' -> $got, expected $2"; bad=1; } ;;
        esac
    }
    expect /a:/b '/a -> /b rw'
    expect /a:/b:ro '/a -> /b ro'
    # one spelling for a path, however it was typed
    expect /a/./b//c/:/data//x/:ro '/a/b/c -> /data/x ro'
    expect //srv:/procfs '/srv -> /procfs rw'
    # a path with .. means what the directories before it make it mean
    for spec in /a:/b/../c /a/../b:/c /a:/.. /a:/b/..; do expect "$spec" invalid; done
    # the reserved places, however they are spelled
    for spec in /a:/proc /a:/proc/x /a://proc/x /a:/./sys /a:/dev/ /a:/sys/fs/cgroup /a:/ /a:// /a:/. \
                /proc/1/root:/data //proc//self:/data /sys:/data /dev/sda:/data /a:/.old_root /a:/.old_root/x; do
        expect "$spec" invalid
    done
    # and what is not a volume at all
    for spec in /a a:/b /a:b /a: :/b /a:/b:rw /a:/b:ro:x /a:/b:; do expect "$spec" invalid; done
    return $bad
}

# The volumes of a container, as init takes and attaches them, in a root
# filesystem made here. The harness gets a mount namespace of its own inside
# the script's, because the pivot moves the root of everything in a namespace.
t_volumes_are_attached_inside() {
    in_mount_namespace '
        m tmpfs "$D" tmpfs - -
        mkdir -p "$D/src/sub" "$D/fixed" "$D/root/etc" "$D/root/inside" "$D/root/tmp" "$D/named-on-the-host"
        mkdir -p "$D/root$D/named-on-the-host"          # the new root has a directory of that name too
        echo from the source > "$D/src/file"
        echo fixed > "$D/fixed/file"
        echo one file > "$D/single"
        ln -s /inside "$D/root/link"                    # as an image has it: absolute, and meant inside
        mkdir "$D/root/inside/last-target"
        ln -s /inside/last-target "$D/root/last"        # the destination itself is a link
        ln -s "$D/named-on-the-host" "$D/root/away"     # names a directory that the host has too
        out=$(unshare --mount "$UNIT" volumes "$D/root" \
                  "$D/src:/data" "$D/fixed:/link/fixed:ro" "$D/single:/etc/app/single" "$D/src:/away/vol" "$D/src:/tmp/below" "$D/fixed:/last:ro" -- \
                  cat:/data/file cat:/inside/fixed/file write:/inside/fixed/new write:/data/new \
                  cat:/etc/app/single cat:/inside/last-target/file ls:/tmp/below ls:/ 2>&1)
        rc=$?
        printf "%s\n" "$out"
        [ $rc -eq 0 ] || exit 1
        said() { printf "%s\n" "$out" | grep -qxF -- "$1" || { echo "missing: $1"; exit 1; }; }
        said "attached"
        said "cat:/data/file = from the source"
        # through the link, to where the link leads in the new root
        said "cat:/inside/fixed/file = fixed"
        said "write:/inside/fixed/new = refused"
        said "write:/data/new = written"
        said "cat:/etc/app/single = one file"
        said "cat:/inside/last-target/file = fixed"
        said "  file"
        # the host is out of sight: nothing of it is in the new root
        printf "%s\n" "$out" | sed -n "/^ls:\/ =/,\$p" | grep -q "old_root" && { echo "the old root is still there"; exit 1; }
        # what was written through the volume is in its source
        [ -e "$D/src/new" ] || { echo "the volume is not its source"; exit 1; }
        [ ! -e "$D/fixed/new" ] || exit 1
        # a link that names a directory the host has too led to the one in the new root, and the
        # host one was not touched
        [ -z "$(ls -A "$D/named-on-the-host")" ] || { echo "something was made in the directory on the host: $(ls -A "$D/named-on-the-host")"; exit 1; }
        [ -d "$D/root$D/named-on-the-host/vol" ] || { echo "the destination was not made inside the new root"; exit 1; }'
}

# A link that leads nowhere in the new root leads nowhere: the start ends
# there, and the place of that name on the host is as it was.
t_volume_through_a_dangling_link() {
    in_mount_namespace '
        m tmpfs "$D" tmpfs - -
        mkdir -p "$D/src" "$D/root" "$D/named-on-the-host"
        ln -s "$D/named-on-the-host" "$D/root/away"
        out=$(unshare --mount "$UNIT" volumes "$D/root" "$D/src:/away/vol" 2>&1) && { echo "the volume was attached: $out"; exit 1; }
        echo "$out"
        [ -z "$(ls -A "$D/named-on-the-host")" ] || { echo "something was made on the host: $(ls -A "$D/named-on-the-host")"; exit 1; }
        [ "$(ls -A "$D/root")" = away ] || { echo "something was made in the new root: $(ls -A "$D/root")"; exit 1; }'
}

# A volume of a container with --userns as start takes it (ROADMAP 8.2), for
# a container whose root is 2000:2000 here. A source of 1000:1001 is idmapped
# to it: the files of 1000's are 2000's through it, and what 2000 makes there
# is 1000's and 1001's. No other id is mapped: a file of 3000's is nobody's,
# and 2001 makes nothing there though anyone may write. A file is idmapped
# too. A source of uid 0's or gid 0's is cloned as it is.
t_userns_volume_taken() {
    in_namespace_with_ids '
        m tmpfs "$D" tmpfs - -
        mkdir "$D/src" "$D/dst" "$D/root" "$D/root-dst" "$D/gid0" "$D/gid0-dst" && : > "$D/file-dst" &&
            echo theirs > "$D/src/theirs" && echo other > "$D/src/other" &&
            chown 1000:1001 "$D/src" "$D/src/theirs" && chown 3000:3000 "$D/src/other" && chmod 777 "$D/src" &&
            chown 1000:0 "$D/gid0" || exit 1
        for vol in "$D/src:$D/dst" "$D/src/theirs:$D/file-dst" "$D/root:$D/root-dst" "$D/gid0:$D/gid0-dst"; do
            out=$("$UNIT" userns-volume 2000 2000 "$vol" 2>&1)
            [ "$out" = attached ] || { echo "$vol: $out"; exit 1; }
        done
        got=$(stat -c %u:%g "$D/dst" "$D/dst/theirs" "$D/dst/other" "$D/file-dst" "$D/root-dst" "$D/gid0-dst" | paste -sd" ")
        echo "through the volumes: $got"
        [ "$got" = "2000:2000 2000:2000 65534:65534 2000:2000 0:0 1000:0" ] || exit 1
        setpriv --reuid=2000 --regid=2000 --clear-groups sh -c "echo made > \"$D/dst/made\" && mkdir \"$D/dst/dir\"" || exit 1
        got=$(stat -c %u:%g "$D/src/made" "$D/src/dir" | paste -sd" ")
        echo "made by 2000: $got"
        [ "$got" = "1000:1001 1000:1001" ] || exit 1
        said=$(setpriv --reuid=2001 --regid=2000 --clear-groups sh -c "echo x > \"$D/dst/x\"" 2>&1) &&
            { echo "2001 made a file"; exit 1; }
        echo "2001: $said"
        case $said in *"too large"*) ;; *) exit 1 ;; esac
        [ ! -e "$D/src/x" ]
        out=$("$UNIT" userns-volume 2000 2000 "$D/missing:$D/dst" 2>&1)
        [ "$out" = "refused: volume source does not exist: $D/missing" ] || { echo "$out"; exit 1; }'
}

t_volume_that_cannot_be_had() {
    in_mount_namespace '
        m tmpfs "$D" tmpfs - -
        mkdir -p "$D/src" "$D/root"
        out=$(unshare --mount "$UNIT" volumes "$D/root" "$D/missing:/data" 2>&1) && { echo "a missing source was accepted"; exit 1; }
        echo "$out"
        [ "$out" = "Error: volume source does not exist: $D/missing" ] || exit 1
        # a directory cannot go where the image has a file
        : > "$D/root/file"
        out=$(unshare --mount "$UNIT" volumes "$D/root" "$D/src:/file" 2>&1) && { echo "a directory was mounted on a file"; exit 1; }
        echo "$out"
        [ -z "$(ls -A "$D/src")" ]'
}

# ─── Name servers ───────────────────────────────────────────────────────────

# What a container can ask of the name servers a host asks: the IPv4 ones that
# are not the host's own loopback, the first three.
t_name_servers_of_the_host() {
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    (
        {
            echo '# made for a test'
            echo 'nameserver 127.0.0.53'
            echo 'nameserver ::1'
            echo 'nameserver 2001:db8::53'
            echo 'search example.org'
            printf '  nameserver \t 192.0.2.1  \n'
            echo 'nameserverx 192.0.2.9'
            echo 'nameserver 192.0.2.2 # the second'
            echo 'nameserver 0.0.0.0'
            echo 'nameserver 192.0.2.300'
            printf 'nameserver 192.0.2.3\r\n'
            echo 'nameserver 192.0.2.4'
        } > "$dir/resolv.conf"
        got=$("$UNIT" nameservers "$dir/resolv.conf" | paste -sd' ' -)
        echo "$got"
        [ "$got" = "192.0.2.1 192.0.2.2 192.0.2.3 result 3" ] || exit 1
        printf 'nameserver 127.0.0.1\n' > "$dir/stub"
        [ "$("$UNIT" nameservers "$dir/stub")" = "result 0" ] && [ "$("$UNIT" nameservers "$dir/missing")" = "result 0" ] || exit 1
        # the dns setting: a list, and nothing but a list
        [ "$("$UNIT" dnslist '9.9.9.9, 149.112.112.112' | paste -sd' ' -)" = "9.9.9.9 149.112.112.112 result 2" ] || exit 1
        [ "$("$UNIT" dnslist '9.9.9.9 1.1.1.1,8.8.8.8' | paste -sd' ' -)" = "9.9.9.9 1.1.1.1 8.8.8.8 result 3" ] || exit 1
        for list in 'nine' '9.9.9.9, ::1' '127.0.0.1' '1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4' '9.9.9.9;8.8.8.8'; do
            [ "$("$UNIT" dnslist "$list" | tail -n 1)" = "result -1" ] || { echo "'$list' was taken for a list of name servers"; exit 1; }
        done
    )
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

# ─── exec: the command's standard streams ───────────────────────────────────

# "unit relay" does about a command's streams what exec does once it is in a
# container, with the host's /dev/ptmx for the container's. A terminal for it
# to be run on comes from script(1), which runs a command on a pseudo-terminal
# of its own.

SH_PATH=$(type -P sh)

in_scratch_dir() { # function
    local rc
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    ( "$1" )
    rc=$?
    rm -rf -- "$D"
    return $rc
}

# Run a command line on a terminal: its output, without the carriage returns
# a terminal adds. script passes the end of its own input on as an end of
# input on the terminal, so its input is held open until it is done, by
# whatever the case gives as the feeder, or by nothing being typed at all.
on_a_terminal() { # command line [feeder function]
    command -v script >/dev/null 2>&1 || { echo "no script(1) to make a terminal with"; return 77; }
    rm -f "$D/script.done"
    {
        [ -z "${2:-}" ] || "$2"
        while [ ! -e "$D/script.done" ]; do sleep 0.1; done
    } | {
        timeout -k 2 30 script -qec "$1" /dev/null
        : > "$D/script.done"
    } | tr -d '\r'
}

await_file() { # path : up to five seconds
    local i=0
    while [ ! -e "$1" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    [ -e "$1" ]
}

h_streams_without_a_terminal() {
    : > "$D/open-in-the-caller"
    out=$(echo typed | "$UNIT" relay /dev/ptmx -- "$SH_PATH" -c '
        cat
        test -t 0 && echo "stdin is a terminal"
        read -r pid _ _ _ _ session _ < /proc/self/stat
        [ "$pid" = "$session" ] && echo "leads its session"
        echo "descriptors: $(ls /proc/self/fd | tr "\n" " ")"
        exit 7' 9< "$D/open-in-the-caller")
    rc=$?
    printf '%s\n' "$out"
    echo "status $rc"
    # ls has the directory it lists on 3; the caller had a file on 9
    [ $rc -eq 7 ] && [ "$out" = "typed
leads its session
descriptors: 0 1 2 3 " ]
}

h_a_terminal_of_its_own() {
    out=$(on_a_terminal "tty; stty rows 31 cols 97; stty -g > $D/before
        '$UNIT' relay /dev/ptmx -- $SH_PATH -c 'tty; stty size; test -t 2 && echo stderr-is-a-terminal; ls /proc/self/fd | tr \"\\n\" \" \"; echo; exit 5'
        echo status \$?; stty -g > $D/after") || return $?
    printf '%s\n' "$out"
    outer=$(printf '%s\n' "$out" | sed -n 1p)
    inner=$(printf '%s\n' "$out" | sed -n 2p)
    case $outer:$inner in /dev/*:/dev/*) ;; *) echo "no two terminals"; return 1 ;; esac
    [ "$outer" != "$inner" ] || { echo "the command has the caller's terminal"; return 1; }
    printf '%s\n' "$out" | grep -qx '31 97' || { echo "the command's terminal does not have the caller's size"; return 1; }
    printf '%s\n' "$out" | grep -qx 'stderr-is-a-terminal' && printf '%s\n' "$out" | grep -qx '0 1 2 3 ' &&
    printf '%s\n' "$out" | grep -qx 'status 5' || return 1
    cmp -s "$D/before" "$D/after" || { echo "the caller's terminal did not get its modes back"; return 1; }

    # The terminal is the command's controlling terminal, and the command is in its foreground:
    # fields 5, 7 and 8 of its stat. A program that does nothing about terminals is asked,
    # because some shells take a controlling terminal by themselves when they have none.
    out=$(on_a_terminal "'$UNIT' relay /dev/ptmx -- $(type -P cat) /proc/self/stat") || return $?
    # shellcheck disable=SC2086
    set -- ${out##*) }
    echo "the command's process group $3, terminal $5, foreground group of that terminal $6"
    [ "$5" != 0 ] && [ "$3" = "$6" ] || { echo "the terminal is not the command's controlling terminal"; return 1; }
}

# The worker is in the container's cgroup, and ends without a word when the
# container is stopped. The process that ran exec puts the terminal's modes
# back then: here the command kills the worker, which is its parent.
h_terminal_modes_survive_the_worker() {
    out=$(on_a_terminal "stty -g > $D/before
        '$UNIT' relay /dev/ptmx -- $SH_PATH -c 'kill -KILL \$PPID; sleep 5'
        echo status \$?; stty -g > $D/after") || return $?
    printf '%s\n' "$out"
    printf '%s\n' "$out" | grep -qx 'status 137' || { echo "the first process did not report its worker's end"; return 1; }
    cmp -s "$D/before" "$D/after" || { echo "the terminal was left as the worker had it: $(cat "$D/after") instead of $(cat "$D/before")"; return 1; }
}

# What is typed reaches the command, and the key that interrupts is the
# command's to get: as SIGINT, from its own terminal.
h_terminal_input_and_keys() {
    feeder() {
        await_file "$D/reading" && printf 'hello\n'
        await_file "$D/waiting" && printf '\003'
    }
    out=$(on_a_terminal "'$UNIT' relay /dev/ptmx -- $SH_PATH -c 'trap \"echo got-SIGINT; exit 3\" INT; : > $D/reading; read -r line; echo \"read: \$line\"; : > $D/waiting; sleep 20 & wait'
        echo status \$?" feeder) || return $?
    printf '%s\n' "$out"
    printf '%s\n' "$out" | grep -qx 'read: hello' && printf '%s\n' "$out" | grep -q 'got-SIGINT' &&
    printf '%s\n' "$out" | grep -qx 'status 3'
}

# When the caller's terminal changes its size, so does the command's.
h_terminal_follows_the_window() {
    out=$(on_a_terminal "stty rows 20 cols 80
        ( while [ ! -e $D/first ]; do sleep 0.1; done; stty rows 44 cols 120 < /dev/tty; : > $D/resized ) &
        '$UNIT' relay /dev/ptmx -- $SH_PATH -c 'stty size; : > $D/first
            i=0; while [ ! -e $D/resized ] && [ \$i -lt 50 ]; do sleep 0.1; i=\$((i + 1)); done
            i=0; while [ \"\$(stty size)\" = \"20 80\" ] && [ \$i -lt 30 ]; do sleep 0.1; i=\$((i + 1)); done
            stty size'") || return $?
    printf '%s\n' "$out"
    [ "$(printf '%s\n' "$out" | grep -E '^[0-9]+ [0-9]+$' | paste -sd' ' -)" = "20 80 44 120" ]
}

# With a terminal on one side only, the command gets a pipe in its place:
# nothing of the caller's terminal, and bytes that arrive as they were sent.
h_pipes_for_half_a_terminal() {
    out=$(on_a_terminal "echo piped | '$UNIT' relay /dev/ptmx -- $SH_PATH -c 'cat; test -t 1 && echo stdout-is-a-terminal; test -t 2 && echo stderr-is-a-terminal; echo to-stderr >&2'") || return $?
    printf '%s\n' "$out"
    [ "$out" = "piped
to-stderr" ] || return 1
    # the end of what is typed is the end of the command's input: it must end, and say so
    feeder() { await_file "$D/reading" && printf 'one\ntwo\n\004'; }
    on_a_terminal "'$UNIT' relay /dev/ptmx -- $SH_PATH -c 'test -t 0 && echo stdin-is-a-terminal >&2; : > $D/reading; cat' > $D/typed; echo \$? > $D/status" feeder >/dev/null || return $?
    echo "what the command read from the keyboard: $(od -An -c "$D/typed" | tr -s ' \n' ' '); status $(cat "$D/status" 2>&1)"
    [ "$(cat "$D/status" 2>/dev/null)" = 0 ] || { echo "the command did not come to the end of its input"; return 1; }
    [ "$(cat "$D/typed")" = "one
two" ] && ! grep -q "$(printf '\r')" "$D/typed"
}

# A signal that asks exec to end is passed on, to the worker and by it to the
# command, which leads a session of its own and would not hear of it.
h_signals_are_passed_on() {
    "$UNIT" relay /dev/ptmx -- "$SH_PATH" -c "trap 'echo asked > $D/asked; exit 9' TERM; : > $D/started; sleep 20 & wait" </dev/null >/dev/null 2>&1 &
    front=$!
    await_file "$D/started" || { echo "the command did not start"; kill -KILL "$front"; return 1; }
    kill -TERM "$front"
    wait "$front"
    rc=$?
    echo "status $rc; the command: $(cat "$D/asked" 2>&1)"
    [ $rc -eq 9 ] && [ "$(cat "$D/asked")" = asked ] || return 1
    # and a command that does nothing about it ends of it, which is the status that comes back.
    # (SIGHUP and not SIGINT: a shell starts what it runs with & ignoring SIGINT, and what
    # is ignored stays ignored in everything that is started from there.)
    "$UNIT" relay /dev/ptmx -- "$SH_PATH" -c ": > $D/started2; exec sleep 20" </dev/null >/dev/null 2>&1 &
    front=$!
    await_file "$D/started2" || { kill -KILL "$front"; return 1; }
    kill -HUP "$front"
    wait "$front"
    rc=$?
    echo "status of a command that SIGHUP ended: $rc"
    [ $rc -eq 129 ]
}

# At exec's deadline the worker is killed, and what it carried until then
# came through; a command that ends before it has its own status. In exec
# the command and all it started go with the worker, by the exec's cgroup,
# which this suite cannot make: here the command is left to end by itself,
# and lets go of the streams first, which would keep the capture waiting.
h_deadline_ends_the_worker() {
    local began ms out rc
    began=$(date +%s%N)
    out=$("$UNIT" relay /dev/ptmx 0.5s -- "$SH_PATH" -c 'echo began; exec sleep 3 >/dev/null 2>&1' </dev/null 2>&1)
    rc=$?
    ms=$(( ($(date +%s%N) - began) / 1000000 ))
    printf '%s\n' "$out"
    echo "status $rc in $ms ms"
    [ $rc -eq 137 ] && [ "$ms" -lt 2500 ] && [ "$(printf '%s\n' "$out" | head -n 1)" = began ] &&
        [ "$(printf '%s\n' "$out" | tail -n 1)" = 'relay: timed out' ] || return 1
    began=$(date +%s%N)
    out=$("$UNIT" relay /dev/ptmx 5s -- "$SH_PATH" -c 'echo done; exit 4' </dev/null 2>&1)
    rc=$?
    ms=$(( ($(date +%s%N) - began) / 1000000 ))
    echo "before its deadline: $out, status $rc in $ms ms"
    [ $rc -eq 4 ] && [ "$out" = done ] && [ "$ms" -lt 2500 ]
}

# Without cgroup.kill, exec --timeout's worker kills what the exec's
# cgroup.procs lists, and then itself: here a file lists one process.
h_keeper_kills_what_is_listed() {
    local victim rc vrc
    sleep 1081 &
    victim=$!
    echo "$victim" > "$D/procs"
    "$UNIT" keeper "$D/procs"
    rc=$?
    wait "$victim"
    vrc=$?
    echo "the worker ended with $rc, the process it listed with $vrc"
    [ $rc -eq 137 ] && [ $vrc -eq 137 ]
}

# More than a pipe or a terminal holds at once, in both directions.
h_plenty_goes_through() {
    seq 1 30000 > "$D/numbers"
    "$UNIT" relay /dev/ptmx -- "$SH_PATH" -c 'cat' < "$D/numbers" > "$D/through" || return 1
    cmp -s "$D/numbers" "$D/through" || { echo "what went through pipes of the caller's is not what was sent"; return 1; }
    out=$(on_a_terminal "'$UNIT' relay /dev/ptmx -- $SH_PATH -c 'cat $D/numbers | wc -l; cat $D/numbers | tail -n 1; cat $D/numbers' | tail -n 3") || return $?
    printf '%s\n' "$out" | tail -n 3
    [ "$(printf '%s\n' "$out" | tail -n 1)" = 30000 ] || return 1

    # What a command wrote just before it ended is still delivered: 170 KB through a pipe that
    # stands in for the terminal, of which a pipe's worth is still on its way when the command ends.
    out=$(on_a_terminal "echo x | '$UNIT' relay /dev/ptmx -- $(type -P cat) $D/numbers") || return $?
    echo "lines that arrived of 30000: $(printf '%s\n' "$out" | grep -c .), the last: $(printf '%s\n' "$out" | tail -n 1)"
    [ "$(printf '%s\n' "$out" | tail -n 1)" = 30000 ] && [ "$(printf '%s\n' "$out" | grep -c .)" = 30000 ] || return 1

    # What is typed faster than the command reads waits for it, and none of it is lost: 3000
    # lines before the command reads its first, into a terminal of its own and into a pipe.
    lines() { await_file "$D/ready" && seq -f 'line %.0f' 1 3000 && printf 'END\n'; }
    out=$(on_a_terminal "'$UNIT' relay /dev/ptmx -- $SH_PATH -c 'stty -echo; : > $D/ready; sleep 1; n=0; while read -r l; do [ \"\$l\" = END ] && break; n=\$((n + 1)); done; echo read \$n lines'" lines) || return $?
    printf '%s\n' "$out" | tail -n 1
    printf '%s\n' "$out" | grep -qx 'read 3000 lines' || return 1
    rm -f "$D/ready"
    lines() { await_file "$D/ready" && seq -f 'line %.0f' 1 3000 && printf '\004'; }
    on_a_terminal "'$UNIT' relay /dev/ptmx -- $SH_PATH -c ': > $D/ready; sleep 1; wc -l' > $D/count" lines >/dev/null || return $?
    echo "lines counted through a pipe: $(cat "$D/count")"
    [ "$(tr -d ' ' < "$D/count")" = 3000 ]
}

t_streams_without_a_terminal()  { in_scratch_dir h_streams_without_a_terminal; }
t_streams_terminal()            { in_scratch_dir h_a_terminal_of_its_own; }
t_streams_modes_survive()       { in_scratch_dir h_terminal_modes_survive_the_worker; }
t_streams_input_and_keys()      { in_scratch_dir h_terminal_input_and_keys; }
t_streams_window()              { in_scratch_dir h_terminal_follows_the_window; }
t_streams_half_a_terminal()     { in_scratch_dir h_pipes_for_half_a_terminal; }
t_streams_signals()             { in_scratch_dir h_signals_are_passed_on; }
t_streams_plenty()              { in_scratch_dir h_plenty_goes_through; }
t_streams_deadline()            { in_scratch_dir h_deadline_ends_the_worker; }
t_streams_keeper()              { in_scratch_dir h_keeper_kills_what_is_listed; }

# ─── exec: the binary it runs from ──────────────────────────────────────────

# exec begins by executing itself again from a sealed copy in memory. What
# comes back is the same command with the same words and environment, running
# from a file that cannot be opened for writing.
t_exec_runs_from_a_sealed_copy() {
    [ "$(cat /proc/sys/vm/memfd_noexec 2>/dev/null)" != 2 ] || { echo "executable memfds are refused on this host"; return 77; }
    out=$(KEPT=yes "$UNIT" sealed one 'two words' 2>&1)
    printf '%s\n' "$out"
    said() { printf '%s\n' "$out" | grep -qxF -- "$1" || { echo "missing: $1"; return 1; }; }
    # 15: no more seals, no shrinking, no growing, no writing
    said 'exe /memfd:lightbox (deleted)' && said 'seals 15' && said 'sealed yes' && said 'name lightbox' &&
    said 'words [one] [two words]' && said 'kept yes' || return 1
    case $out in *'write DONE'*) echo "the running binary was written to"; return 1 ;; esac
    # a process that has executed itself once and still is not sealed stops, and does not try for ever
    out=$(LIGHTBOX_EXEC_SEALED=1 timeout 10 "$UNIT" sealed 2>&1)
    rc=$?
    echo "with the mark already set: status $rc, $out"
    [ $rc -eq 1 ]
}

# Where executable memfds are refused, exec takes the binary through a mount
# of its own that is read-only. That takes the right to mount.
t_exec_sealing_by_a_read_only_mount() {
    unshare -r --mount true 2>/dev/null || { echo "user namespaces with capabilities are not available to this user"; return 77; }
    out=$(KEPT=yes unshare -r --mount "$UNIT" sealed-readonly one 'two words' 2>&1)
    printf '%s\n' "$out"
    said() { printf '%s\n' "$out" | grep -qxF -- "$1" || { echo "missing: $1"; return 1; }; }
    said 'mount read-only' && said 'sealed yes' && said 'words [one] [two words]' && said 'kept yes' || return 1
    # the binary itself, not a copy of it: a file like any other has at most the seal that says it takes none
    case $out in *'exe /memfd:'*|*'seals 15'*) echo "that is a memfd"; return 1 ;; esac
    case $out in *'write DONE'*) echo "the running binary was written to"; return 1 ;; esac
}

# ─── exec: who a command runs as ────────────────────────────────────────────

t_user_spec() {
    bad=0
    expect() { # text, what parse_user_spec makes of it
        got=$("$UNIT" userspec "$1")
        [ "$got" = "$2" ] || { echo "--user '$1' -> $got, expected $2"; bad=1; }
    }
    expect 0 'uid 0'
    expect 1000 'uid 1000'
    expect 1000:50 'uid 1000 gid 50'
    expect 2147483647 'uid 2147483647'
    expect lbuser 'name lbuser'
    expect _svc-1.x 'name _svc-1.x'
    expect "$(printf 'n%.0s' $(seq 1 255))" "name $(printf 'n%.0s' $(seq 1 255))"
    # numbers that are not numbers, parts that are missing, names that cannot be
    for spec in 0x10 1000: :5 1000:x 12abc 1000:50:7 99999999999 2147483648 1000:99999999999 \
                a:b a/b 'a b' "$(printf 'n%.0s' $(seq 1 256))"; do
        expect "$spec" invalid
    done
    expect '' invalid
    return $bad
}

# Account files for a case: sets $P and $G, in a directory of its own.
accounts() {
    A=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    P=$A/passwd G=$A/group
    {
        echo 'root:x:0:0:root:/root:/bin/sh'
        echo 'a line that is not an account'
        echo 'short:x:5'
        echo 'fourfields:x:4804:4804'
        # a name and a home directory that are too long to be anyone's
        printf '%s:x:4802:4802::/home/longname:/bin/sh\n' "$(printf 'n%.0s' $(seq 1 300))"
        printf 'longhome:x:4803:4803::/%s:/bin/sh\n' "$(printf 'h%.0s' $(seq 1 600))"
        echo 'badnumber:x:12abc:12:bad:/home/bad:/bin/sh'
        echo 'lbuser:x:4711:4711:lightbox test:/home/lbuser:/bin/sh'
        # a comment field far longer than any buffer, then the account after it
        printf 'wordy:x:4800:4800:%s:/home/wordy:/bin/sh\n' "$(head -c 10000 /dev/zero | tr '\0' c)"
        echo 'afterwordy:x:4801:4801::/home/afterwordy:/bin/sh'
        # accounts enough to put the next ones beyond the first reads of the file
        for i in $(seq 1 300); do echo "filler$i:x:$((10000 + i)):$((10000 + i)):filler account:/home/filler$i:/bin/sh"; done
        echo 'a-user-whose-name-is-longer-than-twelve:x:4900:4900::/home/long:/bin/sh'
        echo 'second4711:x:4711:1::/home/second:/bin/sh'
        printf 'last:x:4999:4999::/home/last'        # no shell, and no newline
    } > "$P"
    {
        echo 'root:x:0:'
        echo 'lbuser:x:4711:lbuser'
        echo 'lbgroup:x:4712:lbuser'
        echo 'others:x:4713:lbuserx,xlbuser,lbuse,root'
        echo 'again:x:4712:someone,lbuser'
        printf 'crowd:x:4714:%s,lbuser\n' "$(seq -f 'member%.0f' -s , 1 3000)"
        echo 'badgid:x:47x:lbuser'
        printf 'tail:x:4715:root,lbuser'                # no newline
    } > "$G"
}

t_accounts_are_found() {
    accounts || return 1
    (
        bad=0
        expect() { # exec's options, what resolve_identity makes of them
            local want=$1
            shift
            got=$("$UNIT" identity "$P" "$G" "$@" 2>&1)
            [ "$got" = "$want" ] || { echo "$*: $got"; echo "   expected: $want"; bad=1; }
        }
        echo "passwd is $(wc -c < "$P") bytes, group $(wc -c < "$G")"
        # without --user: root, with what the container says about root
        expect 'uid 0 gid 0 name root home /root groups 4713 4715'
        expect 'uid 4711 gid 4711 name lbuser home /home/lbuser groups 4712 4714 4715' --user lbuser
        expect 'uid 4711 gid 4711 name lbuser home /home/lbuser groups 4712 4714 4715' --user 4711
        # with another primary group, the user's own group is one of the others it is listed in
        expect 'uid 4711 gid 9 name lbuser home /home/lbuser groups 4711 4712 4714 4715' --user 4711:9
        # beyond a line of 10 000 characters, beyond the first reads, and at the very end
        expect 'uid 4801 gid 4801 name afterwordy home /home/afterwordy groups' --user afterwordy
        expect 'uid 4900 gid 4900 name a-user-whose-name-is-longer-than-twelve home /home/long groups' --user 4900
        expect 'uid 4900 gid 4900 name a-user-whose-name-is-longer-than-twelve home /home/long groups' --user a-user-whose-name-is-longer-than-twelve
        expect 'uid 4999 gid 4999 name last home /home/last groups' --user last
        # a uid the container has no account for: itself as its group, and no other group
        expect 'uid 1234 gid 1234 name - home - groups' --user 1234
        expect 'uid 1234 gid 7 name - home - groups' --user 1234:7
        # lines that are not accounts are not accounts
        expect 'uid 12 gid 12 name - home - groups' --user 12
        expect 'uid 5 gid 5 name - home - groups' --user 5
        expect 'uid 4804 gid 4804 name - home - groups' --user 4804
        # nor is a line whose name or home was too long to keep whole
        expect 'uid 4802 gid 4802 name - home - groups' --user 4802
        expect 'uid 4803 gid 4803 name - home - groups' --user 4803
        expect 'Error: user not found in container: longhome' --user longhome
        expect 'Error: user not found in container: badnumber' --user badnumber
        expect 'Error: user not found in container: nosuch' --user nosuch
        exit $bad
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

# A name that is the beginning of another, or its end, is another name.
t_group_members_match_whole() {
    accounts || return 1
    (
        printf 'lbuser:x:4711:4711::/h:/s\nlbuse:x:4720:4720::/h:/s\n' > "$P"
        got=$("$UNIT" identity "$P" "$G" --user lbuse)
        echo "$got"
        [ "$got" = 'uid 4720 gid 4720 name lbuse home /h groups 4713' ] || exit 1
        # more groups than a command can be given is said, not cut
        for i in $(seq 1 70); do echo "g$i:x:$((5000 + i)):lbuser"; done > "$G"
        got=$("$UNIT" identity "$P" "$G" --user lbuser 2>&1)
        echo "$got"
        case $got in 'Error: the container lists more than 64 groups for user lbuser') ;; *) exit 1 ;; esac
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

# What the container puts at /etc/passwd is the container's choice. Only a
# regular file is read: a pipe would never end, a device would never stop.
t_account_file_must_be_a_file() {
    accounts || return 1
    (
        rm -f "$P" && mkfifo "$P" || exit 77
        got=$(timeout 5 "$UNIT" identity "$P" "$G" --user 1234 2>&1) || { echo "a pipe for passwd: status $?, $got"; exit 1; }
        echo "passwd is a pipe: $got"
        [ "$got" = 'uid 1234 gid 1234 name - home - groups' ] || exit 1
        # and a pipe that has an account waiting in it is not asked either
        exec 7<> "$P"
        printf 'planted:x:1234:0::/:/bin/sh\n' >&7
        got=$(timeout 5 "$UNIT" identity "$P" "$G" --user 1234 2>&1) || { echo "a pipe with a line in it: status $?, $got"; exit 1; }
        exec 7>&-
        echo "passwd is a pipe with an account in it: $got"
        [ "$got" = 'uid 1234 gid 1234 name - home - groups' ] || exit 1
        rm -f "$P" && ln -s /dev/zero "$P"
        got=$(timeout 5 "$UNIT" identity "$P" "$G" 2>&1) || { echo "a link to /dev/zero for passwd: status $?, $got"; exit 1; }
        echo "passwd is a link to /dev/zero: $got"
        [ "$got" = 'uid 0 gid 0 name - home - groups' ] || exit 1
        rm -f "$P"
        got=$("$UNIT" identity "$P" "$G" --user 7 2>&1)
        echo "no passwd at all: $got"
        [ "$got" = 'uid 7 gid 7 name - home - groups' ]
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

# ─── exec: the command, its arguments and its environment ───────────────────

t_command_environment() {
    accounts || return 1
    (
        run() { env -i "$@"; }          # the harness with exactly this environment
        got=$(run TERM=vt220 "$UNIT" command "$P" "$G" --user lbuser /usr/bin/env | sort | paste -sd' ' -)
        echo "as lbuser: $got"
        [ "$got" = "HOME=/home/lbuser LOGNAME=lbuser PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=vt220 USER=lbuser" ] || exit 1
        # a uid without an account has no name to give, and a TERM that is not a plain name is not passed on
        got=$(run 'TERM=x$(reboot)' "$UNIT" command "$P" "$G" --user 1234 /usr/bin/env | sort | paste -sd' ' -)
        echo "as 1234: $got"
        [ "$got" = "HOME=/ PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm" ] || exit 1
        got=$(run "$UNIT" command "$P" "$G" /usr/bin/env | sort | paste -sd' ' -)
        echo "as root: $got"
        [ "$got" = "HOME=/root LOGNAME=root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm USER=root" ] || exit 1
        # --env adds, replaces what is there, and the later of two wins; nothing else of the caller's gets in
        got=$(run SECRET=1 "$UNIT" command "$P" "$G" --env A=1 --env HOME=/elsewhere -e A=2 --env B= /usr/bin/env | sort | paste -sd' ' -)
        echo "with --env: $got"
        [ "$got" = "A=2 B= HOME=/elsewhere LOGNAME=root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm USER=root" ]
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

t_command_is_found_on_path() {
    accounts || return 1
    (
        cd /
        # by name, as the README shows it
        [ "$("$UNIT" command "$P" "$G" echo found)" = found ] || { echo "echo was not found on PATH"; exit 1; }
        mkdir "$A/bin" "$A/other"
        printf '#!/bin/sh\necho mine\n' > "$A/bin/tool"
        chmod 755 "$A/bin/tool"
        : > "$A/other/tool"                 # there, and not a program
        [ "$("$UNIT" command "$P" "$G" --env "PATH=/nonexistent:$A/other:$A/bin" tool)" = mine ] || { echo "a later directory of PATH was not tried"; exit 1; }
        "$UNIT" command "$P" "$G" --env "PATH=$A/other" tool 2>"$A/err"
        rc=$?
        echo "not a program: status $rc, $(cat "$A/err")"
        [ $rc -eq 126 ] || exit 1
        "$UNIT" command "$P" "$G" no-such-command-anywhere 2>"$A/err"
        rc=$?
        echo "not there: status $rc, $(cat "$A/err")"
        [ $rc -eq 127 ] && grep -q 'command not found: no-such-command-anywhere' "$A/err" || exit 1
        "$UNIT" command "$P" "$G" /no/such/program 2>"$A/err"
        rc=$?
        echo "a path that is not there: status $rc, $(cat "$A/err")"
        [ $rc -eq 127 ] || exit 1
        # a name with a slash is a path and is not looked for; an empty entry of PATH is not this directory
        cd "$A/bin" || exit 1
        "$UNIT" command "$P" "$G" --env "PATH=:/usr/bin:/bin" tool 2>/dev/null && { echo "the current directory was searched"; exit 1; }
        [ "$("$UNIT" command "$P" "$G" ./tool)" = mine ]
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

t_command_gets_every_argument() {
    accounts || return 1
    (
        # shellcheck disable=SC2046
        got=$("$UNIT" command "$P" "$G" /bin/sh -c 'echo "$# $1 ${537} ${1000}"' sh $(seq 1 1000))
        echo "1000 arguments in; their number, the first, the 537th and the last: $got"
        [ "$got" = "1000 1 537 1000" ] || exit 1
        # after --, a word that looks like an option is the command's
        got=$("$UNIT" command "$P" "$G" --env X=1 -- echo --user -e)
        [ "$got" = "--user -e" ] || { echo "after --: $got"; exit 1; }
        got=$("$UNIT" command "$P" "$G" --workdir /usr /bin/sh -c pwd)
        [ "$got" = /usr ] || { echo "--workdir /usr: $got"; exit 1; }
        "$UNIT" command "$P" "$G" --workdir /no/such/directory /bin/true 2>"$A/err"
        rc=$?
        echo "a directory that is not there: status $rc, $(cat "$A/err")"
        [ $rc -eq 126 ]
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

t_command_options_are_checked() {
    accounts || return 1
    (
        bad=0
        refuse() { # what the message must say, exec's options...
            local want=$1
            shift
            got=$("$UNIT" command "$P" "$G" "$@" 2>&1) && { echo "$* ran: $got"; bad=1; return; }
            case $got in *"$want"*) echo "$*: $got" ;; *) echo "$*: $got"; echo "   expected to read: $want"; bad=1 ;; esac
        }
        refuse 'option --user requires a value' --user
        refuse 'option --env requires a value' --env X=1 --env
        refuse 'option -w requires a value' -w
        refuse 'unknown option: --bogus' --bogus echo
        refuse 'goes after --' -n echo
        refuse '--env takes KEY=VALUE' --env novalue echo
        refuse '--env takes KEY=VALUE' --env =value echo
        refuse '--workdir takes an absolute path' --workdir relative echo
        refuse 'this is none of them: 0x10' --user 0x10 echo
        refuse 'this is none of them: 1000:' --user 1000: echo
        exit $bad
    )
    rc=$?
    rm -rf -- "$A"
    return $rc
}

# ─── parse_seconds, and the shape of cmd_start ──────────────────────────────

t_seconds() {
    bad=0
    for pair in 0:0 7:7 30:30 86400:86400 86401:-1 -1:-1 -0:-1 07:-1 00:-1 5s:-1 s5:-1 1.5:-1 ' 5':-1 \
                99999999999999999999:-1; do
        got=$(result_of "$("$UNIT" seconds "${pair%:*}")")
        [ "$got" = "${pair##*:}" ] || { echo "'${pair%:*}' -> $got, expected ${pair##*:}"; bad=1; }
    done
    got=$(result_of "$("$UNIT" seconds '')")
    [ "$got" = -1 ] || { echo "an empty value -> $got"; bad=1; }
    return $bad
}

# exec's --timeout (ROADMAP 8.7) and --ttl: a duration in milliseconds, as
# lightc's lc_parse_duration_ms reads one, or refused.
t_duration() {
    bad=0
    for pair in 2s:2000 90:90000 1.5m:90000 0.5:500 0.001:1 0.25s:250 1h:3600000 1d:86400000 \
                1ms:1 500ms:500 1000ms:1000 \
                365d:31536000000 31536000:31536000000 31536000s:31536000000 525600m:31536000000 \
                31536000000ms:31536000000 \
                366d:refused 365.001d:refused 31536001:refused 8760.001h:refused 31536000001ms:refused \
                0:refused 0s:refused 0ms:refused 0.000:refused .5:refused 1.:refused 1.2345s:refused \
                1.5ms:refused 05s:refused 00.5:refused 1m30s:refused 1M:refused \
                -1:refused +1:refused '1 s:refused' 2x:refused s:refused 1ss:refused \
                1s2:refused 99999999999999999999:refused 1e3:refused; do
        got=$("$UNIT" duration "${pair%:*}")
        [ "$got" = "${pair##*:}" ] || { echo "'${pair%:*}' -> $got, expected ${pair##*:}"; bad=1; }
    done
    got=$("$UNIT" duration '')
    [ "$got" = refused ] || { echo "an empty value -> $got"; bad=1; }
    return $bad
}

# The strings of the audit log (ROADMAP 8.9) are ASCII alone, and give a
# reader the bytes back exactly: valid UTF-8 as its characters, \uXXXX and a
# pair above U+FFFF, and each byte of none as \udcXX, Python's
# surrogateescape. A form longer than needed, a surrogate and what is above
# U+10FFFF are no characters. The count is what is written.
t_audit_json() {
    local bad=0 pair got
    for pair in '-:""' '616263:"abc"' '225c0a090d080c01:"\"\\\n\t\r\b\f\u0001"' '7f:"\u007f"' \
                'c3a9:"\u00e9"' 'e282ac:"\u20ac"' 'f09f9880:"\ud83d\ude00"' 'e280ae:"\u202e"' \
                'c285:"\u0085"' 'ff:"\udcff"' '80:"\udc80"' 'c080:"\udcc0\udc80"' \
                'eda080:"\udced\udca0\udc80"' 'f4908080:"\udcf4\udc90\udc80\udc80"' \
                'e28241:"\udce2\udc82A"' 'f0:"\udcf0"'; do
        got=$("$UNIT" json "${pair%%:*}")
        [ "$got" = "${pair#*:}" ] || { echo "${pair%%:*} -> $got, expected ${pair#*:}"; bad=1; }
    done
    command -v python3 >/dev/null || { echo "no python3 to read them back with"; return 77; }
    python3 -I - "$UNIT" <<'PYEND' || bad=1
import json, os, subprocess, sys
unit, wrong = sys.argv[1], 0
cases = [os.urandom(n) for n in range(64) for _ in range(8)]
for b in cases:
    out = subprocess.run([unit, 'json', b.hex() or '-'], capture_output=True, check=True).stdout[:-1]
    if any(c < 0x20 or c >= 0x7f for c in out) or json.loads(out).encode('utf-8', 'surrogateescape') != b:
        print('not read back as it was:', b.hex(), out)
        wrong += 1
print(len(cases) - wrong, 'of', len(cases), 'random strings read back as they were')
sys.exit(1 if wrong else 0)
PYEND
    return $bad
}

# A time in the audit log: UTC as RFC 3339 has it, to the millisecond. A
# clock before 1970 is shown as 1970 began and one after 9999 as it ends.
t_audit_time() {
    local bad=0 pair got
    for pair in '0 0=1970-01-01T00:00:00.000Z' '951782400 5000000=2000-02-29T00:00:00.005Z' \
                '951868799 999999999=2000-02-29T23:59:59.999Z' '1795278000 123999999=2026-11-21T16:20:00.123Z' \
                '4107542400 0=2100-03-01T00:00:00.000Z' '253402300799 999999999=9999-12-31T23:59:59.999Z' \
                '253402300800 0=9999-12-31T23:59:59.999Z' '-5 0=1970-01-01T00:00:00.000Z' \
                '60 1000000000=1970-01-01T00:01:00.000Z'; do
        # shellcheck disable=SC2086  # seconds and nanoseconds
        got=$("$UNIT" utc ${pair%%=*})
        [ "$got" = "${pair#*=}" ] || { echo "${pair%%=*} -> $got, expected ${pair#*=}"; bad=1; }
    done
    command -v python3 >/dev/null || return $bad
    python3 -I - "$UNIT" <<'PYEND' || bad=1
import datetime, os, subprocess, sys
unit, wrong = sys.argv[1], 0
for _ in range(200):
    sec = int.from_bytes(os.urandom(5), 'big') % 253402300800
    got = subprocess.run([unit, 'utc', str(sec), '7000000'], capture_output=True, text=True, check=True).stdout.strip()
    want = datetime.datetime.fromtimestamp(sec, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + '.007Z'
    if got != want:
        print(sec, got, 'and not', want)
        wrong += 1
print(200 - wrong, 'of 200 random times as Python has them')
sys.exit(1 if wrong else 0)
PYEND
    return $bad
}

# The two lines of an exec: the box first, which logs --audit looks for, its
# id, and what was asked; --env by its keys only, as values are often
# credentials; null for what was not given.
t_audit_lines() {
    local got
    got=$("$UNIT" auditline start web 0123456789abcdef 12-34 exec 0 1000 - /tmp 1s 2 A=1 TOKEN=secret /bin/sh -c 'exit 7')
    echo "$got"
    [ "$got" = '{"box":"web","box_id":"0123456789abcdef","time":"T","event":"start","exec_id":"12-34","via":"exec","uid":0,"loginuid":1000,"user":null,"workdir":"/tmp","timeout":"1s","env":["A","TOKEN"],"argv":["/bin/sh","-c","exit 7"]}' ] || return 1
    got=$("$UNIT" auditline start run-0a1b2c3d4e5f - 5-6 run 0 -1 1000:1000 - - 0 "$(printf 'a"\\\001')")
    echo "$got"
    [ "$got" = '{"box":"run-0a1b2c3d4e5f","box_id":null,"time":"T","event":"start","exec_id":"5-6","via":"run","uid":0,"loginuid":null,"user":"1000:1000","workdir":null,"timeout":null,"env":[],"argv":["a\"\\\u0001"]}' ] || return 1
    got=$("$UNIT" auditline end web 0123456789abcdef 12-34 124 1003 yes)
    echo "$got"
    [ "$got" = '{"box":"web","box_id":"0123456789abcdef","time":"T","event":"end","exec_id":"12-34","status":124,"duration_ms":1003,"timed_out":true}' ]
}

# logs --audit prints the lines of one box: those that begin with its name,
# whole, however the log is cut as it is read, and the last one too when it
# has no newline yet. A name that only begins with it, a line where it is not
# first and an empty line are not its.
audit_filter_lines() {
    local want got piece bad=0
    {
        printf '%s\n' '{"box":"web","a":1}' '{"box":"web2","a":2}' '{"box":"we","a":3}' '' \
            "{\"box\":\"web\",\"a\":4,\"long\":\"$(head -c 9000 /dev/zero | tr '\0' x)\"}" \
            'x{"box":"web",' '{"box":"web",}'
        printf '{"box":"db","a":5}\n{"box":"web","last":1}'
    } > "$D/log"
    want=$({ sed -n '1p;5p;7p' "$D/log"; printf '{"box":"web","last":1}'; } | cksum)
    for piece in 1 2 3 7 13 14 15 64 4096; do
        got=$("$UNIT" auditfilter web $piece "$D/log" | cksum)
        [ "$got" = "$want" ] || { echo "read in pieces of $piece, not the lines of web"; bad=1; }
    done
    got=$("$UNIT" auditfilter db 5 "$D/log")
    [ "$got" = '{"box":"db","a":5}' ] || { echo "the lines of db: $got"; bad=1; }
    [ -z "$("$UNIT" auditfilter nosuch 5 "$D/log")" ] || { echo "lines of a box that has none"; bad=1; }
    [ $bad = 0 ] && echo "the lines of web, read in pieces of 1 to 4096 bytes"
    return $bad
}
t_audit_filter() { in_config_dir audit_filter_lines; }

# A box of run is removed by the next run once the run its .runner names is
# gone (ROADMAP 8.8): a PID with that start time, which a later process of
# the same PID does not have. What is not a record of one names nobody.
t_runner_record() {
    local bad=0 start got text
    start=$(awk '{ sub(/.*\) /, ""); print $20 }' /proc/$$/stat)
    for pair in "$$ $start:alive" "$$ $start
:alive" "$$ 1$start:gone" "$$ ${start}9:gone" "999999999 $start:gone" "0 $start:gone" \
                "$$:gone" "$$  $start:gone" " $$ $start:gone" "x $start:gone" ":gone" "$$ x:gone"; do
        text=${pair%:*}
        got=$("$UNIT" runner "$text")
        [ "$got" = "${pair##*:}" ] || { echo "'$text' -> $got, expected ${pair##*:}"; bad=1; }
    done
    return $bad
}

# Whatever of its three standard streams a caller leaves closed, the first
# file lightbox opens is not given that number: a message meant for the
# terminal would be written into the file.
t_standard_streams_are_reserved() {
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    (
        "$UNIT" streams "$dir/all" <&- >&- 2>&-
        "$UNIT" streams "$dir/out" >&-
        "$UNIT" streams "$dir/none"
        echo "next descriptor with all three closed: $(cat "$dir/all"); with stdout closed: $(cat "$dir/out"); with none closed: $(cat "$dir/none")"
        [ "$(cat "$dir/all")" = 3 ] && [ "$(cat "$dir/out")" = 3 ] && [ "$(cat "$dir/none")" = 3 ]
    )
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

# From its first change to the host on, a start has one way out, which undoes
# what was done. A call that ends the process where it stands would leave an
# interface, a cgroup or an init behind.
t_start_has_one_way_out() {
    src=$HERE/../lightbox.c
    region=$(awk '/^static void start_one\(/ { inside = 1 }
                  inside && /const char \*start_err = NULL;/ { on = 1 }
                  on { print }
                  inside && /^}/ { exit }' "$src")
    [ -n "$region" ] || { echo "start_one, or the start of its guarded part, was not found in $src"; return 1; }
    echo "lines looked at: $(printf '%s\n' "$region" | wc -l)"
    bad=0
    if printf '%s\n' "$region" | grep -nE '\b(die|die2|[a-z_]+_or_die|require_[a-z_]+|set_container_state|usage)\(' ; then
        echo "these end the process where it stands"; bad=1
    fi
    exits=$(printf '%s\n' "$region" | grep -c 'lc_kernel_exit(')
    [ "$exits" = 1 ] || { echo "lc_kernel_exit is called $exits times; the one in fail_start is the only one there may be"; bad=1; }
    printf '%s\n' "$region" | grep -q 'goto fail_start' || { echo "nothing goes to fail_start"; bad=1; }
    return $bad
}

# ─── Text and numbers ───────────────────────────────────────────────────────

# str_copy, str_append and lightc's lc_path_join, which lightbox joins paths
# with, never put part of a text into a buffer.
t_text_is_whole_or_refused() {
    bad=0
    expect() { # expected output, then the harness's arguments
        want=$1; shift
        got=$("$UNIT" text "$@")
        [ "$got" = "$want" ] || { echo "text $*: '$got', expected '$want'"; bad=1; }
    }
    # five characters need six bytes
    expect 'whole hello'  copy 6 hello
    expect 'cut '         copy 5 hello
    expect 'cut '         copy 1 hello
    expect 'whole '       copy 1 ''
    # what does not fit is not appended, and what was there stays whole
    expect 'whole abcdef' append 7 abc def
    expect 'cut abc'      append 6 abc def
    expect 'cut abc'      append 4 abc def
    # one slash between the two, whatever they bring
    expect 'whole /a/b'   join 5 /a b
    expect 'whole /a/b'   join 5 /a/ b
    expect 'whole /a/b'   join 5 /a /b
    expect 'whole /a/b'   join 5 /a/ /b
    expect 'cut '         join 4 /a b
    expect 'cut '         join 3 /a b
    expect 'whole /b'     join 3 / b
    # nothing that leads out of the first, and no empty part
    expect 'cut '         join 16 /a ../b
    expect 'cut '         join 16 /a b/../../c
    expect 'cut '         join 16 /a ''
    expect 'cut '         join 16 '' b
    expect 'whole /a/b..' join 16 /a b..
    return $bad
}

t_numbers_are_strict() {
    bad=0
    expect() { # text, min, max, expected
        got=$("$UNIT" number "$1" "$2" "$3")
        [ "$got" = "$4" ] || { echo "'$1' in [$2, $3]: $got, expected $4"; bad=1; }
    }
    expect 0 0 10 0
    expect 10 0 10 10
    expect 11 0 10 refused
    expect -1 0 10 refused
    expect -5 -10 10 -5
    # no zero in front, which some programs read as octal
    expect 007 0 10 refused
    expect 00 0 10 refused
    expect -01 -10 10 refused
    # nothing but a sign and digits
    for text in '' '-' '+5' ' 5' '5 ' 5s s5 1.5 0x10 1e3 '5
' -0 --5; do
        expect "$text" -100 100 refused
    done
    # the ends of what a number can be, and one past each
    expect 9223372036854775807 0 9223372036854775807 9223372036854775807
    expect 9223372036854775808 0 9223372036854775807 refused
    expect -9223372036854775808 -9223372036854775808 0 -9223372036854775808
    expect -9223372036854775809 -9223372036854775808 0 refused
    # a number that would come round to a small one
    expect 18446744073709551621 0 100 refused
    expect 99999999999999999999999999 0 9223372036854775807 refused
    return $bad
}

# What --mem, --pids, --cpu and --oom-score take; the settings default_* and
# the lines of a .conf are held to the same.
# An address is four numbers of 0 to 255 and three dots, and nothing else:
# no shorter form, and no zero in front of a number, which some programs
# read as octal.
t_addresses_are_strict() {
    bad=0
    expect() { # text, expected
        got=$("$UNIT" address "$1")
        [ "$got" = "$2" ] || { echo "'$1': $got, expected $2"; bad=1; }
    }
    expect 10.0.0.2 10.0.0.2
    expect 0.0.0.0 0.0.0.0
    expect 255.255.255.255 255.255.255.255
    expect 192.168.100.10 192.168.100.10
    expect 10.0.0.0 10.0.0.0
    for text in '' 10 10.0 10.0.0 10.0.0.0.0 10.0.0. .10.0.0 10..0.0 10.0.0.256 10.0.0.1000 256.0.0.1 \
                '10.0.0.2 ' ' 10.0.0.2' '10.0.0.2
' 10.0.0.2/24 10.0.0.-2 10.0.0.+2 10.0.0.0x2 1e1.0.0.2 10.0.0.a 10,0,0,2 ::1 \
                010.0.0.2 10.0.0.02 10.00.0.2 10.0.0.007 00.0.0.0; do
        expect "$text" refused
    done
    return $bad
}

# subnet and gw are one network, read and checked together: any address of
# the subnet names it, its prefix is 8 to 30 bits, and the gateway is one of
# its addresses that an interface can have. On it, a container can have any
# address but the first, the last and the gateway's, with the subnet's prefix.
t_network_settings() {
    bad=0
    expect() { # subnet, gw, expected
        got=$("$UNIT" network "$1" "$2")
        [ "$got" = "$3" ] || { echo "subnet '$1', gw '$2': $got, expected $3"; bad=1; }
    }
    expect 10.0.0.0/24 10.0.0.1 'subnet 10.0.0.0/24 broadcast 10.0.0.255 gateway 10.0.0.1'
    expect 10.9.0.0/16 10.9.0.1 'subnet 10.9.0.0/16 broadcast 10.9.255.255 gateway 10.9.0.1'
    expect 10.9.5.7/16 10.9.200.1 'subnet 10.9.0.0/16 broadcast 10.9.255.255 gateway 10.9.200.1'
    expect 10.0.0.0/8 10.255.255.254 'subnet 10.0.0.0/8 broadcast 10.255.255.255 gateway 10.255.255.254'
    expect 192.168.7.0/30 192.168.7.2 'subnet 192.168.7.0/30 broadcast 192.168.7.3 gateway 192.168.7.2'
    for subnet in 10.0.0.0 10.0.0.0/ 10.0.0.0/7 10.0.0.0/31 10.0.0.0/32 10.0.0.0/024 10.0.0.0/24x 10.0.0/24 \
                  /24 10.0.0.0/-24 '10.0.0.0/24 ' 010.0.0.0/24 10.0.0.0//24 ''; do
        got=$("$UNIT" network "$subnet" 10.0.0.1)
        case $got in 'subnet is not <address>/<bits>'|'subnet takes 8 to 30 bits after the /') ;;
            *) echo "subnet '$subnet' was taken: $got"; bad=1 ;; esac
    done
    expect 10.0.0.0/24 10.0.1.1 'gw is not in the subnet'
    expect 10.9.0.0/16 10.8.0.1 'gw is not in the subnet'
    expect 10.0.0.0/24 10.0.0.0 'gw is the first or the last address of the subnet, which no interface can have'
    expect 10.0.0.0/24 10.0.0.255 'gw is the first or the last address of the subnet, which no interface can have'
    expect 10.0.0.0/24 10.0.0.01 'gw is not an IPv4 address'
    expect 10.0.0.0/24 '' 'gw is not an IPv4 address'

    got=$("$UNIT" network 10.9.0.0/16 10.9.0.1 10.9.5.2 10.9.0.1 10.9.0.0 10.9.255.255 10.10.0.2 10.8.255.255 \
                  10.9.255.254 10.9.0.2 10.9.0.02 | tail -n +2)
    want='10.9.5.2: 10.9.5.2/16
10.9.0.1: it is the gateway'"'"'s, the address of the bridge
10.9.0.0: it is the address of the subnet itself
10.9.255.255: it is the broadcast address of the subnet
10.10.0.2: it is outside the subnet of lightbox.conf
10.8.255.255: it is outside the subnet of lightbox.conf
10.9.255.254: 10.9.255.254/16
10.9.0.2: 10.9.0.2/16
10.9.0.02: not an address'
    [ "$got" = "$want" ] || { echo "on 10.9.0.0/16:"; printf '%s\n' "$got"; bad=1; }
    # a gateway that is not the first address leaves the first to a container
    got=$("$UNIT" network 10.0.0.0/24 10.0.0.254 10.0.0.1 10.0.0.254 | tail -n +2 | paste -sd'|' -)
    [ "$got" = "10.0.0.1: 10.0.0.1/24|10.0.0.254: it is the gateway's, the address of the bridge" ] ||
        { echo "with the gateway at .254: $got"; bad=1; }
    return $bad
}

# IPv6 addresses as lightbox reads them, from lightbox.conf and its own
# records, and writes them, in the form of RFC 5952: lower case, the longest
# run of zeros as ::, the first of two as long, never one zero alone; no
# IPv4 form and no zone, which no setting of lightbox's has.
t_ipv6_text() {
    bad=0
    while read -r text want; do
        got=$("$UNIT" ipv6 "$text")
        [ "$got" = "$want" ] || { echo "$text: $got, not $want"; bad=1; }
    done <<'END'
2001:DB8:0:0:0:0:0:1 2001:db8::1
:: ::
0:0:0:0:0:0:0:0 ::
::1 ::1
1:: 1::
2001:db8:0:1:1:1:1:1 2001:db8:0:1:1:1:1:1
2001:0:0:1:0:0:0:1 2001:0:0:1::1
1:0:0:2:0:0:3:4 1::2:0:0:3:4
fd3a:91c2:7e05:0000:0000:0000:0000:007c fd3a:91c2:7e05::7c
1:2:3:4:5:6:7::8 invalid
1:2:3 invalid
::: invalid
1::2::3 invalid
::ffff:1.2.3.4 invalid
fe80::1%eth0 invalid
12345:: invalid
g:: invalid
1:2:3:4:5:6:7:8:9 invalid
:1:2:3:4:5:6:7 invalid
1:2:3:4:5:6:7: invalid
END
    got=$("$UNIT" ipv6 "")
    [ "$got" = invalid ] || { echo "nothing: $got"; bad=1; }
    return $bad
}

# subnet6: a /64 of the unique local addresses, fd00::/8, and nothing set
# past its 64 bits. A box's address is the prefix and its IPv4 address's
# host part, so that one tells the other; the gateway's is ::1 where gw is
# the subnet's .1.
t_subnet6() {
    bad=0
    while IFS='|' read -r subnet6 subnet addr want; do
        got=$("$UNIT" subnet6 "$subnet6" "$subnet" "$addr" 2>&1 | paste -sd' ' -)
        [ "$got" = "$want" ] || { echo "$subnet6 $subnet $addr: $got"; echo "   not: $want"; bad=1; }
    done <<'END'
fd3a:91c2:7e05::/64|10.0.0.0/24|10.0.0.124|fd3a:91c2:7e05::/64 fd3a:91c2:7e05::7c
fd3a:91c2:7e05::/64|10.0.0.0/24|10.0.0.1|fd3a:91c2:7e05::/64 fd3a:91c2:7e05::1
FD3A:91C2:7E05:0::/64|10.0.0.0/16|10.0.5.3|fd3a:91c2:7e05::/64 fd3a:91c2:7e05::503
fd00::/64|10.0.0.0/8|10.255.255.254|fd00::/64 fd00::ff:fffe
fd3a:91c2:7e05::/48|10.0.0.0/24|10.0.0.2|wrong: is not <IPv6 address>/64
fd3a:91c2:7e05::|10.0.0.0/24|10.0.0.2|wrong: is not <IPv6 address>/64
fd3a:91c2:7e05::/064|10.0.0.0/24|10.0.0.2|wrong: is not <IPv6 address>/64
fd3a:91c2:7e05::1/64|10.0.0.0/24|10.0.0.2|wrong: has bits set past its 64th
fd3a:91c2:7e05:0:8000::/64|10.0.0.0/24|10.0.0.2|wrong: has bits set past its 64th
fc00::/64|10.0.0.0/24|10.0.0.2|wrong: is not in fd00::/8, the unique local addresses a host draws for itself
2001:db8::/64|10.0.0.0/24|10.0.0.2|wrong: is not in fd00::/8, the unique local addresses a host draws for itself
fe80::/64|10.0.0.0/24|10.0.0.2|wrong: is not in fd00::/8, the unique local addresses a host draws for itself
10.0.0.0/64|10.0.0.0/24|10.0.0.2|wrong: is not <IPv6 address>/64
END
    return $bad
}

# The prefix of every address an interface is given comes from subnet: no
# source names one of its own.
t_no_prefix_of_its_own() {
    src=$HERE/..
    if grep -nE '"/[0-9]+"' "$src"/lightbox*.c; then
        echo "a prefix is written into the source"
        return 1
    fi
}

# A program gets its input whole, whether it reads it or not, and an input
# that is too long is refused before anything runs.
t_program_input() {
    out=$("$UNIT" input 'two
lines
' "$CAT")
    [ "$out" = 'two
lines
result 0
left open 0' ] || { echo "cat said: $out"; return 1; }
    # one that ends without reading: no wait, and no signal for lightbox
    long=$(head -c 30000 /dev/zero | tr '\0' x)
    out=$(timeout 10 "$UNIT" input "$long" "$TRUE") || { echo "status $? with a program that does not read"; return 1; }
    [ "$out" = 'result 0
left open 0' ] || { echo "true said: $out"; return 1; }
    out=$(timeout 10 "$UNIT" input "$long" "$CAT" | tail -c 21)
    [ "$out" = 'result 0
left open 0' ] || { echo "the end of what cat said: $out"; return 1; }
    [ "$(timeout 10 "$UNIT" input "$long" "$CAT" | head -n 1 | tr -d x)" = 'result 0' ] || { echo "cat did not get all of it"; return 1; }
    [ "$(timeout 10 "$UNIT" input "$long" "$CAT" | head -n 1 | tr -cd x | wc -c)" = 30000 ] || { echo "cat did not get all 30000 bytes"; return 1; }
    out=$("$UNIT" input "$(head -c 40000 /dev/zero | tr '\0' x)" "$CAT" 2>&1)
    printf '%s\n' "$out"
    [ "$(printf '%s\n' "$out" | tail -n 2)" = 'result 256
left open 0' ] || return 1
    case $out in *'the input is too long for '*) ;; *) return 1 ;; esac
}

# What a container is called on the host: vb- and LB- with the same twelve
# hex digits of its name's FNV-1a hash, whatever the name's length, the same
# for a name every time and another for another name.
t_host_names() {
    bad=0
    expect() { # name, interface, chain
        got=$("$UNIT" names "$1" | paste -sd' ' -)
        [ "$got" = "$2 $3" ] || { echo "'$1': $got, expected $2 $3"; bad=1; }
    }
    expect web vb-5ea0e1194872 LB-5ea0e1194872
    expect db vb-08914e07b53b LB-08914e07b53b
    expect a vb-af63dc4c8601 LB-af63dc4c8601
    expect abcdefghijklmnopqrstuvwxyz0123 vb-b99d11b887d2 LB-b99d11b887d2
    [ "$("$UNIT" names web2 | head -n 1)" != vb-5ea0e1194872 ] || { echo "web2 has web's interface"; bad=1; }
    return $bad
}

# Whose an interface is, by its alias: lightbox's for this container only
# with the alias lightbox:<name>, exactly; without an alias, or with another,
# not lightbox's to touch.
t_interface_owner() {
    bad=0
    expect() { # name, alias, expected
        got=$("$UNIT" owner "$1" "$2")
        [ "$got" = "$3" ] || { echo "$1 with the alias '$2': $got, expected $3"; bad=1; }
    }
    expect web lightbox:web ours
    expect web lightbox:web2 foreign
    expect web lightbox:we foreign
    expect web 'lightbox:web ' foreign
    expect web ' lightbox:web' foreign
    expect web something:web foreign
    expect web lightbox: foreign
    expect web '' foreign
    expect abcdefghijklmnopqrstuvwxyz0123 lightbox:abcdefghijklmnopqrstuvwxyz0123 ours
    return $bad
}

# A record of link rules names a chain of lightbox's, or nothing is done with it.
t_link_chain_names() {
    bad=0
    for chain in LB-5ea0e1194872 LB-web LB-a LB-abcdefghijklmnopqrstuvwxy; do
        [ "$("$UNIT" chain "$chain")" = ok ] || { echo "$chain was refused"; bad=1; }
    done
    for chain in '' LB- LB LIGHTBOX-LINKS FORWARD 'LB-a b' 'LB-a;b' LB-abcdefghijklmnopqrstuvwxyz '-j ACCEPT' 'LB-x
-A FORWARD'; do
        [ "$("$UNIT" chain "$chain")" = refused ] || { echo "'$chain' was taken"; bad=1; }
    done
    return $bad
}

# What iptables-restore is given for a container's links: a chain of its own,
# a rule for each way of each link that names the two ports and no address,
# and the jump to it.
t_firewall_links_text() {
    got=$("$UNIT" firewall links web db cache)
    want='*filter
:LB-5ea0e1194872 - [0:0]
-A LB-5ea0e1194872 -m physdev --physdev-in vb-5ea0e1194872 --physdev-out vb-08914e07b53b -j ACCEPT
-A LB-5ea0e1194872 -m physdev --physdev-in vb-08914e07b53b --physdev-out vb-5ea0e1194872 -j ACCEPT
-A LB-5ea0e1194872 -m physdev --physdev-in vb-5ea0e1194872 --physdev-out vb-1c33d13ab5ec -j ACCEPT
-A LB-5ea0e1194872 -m physdev --physdev-in vb-1c33d13ab5ec --physdev-out vb-5ea0e1194872 -j ACCEPT
-A LIGHTBOX-LINKS -j LB-5ea0e1194872
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    # eight links of the longest names fit
    long=abcdefghijklmnopqrstuvwxyz0123
    got=$("$UNIT" firewall links "$long" "${long%?}1" "${long%?}2" "${long%?}3" "${long%?}4" \
          "${long%?}5" "${long%?}6" "${long%?}7" "${long%?}8" | grep -c -- '--physdev-in')
    [ "$got" = 16 ] || { echo "rules for eight links: $got"; return 1; }
    # and a text that does not fit is no text
    got=$("$UNIT" firewall links-into-64 web db)
    [ "$got" = 'too long' ] || { echo "into 64 bytes: $got"; return 1; }
}

# firewall_backend = nftables: setup's two tables in one transaction. The
# chains are flushed and filled again and the sets of links and of --net
# outside are not, as their elements are the running containers'; the set of
# refused ranges is. Between two ports of the bridge, the pairs in links and
# nothing else; out of the bridge anything, and back what belongs to it; the
# subnet masqueraded when ip_masq is true. What a container of --net outside
# sends out of the bridge goes through egress, and what it sends the host
# through egress_host, which refuses it every address of the host's. What a
# container of --net proxy sends either way goes through egress_proxy, which
# lets on what goes to its proxy; the bridge drops what it would switch from
# or to its port, before any link.
t_nft_setup_text() {
    got=$("$UNIT" firewall nft-setup 10.9.5.0/16 10.9.0.1 br7 true)
    tab=$(printf '\t')
    want="table ip lightbox {
${tab}set outside {
${tab}${tab}type ipv4_addr
${tab}}
${tab}set outside_dns {
${tab}${tab}type ipv4_addr . ipv4_addr
${tab}}
${tab}set proxied {
${tab}${tab}type ipv4_addr
${tab}}
${tab}set proxy_to {
${tab}${tab}type ipv4_addr . ipv4_addr . inet_service
${tab}}
${tab}set refused {
${tab}${tab}type ipv4_addr
${tab}${tab}flags interval
${tab}}
${tab}chain egress {
${tab}}
${tab}chain egress_host {
${tab}}
${tab}chain egress_proxy {
${tab}}
${tab}chain forward {
${tab}${tab}type filter hook forward priority filter; policy accept;
${tab}}
${tab}chain input {
${tab}${tab}type filter hook input priority filter; policy accept;
${tab}}
${tab}chain postrouting {
${tab}${tab}type nat hook postrouting priority srcnat; policy accept;
${tab}}
}
flush chain ip lightbox egress
flush chain ip lightbox egress_host
flush chain ip lightbox egress_proxy
flush chain ip lightbox forward
flush chain ip lightbox input
flush chain ip lightbox postrouting
flush set ip lightbox refused
add element ip lightbox refused { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }
add rule ip lightbox forward oifname \"br7\" ct state established,related accept
add rule ip lightbox forward oifname \"br7\" iifname != \"br7\" drop
add rule ip lightbox forward iifname \"br7\" oifname != \"br7\" ip saddr @outside jump egress
add rule ip lightbox forward iifname \"br7\" oifname != \"br7\" ip saddr @proxied jump egress_proxy
add rule ip lightbox input iifname \"br7\" ip saddr @outside jump egress_host
add rule ip lightbox input iifname \"br7\" ip saddr @proxied jump egress_proxy
add rule ip lightbox egress ct state established,related return
add rule ip lightbox egress ip saddr . ip daddr @outside_dns udp dport 53 return
add rule ip lightbox egress ip saddr . ip daddr @outside_dns tcp dport 53 return
add rule ip lightbox egress ip daddr @refused meta l4proto tcp reject with tcp reset
add rule ip lightbox egress ip daddr @refused reject with icmp type admin-prohibited
add rule ip lightbox egress_host ct state established,related return
add rule ip lightbox egress_host ip saddr . ip daddr @outside_dns udp dport 53 return
add rule ip lightbox egress_host ip saddr . ip daddr @outside_dns tcp dport 53 return
add rule ip lightbox egress_host meta l4proto tcp reject with tcp reset
add rule ip lightbox egress_host reject with icmp type admin-prohibited
add rule ip lightbox egress_proxy ct state established,related return
add rule ip lightbox egress_proxy ip saddr . ip daddr . tcp dport @proxy_to return
add rule ip lightbox egress_proxy meta l4proto tcp reject with tcp reset
add rule ip lightbox egress_proxy reject with icmp type admin-prohibited
add rule ip lightbox postrouting ip saddr 10.9.0.0/16 oifname != \"br7\" masquerade
add table ip6 lightbox
delete table ip6 lightbox
table bridge lightbox {
${tab}set links {
${tab}${tab}type ifname . ifname
${tab}}
${tab}set sealed {
${tab}${tab}type ifname
${tab}}
${tab}chain forward {
${tab}${tab}type filter hook forward priority filter; policy accept;
${tab}}
${tab}chain output {
${tab}${tab}type filter hook output priority filter; policy accept;
${tab}}
}
flush chain bridge lightbox forward
flush chain bridge lightbox output
add rule bridge lightbox output meta obrname \"br7\" ether type ip ip saddr 10.9.0.0/16 ip saddr != 10.9.0.1 drop
add rule bridge lightbox forward meta ibrname \"br7\" iifname @sealed drop
add rule bridge lightbox forward meta ibrname \"br7\" oifname @sealed drop
add rule bridge lightbox forward meta ibrname \"br7\" iifname . oifname @links accept
add rule bridge lightbox forward meta ibrname \"br7\" drop"
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall nft-setup 10.0.0.0/24 10.0.0.1 br0 false | grep -c masquerade)
    [ "$got" = 0 ] || { echo "with ip_masq = false, masquerade rules: $got"; return 1; }
    # bridge_accept_fwmark: accepted before anything is dropped, in every chain
    # that drops
    got=$("$UNIT" firewall nft-setup 10.0.0.0/24 10.0.0.1 br0 true 0x10/0xf0 | grep -n 'mark')
    [ "$got" = '42:add rule ip lightbox forward meta mark & 0xf0 == 0x10 accept
43:add rule ip lightbox input meta mark & 0xf0 == 0x10 accept
83:add rule bridge lightbox output meta mark & 0xf0 == 0x10 accept
85:add rule bridge lightbox forward meta mark & 0xf0 == 0x10 accept' ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall nft-setup 10.0.0.0/24 10.0.0.1 br0 true 0x10 | grep 'mark' | head -n 1)
    [ "$got" = 'add rule ip lightbox forward meta mark 0x10 accept' ] || { echo "a mark without a mask: $got"; return 1; }
    # a bridge whose name would not stay between the quotes gets no rules
    for br in 'br"0' 'br 0' 'br;0' 'abcdefghijklmnop' ''; do
        got=$("$UNIT" firewall nft-setup 10.0.0.0/24 10.0.0.1 "$br" true)
        [ "$got" = 'too long' ] || { echo "bridge '$br': $got"; return 1; }
    done
}

# With ipv6 = true (ROADMAP N.3) the table ip6 lightbox comes after ip
# lightbox, as it is to IPv6: what comes into the bridge from beyond it only
# as an answer; what leaves it from subnet6 alone, masqueraded; for a box of
# --net outside, in the set outside, the ranges that are no one's on the
# internet and the host refused. What reaches the host from the bridge from
# another address than subnet6's is neighbour discovery and nothing else, as
# each box has a link-local address of its own. The bridge drops in its
# output what the host would send it from an address of a box's.
t_nft_setup_text6() {
    got=$("$UNIT" firewall nft-setup6 10.9.5.0/16 10.9.0.1 br7 true fd3a:91c2:7e05::/64 | sed -n '/^table ip6 lightbox/,/^table bridge lightbox/p')
    tab=$(printf '\t')
    want="table ip6 lightbox {
${tab}set outside {
${tab}${tab}type ipv6_addr
${tab}}
${tab}set refused {
${tab}${tab}type ipv6_addr
${tab}${tab}flags interval
${tab}}
${tab}chain egress {
${tab}}
${tab}chain egress_host {
${tab}}
${tab}chain forward {
${tab}${tab}type filter hook forward priority filter; policy accept;
${tab}}
${tab}chain input {
${tab}${tab}type filter hook input priority filter; policy accept;
${tab}}
${tab}chain postrouting {
${tab}${tab}type nat hook postrouting priority srcnat; policy accept;
${tab}}
}
flush chain ip6 lightbox egress
flush chain ip6 lightbox egress_host
flush chain ip6 lightbox forward
flush chain ip6 lightbox input
flush chain ip6 lightbox postrouting
flush set ip6 lightbox refused
add element ip6 lightbox refused { ::/96, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 2001::/32, 2001:2::/48, 2002::/16, fc00::/7, fe80::/10, fec0::/10, ff00::/8 }
add rule ip6 lightbox forward oifname \"br7\" ct state established,related accept
add rule ip6 lightbox forward oifname \"br7\" iifname != \"br7\" drop
add rule ip6 lightbox forward iifname \"br7\" oifname != \"br7\" ip6 saddr != fd3a:91c2:7e05::/64 drop
add rule ip6 lightbox forward iifname \"br7\" oifname != \"br7\" ip6 saddr @outside jump egress
add rule ip6 lightbox input iifname \"br7\" ip6 saddr != fd3a:91c2:7e05::/64 meta l4proto != ipv6-icmp drop
add rule ip6 lightbox input iifname \"br7\" ip6 saddr != fd3a:91c2:7e05::/64 icmpv6 type != { nd-neighbor-solicit, nd-neighbor-advert } drop
add rule ip6 lightbox input iifname \"br7\" ip6 saddr @outside jump egress_host
add rule ip6 lightbox egress ct state established,related return
add rule ip6 lightbox egress ip6 daddr @refused meta l4proto tcp reject with tcp reset
add rule ip6 lightbox egress ip6 daddr @refused reject with icmpv6 type admin-prohibited
add rule ip6 lightbox egress_host ct state established,related return
add rule ip6 lightbox egress_host icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } return
add rule ip6 lightbox egress_host meta l4proto tcp reject with tcp reset
add rule ip6 lightbox egress_host reject with icmpv6 type admin-prohibited
add rule ip6 lightbox postrouting ip6 saddr fd3a:91c2:7e05::/64 oifname != \"br7\" masquerade
table bridge lightbox {"
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall nft-setup6 10.9.5.0/16 10.9.0.1 br7 true fd3a:91c2:7e05::/64 | grep 'bridge lightbox output')
    [ "$got" = 'flush chain bridge lightbox output
add rule bridge lightbox output meta obrname "br7" ether type ip ip saddr 10.9.0.0/16 ip saddr != 10.9.0.1 drop
add rule bridge lightbox output meta obrname "br7" ether type ip6 ip6 saddr fd3a:91c2:7e05::/64 ip6 saddr != fd3a:91c2:7e05::1 drop' ] ||
        { echo "the bridge's output:"; printf '%s\n' "$got"; return 1; }
    # the IPv4 part as with ipv6 = false
    got=$("$UNIT" firewall nft-setup6 10.9.5.0/16 10.9.0.1 br7 true fd3a:91c2:7e05::/64 | sed -n '1,/^table ip6 lightbox/p' | sed '$d')
    four=$("$UNIT" firewall nft-setup 10.9.5.0/16 10.9.0.1 br7 true | sed -n '1,/^add table ip6 lightbox/p' | sed '$d')
    [ "$got" = "$four" ] || { echo "the table ip lightbox is not as with ipv6 = false"; return 1; }
    got=$("$UNIT" firewall nft-setup6 10.0.0.0/24 10.0.0.1 br0 false fd3a:91c2:7e05::/64 | grep -c masquerade)
    [ "$got" = 0 ] || { echo "with ip_masq = false, masquerade rules: $got"; return 1; }
    got=$("$UNIT" firewall nft-setup6 10.0.0.0/24 10.0.0.1 br0 true fd3a:91c2:7e05::/64 0x10/0xf0 | grep 'mark' | grep -c 'ip6 lightbox \(forward\|input\) meta mark & 0xf0 == 0x10 accept')
    [ "$got" = 2 ] || { echo "bridge_accept_fwmark in the table ip6 lightbox: $got rules"; return 1; }
    # each mark rule before the first of its chain that drops
    "$UNIT" firewall nft-setup6 10.0.0.0/24 10.0.0.1 br0 true fd3a:91c2:7e05::/64 0x10 | awk '
        /^add rule (ip|ip6|bridge) lightbox [a-z_]+ / { c = $3 " " $5 }
        /^add rule .* accept$/ && / meta mark / { marked[c] = 1 }
        /^add rule .* (drop|reject.*|jump .*)$/ && ($5 == "forward" || $5 == "input" || $5 == "output") && !marked[c] {
            print "drops before its mark: " $0; bad = 1 }
        END { exit bad }' || return 1
}

# The chains of ip6tables under firewall_backend = iptables, with ipv6 = true
# (ROADMAP N.3): setup's text, as the table ip6 lightbox has it under
# nftables. Into the bridge from beyond nothing new; out of it nothing from
# a source not of subnet6; to the host from such a source, a box's
# link-local one among them, neighbour discovery alone; for --net outside
# the host's every address, anycast and multicast, and the ranges of IPv6
# that are no one's on the internet, refused.
t_firewall_setup_text6() {
    got=$("$UNIT" firewall setup6 10.9.5.0/16 10.9.0.1 br7 true fd3a:91c2:7e05::/64)
    want='*filter
-F LIGHTBOX-FORWARD
-A LIGHTBOX-FORWARD -i br7 -o br7 -j LIGHTBOX-LINKS
-A LIGHTBOX-FORWARD -i br7 ! -o br7 ! -s fd3a:91c2:7e05::/64 -j DROP
-A LIGHTBOX-FORWARD -i br7 ! -o br7 -j LIGHTBOX-EGRESS
-A LIGHTBOX-FORWARD -i br7 -o br7 -j DROP
-A LIGHTBOX-FORWARD -i br7 ! -o br7 -j ACCEPT
-A LIGHTBOX-FORWARD -o br7 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A LIGHTBOX-FORWARD -o br7 -j DROP
-F LIGHTBOX-INPUT
-A LIGHTBOX-INPUT -i br7 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j RETURN
-A LIGHTBOX-INPUT -i br7 -p ipv6-icmp --icmpv6-type neighbour-advertisement -j RETURN
-A LIGHTBOX-INPUT -i br7 ! -s fd3a:91c2:7e05::/64 -j DROP
-A LIGHTBOX-INPUT -i br7 -j LIGHTBOX-EGRESS
-F LIGHTBOX-OUTSIDE
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type LOCAL -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type LOCAL -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type ANYCAST -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type ANYCAST -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type MULTICAST -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type MULTICAST -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d ::/96 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d ::/96 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d ::ffff:0:0/96 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d ::ffff:0:0/96 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d 64:ff9b::/96 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 64:ff9b::/96 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d 64:ff9b:1::/48 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 64:ff9b:1::/48 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d 100::/64 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 100::/64 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d 2001::/32 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 2001::/32 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d 2001:2::/48 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 2001:2::/48 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d 2002::/16 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 2002::/16 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d fc00::/7 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d fc00::/7 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d fe80::/10 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d fe80::/10 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d fec0::/10 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d fec0::/10 -j REJECT --reject-with icmp6-adm-prohibited
-A LIGHTBOX-OUTSIDE -d ff00::/8 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d ff00::/8 -j REJECT --reject-with icmp6-adm-prohibited
COMMIT
*nat
-F LIGHTBOX-POSTROUTING
-A LIGHTBOX-POSTROUTING -s fd3a:91c2:7e05::/64 ! -o br7 -j MASQUERADE
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall setup6 10.0.0.0/24 10.0.0.1 br0 false fd3a:91c2:7e05::/64 | grep -c MASQUERADE)
    [ "$got" = 0 ] || { echo "with ip_masq = false, MASQUERADE rules: $got"; return 1; }
    # into as much as setup gives it, with a bridge's name as long as Linux takes
    got=$("$UNIT" firewall setup6 10.0.0.0/24 10.0.0.1 abcdefghijklmno true fd3a:91c2:7e05::/64 | tail -n 1)
    [ "$got" = COMMIT ] || { echo "with a bridge of 15 characters: $got"; return 1; }
}

# A box of --net outside and --ipv6 under iptables (ROADMAP N.3): its chain
# in ip6tables, of the same name as in iptables, which LIGHTBOX-EGRESS jumps
# to for its IPv6 address; no rule for its name servers, which are IPv4's.
# An address that is not one as lightbox writes it is refused.
t_firewall_egress_text6() {
    got=$("$UNIT" firewall egress6 web fd3a:91c2:7e05::5)
    want='*filter
:LO-5ea0e1194872 - [0:0]
-A LO-5ea0e1194872 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A LO-5ea0e1194872 -j LIGHTBOX-OUTSIDE
-A LIGHTBOX-EGRESS -s fd3a:91c2:7e05::5 -j LO-5ea0e1194872
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall egress web 10.0.0.5 | sed -n 2p)
    [ "$got" = ':LO-5ea0e1194872 - [0:0]' ] || { echo "the chain of IPv4 is another: $got"; return 1; }
    for a in 10.0.0.5 fd3a::05 FD3A::5 'fd3a::5 -j ACCEPT' ''; do
        got=$("$UNIT" firewall egress6 web "$a")
        [ "$got" = "too long" ] || { echo "$a was taken:"; printf '%s\n' "$got"; return 1; }
    done
}

# The rules of IPv6, loaded into a network namespace of a user namespace as
# setup loads them, twice, with traffic through them: this namespace the
# host, with the bridge; a box of --ipv6 on it; and a stand-in for what is
# beyond the host on 2001:db8:1::/64, which the boxes' addresses mean
# nothing to. $1: nft, the table ip6 lightbox, or xt, the chains of
# ip6tables (ROADMAP N.3).
ip6_rules_hold() {
    kind=$1
    [ -e /proc/sys/net/ipv6/conf ] || { echo "this kernel runs without IPv6"; return 77; }
    for tool in ip nsenter python3; do
        command -v "$tool" >/dev/null 2>&1 || { echo "no $tool to try it with"; return 77; }
    done
    unshare -r --net -- bash -c 'ip link add lbt-try type bridge' 2>/dev/null ||
        { echo "a bridge cannot be made in a user namespace here"; return 77; }
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    if [ "$kind" = nft ]; then
        command -v nft >/dev/null 2>&1 || { echo "no nft to try it with"; rm -rf -- "$dir"; return 77; }
        probe='table ip6 lbtry {
            chain p { type nat hook postrouting priority srcnat; masquerade; }
            chain f { type filter hook forward priority filter; ct state established accept; meta l4proto tcp reject with tcp reset; reject with icmpv6 type admin-prohibited; }
        }'
        printf '%s\n' "$probe" | unshare -r --net -- nft -f - 2>/dev/null ||
            { echo "nftables takes no table with NAT and rejects in a user namespace here: the kernel loads no module for one"
              rm -rf -- "$dir"; return 77; }
        "$UNIT" firewall nft-setup6 10.9.0.0/24 10.9.0.1 lbt0 true fd3a:91c2:7e05::/64 |
            sed -n '/^table ip6 lightbox/,/^table bridge lightbox/p' | sed '$d' > "$dir/rules"
        # the box's element of ip6 lightbox, as start puts it in from its record
        record=$(printf 'nftables\n10.9.0.124\nip6 fd3a:91c2:7e05::7c\nx')
        "$UNIT" nftegress add "${record%x}" | grep ' ip6 ' > "$dir/outside"
    else
        # ip6tables over nf_tables, which a user namespace may use where the
        # kernel has the matches loaded; the legacy one with a lock of its own
        x6=$(command -v ip6tables-nft || command -v ip6tables) &&
            x6r=$(command -v ip6tables-nft-restore || command -v ip6tables-restore) ||
            { echo "no ip6tables to try it with"; rm -rf -- "$dir"; return 77; }
        export XTABLES_LOCKFILE="$dir/xtables.lock"
        unshare -r --net -- sh -c '"$1" -A INPUT -m addrtype --dst-type LOCAL -m conntrack --ctstate ESTABLISHED -p tcp -j REJECT --reject-with tcp-reset &&
            "$1" -A INPUT -p ipv6-icmp --icmpv6-type neighbour-solicitation -j REJECT --reject-with icmp6-adm-prohibited &&
            "$1" -t nat -A POSTROUTING -j MASQUERADE' _ "$x6" 2>/dev/null ||
            { echo "ip6tables takes no rules with addrtype, conntrack, NAT and rejects in a user namespace here: the kernel loads no module for them"
              rm -rf -- "$dir"; return 77; }
        "$UNIT" firewall setup6 10.9.0.0/24 10.9.0.1 lbt0 true fd3a:91c2:7e05::/64 > "$dir/rules"
        "$UNIT" firewall egress6 x fd3a:91c2:7e05::7c > "$dir/outside"
    fi
    [ -s "$dir/rules" ] && [ -s "$dir/outside" ] || { echo "no rules, or no rules of the box's"; rm -rf -- "$dir"; return 1; }
    cat > "$dir/sock.py" <<'PYEND'
import socket, sys
mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if mode == "serve":
    s = socket.socket(socket.AF_INET6)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(8)
    while True:
        c, a = s.accept(); print(a[0], flush=True); c.close()
src = sys.argv[4] if len(sys.argv) > 4 else ""
s = socket.socket(socket.AF_INET6); s.settimeout(2)
try:
    if src: s.bind((src, 0))
    if "%" in host:
        a, scope = host.split("%"); s.connect((a, port, 0, socket.if_nametoindex(scope)))
    else:
        s.connect((host, port))
    print("connected")
except ConnectionRefusedError: print("reset")
except socket.timeout: print("dropped")
except OSError as e: print("error:", e.strerror)
PYEND
    # shellcheck disable=SC2016     # the script is for the shell in the namespaces
    unshare -r --net -- bash -c '
        U=$1 D=$2 K=$3 X6=$4 X6R=$5
        hold() { unshare --net -- sleep 60 >/dev/null 2>&1 </dev/null & echo $!; }
        box=$(hold); out=$(hold)
        for p in $box $out; do
            i=0
            until [ -n "$(readlink /proc/$p/ns/net 2>/dev/null)" ] && [ "$(readlink /proc/$p/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
                i=$((i + 1)); [ $i -lt 50 ] || exit 1; sleep 0.1
            done
        done
        inbox() { nsenter -t "$box" -n "$@"; }
        inout() { nsenter -t "$out" -n "$@"; }
        # as setup puts them in: the table; or the chains, their rules and
        # the jumps to them
        load() {
            if [ "$K" = nft ]; then nft -f "$D/rules"; return; fi
            for c in LIGHTBOX-USER LIGHTBOX-LINKS LIGHTBOX-EGRESS LIGHTBOX-OUTSIDE LIGHTBOX-INPUT LIGHTBOX-FORWARD; do
                "$X6" -n -L "$c" >/dev/null 2>&1 || "$X6" -N "$c" || return 1
            done
            "$X6" -t nat -n -L LIGHTBOX-POSTROUTING >/dev/null 2>&1 || "$X6" -t nat -N LIGHTBOX-POSTROUTING || return 1
            "$X6R" --noflush < "$D/rules" || return 1
            "$X6" -C FORWARD -j LIGHTBOX-FORWARD 2>/dev/null || "$X6" -I FORWARD 1 -j LIGHTBOX-FORWARD || return 1
            "$X6" -C INPUT -j LIGHTBOX-INPUT 2>/dev/null || "$X6" -I INPUT 1 -j LIGHTBOX-INPUT || return 1
            "$X6" -t nat -C POSTROUTING -j LIGHTBOX-POSTROUTING 2>/dev/null ||
                "$X6" -t nat -I POSTROUTING 1 -j LIGHTBOX-POSTROUTING
        }
        # a rule of the forward chain taken out, by a word of it
        unrule() {
            if [ "$K" = nft ]; then
                nft delete rule ip6 lightbox forward handle "$(nft -a list chain ip6 lightbox forward | awk -v w="$1" "index(\$0, w) { print \$NF }")"
            else
                "$X6" -S LIGHTBOX-FORWARD | awk -v w="$2" "index(\$0, w) { sub(/^-A /, \"\"); print }" |
                    while read -r rule; do eval "\"\$X6\" -D $rule"; done
            fi
        }
        bad=0
        step() { got=$("$U" rtnl "$@" 2>&1); [ "$got" = "result 0" ] || { echo "rtnl $*: $got"; bad=1; }; }
        ip link set lo up
        # the bridge, the port and eth0 as setup, start and init make them,
        # their MAC addresses and neighbours pinned (ROADMAP N.4)
        step bridge lbt0 10.9.0.1; step addr lbt0 10.9.0.1 24; step up lbt0
        echo 0 > /proc/sys/net/ipv6/conf/lbt0/accept_dad
        step addr6 lbt0 fd3a:91c2:7e05::1 64
        "$U" ipv6on "$box" >/dev/null
        step veth vb-x eth0 "$box" 10.9.0.124; step attach vb-x lightbox:x lbt0; step pin vb-x 10.9.0.124; step up vb-x
        step neigh lbt0 10.9.0.124 fd3a:91c2:7e05::7c
        inbox "$U" rtnl inside 10.9.0.124 24 10.9.0.1 fd3a:91c2:7e05::7c fd3a:91c2:7e05::1 >/dev/null
        ip link add wan0 type veth peer name eth0 netns "$out"
        ip addr add 2001:db8:1::1/64 dev wan0 nodad && ip link set wan0 up
        inout ip link set lo up && inout ip addr add 2001:db8:2::1/128 dev lo
        inout ip addr add 2001:db8:1::2/64 dev eth0 nodad && inout ip link set eth0 up
        ip -6 route add default via 2001:db8:1::2 dev wan0
        inout ip -6 route add fd3a:91c2:7e05::/64 via 2001:db8:1::1
        echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
        load && load || { echo "the rules are not taken, twice"; bad=1; }
        python3 -I "$D/sock.py" serve :: 8080 > "$D/host.peers" 2>&1 &
        inout python3 -I "$D/sock.py" serve :: 8080 > "$D/out.peers" 2>&1 &
        inbox python3 -I "$D/sock.py" serve :: 8080 > "$D/box.peers" 2>&1 &
        i=0
        until inbox python3 -I "$D/sock.py" connect fd3a:91c2:7e05::1 8080 | grep -q connected; do
            i=$((i + 1)); [ $i -lt 20 ] || { echo "the host does not listen"; break; }; sleep 0.2
        done
        ll=$(ip -o -6 addr show dev lbt0 scope link | awk "{ sub(\"/.*\", \"\", \$4); print \$4 }")
        try() { # what to where [from] wanted
            got=$(inbox python3 -I "$D/sock.py" connect "$2" 8080 $3)
            printf "%-46s %s\n" "$1" "$got"
            [ "$got" = "$4" ] || { echo "   not $4"; bad=1; }
        }
        echo "-- --net nat"
        try "beyond the host" 2001:db8:2::1 "" connected
        [ "$(tail -n 1 "$D/out.peers")" = 2001:db8:1::1 ] || { echo "   seen beyond from $(tail -n 1 "$D/out.peers"), not the host"; bad=1; }
        try "the host, at the gateway" fd3a:91c2:7e05::1 "" connected
        try "the host, at its link-local address" "$ll%eth0" "" dropped
        # from beyond, to the box: nothing, and not for want of a route
        got=$(inout python3 -I "$D/sock.py" connect fd3a:91c2:7e05::7c 8080)
        printf "%-46s %s\n" "from beyond, to the box" "$got"
        [ "$got" = dropped ] || { echo "   not dropped"; bad=1; }
        unrule "iifname != \"lbt0\" drop" "FORWARD -o lbt0 -j DROP"
        got=$(inout python3 -I "$D/sock.py" connect fd3a:91c2:7e05::7c 8080)
        printf "%-46s %s\n" "from beyond, to the box, without its rule" "$got"
        [ "$got" = connected ] || { echo "   not connected"; bad=1; }
        load
        # a source of its own, as one of --privileged could give itself,
        # with a way back to it: dropped, and not for want of one
        inbox ip addr add fd3b::5/128 dev eth0 nodad; ip -6 route add fd3b::5 dev lbt0
        inout ip -6 route add fd3b::/16 via 2001:db8:1::1
        try "beyond, from fd3b::5" 2001:db8:2::1 fd3b::5 dropped
        unrule "saddr != fd3a" "! -s fd3a:91c2:7e05::/64"
        try "beyond, from fd3b::5, without its rule" 2001:db8:2::1 fd3b::5 connected
        load
        inbox ip addr del fd3b::5/128 dev eth0
        echo "-- --net outside"
        if [ "$K" = nft ]; then nft -f "$D/outside"; else "$X6R" --noflush < "$D/outside"; fi ||
            { echo "the rules of the box of --net outside are not taken"; bad=1; }
        try "beyond the host" 2001:db8:2::1 "" connected
        try "the host, at the gateway" fd3a:91c2:7e05::1 "" reset
        try "the host, at its link-local address" "$ll%eth0" "" dropped
        try "6to4, refused" 2002::1 "" reset
        try "a unique local address, refused" fd99::1 "" reset
        kill $box $out $(jobs -p) 2>/dev/null
        exit $bad' _ "$UNIT" "$dir" "$kind" "${x6:-}" "${x6r:-}"
    rc=$?
    rm -rf -- "$dir"
    return $rc
}

t_nft_ip6_table_holds() { ip6_rules_hold nft; }

# The same of the chains of ip6tables, under firewall_backend = iptables.
t_ip6tables_rules_hold() { ip6_rules_hold xt; }

# A container's links under nftables: a record of the pairs of ports, each
# once, and from it the elements of the set, both ways of each pair. Removal
# puts them in and takes them out again, so that what a peer took out already
# does not stop it.
t_nft_link_elements() {
    got=$("$UNIT" firewall nft-record web db cache db web)
    want='nftables
vb-5ea0e1194872 vb-08914e07b53b
vb-5ea0e1194872 vb-1c33d13ab5ec'
    [ "$got" = "$want" ] || { echo "the record, with a link given twice and one to itself:"; printf '%s\n' "$got"; return 1; }
    nl='
'
    got=$("$UNIT" nftlinks add "$want$nl")
    elements='{ "vb-5ea0e1194872" . "vb-08914e07b53b", "vb-08914e07b53b" . "vb-5ea0e1194872", "vb-5ea0e1194872" . "vb-1c33d13ab5ec", "vb-1c33d13ab5ec" . "vb-5ea0e1194872" }'
    [ "$got" = "add element bridge lightbox links $elements" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" nftlinks remove "$want$nl")
    [ "$got" = "add element bridge lightbox links $elements
delete element bridge lightbox links $elements" ] || { printf '%s\n' "$got"; return 1; }
    # a record of no link is nothing to do
    got=$("$UNIT" nftlinks remove "nftables$nl")
    [ -z "$got" ] || { echo "for a record of no link: $got"; return 1; }
    # eight links of the longest names fit
    long=abcdefghijklmnopqrstuvwxyz0123
    record=$("$UNIT" firewall nft-record "$long" "${long%??}a1" "${long%??}a2" "${long%??}a3" "${long%??}a4" \
             "${long%??}a5" "${long%??}a6" "${long%??}a7" "${long%??}a8")
    got=$("$UNIT" nftlinks remove "$record$nl" | grep -o '" \. "' | wc -l)
    [ "$got" = 32 ] || { echo "elements for eight links, put in and taken out: $got"; return 1; }
}

# A record that is not one lightbox writes is not given to nft: each line two
# ports, as host_port_name names them, and a newline.
t_nft_records_refused() {
    nl='
'
    a=vb-5ea0e1194872 b=vb-08914e07b53b
    bad=0
    for record in "$a $b$nl" "nftables $a $b$nl" "nftables$nl$a $b" "nftables$nl$a  $b$nl" \
                  "nftables$nl$a $b $b$nl" "nftables$nl$a$nl" "nftables$nl$a $a$nl" \
                  "nftables$nl${a%?}A $b$nl" "nftables$nl${a%?} $b$nl" "nftables$nl$a ${b}0$nl" \
                  "nftables$nl\"$a\" $b$nl" "nftables$nl$a $b$nl$nl" "nftables$nl$a $b$nl;$nl" \
                  "nftables$nl$a vb-08914e07b5\" ;$nl" "NFTABLES$nl$a $b$nl" "LB-5ea0e1194872$nl"; do
        got=$("$UNIT" nftlinks remove "$record")
        [ "$got" = refused ] || { printf 'not refused: %s\n  gave: %s\n' "$record" "$got"; bad=1; }
    done
    for name in vb-5ea0e1194872 vb-000000000000; do
        [ "$("$UNIT" portname "$name")" = ok ] || { echo "$name refused"; bad=1; }
    done
    for name in vb-5ea0e119487 vb-5ea0e11948720 vb-5EA0E1194872 ve-5ea0e1194872 'vb-5ea0e119487"' vb-web ''; do
        [ "$("$UNIT" portname "$name")" = refused ] || { echo "$name taken for a port"; bad=1; }
    done
    return $bad
}

# bridge_accept_fwmark: a mark, or a mark and its mask, in decimal or hex,
# that a packet can carry and nft reads as written.
t_fwmarks() {
    bad=0
    expect() { # text, what parse_fwmark makes of it
        got=$("$UNIT" fwmark "$1" | paste -sd' ' -)
        [ "$got" = "$2" ] || { echo "'$1': $got, expected $2"; bad=1; }
    }
    expect 0x10 'mark 0x10 mask 0xffffffff as 0x10'
    expect 16/0xf0 'mark 0x10 mask 0xf0 as 0x10/0xf0'
    expect 0x1/0x3 'mark 0x1 mask 0x3 as 0x1/0x3'
    expect 0xFFFFFFFF 'mark 0xffffffff mask 0xffffffff as 0xffffffff'
    expect 4294967295 'mark 0xffffffff mask 0xffffffff as 0xffffffff'
    # 0 is every unmarked packet's; a bit outside the mask, no packet's; a
    # leading 0 is octal to nft
    for text in 0 0x0 0/0xff 1/0 0x10/0x1 016 08 0x 0x123456789 4294967296 1/ /1 1/2/3 ' 1' '1 ' -1 +1 1x 0x1g ''; do
        expect "$text" refused
    done
    return $bad
}

# What doctor and setup name as dropping what lightbox's nftables rules
# accept: forward base chains whose policy is drop, in ip, inet and bridge.
t_forward_drop_chains() {
    listing='table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
}
table inet firewall {
	chain fwd {
		type filter hook forward priority 0; policy drop;
	}
	chain mine {
	}
}
table inet open {
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
}
table ip6 filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
}
table bridge lightbox {
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
}
table bridge other {
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}'
    got=$("$UNIT" dropping "$listing")
    [ "$got" = 'chains 3
ip filter FORWARD, inet firewall fwd, bridge other forward' ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" dropping 'table inet open {
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
}')
    [ "$got" = 'chains 0' ] || { printf '%s\n' "$got"; return 1; }
}

# Where lightbox's settings come from: --config, then LIGHTBOX_CONFIG unless
# it is empty, then /etc/lightbox/lightbox.conf, then none. "home" is a file
# in $HOME with none of the others, which lightbox does not read and ends at.
t_config_sources() {
    bad=0
    expect() { # given env etc home -> source
        got=$("$UNIT" config-source "$1" "$2" "$3" "$4")
        [ "$got" = "$5" ] || { echo "config-source $1 '$2' $3 $4: $got, expected $5"; bad=1; }
    }
    for etc in 0 1; do for home in 0 1; do
        expect /x.conf /y.conf "$etc" "$home" given
        expect /x.conf -       "$etc" "$home" given
        expect -       /y.conf "$etc" "$home" env
    done; done
    expect - '' 1 1 etc
    expect - -  1 0 etc
    expect - '' 0 1 home
    expect - -  0 1 home
    expect - -  0 0 none
    expect - '' 0 0 none
    return $bad
}

# The kernel doctor asks for: 5.10, the floor lightc sets, or later, read from
# the release as the kernel gives it.
t_kernel_floor() {
    bad=0
    expect() { # release, verdict
        got=$("$UNIT" kernel "$1")
        [ "$got" = "$2" ] || { echo "kernel '$1': $got, expected $2"; bad=1; }
    }
    expect 5.10.0 'yes 5.10'
    expect 5.10 'yes 5.10'
    expect 6.12.117-t480fast3 'yes 6.12'
    expect 7.0.0-1017-azure 'yes 7.0'
    expect 5.15.0-91-generic 'yes 5.15'
    expect 5.9.16 'no 5.9'
    expect 4.19.0-25-amd64 'no 4.19'
    expect 5.4.0 'no 5.4'
    expect 3.10.0-1160.el7.x86_64 'no 3.10'
    expect 10.1 'yes 10.1'
    for text in '' 5 5. .10 x5.10 'v6.1' ' 6.1'; do
        expect "$text" unreadable
    done
    return $bad
}

# What setup puts in its chains: between two ports of the bridge what a link
# allows and nothing else; out by any interface but the bridge, and back what
# belongs to that; masquerading of the subnet, as the network spells it, when
# ip_masq is true. For --net outside (ROADMAP 8.5), what leaves the bridge and
# what reaches the host from it goes through LIGHTBOX-EGRESS, and
# LIGHTBOX-OUTSIDE refuses the host's addresses and the ranges that are no
# one's on the internet.
t_firewall_setup_text() {
    got=$("$UNIT" firewall setup 10.9.5.0/16 10.9.0.1 br7 true)
    want='*filter
-F LIGHTBOX-FORWARD
-A LIGHTBOX-FORWARD -i br7 -o br7 -j LIGHTBOX-LINKS
-A LIGHTBOX-FORWARD -i br7 ! -o br7 -j LIGHTBOX-EGRESS
-A LIGHTBOX-FORWARD -i br7 -o br7 -j DROP
-A LIGHTBOX-FORWARD -i br7 ! -o br7 -j ACCEPT
-A LIGHTBOX-FORWARD -o br7 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-F LIGHTBOX-INPUT
-A LIGHTBOX-INPUT -i br7 -j LIGHTBOX-EGRESS
-F LIGHTBOX-OUTSIDE
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type LOCAL -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type LOCAL -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type BROADCAST -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type BROADCAST -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type MULTICAST -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -m addrtype --dst-type MULTICAST -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 0.0.0.0/8 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 0.0.0.0/8 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 10.0.0.0/8 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 10.0.0.0/8 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 100.64.0.0/10 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 100.64.0.0/10 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 127.0.0.0/8 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 127.0.0.0/8 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 169.254.0.0/16 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 169.254.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 172.16.0.0/12 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 172.16.0.0/12 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 192.0.0.0/24 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 192.0.0.0/24 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 192.168.0.0/16 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 192.168.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 198.18.0.0/15 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 198.18.0.0/15 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-OUTSIDE -d 224.0.0.0/3 -p tcp -j REJECT --reject-with tcp-reset
-A LIGHTBOX-OUTSIDE -d 224.0.0.0/3 -j REJECT --reject-with icmp-admin-prohibited
COMMIT
*nat
-F LIGHTBOX-POSTROUTING
-A LIGHTBOX-POSTROUTING -s 10.9.0.0/16 ! -o br7 -j MASQUERADE
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall setup 10.0.0.0/24 10.0.0.1 br0 false | sed -n '/^\*nat/,$p')
    [ "$got" = '*nat
-F LIGHTBOX-POSTROUTING
COMMIT' ] || { echo "with ip_masq = false:"; printf '%s\n' "$got"; return 1; }
}

# --net outside under iptables (ROADMAP 8.5): a chain of the container's
# own, by a name made from its name, that lets on what answers it and what
# goes to its name servers on port 53, and sends the rest to
# LIGHTBOX-OUTSIDE; LIGHTBOX-EGRESS jumps to it for its address. An address
# that is not one in the form lightbox writes gets no rules.
t_firewall_egress_text() {
    got=$("$UNIT" firewall egress web 10.199.0.5 10.0.0.2 1.1.1.1)
    want='*filter
:LO-5ea0e1194872 - [0:0]
-A LO-5ea0e1194872 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A LO-5ea0e1194872 -d 10.0.0.2 -p udp --dport 53 -j RETURN
-A LO-5ea0e1194872 -d 10.0.0.2 -p tcp --dport 53 -j RETURN
-A LO-5ea0e1194872 -d 1.1.1.1 -p udp --dport 53 -j RETURN
-A LO-5ea0e1194872 -d 1.1.1.1 -p tcp --dport 53 -j RETURN
-A LO-5ea0e1194872 -j LIGHTBOX-OUTSIDE
-A LIGHTBOX-EGRESS -s 10.199.0.5 -j LO-5ea0e1194872
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" firewall egress web 10.199.0.5 | grep -c -- '--dport 53')
    [ "$got" = 0 ] || { echo "rules for name servers without one: $got"; return 1; }
    for ip in 10.199.0.05 10.199.0.5/32 ' 10.199.0.5' 10.199.0.256 '10.199.0.5 -j ACCEPT' ''; do
        got=$("$UNIT" firewall egress web "$ip")
        [ "$got" = 'too long' ] || { echo "address '$ip': $got"; return 1; }
    done
    got=$("$UNIT" firewall egress web 10.199.0.5 '1.1.1.1 -j X')
    [ "$got" = 'too long' ] || { echo "a name server with more in it: $got"; return 1; }
}

# --net proxy under iptables (ROADMAP 8.6): the container's chain lets on
# what answers it and what goes to its proxy's port of the gateway, and
# refuses the rest; at the top of LIGHTBOX-LINKS, before any link's chain,
# what the bridge switches from it or to it is dropped. An address, a
# gateway or a port that is not one lightbox writes gets no rules.
t_firewall_proxy_text() {
    got=$("$UNIT" firewall egress-proxy web 10.199.0.5 10.199.0.1 3128)
    want='*filter
:LO-5ea0e1194872 - [0:0]
-A LO-5ea0e1194872 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A LO-5ea0e1194872 -d 10.199.0.1 -p tcp --dport 3128 -j RETURN
-A LO-5ea0e1194872 -p tcp -j REJECT --reject-with tcp-reset
-A LO-5ea0e1194872 -j REJECT --reject-with icmp-admin-prohibited
-A LIGHTBOX-EGRESS -s 10.199.0.5 -j LO-5ea0e1194872
-I LIGHTBOX-LINKS 1 -s 10.199.0.5 -j DROP
-I LIGHTBOX-LINKS 1 -d 10.199.0.5 -j DROP
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
    for args in '10.199.0.05 10.199.0.1 3128' '10.199.0.5 10.199.0.01 3128' '10.199.0.5 10.199.0.1 0' \
                '10.199.0.5 10.199.0.1 65536' '10.199.0.5 - 3128'; do
        # shellcheck disable=SC2086     # the words of a case
        got=$("$UNIT" firewall egress-proxy web $args)
        [ "$got" = 'too long' ] || { echo "$args: $got"; return 1; }
    done
}

# --net proxy under nftables: the record is one line, of the address, its
# proxy's address and port and its port on the bridge; from it the elements
# of the sets proxied, proxy_to and, in the bridge table, sealed. A record
# that is not one lightbox writes is refused.
t_nft_proxy_text() {
    got=$("$UNIT" firewall nft-egress-proxy web 10.199.0.5 10.199.0.1 3128)
    [ "$got" = 'nftables
proxy 10.199.0.5 10.199.0.1 3128 vb-5ea0e1194872' ] || { printf '%s\n' "$got"; return 1; }
    record='nftables
proxy 10.199.0.5 10.199.0.1 3128 vb-5ea0e1194872
'
    elements='element ip lightbox proxied { 10.199.0.5 }
element ip lightbox proxy_to { 10.199.0.5 . 10.199.0.1 . 3128 }
element bridge lightbox sealed { "vb-5ea0e1194872" }'
    got=$("$UNIT" nftegress add "$record")
    [ "$got" = "$(printf '%s\n' "$elements" | sed 's/^/add /')" ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" nftegress remove "$record")
    [ "$got" = "$(printf '%s\n' "$elements" | sed 's/^/add /'; printf '%s\n' "$elements" | sed 's/^/delete /')" ] ||
        { printf '%s\n' "$got"; return 1; }
    for line in 'proxy 10.199.0.5 10.199.0.1 3128' 'proxy 10.199.0.5 10.199.0.1 3128 vb-5ea0e1194872 x' \
                'proxy 10.199.0.5 10.199.0.1 03128 vb-5ea0e1194872' 'proxy 10.199.0.5 10.199.0.1 0 vb-5ea0e1194872' \
                'proxy 10.199.0.5 10.199.0.1 65536 vb-5ea0e1194872' 'proxy 10.199.0.5 10.199.0.01 3128 vb-5ea0e1194872' \
                'proxy 10.199.0.5  10.199.0.1 3128 vb-5ea0e1194872' 'proxy 10.199.0.5 10.199.0.1 3128 vb-5ea0e119487' \
                'proxy 10.199.0.5 10.199.0.1 3128 vb-5ea0e1194872 }' 'proxy 10.199.0.5 10.199.0.1 3128 eth0' \
                'proxy 10.199.0.5 10.199.0.1 3128 "vb-5ea0e119487"'; do
        got=$("$UNIT" nftegress add "nftables
$line
")
        [ "$got" = refused ] || { printf 'record %s: %s\n' "$line" "$got"; return 1; }
    done
    for wrong in "${record%?}" "${record}10.0.0.1
"; do
        got=$("$UNIT" nftegress add "$wrong")
        [ "$got" = refused ] || { printf 'record %s: %s\n' "$wrong" "$got"; return 1; }
    done
}

# What a start gives iptables-restore for a container with links and --net
# outside: one table, both chains declared before any rule.
t_firewall_both_text() {
    got=$("$UNIT" firewall both web 10.199.0.5 10.0.0.2 db)
    want='*filter
:LB-5ea0e1194872 - [0:0]
:LO-5ea0e1194872 - [0:0]
-A LB-5ea0e1194872 -m physdev --physdev-in vb-5ea0e1194872 --physdev-out vb-08914e07b53b -j ACCEPT
-A LB-5ea0e1194872 -m physdev --physdev-in vb-08914e07b53b --physdev-out vb-5ea0e1194872 -j ACCEPT
-A LIGHTBOX-LINKS -j LB-5ea0e1194872
-A LO-5ea0e1194872 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A LO-5ea0e1194872 -d 10.0.0.2 -p udp --dport 53 -j RETURN
-A LO-5ea0e1194872 -d 10.0.0.2 -p tcp --dport 53 -j RETURN
-A LO-5ea0e1194872 -j LIGHTBOX-OUTSIDE
-A LIGHTBOX-EGRESS -s 10.199.0.5 -j LO-5ea0e1194872
COMMIT'
    [ "$got" = "$want" ] || { printf '%s\n' "$got"; return 1; }
}

# --net outside under nftables: the record is the address and the name
# servers, a line each; from it the elements of the sets outside and
# outside_dns, put in, or put in and taken out again. A record that is not
# one lightbox writes is refused.
t_nft_egress_text() {
    got=$("$UNIT" firewall nft-egress 10.199.0.5 10.0.0.2 1.1.1.1)
    [ "$got" = 'nftables
10.199.0.5
10.0.0.2
1.1.1.1' ] || { printf '%s\n' "$got"; return 1; }
    record=$(printf 'nftables\n10.199.0.5\n10.0.0.2\n1.1.1.1\n')
    got=$("$UNIT" nftegress add "$record
")
    [ "$got" = 'add element ip lightbox outside { 10.199.0.5 }
add element ip lightbox outside_dns { 10.199.0.5 . 10.0.0.2, 10.199.0.5 . 1.1.1.1 }' ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" nftegress remove "$record
")
    [ "$got" = 'add element ip lightbox outside { 10.199.0.5 }
add element ip lightbox outside_dns { 10.199.0.5 . 10.0.0.2, 10.199.0.5 . 1.1.1.1 }
delete element ip lightbox outside { 10.199.0.5 }
delete element ip lightbox outside_dns { 10.199.0.5 . 10.0.0.2, 10.199.0.5 . 1.1.1.1 }' ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" nftegress add 'nftables
10.199.0.5
')
    [ "$got" = 'add element ip lightbox outside { 10.199.0.5 }' ] || { echo "without name servers: $got"; return 1; }
    for wrong in '' 'nftables
' 'iptables
10.199.0.5
' 'nftables
10.199.0.5' 'nftables
10.199.0.05
' 'nftables
10.199.0.5 }
' 'nftables
10.199.0.5
1.1.1.1
1.1.1.2
1.1.1.3
1.1.1.4
'; do
        got=$("$UNIT" nftegress add "$wrong")
        [ "$got" = refused ] || { printf 'record %s: %s\n' "$wrong" "$got"; return 1; }
    done
}

# A box of --net outside and --ipv6: its record has its IPv6 address after
# its IPv4 one, and the set outside of ip6 lightbox gets it. Its IPv6
# address in no other place and in no other form is refused.
t_nft_egress_ipv6() {
    nl='
'
    got=$("$UNIT" firewall nft-egress6 fd3a:91c2:7e05::/64 10.0.0.124 10.0.0.2 1.1.1.1)
    [ "$got" = 'nftables
10.0.0.124
ip6 fd3a:91c2:7e05::7c
10.0.0.2
1.1.1.1' ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" nftegress add "$got$nl")
    [ "$got" = 'add element ip lightbox outside { 10.0.0.124 }
add element ip6 lightbox outside { fd3a:91c2:7e05::7c }
add element ip lightbox outside_dns { 10.0.0.124 . 10.0.0.2, 10.0.0.124 . 1.1.1.1 }' ] || { printf '%s\n' "$got"; return 1; }
    got=$("$UNIT" nftegress remove "nftables${nl}10.0.0.124${nl}ip6 fd3a:91c2:7e05::7c${nl}")
    [ "$got" = 'add element ip lightbox outside { 10.0.0.124 }
add element ip6 lightbox outside { fd3a:91c2:7e05::7c }
delete element ip lightbox outside { 10.0.0.124 }
delete element ip6 lightbox outside { fd3a:91c2:7e05::7c }' ] || { printf '%s\n' "$got"; return 1; }
    for wrong in "ip6 fd3a::2${nl}10.0.0.2" "10.0.0.2${nl}ip6 fd3a::2${nl}ip6 fd3a::3" "10.0.0.2${nl}ip6 FD3A::2" \
                 "10.0.0.2${nl}ip6 fd3a:0::2" "10.0.0.2${nl}ip6 10.0.0.3" "10.0.0.2${nl}ip6 fd3a::2 }" \
                 "10.0.0.2${nl}ip6 " "10.0.0.2${nl}1.1.1.1${nl}ip6 fd3a::2" "10.0.0.2${nl}ip6  fd3a::2"; do
        got=$("$UNIT" nftegress add "nftables${nl}${wrong}${nl}")
        [ "$got" = refused ] || { printf 'record %s: %s\n' "$wrong" "$got"; return 1; }
    done
}

t_limits() {
    bad=0
    expect() { # kind, text, expected
        got=$("$UNIT" limit "$1" "$2")
        [ "$got" = "$3" ] || { echo "$1 '$2': $got, expected $3"; bad=1; }
    }
    for text in 1 4096 268435456 64K 64k 256M 256m 1G 2g 1T 2t max 9223372036854775807 8589934591G 8388607T; do
        expect mem "$text" ok
    done
    # the kernel would read a leading 0 as octal: 0100M is 64M to it
    for text in '' 0 0100M 00 M 1P 1GB 1.5G -1 +1 ' 1G' '1G ' 'not-a-size' MAX 9223372036854775808 8589934592G 8388608T 99999999999999999999 '1G
privileged=1'; do
        expect mem "$text" refused
    done
    for text in 1 128 4194304 max; do expect pids "$text" ok; done
    for text in '' 0 010 -1 4194305 123456789 12a 1.5 MAX '5
'; do
        expect pids "$text" refused
    done
    expect cpu 1 'quota 100000'
    expect cpu 2 'quota 200000'
    expect cpu 0.5 'quota 50000'
    expect cpu 0.25 'quota 25000'
    expect cpu 1.5 'quota 150000'
    expect cpu 0.01 'quota 1000'
    expect cpu 512 'quota 51200000'
    # no zero in front of a digit, as no number lightbox reads has one
    for text in '' 0 0.0 0.00 0.001 0.125 .5 1. 1.x -1 +1 512.01 513 1024 1e3 abc '1 ' 1,5 02 00.5 007; do
        expect cpu "$text" refused
    done
    expect oom 0 'score 0'
    expect oom -1000 'score -1000'
    expect oom 1000 'score 1000'
    for text in '' abc 12abc 1001 -1001 1.5 ' 5'; do expect oom "$text" refused; done
    # swap: what mem takes, or none
    for text in 0 1 64M 1g max 8388607T; do expect swap "$text" ok; done
    for text in '' 00 0100M -1 lots MAX '0 ' '64M
mem=1G'; do expect swap "$text" refused; done
    # a line of io.max for one disk, with numbers the kernel cannot read in another base
    for text in '8:0 rbps=1048576' '8:0 wbps=max' '259:0 rbps=1 wbps=2 riops=3 wiops=4' '8:16 wiops=max riops=10' \
                '4095:1048575 rbps=9223372036854775807'; do
        expect io "$text" ok
    done
    for text in '' 8:0 '8:0 ' '8:0 rbps' '8:0 rbps=' '8:0 rbps=0' '8:0 rbps=01' '8:0 rbps=0x10' '8:0 xbps=1' \
                '8:0 rbps=1 rbps=2' '8:0  rbps=1' '8:0 rbps=1 ' ' 8:0 rbps=1' '08:0 rbps=1' '8:00 rbps=1' \
                '0:0 rbps=1' '4096:0 rbps=1' '8:1048576 rbps=1' '8 rbps=1' '8:0,rbps=1' '8:0 rbps=maximum' \
                '8:0 rbps=9223372036854775808' '8:0 rbps=1
privileged=1' 'a:b rbps=1'; do
        expect io "$text" refused
    done
    return $bad
}

# The controllers a container's cgroup has: one that a limit needs is there
# or the start is refused; one that is missing and not needed is said once.
t_controllers() {
    bad=0
    expect() { # listed, mem, pids, swap, io, expected (with what was said before it)
        got=$("$UNIT" controllers "$1" "$2" "$3" "$4" "$5" 2>&1 | paste -sd'|' -)
        [ "$got" = "$6" ] || { echo "'$1' for mem $2 pids $3 swap $4 io '$5': $got"; echo "  expected $6"; bad=1; }
    }
    all='cpuset cpu io memory hugetlb pids rdma misc'
    expect "$all" 256M 128 - - 'have memory pids cpu io'
    expect "$all" 256M 128 64M '8:0 rbps=1' 'have memory pids cpu io'
    # without io: a container without an I/O limit is told once, one with one is refused
    expect 'cpuset cpu memory pids' 256M 128 - - "Warning: the container's cgroup has no io controller; the container has no I/O limit that needs it|have memory pids cpu"
    expect 'cpuset cpu memory pids' 256M 128 - '8:0 rbps=1' "refused: the container's cgroup has no io controller, and the container has an I/O limit"
    # cpuset is not cpu, nor is a name with more to it
    expect 'cpuset memory pids io' 256M 128 - - "refused: the container's cgroup has no cpu controller, and every container has a CPU limit"
    expect 'cpuacct memory pids io' 256M 128 - - "refused: the container's cgroup has no cpu controller, and every container has a CPU limit"
    # memory, for a memory limit or a swap limit that was given; not for the 0 of no --swap
    expect 'cpu io pids' 256M 128 - - "refused: the container's cgroup has no memory controller, and the container has a memory or a swap limit"
    expect 'cpu io pids' max 128 1G - "refused: the container's cgroup has no memory controller, and the container has a memory or a swap limit"
    expect 'cpu io pids' max 128 0 - "refused: the container's cgroup has no memory controller, and the container has a memory or a swap limit"
    expect 'cpu io pids' max 128 - - "Warning: the container's cgroup has no memory controller: nothing keeps the container from swapping|have pids cpu io"
    expect 'cpu io pids' max 128 max - "Warning: the container's cgroup has no memory controller: nothing keeps the container from swapping|have pids cpu io"
    # pids, for a process limit
    expect 'cpu io memory' 256M 128 - - "refused: the container's cgroup has no pids controller, and the container has a process limit"
    expect 'cpu io memory' 256M max - - "Warning: the container's cgroup has no pids controller; the container has no process limit that needs it|have memory cpu io"
    # a refusal says nothing of what else is missing, not before it either
    expect 'cpu memory' 256M max - '8:0 rbps=1' "refused: the container's cgroup has no io controller, and the container has an I/O limit"
    # two missing, two warnings, and a list with a newline at its end as the kernel writes it
    expect 'cpu memory
' max max - - "Warning: the container's cgroup has no pids controller; the container has no process limit that needs it|Warning: the container's cgroup has no io controller; the container has no I/O limit that needs it|have memory cpu"
    return $bad
}

# ─── A container's configuration ────────────────────────────────────────────

# Runs a function with $D as a directory of containers that holds one, "web".
in_config_dir() { # function
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkdir "$D/web"
    ( "$1" )
    rc=$?
    rm -rf -- "$D"
    return $rc
}
config()  { "$UNIT" config "$D" web "$@"; }
written() { "$UNIT" config-write "$D" web "$@"; }

config_as_written() {
    {
        echo 'version=1'
        echo 'mem=512M'
        echo 'pids=64'
        echo 'cpu=0.5'
        echo 'oom_score=-300'
        echo 'privileged=1'
        echo 'readonly=1'
        echo 'io=8:0 rbps=1048576'
        echo 'swap=1G'
        echo 'vol=/srv/data:/data'
        echo 'vol=/etc/app.conf:/etc/app.conf:ro'
        echo 'link=db'
        echo 'link=cache'
    } > "$D/web/.conf"
    got=$(config)
    want='version 1
mem 512M
pids 64
cpu 0.5
oom_score -300
privileged 1
readonly 1
seccomp deny
net nat
dns -
io 8:0 rbps=1048576
swap 1G
base -
ttl -
restart no
log_size -
id -
profile -
workdir -
userns -
vol /srv/data -> /data rw
vol /etc/app.conf -> /etc/app.conf ro
link db
link cache'
    printf '%s\n' "$got"
    [ "$got" = "$want" ]
}
t_config_is_read_whole() { in_config_dir config_as_written; }

# userns=0 and uid_start, which lightbox up to 0.5 could write, still read and
# change nothing. userns=1 is read with a uid_start and a gid_start that start
# a range of 65536 ids with neither host root nor 4294967295 in it, and
# refused without them.
config_userns_keys() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf 'userns=0\nuid_start=100000\n'
    printf '%s\n' "$got" | grep -qx 'userns -' || return 1
    conf 'userns=1\nuid_start=100000\ngid_start=2147483647\n'
    printf '%s\n' "$got" | grep -qx 'userns 100000 2147483647' || return 1
    conf 'userns=1\nuid_start=4294901759\ngid_start=1\n'
    printf '%s\n' "$got" | grep -qx 'userns 4294901759 1' || return 1
    for wrong in 'userns=1\nuid_start=100000\n' 'userns=1\ngid_start=100000\n' 'userns=1\n' \
                 'userns=1\nuid_start=0\ngid_start=100000\n' 'userns=1\nuid_start=4294901760\ngid_start=100000\n'; do
        conf "$wrong"
        [ "$got" = "refused: $D/web/.conf: has userns=1 without a uid_start and a gid_start of a range of 65536 ids that has neither 0 nor 4294967295 in it" ] ||
            return 1
    done
    for wrong in 'uid_start=4294967296\n' 'uid_start=-1\n' 'gid_start=0100\n' 'userns=2\n'; do
        conf "$wrong"
        case $got in "refused: $D/web/.conf: line 6: "*) ;; *) return 1 ;; esac
    done
}
t_config_userns_keys() { in_config_dir config_userns_keys; }

# seccomp=, the profile (ROADMAP 8.3): allow or deny, and without the line the
# deny-list; anything else is refused with its line, and so is a second one.
config_seccomp_key() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf 'seccomp=allow\n'
    printf '%s\n' "$got" | grep -qx 'seccomp allow' || return 1
    conf 'seccomp=deny\n'
    printf '%s\n' "$got" | grep -qx 'seccomp deny' || return 1
    conf ''
    printf '%s\n' "$got" | grep -qx 'seccomp deny' || return 1
    for wrong in allowed ALLOW 1 ''; do
        conf "seccomp=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: seccomp is not allow or deny" ] || return 1
    done
    conf 'seccomp=allow\nseccomp=deny\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_seccomp_key() { in_config_dir config_seccomp_key; }

# net= and dns= (ROADMAP 8.5): nat, outside or none, and without the line nat,
# as a container from before 0.8 has; up to three name servers, each in the
# form lightbox writes. Anything else is refused with its line, and so is a
# second of either. proxy:<address>:<port> (ROADMAP N.7) with an address as
# parse_ipv4 takes it, and none where no machine's proxy is.
config_net_keys() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    for mode in nat outside none proxy:3128 proxy:1 proxy:65535 proxy:192.168.1.10:3128 proxy:1.0.0.0:1 \
                proxy:223.255.255.255:65535 proxy:100.64.0.1:8080 proxy:169.253.0.1:3128 proxy:126.255.255.255:80; do
        conf "net=$mode\\n"
        printf '%s\n' "$got" | grep -qx "net $mode" || return 1
    done
    conf ''
    printf '%s\n' "$got" | grep -qx 'net nat' && printf '%s\n' "$got" | grep -qx 'dns -' || return 1
    for wrong in Outside 'nat,' internet '' proxy proxy: proxy:0 proxy:65536 proxy:03128 proxy:+80 proxy:-80 \
                 'proxy:80 ' proxy:8o proxy:99999999999999999999 Proxy:80 proxy=80 proxy::3128 \
                 proxy:1.2.3.4: proxy:1.2.3.4:0 proxy:1.2.3.4:3128:1 proxy:1.2.3:3128 proxy:01.2.3.4:3128 \
                 proxy:1.2.3.256:3128 'proxy: 1.2.3.4:3128' proxy:1.2.3.4.5:3128 proxy:1.2.3.4:+80 \
                 proxy:host.example:3128 proxy:255.255.255.255255:1; do
        conf "net=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: net is not nat, outside, none, proxy:<port> or proxy:<address>:<port>" ] ||
            { echo "net=$wrong: $got"; return 1; }
    done
    for wrong in 0.0.0.0 0.255.255.255 127.0.0.1 127.255.255.254 169.254.169.254 169.254.0.1 224.0.0.1 \
                 239.255.255.250 240.0.0.1 255.255.255.255; do
        conf "net=proxy:$wrong:3128\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: a proxy is at no address of 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 or 224.0.0.0/3" ] ||
            { echo "net=proxy:$wrong:3128: $got"; return 1; }
    done
    conf 'net=outside\nnet=nat\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
    conf 'dns=10.0.0.2,1.1.1.1,8.8.8.8\n'
    printf '%s\n' "$got" | grep -qx 'dns 10.0.0.2,1.1.1.1,8.8.8.8' || return 1
    conf 'dns=1.1.1.1\n'
    printf '%s\n' "$got" | grep -qx 'dns 1.1.1.1' || return 1
    for wrong in '' '1.1.1.1,' ',1.1.1.1' 1.1.1.01 1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4 '1.1.1.1 2.2.2.2' 1.1.1.1/32 a; do
        conf "dns=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: dns is not a list of up to 3 IPv4 addresses" ] ||
            { echo "dns=$wrong"; return 1; }
    done
    conf 'dns=1.1.1.1\ndns=8.8.8.8\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_net_keys() { in_config_dir config_net_keys; }

# ttl= (ROADMAP 8.8) is a duration as exec --timeout takes one, kept as it was
# written, and once at most; without it, none. One that 0.11 wrote with zeros
# in front of its number is still read, as the same duration.
config_ttl_key() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf ''
    printf '%s\n' "$got" | grep -qx 'ttl -' || return 1
    for pair in '2s:2000' '30m:1800000' '1.5h:5400000' '90:90000' '365d:31536000000' '1ms:1' '500ms:500' \
                '05m:300000' '007:7000' '00.5:500' '0365d:31536000000'; do
        conf "ttl=${pair%%:*}\\n"
        printf '%s\n' "$got" | grep -qx "ttl ${pair%%:*} ${pair##*:}" || { echo "ttl=${pair%%:*}"; return 1; }
    done
    for wrong in '' 0 0s 00 00s 0ms 0366d 366d -1 2x '2 s' .5 1.5ms 1m30s; do
        conf "ttl=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: ttl is not a duration from 1 ms to 365 days, such as 30m or 8h" ] ||
            { echo "ttl=$wrong"; return 1; }
    done
    conf 'ttl=2s\nttl=3s\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_ttl_key() { in_config_dir config_ttl_key; }

# restart= (ROADMAP M.2) is no, always, on-failure or on-failure:<n> of 1 to
# 1000, once at most; without it, no. on-failure alone is 5 tries.
config_restart_key() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf ''
    printf '%s\n' "$got" | grep -qx 'restart no' || return 1
    for pair in 'no=no' 'always=always' 'on-failure=on-failure:5' 'on-failure:1=on-failure:1' \
                'on-failure:1000=on-failure:1000'; do
        conf "restart=${pair%%=*}\\n"
        printf '%s\n' "$got" | grep -qx "restart ${pair#*=}" || { echo "restart=${pair%%=*}"; return 1; }
    done
    for wrong in '' No ALWAYS yes on-failure: on-failure:0 on-failure:01 on-failure:1001 on-failure:-1 \
                 'on-failure:2 ' on-failure:x unless-stopped; do
        conf "restart=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: restart is not no, always, on-failure or on-failure:<n> of 1 to 1000" ] ||
            { echo "restart=$wrong"; return 1; }
    done
    conf 'restart=always\nrestart=no\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_restart_key() { in_config_dir config_restart_key; }

# log_size= (ROADMAP M.3) is a size of 1M or more, or max, once at most;
# without it, lightbox.conf's.
config_log_size_key() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf ''
    printf '%s\n' "$got" | grep -qx 'log_size -' || return 1
    for size in 1M 1024K 16M 16m 2G max; do
        conf "log_size=$size\\n"
        printf '%s\n' "$got" | grep -qx "log_size $size" || { echo "log_size=$size"; return 1; }
    done
    for wrong in '' 0 1023K 512 16X -1M ' 16M' MAX; do
        conf "log_size=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: log_size is not a size of 1M or more, such as 16M, or max" ] ||
            { echo "log_size=$wrong"; return 1; }
    done
    conf 'log_size=4M\nlog_size=8M\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_log_size_key() { in_config_dir config_log_size_key; }

# The wait before a box is started again (ROADMAP M.2): 1 s, doubled with
# each restart in a row, 60 s at most; a run of 60 s or more begins the row
# again. on-failure counts its tries and gives up; an end by --ttl, and an
# exit of 0 under on-failure, are not followed by a restart.
t_restart_backoff() {
    for line in 'always exited 0 0=wait 1000 after 0' 'always failed 0 3=wait 8000 after 3' \
                'always failed 0 6=wait 60000 after 6' 'always failed 0 9=wait 60000 after 9' \
                'always failed 59999 9=wait 60000 after 9' 'always failed 60000 9=wait 1000 after 0' \
                'always exited 0 -4=wait 1000 after 0' \
                'on-failure failed 0 0=wait 1000 after 0' 'on-failure failed 0 4=wait 16000 after 4' \
                'on-failure failed 100 5=given up' 'on-failure failed 60000 5=wait 1000 after 0' \
                'on-failure exited 0 0=none' 'on-failure:2 failed 0 1=wait 2000 after 1' \
                'on-failure:2 failed 0 2=given up' 'always expired 0 0=none' 'on-failure expired 0 0=none' \
                'no failed 0 0=none' 'no exited 0 0=none' 'on-failure:0 failed 0 0=refused' \
                'sometimes failed 0 0=refused'; do
        # shellcheck disable=SC2086     # the arguments, split
        got=$("$UNIT" backoff ${line%%=*} 2>&1)
        [ "$got" = "${line#*=}" ] || { echo "backoff ${line%%=*}: $got"; return 1; }
    done
}

# id= (ROADMAP 8.9) is 16 lowercase hex digits, once at most; without it,
# none, as for a box made before boxes had one.
config_id_key() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf ''
    printf '%s\n' "$got" | grep -qx 'id -' || return 1
    conf 'id=0123456789abcdef\n'
    printf '%s\n' "$got" | grep -qx 'id 0123456789abcdef' || return 1
    for wrong in '' 0123456789ABCDEF 0123456789abcde 0123456789abcdef0 0123456789abcdeg ' 0123456789abcdef'; do
        conf "id=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: id is not 16 lowercase hex digits" ] || { echo "id=$wrong"; return 1; }
    done
    conf 'id=0123456789abcdef\nid=fedcba9876543210\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_id_key() { in_config_dir config_id_key; }

# profile=agent and workdir= (ROADMAP 8.10): the profile a box was made with,
# which is agent or none, and where its commands run, an absolute path; once
# at most each, and none without them.
config_profile_keys() {
    head='version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\n'
    # shellcheck disable=SC2059     # the head is a format of its own
    conf() { printf "$head$1" > "$D/web/.conf"; got=$(config); printf '%s\n' "$got"; }
    conf ''
    printf '%s\n' "$got" | grep -qx 'profile -' && printf '%s\n' "$got" | grep -qx 'workdir -' || return 1
    conf 'profile=agent\nworkdir=/workspace\n'
    printf '%s\n' "$got" | grep -qx 'profile agent' && printf '%s\n' "$got" | grep -qx 'workdir /workspace' || return 1
    for wrong in '' Agent agent2 none; do
        conf "profile=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: profile is not agent" ] || { echo "profile=$wrong"; return 1; }
    done
    for wrong in '' workspace ./w; do
        conf "workdir=$wrong\\n"
        [ "$got" = "refused: $D/web/.conf: line 6: workdir is not an absolute path" ] || { echo "workdir=$wrong"; return 1; }
    done
    conf 'profile=agent\nprofile=agent\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
    conf 'workdir=/a\nworkdir=/b\n'
    case $got in "refused: $D/web/.conf: line 7: "*) ;; *) return 1 ;; esac
}
t_config_profile_keys() { in_config_dir config_profile_keys; }

# The ranges /etc/subuid and /etc/subgid give lightbox, and the one a new
# container gets: the first pair of 65536 that no container's overlaps, the
# k-th of each file. Other names' lines, and lines of a range that has host
# root or 4294967295 in it, are passed over and refused.
t_userns_ranges() {
    bad=0
    expect() { # want, args...
        local want=$1
        shift
        got=$("$UNIT" subid "$@" | paste -sd'|')
        [ "$got" = "$want" ] || { echo "subid $*: $got, expected $want"; bad=1; }
    }
    expect 'uid range 2147483647 2147483648|chose 2147483647 2147483647' \
        'lightbox:2147483647:2147483648' 'lightbox:2147483647:2147483648'
    expect 'uid range 200000 131072|chose 265536 300000' \
        $'someone:100000:65536\nlightbox:200000:131072\n' $'lightbox:300000:65536\nlightbox:400000:65536' 200000:400000
    expect 'uid range 200000 65536|none: every range of 65536 ids is a container'"'"'s' \
        'lightbox:200000:65536' 'lightbox:300000:65536' 200000:999999
    expect 'uid range 200000 65535|none: no range of 65536 ids' 'lightbox:200000:65535' 'lightbox:300000:65536'
    expect 'none: no range of 65536 ids' $'# nobody\nlightboxes:200000:65536\n' 'lightbox:300000:65536'
    # a range that a container's overlaps, though it starts elsewhere
    expect 'uid range 200000 196608|chose 331072 431072' 'lightbox:200000:196608' 'lightbox:300000:196608' 230000:330000
    expect 'bad uid line 2' $'x:1:2\nlightbox:0:65536' 'lightbox:300000:65536'
    expect 'bad uid line 1' 'lightbox:4294901760:65536' 'lightbox:300000:65536'
    expect 'bad gid line 1' 'lightbox:200000:65536' 'lightbox:3e5:65536'
    expect 'bad uid line 1' 'lightbox:200000' 'lightbox:300000:65536'
    for start in 1 100000 4294901759; do
        [ "$("$UNIT" userns-start "$start")" = "ok $start" ] || { echo "$start refused"; bad=1; }
    done
    for start in 0 4294901760 4294967295 4294967296 01 '' x -1; do
        [ "$("$UNIT" userns-start "$start")" = refused ] || { echo "'$start' taken"; bad=1; }
    done
    return $bad
}

# The maps of a volume of a container with --userns (ROADMAP 8.2): one line
# each, its source's owner and group as the container's root and nothing
# else; a source of host uid 0 or gid 0 is bound as it is.
t_volume_maps() {
    bad=0
    expect() { # want, args...
        local want=$1
        shift
        got=$("$UNIT" volume-maps "$@" | paste -sd'|')
        [ "$got" = "$want" ] || { echo "volume-maps $*: $got, expected $want"; bad=1; }
    }
    expect 'uid_map 1000 2147483647 1|gid_map 1001 2147483647 1' 1000 1001 2147483647 2147483647
    expect 'uid_map 4294967294 100000 1|gid_map 1 165536 1' 4294967294 1 100000 165536
    expect 'uid_map 2147483647 2147483647 1|gid_map 2147483647 2147483647 1' 2147483647 2147483647 2147483647 2147483647
    expect plain 0 0 2147483647 2147483647
    expect plain 0 1000 2147483647 2147483647
    expect plain 1000 0 2147483647 2147483647
    return $bad
}

# base=, the snapshot a container overlays: twelve hex digits, read and
# written back as they are; anything else is refused with its line.
config_base_key() {
    printf 'version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\nbase=5ea0e1194872\n' > "$D/web/.conf"
    got=$(config)
    printf '%s\n' "$got" | grep -qx 'base 5ea0e1194872' || { printf '%s\n' "$got"; return 1; }
    for wrong in 5ea0e119487 5ea0e11948720 5EA0E1194872 ../../etc/x ''; do
        printf 'version=1\nmem=64M\npids=32\ncpu=1\noom_score=0\nbase=%s\n' "$wrong" > "$D/web/.conf"
        got=$(config)
        [ "$got" = "refused: $D/web/.conf: line 6: base is not the id of a base snapshot" ] ||
            { echo "base=$wrong: $got"; return 1; }
    done
}
t_config_base_key() { in_config_dir config_base_key; }

# What a file does not say is what lightbox.conf says, and a file may say
# nothing at all.
config_defaults() {
    : > "$D/web/.conf"
    got=$(config)
    printf '%s\n' "$got"
    [ "$got" = 'version 0
mem 256M
pids 128
cpu 1
oom_score 500
privileged 0
readonly 0
seccomp deny
net nat
dns -
io -
swap -
base -
ttl -
restart no
log_size -
id -
profile -
workdir -
userns -' ] || return 1
    # a default that cannot be used is no default: the file must have the limit
    got=$(config nodefaults)
    printf '%s\n' "$got"
    case $got in 'refused: '*"$D/web/.conf"*'default_mem') ;; *) return 1 ;; esac
    printf 'version=1\nmem=1G\npids=max\ncpu=2\noom_score=0\n' > "$D/web/.conf"
    got=$(config nodefaults)
    printf '%s\n' "$got"
    case $got in 'version 1
mem 1G
pids max
cpu 2
oom_score 0
'*) ;; *) return 1 ;; esac
    # a cpu= that 0.11 kept as --cpu was typed, with zeros in front, is read
    # without them
    for pair in 02=2 002=2 00.5=0.5 010.25=10.25; do
        printf 'version=1\nmem=1G\npids=max\ncpu=%s\noom_score=0\n' "${pair%%=*}" > "$D/web/.conf"
        got=$(config nodefaults)
        printf '%s\n' "$got" | grep -qx "cpu ${pair#*=}" || { echo "cpu=${pair%%=*}: $got"; return 1; }
    done
    # each limit by itself: the file lacks it, and its default is the one named
    for missing in mem pids cpu oom_score; do
        printf 'version=1\nmem=1G\npids=max\ncpu=2\noom_score=0\n' | grep -v "^$missing=" > "$D/web/.conf"
        got=$(config nodefaults)
        setting=default_${missing%_score}
        case $got in 'refused: '*": $setting") ;; *) echo "without $missing: $got"; return 1 ;; esac
        got=$(config)
        case $got in 'version 1'*) ;; *) echo "without $missing, and a default: $got"; return 1 ;; esac
    done
    # and no file is not an empty file
    rm "$D/web/.conf"
    got=$(config)
    printf '%s\n' "$got"
    case $got in 'refused: '*'cannot be read') ;; *) return 1 ;; esac
}
t_config_defaults() { in_config_dir config_defaults; }

# A file with the version line is lightbox's own writing: whatever in it is
# not what lightbox writes means the file is damaged, and is said with the
# line it is on.
config_strict() {
    bad=0
    refuses() { # what the message must say, then the file's lines
        want=$1; shift
        printf '%s\n' "$@" > "$D/web/.conf"
        got=$(config)
        # shellcheck disable=SC2254     # $want is a pattern, and is meant as one
        case $got in "refused: $D/web/.conf: "$want) ;; *) echo "expected '$want', got: $got"; bad=1 ;; esac
    }
    refuses 'line 2: a key lightbox does not know'      version=1 colour=blue
    refuses 'line 3: is not key=value'                  version=1 mem=1G junk
    refuses 'line 3: a key the file already has'        version=1 mem=1G mem=2G
    refuses 'line 2: mem is not *'                      version=1 mem=lots
    refuses 'line 2: mem is not *'                      version=1 mem=0100M
    refuses 'line 2: pids is not *'                     version=1 pids=123456789
    refuses 'line 2: cpu is not *'                      version=1 cpu=1024
    refuses 'line 2: cpu is not *'                      version=1 cpu=00
    refuses 'line 2: oom_score is not *'                version=1 oom_score=12abc
    refuses 'line 2: swap is not *'                     version=1 swap=lots
    refuses 'line 2: swap is not *'                     version=1 swap=064M
    refuses 'line 3: a key the file already has'        version=1 swap=1G swap=2G
    refuses 'line 2: io is not *'                       version=1 io=8:0
    refuses 'line 2: io is not *'                       version=1 'io=8:0 rbps=010'
    refuses 'line 2: io is not *'                       version=1 'io=8:0 rbps=1 rbps=2'
    refuses 'line 2: privileged is not 0 or 1'          version=1 privileged=yes
    refuses 'line 2: readonly is not 0 or 1'            version=1 readonly=2
    refuses 'line 2: the link is not the name of a container' version=1 'link=a b'
    refuses 'line 2: the link is not the name of a container' version=1 link=a-name-of-thirty-one-characters
    refuses 'line 2: *absolute path without ..'         version=1 vol=/srv:/a/../b
    refuses 'line 2: a volume is written src:dst*'      version=1 vol=/srv
    refuses 'line 2: *only :ro may follow'              version=1 vol=/srv:/data:rw
    refuses 'line 2: *may not be under /proc*'          version=1 vol=/srv:/proc/sys
    refuses 'line 2: the version is not the first line' mem=1G version=1
    refuses 'line 1: the version is not a number'       version=one
    refuses 'line 1: the version is not a number'       version=0
    refuses 'line 1: was written by a newer lightbox*'  version=2 mem=1G
    # a carriage return is a control character like any other
    printf 'version=1\r\nmem=1G\r\n' > "$D/web/.conf"
    got=$(config)
    case $got in "refused: $D/web/.conf: line 1: has a control character") ;; *) echo "CRLF: $got"; bad=1 ;; esac
    # what follows a NUL byte would never be read
    printf 'version=1\nmem=1G\n\0privileged=1\n' > "$D/web/.conf"
    got=$(config)
    case $got in "refused: $D/web/.conf: has a NUL byte") ;; *) echo "NUL: $got"; bad=1 ;; esac
    # more volumes and links than a container has
    { echo version=1; for i in $(seq 1 17); do echo "vol=/srv:/v$i"; done; } > "$D/web/.conf"
    got=$(config)
    case $got in "refused: $D/web/.conf: line 18: more than 16 volumes") ;; *) echo "17 volumes: $got"; bad=1 ;; esac
    { echo version=1; for i in $(seq 1 9); do echo "link=c$i"; done; } > "$D/web/.conf"
    got=$(config)
    case $got in "refused: $D/web/.conf: line 10: more than 8 links") ;; *) echo "9 links: $got"; bad=1 ;; esac
    # a file too large to be a configuration
    { echo version=1; head -c 50000 /dev/zero | tr '\0' '\n'; } > "$D/web/.conf"
    got=$(config)
    case $got in "refused: $D/web/.conf: is larger than lightbox supports") ;; *) echo "large: $got"; bad=1 ;; esac
    # the line that is named is the line an editor shows, empty ones counted
    refuses 'line 5: a key lightbox does not know'      version=1 '' mem=1G '' colour=blue
    # empty lines are no lines
    printf '\nversion=1\n\nmem=1G\n\n' > "$D/web/.conf"
    got=$(config)
    case $got in 'version 1
mem 1G
'*) ;; *) echo "empty lines: $got"; bad=1 ;; esac
    return $bad
}
t_config_is_read_strictly() { in_config_dir config_strict; }

# A file from before the version line is read as it was read then: the first
# of two values counts, and what lightbox does not know is passed over. What
# it does know still has to be a value.
config_from_before() {
    {
        echo 'mem=512M'
        echo 'pids=64'
        echo 'cpu=2'
        echo 'a line that is no setting'
        echo 'colour=blue'
        echo 'mem=1G'
        echo 'privileged=1'
        echo 'oom_score=100'
        echo 'vol=/srv/data//:/data/'
        echo 'vol=/srv/other:/data'
        echo 'link=db'
    } > "$D/web/.conf"
    got=$(config)
    printf '%s\n' "$got"
    [ "$got" = 'version 0
mem 512M
pids 64
cpu 2
oom_score 100
privileged 1
readonly 0
seccomp deny
net nat
dns -
io -
swap -
base -
ttl -
restart no
log_size -
id -
profile -
workdir -
userns -
vol /srv/data -> /data rw
vol /srv/other -> /data rw
link db' ] || return 1
    printf 'mem=lots\n' > "$D/web/.conf"
    got=$(config)
    printf '%s\n' "$got"
    case $got in "refused: $D/web/.conf: line 1: mem is not "*) ;; *) return 1 ;; esac
    printf 'cpu=1\nversion=1\n' > "$D/web/.conf"
    got=$(config)
    printf '%s\n' "$got"
    case $got in "refused: $D/web/.conf: line 2: the version is not the first line") ;; *) return 1 ;; esac
}
t_config_from_before_the_version_line() { in_config_dir config_from_before; }

# What is written is what is read back, and a value that would be read back
# as anything else is not written at all. No command lets such a value in;
# this is the writer's own refusal, for the day one does.
config_written() {
    bad=0
    got=$(written mem=1G swap=64M pids=max cpu=0.25 'io=8:0 wbps=1024' src=/srv/data dst=/data link=db)
    [ "$got" = written ] || { echo "a good configuration: $got"; bad=1; }
    cat "$D/web/.conf"
    [ "$(cat "$D/web/.conf")" = 'version=1
mem=1G
swap=64M
pids=max
cpu=0.25
oom_score=500
io=8:0 wbps=1024
vol=/srv/data:/data
link=db' ] || { echo "the file is not what was put in"; bad=1; }
    [ "$(stat -c %a "$D/web/.conf")" = 600 ] || { echo "the file's mode is $(stat -c %a "$D/web/.conf")"; bad=1; }
    got=$(config | tr '\n' ' ')
    case $got in 'version 1 mem 1G pids max cpu 0.25 oom_score 500 '*'seccomp deny net nat dns - io 8:0 wbps=1024 swap 64M base - ttl - restart no log_size - id - profile - workdir - userns - vol /srv/data -> /data rw link db ') ;;
        *) echo "read back: $got"; bad=1 ;; esac
    # --ttl as it was given, read back as the same duration
    got=$(written mem=1G pids=max cpu=1 ttl=1.5h)
    [ "$got" = written ] && grep -qx 'ttl=1.5h' "$D/web/.conf" && config | grep -qx 'ttl 1.5h 5400000' ||
        { echo "a ttl: $got"; cat "$D/web/.conf"; bad=1; }
    got=$(written mem=1G pids=max cpu=1 'ttl=1.5h ')
    case $got in 'refused: '*) ;; *) echo "written with a ttl that is not one: $got"; bad=1 ;; esac
    # --log-size as it was given; one that is not a size of 1M or more is not written
    got=$(written mem=1G pids=max cpu=1 log_size=4M)
    [ "$got" = written ] && grep -qx 'log_size=4M' "$D/web/.conf" && config | grep -qx 'log_size 4M' ||
        { echo "a log_size: $got"; cat "$D/web/.conf"; bad=1; }
    got=$(written mem=1G pids=max cpu=1 log_size=1K)
    case $got in 'refused: '*) ;; *) echo "written with a log_size under 1M: $got"; bad=1 ;; esac
    # the id create drew, read back as written; one that is not an id is not written
    got=$(written mem=1G pids=max cpu=1 id=0123456789abcdef)
    [ "$got" = written ] && grep -qx 'id=0123456789abcdef' "$D/web/.conf" && config | grep -qx 'id 0123456789abcdef' ||
        { echo "an id: $got"; cat "$D/web/.conf"; bad=1; }
    got=$(written mem=1G pids=max cpu=1 id=0123456789ABCDEF)
    case $got in 'refused: '*) ;; *) echo "written with an id that is not one: $got"; bad=1 ;; esac
    # the profile and the workdir, read back as written; a workdir that is not a path is not written
    got=$(written mem=1G pids=max cpu=1 profile=agent workdir=/workspace)
    [ "$got" = written ] && grep -qx 'profile=agent' "$D/web/.conf" && grep -qx 'workdir=/workspace' "$D/web/.conf" &&
        config | grep -qx 'profile agent' && config | grep -qx 'workdir /workspace' ||
        { echo "a profile and a workdir: $got"; cat "$D/web/.conf"; bad=1; }
    got=$(written mem=1G pids=max cpu=1 workdir=workspace)
    case $got in 'refused: '*) ;; *) echo "written with a workdir that is not a path: $got"; bad=1 ;; esac
    got=$(written mem=1G swap=64M pids=max cpu=0.25 'io=8:0 wbps=1024' src=/srv/data dst=/data link=db)
    [ "$got" = written ] || { echo "the good configuration, after the ttl: $got"; bad=1; }

    before=$(cat "$D/web/.conf")
    nl='
'
    for value in "mem=1G${nl}privileged=1" "pids=5${nl}cpu=9" "cpu=1${nl}mem=1G" \
                 "io=8:0 rbps=1${nl}privileged=1" "link=db${nl}cpu=9" \
                 "src=/srv${nl}privileged=1" "src=/srv:/etc"; do
        case $value in src=*) got=$(written "$value" dst=/data) ;; *) got=$(written "$value") ;; esac
        case $got in 'refused: '*) ;; *) echo "written with ${value%%=*} of two lines or two paths: $got"; bad=1 ;; esac
    done
    got=$(written src=/srv "dst=/data${nl}privileged=1")
    case $got in 'refused: '*) ;; *) echo "written with a destination of two lines: $got"; bad=1 ;; esac
    got=$(written src=/srv dst=/data:ro)
    case $got in 'refused: '*) ;; *) echo "written with a colon in a destination: $got"; bad=1 ;; esac
    # a value that the reader takes back shorter, which only the comparison sees
    got=$(written "swap=64M${nl}")
    case $got in 'refused: '*) ;; *) echo "written with a swap that ends in a newline: $got"; bad=1 ;; esac
    got=$(written "mem=1G$(printf '\r')")
    case $got in 'refused: '*) ;; *) echo "written with a carriage return: $got"; bad=1 ;; esac
    # values that are one line and still not what a reader takes, or takes as they are
    for value in mem=lots mem=0100M mem= pids=0 pids= cpu=1024 cpu= 'link=a b' link= swap=lots swap=00 \
                 io=8:0 'io=8:0 rbps=01' 'io=8:0 xbps=1' ttl=0 ttl=2x ttl=0ms ttl=1.5ms \
                 src=/srv/ src=/srv/../etc src=srv src=/proc/1; do
        case $value in src=*) got=$(written "$value" dst=/data) ;; *) got=$(written "$value") ;; esac
        case $got in 'refused: '*) ;; *) echo "written with $value: $got"; bad=1 ;; esac
    done
    for value in dst=/data/ dst=/ dst=/proc/x dst=/a/../b dst=data; do
        got=$(written src=/srv "$value")
        case $got in 'refused: '*) ;; *) echo "written with $value: $got"; bad=1 ;; esac
    done
    # two volumes at one place are refused where one is added, not here: a
    # container from before can have them, and its file is written all the same
    got=$(written src=/srv dst=/data src=/other dst=/data)
    [ "$got" = written ] || { echo "two volumes at one place: $got"; bad=1; }
    got=$(written mem=1G swap=64M pids=max cpu=0.25 'io=8:0 wbps=1024' src=/srv/data dst=/data link=db)
    [ "$got" = written ] || { echo "the good configuration again: $got"; bad=1; }
    [ "$(cat "$D/web/.conf")" = "$before" ] || { echo "a refused configuration changed the file"; bad=1; }
    for left in "$D/web"/.[!.]* "$D/web"/*; do
        [ -e "$left" ] || continue
        [ "$left" = "$D/web/.conf" ] || { echo "left beside the file: $left"; bad=1; }
    done
    return $bad
}
t_config_is_written_as_it_will_be_read() { in_config_dir config_written; }

# One reader and one writer: nothing else opens a .conf, and nothing else
# knows what is in one.
t_conf_has_one_reader() {
    src=$HERE/..
    bad=0
    users=$(grep -l 'container_conf_path(' "$src"/lightbox*.c | xargs -n1 basename | sort | tr '\n' ' ')
    echo "container_conf_path is called in: $users"
    [ "$users" = 'lightbox_container.c lightbox_meta.c lightbox_state.c ' ] || { echo "expected the reader and writer, inspect (which prints the path) and the definition"; bad=1; }
    # inspect names the file and does not read it
    grep -n 'conf_path' "$src/lightbox_meta.c" | grep -v 'container_conf_path(conf_path, name)\|report_text(&r, "config_path", conf_path)\|char cdir' && { echo "lightbox_meta.c does more with the path than print it"; bad=1; }
    for file in "$src"/lightbox.c "$src"/lightbox_meta.c "$src"/lightbox_state.c "$src"/lightbox_net.c \
                "$src"/lightbox_config.c "$src"/lightbox_util.c; do
        if grep -nE '"(vol|link|mem|pids|cpu|oom_score|privileged|readonly|userns|uid_start|version)="|conf_get|container_conf_read' "$file" /dev/null; then
            echo "$(basename "$file") looks into a .conf's text"; bad=1
        fi
    done
    # and the helpers that cut are gone
    grep -n 'str_append_whole\|[^a-z_]parse_int(' "$src"/lightbox*.c "$src"/lightbox.h && { echo "a helper that cuts text or reads half a number is still there"; bad=1; }
    return $bad
}

# ─── A container that ended without a stop ──────────────────────────────────

# Init says how it ends, where the command that comes next finds it: 0 when
# it was asked to stop, something else when its hook failed, and nothing at
# all when it was killed. While it lives no process it starts can look into
# it, which keeps the files it holds open on the host its own.
h_init_reports_its_end() {
    UNIT_EXIT="$D/exit" handshake whole confined 5 - -
    echo "asked to stop, init wrote: $(cat "$D/exit")"
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] && [ "$(cat "$D/exit")" = 0 ] || return 1

    printf 'exit 3\n' > "$D/hook"
    UNIT_EXIT="$D/exit" handshake whole confined 5 "$D/hook" -
    echo "after a hook that failed, init wrote: $(cat "$D/exit")"
    [ "$(story)" = "ready hook 3 init-exit 1" ] && [ "$(cat "$D/exit")" = 1 ] || return 1

    # What init starts cannot get at the files init has open, which are files
    # of the host: not by asking where one of init's descriptors leads, and
    # not by opening it. The hook is such a process. /proc is the host's
    # here, so the hook finds init there as its parent. That init has such
    # descriptors can be seen, which is no more than their numbers.
    {
        # read by the shell itself: a program run for it would name the shell as its parent
        echo 'while read -r key value; do [ "$key" = PPid: ] && init=$value; done < /proc/self/status'
        echo 'echo "the hook sees init as process $init"'
        echo "{"
        echo "    if readlink /proc/\$init/fd/1 >/dev/null 2>&1; then echo 'read where it leads'; else echo 'not told where it leads'; fi"
        echo "    if ( : < /proc/\$init/fd/1 ) 2>/dev/null; then echo 'opened it'; else echo 'not let open it'; fi"
        echo "    if ( : < /proc/\$init/environ ) 2>/dev/null; then echo 'opened its environment'; else echo 'not let see its environment'; fi"
        echo "} > $D/look"
    } > "$D/hook"
    UNIT_EXIT="$D/exit" handshake whole confined 5 "$D/hook" -
    echo "the hook, at init's first descriptor: $(paste -sd, "$D/look")"
    seen=$(printf '%s\n' "$out" | sed -n 's/^the hook sees init as process //p')
    [ -n "$seen" ] && [ "$seen" = "$(printf '%s\n' "$out" | sed -n 's/^init //p')" ] ||
        { echo "the hook looked at process '$seen', which is not init"; return 1; }
    out=$(printf '%s\n' "$out" | grep -v '^the hook sees init')
    [ "$(story)" = "ready hook 0 sent SIGTERM init-exit 0" ] &&
    [ "$(paste -sd, "$D/look")" = 'not told where it leads,not let open it,not let see its environment' ] || return 1

    # The next start empties the record before init can write it. Init stays
    # here, and with it whatever it writes to: so its output goes to a file,
    # as no pipe would end before init does.
    UNIT_EXIT="$D/exit" handshake_begins leave confined 5 - -
    handshake_ends
    pid=$(printf '%s\n' "$out" | sed -n 's/^init //p')
    [ -n "$pid" ] || { echo "the command did not say which process init is"; return 1; }
    kill -0 "$pid" 2>/dev/null || { echo "init is not there to be looked at"; return 1; }
    bad=0
    [ ! -s "$D/exit" ] || { echo "a start kept the record of the run before: $(cat "$D/exit")"; bad=1; }
    kill -KILL "$pid"
    wait_for 5 gone "$pid" || { echo "init $pid survived SIGKILL"; return 1; }
    echo "killed, init wrote: '$(cat "$D/exit")'"
    [ ! -s "$D/exit" ] || { echo "an init that was killed left a report"; bad=1; }
    return $bad
}
gone() { ! kill -0 "$1" 2>/dev/null; }

# The records of a container that runs are in run_dir, which a reboot empties:
# the first record after one makes the directory again, for root alone. The
# container's own directory there has to be a directory, and no link to one.
run_dir_cases() {
    recorded() { result_of "$("$UNIT" record "$@" 2>"$D/err")"; }
    # run_dir is not there, and neither is what it is in
    [ "$(recorded "$D/a/b/run" web starting)" = 0 ] || { cat "$D/err"; return 1; }
    echo "run_dir $(stat -c %a "$D/a/b/run"), the container's directory $(stat -c %a "$D/a/b/run/web"), the record $(stat -c %a "$D/a/b/run/web/state")"
    [ "$(stat -c %a "$D/a/b/run")" = 700 ] && [ "$(stat -c %a "$D/a/b/run/web")" = 700 ] &&
    [ "$(stat -c %a "$D/a/b/run/web/state")" = 600 ] && [ "$(cat "$D/a/b/run/web/state")" = starting ] || return 1
    # a second record replaces the first, and leaves nothing beside it
    [ "$(recorded "$D/a/b/run" web running)" = 0 ] && [ "$(cat "$D/a/b/run/web/state")" = running ] &&
    [ "$(ls -A "$D/a/b/run/web")" = state ] || { echo "left: $(ls -A "$D/a/b/run/web")"; return 1; }
    # a run_dir that is there is left as it is
    mkdir -m 755 "$D/open"
    [ "$(recorded "$D/open" web starting)" = 0 ] && [ "$(stat -c %a "$D/open")" = 755 ] && [ "$(stat -c %a "$D/open/web")" = 700 ] || return 1
    # where the container's directory should be there is a link, or a file
    mkdir "$D/run" "$D/elsewhere"
    ln -s "$D/elsewhere" "$D/run/linked"
    : > "$D/run/file"
    [ "$(recorded "$D/run" linked starting)" = -1 ] && [ -z "$(ls -A "$D/elsewhere")" ] || { echo "a record was written through a link"; return 1; }
    cat "$D/err"
    [ "$(recorded "$D/run" file starting)" = -1 ] || { echo "a file was taken for the container's directory"; return 1; }
}
t_run_dir_is_made_when_missing() { in_config_dir run_dir_cases; }

# The mark of a half-made container is removed to stay removed. A file that
# is gone already is removed; one that cannot be removed is said to be there.
remove_cases() {
    removed() { result_of "$("$UNIT" remove "$1")"; }
    : > "$D/mark"
    [ "$(removed "$D/mark")" = 0 ] && [ ! -e "$D/mark" ] || { echo "a file was not removed"; return 1; }
    [ "$(removed "$D/mark")" = 0 ] || { echo "a file that is gone is an error"; return 1; }
    mkdir "$D/dir"
    [ "$(removed "$D/dir")" = -1 ] && [ -d "$D/dir" ] || { echo "a directory was taken for a file"; return 1; }
    [ "$(removed "$D/nowhere/mark")" = -1 ] || { echo "a file in no directory was reported as removed for good"; return 1; }
}
t_remove_durably() { in_config_dir remove_cases; }

# What start, stop and rm do first about a container that ended without a
# stop. The container here has no cgroup, no interface and no links, so what
# is seen is what goes on record. Its name is one no real container has: the
# interface that is looked for is called after it.
REC=zz-unit-rec
in_records_dir() { # function
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkdir -p "$D/c/$REC" "$D/run"
    printf 'version=1\nmem=1G\npids=max\ncpu=1\noom_score=0\n' > "$D/c/$REC/.conf"
    ( "$1" )
    rc=$?
    rm -rf -- "$D"
    return $rc
}
reconciled() { "$UNIT" reconcile "$D/c" "$D/run" "$REC" 2>"$D/err"; }
a_pid_that_is_gone() { sleep 0 & wait $!; echo $!; }
records() { # pid | -, state | -, what init said | -
    rm -rf -- "$D/run/$REC"
    mkdir -p "$D/run/$REC"
    [ "$1" = - ] || { printf '%s' "$1" > "$D/run/$REC/pid"; printf '1' > "$D/run/$REC/pid_start"; }
    [ "$2" = - ] || printf '%s\n' "$2" > "$D/run/$REC/state"
    [ "$3" = - ] || printf '%s\n' "$3" > "$D/run/$REC/exit"
}
expect_reconciled() { # what it says, the state after
    got=$(reconciled)
    [ "$got" = "$1
state $2" ] || { echo "expected '$1' and state $2, got: $got"; cat "$D/err"; return 1; }
}
reconcile_cases() {
    RD="$D/run/$REC"
    # nothing on record: nothing to do, and nothing is made
    expect_reconciled nothing stopped && [ ! -e "$RD" ] || return 1

    # an init that is gone and said that it ended with 0
    records "$(a_pid_that_is_gone)" running 0
    expect_reconciled cleared exited || return 1
    cat "$D/err"
    grep -q "had stopped by itself" "$D/err" || { echo "it does not say what it found"; return 1; }
    [ ! -e "$RD/pid" ] && [ ! -e "$RD/pid_start" ] && [ ! -e "$RD/exit" ] || { echo "records are left: $(ls -A "$RD")"; return 1; }
    # and a second time there is nothing more to do: the state stays
    expect_reconciled nothing exited || return 1

    # one that said anything else, or nothing, or was never able to say
    for said in 1 137 - '' 0x 256 -0 '0 0' zero; do
        records "$(a_pid_that_is_gone)" running "$said"
        expect_reconciled cleared failed || { echo "  after init said '$said'"; return 1; }
        grep -q "had ended without a stop" "$D/err" || { echo "it does not say what it found, for '$said'"; return 1; }
    done

    # a command that died in the middle: the record says it was at work, and
    # with the lock held nothing is
    for state in starting stopping running; do
        records - "$state" -
        expect_reconciled cleared failed || { echo "  for a record that says $state"; return 1; }
    done
    # a record that says it is at rest is left alone
    for state in failed exited; do
        records - "$state" -
        expect_reconciled nothing "$state" || return 1
    done
    rm -rf -- "$RD"
    : > "$D/c/$REC/.creating"
    expect_reconciled nothing creating || return 1
    rm "$D/c/$REC/.creating"

    # A container that a lightbox before 0.5 started has its records in its
    # own directory. They are read from there, and go when it is cleared away.
    rm -rf -- "$RD"
    printf '%s' "$(a_pid_that_is_gone)" > "$D/c/$REC/.pid"
    printf '1' > "$D/c/$REC/.pid_start"
    printf 'running\n' > "$D/c/$REC/.state"
    expect_reconciled cleared failed || { echo "  for records in the place they had before"; return 1; }
    [ "$(ls -A "$D/c/$REC")" = .conf ] || { echo "old records are left: $(ls -A "$D/c/$REC" | tr '\n' ' ')"; return 1; }
    [ "$(cat "$RD/state")" = failed ] || return 1
    # with records in both places, the old ones are not looked at
    printf 'running\n' > "$D/c/$REC/.state"
    expect_reconciled nothing failed || return 1
    rm "$D/c/$REC/.state"

    # an init that is there is not touched, whatever the record says. Only an
    # ordinary user can stand in for one here: root sees that this shell is
    # in no PID namespace of its own.
    if [ "$(id -u)" -ne 0 ]; then
        records $$ stopping 0
        awk '{ printf "%s", $22 }' /proc/$$/stat > "$RD/pid_start"
        expect_reconciled nothing stopping && [ "$(cat "$RD/pid")" = $$ ] && [ "$(cat "$RD/exit")" = 0 ] || return 1
    fi
}
t_reconcile() { in_records_dir reconcile_cases; }

# The cgroup device program of lightbox_devices.h, interpreted (ROADMAP 8.4):
# a program the verifier has no reason to refuse, and the verdict of every
# kind of device, access and number it tries. Loading it needs root, which
# the lifecycle suite has.
t_device_program() {
    prog="$(dirname "$UNIT")/devices_filter"
    [ -x "$prog" ] || { echo "$prog was not built (no hosted compiler?)"; return 77; }
    "$prog"
}

check 'a program that succeeds gives 0'                          t_success
check 'a non-zero exit status is returned as it is'              t_exit_status
check 'a program killed by a signal is a failure, and reported'  t_killed_by_signal
check 'a missing program is a failure, and reported'             t_missing_program
check 'a file that cannot be executed is a failure, and reported' t_not_executable
check 'a failed fork is a failure, and reported'                 t_fork_failure

check 'output passes through by default'                         t_output_passes_through
check 'quiet mode silences stdout and stderr'                    t_quiet_silences_both
check 'quiet mode still reports a crash or a missing program'    t_quiet_reports_abnormal_ends

check 'captured output is returned as a string'                  t_capture
check 'output beyond the buffer is cut, not waited on'           t_capture_overflow
check 'capturing a missing program gives an empty string'        t_capture_of_missing_program

check 'tools run with a fixed PATH and nothing else'             t_environment
check 'a signal the caller blocks is not blocked in the tool'    t_signal_mask_cleared

check 'a mount gets the flags and the data it was given'         t_mount_with_flags_and_data
check 'changing a mount keeps the restrictions it has'           t_mount_change_keeps_restrictions
check 'a file is bound over a file, then restricted'             t_mount_file_over_file
check 'a mount is made private'                                  t_mount_makes_private
check 'a mount that fails is reported with its errno'            t_mount_failure_is_reported

check 'directories are made with the ones above them'            t_make_dirs
check 'a file in the way of a directory is an error'             t_make_dirs_stops_at_a_file
check 'the loopback interface is brought up'                     t_loopback_up

check 'every capability set is reduced to the allowed ones'      t_capabilities_reduced
check 'a program run in the sandbox is confined by it'           t_sandbox_covers_a_program
check 'a sandbox that cannot be applied ends the process'        t_sandbox_fails_closed
check 'paths of /proc and /sys are masked or made read-only'     t_paths_are_masked

check 'IPv6 is switched off in another network namespace'        t_ipv6_switched_off
check 'a namespace that cannot be joined is an error'            t_ipv6_failure_is_an_error
check 'IPv6 for --ipv6: on, and nothing of it but its address'     t_ipv6_set_up
check 'rtnetlink makes the bridge, the pair, the port and eth0 as ip made them' t_rtnl_makes_what_ip_made
check 'rtnetlink gives a box of --ipv6 its IPv6 address and route, and the bridge its own' t_rtnl_gives_ipv6
check 'rtnetlink pins a box to its port, and its neighbours and the host'"'"'s to their MAC addresses' t_rtnl_pins_a_box
check 'rtnetlink finds interfaces by name and alias, and answers a refusal with its errno' t_rtnl_reads_and_refuses

check 'init reports ready, then the end of a hook it does not have' t_handshake_without_hook
check 'init does nothing until the command sends its first byte' t_handshake_first_byte
check 'the hook runs once init is on record, and is reported'    t_handshake_hook
check 'a hook that fails or is killed ends init'                 t_handshake_hook_failure
check 'a service the hook leaves does not hold up the report'    t_handshake_service
check 'init hears SIGTERM while a slow hook runs'                t_handshake_slow_hook
check 'the command sees init go while it waits for the hook'     t_handshake_stop_during_hook
check 'a signal for the command undoes the start'                t_handshake_interrupted
check 'init exits when the command is gone, and runs no hook'    t_handshake_command_gone
check 'the hook inherits three streams and no blocked signal'    t_handshake_hook_inherits
check 'init and the hook write to the log, and read nothing'     t_handshake_log
check 'the command returns to a capture, and init is detached'   t_handshake_detached

check 'init with nothing to end goes at once'                    t_stop_idle
check 'a service gets SIGTERM and time to act on it'             t_stop_graceful
check 'a service that ignores SIGTERM is killed after the limit' t_stop_limit
check 'a SIGTERM without a number uses init'"'"'s own limit'          t_stop_plain_sigterm
check 'a stopped process is continued so that it can end'        t_stop_stopped_process
check 'a process that is not init'"'"'s child is ended and waited for' t_stop_guest
check 'a list of PIDs is read whole, across reads'               t_pid_list_is_read_whole

check 'a volume is src:dst[:ro], with paths that mean what they say' t_volume_spec
check 'volumes are attached after the pivot, inside the new root' t_volumes_are_attached_inside
check 'a volume through a link that leads nowhere ends the start' t_volume_through_a_dangling_link
check 'a volume that cannot be had ends the start'               t_volume_that_cannot_be_had
check 'with --userns a volume is idmapped to its owner, and one of root'"'"'s is not' t_userns_volume_taken

check 'the name servers of a host are the ones a container can ask' t_name_servers_of_the_host

check 'without a terminal a command gets the streams as they are, and a session' t_streams_without_a_terminal
check 'on a terminal a command gets a terminal of its own'       t_streams_terminal
check 'the caller'"'"'s terminal gets its modes back when the worker is killed' t_streams_modes_survive
check 'what is typed, and the key that interrupts, reach the command' t_streams_input_and_keys
check 'the command'"'"'s terminal follows the size of the caller'"'"'s'    t_streams_window
check 'a pipe stands in where only one side is a terminal'       t_streams_half_a_terminal
check 'a signal that asks exec to end reaches the command'       t_streams_signals
check 'plenty of data goes through, both ways'                   t_streams_plenty
check "at exec's deadline the worker is killed; before it, the status is the command's" t_streams_deadline
check "without cgroup.kill, the worker of exec --timeout kills what its cgroup lists, then itself" t_streams_keeper

check 'exec executes itself again from a sealed copy in memory'  t_exec_runs_from_a_sealed_copy
check 'a read-only mount of the binary does where memfds may not' t_exec_sealing_by_a_read_only_mount

check '--user is a name, a uid or uid:gid, and nothing else'     t_user_spec
check 'accounts are found wherever they are in the file'         t_accounts_are_found
check 'a group member is a whole name, and too many groups is an error' t_group_members_match_whole
check 'an account file that is not a regular file is not read'   t_account_file_must_be_a_file
check 'a command gets a fixed environment, and what --env adds'  t_command_environment
check 'a command without a slash is looked for on PATH'          t_command_is_found_on_path
check 'a command gets every argument, its directory, and what follows --' t_command_gets_every_argument
check 'exec'"'"'s options are checked, and a missing value names its option' t_command_options_are_checked

check 'a number of seconds is digits within the limit'           t_seconds
check "a duration is exec's --timeout, from 1 ms to 365 days, in ms, s, m, h or d" t_duration
check "a .runner names a run by its PID and start time, and nothing else does" t_runner_record
check "the audit log's strings are ASCII, and give back the bytes they were, UTF-8 or not" t_audit_json
check "the audit log's time is UTC, to the millisecond, from 1970 to 9999" t_audit_time
check "an exec's two lines in the audit log name the box first, and --env by its keys only" t_audit_lines
check "logs --audit keeps the lines of one box, whole, however the log is cut as it is read" t_audit_filter
check 'a file never gets the number of a closed standard stream' t_standard_streams_are_reserved
check 'a start has one way out once it has changed the host'      t_start_has_one_way_out

check 'text is put into a buffer whole or not at all'            t_text_is_whole_or_refused
check 'a number is digits in its range, and never wraps'         t_numbers_are_strict
check 'memory, process, CPU and OOM limits are what they say'    t_limits
check 'a cgroup without a controller: refused when a limit needs it, said when not' t_controllers
check 'a program gets its input whole, read or not, and too much is refused' t_program_input
check 'a container is vb- and LB- with twelve digits of its name'"'"'s hash on the host' t_host_names
check 'an interface is lightbox'"'"'s for a container only with its alias' t_interface_owner
check 'a record of link rules names a chain of lightbox'"'"'s or is refused' t_link_chain_names
check 'a container'"'"'s link rules are a chain of its own, by port and not address' t_firewall_links_text
check 'setup'"'"'s rules: links between ports, out by any interface, masquerade if set' t_firewall_setup_text
check 'nftables: setup'"'"'s two tables, flushed chains, a set of links that is kept' t_nft_setup_text
check 'nftables: the table ip6 lightbox, and the bridge'"'"'s output, with ipv6 = true' t_nft_setup_text6
check 'the table ip6 lightbox, loaded twice, holds a box'"'"'s IPv6 traffic as it says' t_nft_ip6_table_holds
check 'iptables: the chains of ip6tables of setup, with ipv6 = true' t_firewall_setup_text6
check 'iptables: the chain of ip6tables of a box of --net outside and --ipv6' t_firewall_egress_text6
check 'the chains of ip6tables, loaded twice, hold a box'"'"'s IPv6 traffic as they say' t_ip6tables_rules_hold
check '--net outside under iptables: a chain of the container'"'"'s own, its name servers and the rest refused' t_firewall_egress_text
check '--net outside under nftables: a record of the address and name servers, and the sets'"'"' elements' t_nft_egress_text
check '--net outside and --ipv6: the record'"'"'s IPv6 line, and the element of ip6 lightbox' t_nft_egress_ipv6
check '--net proxy under iptables: its proxy'"'"'s port of the gateway, the rest refused, and no link' t_firewall_proxy_text
check '--net proxy under nftables: a record of the address, the proxy and the port, and the sets'"'"' elements' t_nft_proxy_text
check 'a start puts in links and --net outside as one table, the chains before the rules' t_firewall_both_text
check 'nftables: a container'"'"'s links are elements of the set, each once, taken out safely' t_nft_link_elements
check 'nftables: a record that is not lightbox'"'"'s is not given to nft'  t_nft_records_refused
check 'bridge_accept_fwmark: a mark nft reads as written, and none that matches all' t_fwmarks
check 'the forward chains that drop what nothing accepts are named'      t_forward_drop_chains
check 'the settings come from --config, LIGHTBOX_CONFIG, /etc or nowhere, and a file in HOME alone is told apart' t_config_sources
check 'doctor asks for Linux 5.10 or later, read from the release'     t_kernel_floor
check 'an address is four numbers and three dots, and no zero in front' t_addresses_are_strict
check 'subnet and gw are one network, and an address on it is one a container can have' t_network_settings
check 'no prefix is written into the source: subnet gives it'      t_no_prefix_of_its_own
check 'IPv6 addresses read and written as RFC 5952 has them'     t_ipv6_text
check 'subnet6 is a /64 of fd00::/8; a box'"'"'s address ends as its IPv4 one' t_subnet6
check 'a .conf is read into one structure, whole'                t_config_is_read_whole
check 'what a .conf leaves out is the default, if that is usable' t_config_defaults
check 'userns=1 is read with a uid_start and a gid_start, and refused without' t_config_userns_keys
check 'seccomp= is allow or deny, and the deny-list without it' t_config_seccomp_key
check 'net= is nat, outside or none, nat without it, and dns= up to three addresses' t_config_net_keys
check 'ttl= is a duration from 1 ms to 365 days, once at most, and none without it' t_config_ttl_key
check 'restart= is no, always or on-failure[:<n>], once at most, and no without it' t_config_restart_key
check 'log_size= is a size of 1M or more or max, once at most, and lightbox.conf'"'"'s without it' t_config_log_size_key
check 'the wait before a restart doubles from 1 s to 60 s, and on-failure gives up after its tries' t_restart_backoff
check 'id= is 16 lowercase hex digits, once at most, and none without it' t_config_id_key
check 'profile= is agent and workdir= an absolute path, each once at most, and none without them' t_config_profile_keys
check 'a new container gets the first range of /etc/subuid and /etc/subgid that is free' t_userns_ranges
check "a volume's maps make the container's root its source's owner, and never host root" t_volume_maps
check 'base= is a snapshot'"'"'s id, read as it is, or refused'          t_config_base_key
check 'a .conf with a version is read strictly, by line'         t_config_is_read_strictly
check 'a .conf from before the version line is still read'       t_config_from_before_the_version_line
check 'a .conf is written as it will be read, or not written'    t_config_is_written_as_it_will_be_read
check 'one file reads and writes a .conf, and none looks into it' t_conf_has_one_reader
check 'a runtime record makes its directory when a reboot took it'  t_run_dir_is_made_when_missing
check 'a file is removed for good, or said not to be'             t_remove_durably
check 'init says how it ends, and nothing it starts can look into it' t_init_reports_its_end
check 'a container that ended without a stop is cleared away, and how it ended recorded' t_reconcile
check 'the device program lets a container open its own devices and nothing else' t_device_program

# ─── Images (ROADMAP Track I) ───────────────────────────────────────────────

# I.1: a blob of an image is named by its SHA-256, lightc's since L.3. The harness
# gives a file to lc_sha256_add in pieces of a given length, as a layer is
# hashed while it is written.
t_sha256() {
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    bad=0
    expect() { # digest, file, [piece]
        got=$("$UNIT" sha256 "$2" ${3:+"$3"})
        [ "$got" = "$1" ] || { echo "${2##*/}${3:+ in pieces of $3}: $got, not $1"; bad=1; }
    }

    # the messages FIPS 180-4's examples use: none, one block, two blocks,
    # and a million times the letter a
    : > "$D/empty"
    printf abc > "$D/abc"
    printf abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq > "$D/two-blocks"
    head -c 1000000 /dev/zero | tr '\0' a > "$D/million"
    expect e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "$D/empty"
    expect ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad "$D/abc"
    expect 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1 "$D/two-blocks"
    expect cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0 "$D/million"
    expect cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0 "$D/million" 7

    # Every length around a block's 64 bytes, where the padding ends in the
    # same block or takes one more, and around a megabyte; each in one piece
    # and in pieces that cut a block anywhere. sha256sum says what it is.
    if command -v sha256sum >/dev/null; then
        head -c 1048700 /dev/urandom > "$D/random"
        for len in $(seq 0 130) 1048575 1048576 1048577 1048700; do
            head -c "$len" "$D/random" > "$D/part"
            want=$(sha256sum < "$D/part")
            want=${want%% *}
            pieces="65536 1 3 63 64 65"
            [ "$len" -gt 130 ] && pieces="65536 63 64 65 4097"
            for piece in $pieces; do
                expect "$want" "$D/part" "$piece"
            done
        done
    else
        echo "no sha256sum here: only the standard's messages were compared"
    fi

    # a digest as text is 64 lowercase hex digits, and nothing else is one
    zeros=$(printf '%063d' 0)
    for name in '' abc "${zeros}" "${zeros}00" "${zeros}A" "${zeros}g" "${zeros} " "sha256:${zeros#??????}"; do
        [ "$("$UNIT" sha256-name "$name")" = refused ] || { echo "taken for a digest: '$name'"; bad=1; }
    done
    for name in "${zeros}0" e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855; do
        [ "$("$UNIT" sha256-name "$name")" = ok ] || { echo "a digest was refused: $name"; bad=1; }
    done

    rm -rf -- "$D"
    return $bad
}
check 'SHA-256 is the standard'"'"'s and sha256sum'"'"'s, in whatever pieces the input comes' t_sha256

# I.2: a tree as a tar archive, the way a layer of an image is one. The cases
# run as the root of a user namespace that has 65536 more ids, so that files
# have several owners and a file of mode 000 is read, as root reads one. Each
# is a function that in_namespace_with_ids runs there, with $UNIT and $D.

# what a tree is, a line for each entry but sockets: name, kind, mode, owner,
# seconds of its time, a link's target, the number of its names, a file's size
tar_helpers() {
    listing() {
        (cd "$1" && find . -mindepth 1 ! -type s -printf "%P|%y|%m|%U:%G|%Ts|%l|%n|" \
            \( -type f -printf "%s" -o -true \) -printf "\n" | LC_ALL=C sort)
    }
    # the user attributes of every file and directory of a tree
    attributes() {
        python3 -I -c "
import os, sys
for d, dirs, files in sorted(os.walk(sys.argv[1])):
    for n in sorted(dirs + files):
        p = os.path.join(d, n)
        if os.path.islink(p) or not (os.path.isfile(p) or os.path.isdir(p)): continue
        for a in sorted(os.listxattr(p)):
            print(os.path.relpath(p, sys.argv[1]), a, os.getxattr(p, a))
" "$1"
    }
    field() { printf "%s\n" "$2" | sed -n "s/^$1 //p"; }
    long=$(printf "n%.0s" $(seq 1 120))
    # A tree with every kind of entry an archive has, 19 of them and a
    # socket: names of 120 and 255 bytes, a link to a name of 362, several
    # owners, a file no mode lets anyone read, a second name of a file.
    # $attrs says whether the filesystem took the user attributes.
    make_tree() {
        mkdir -p "$1/sub/deep" "$1/empty-dir" || return 1
        (
            cd "$1" || exit 1
            printf "hello\n" > file
            : > empty
            head -c 512 /dev/urandom > block
            head -c 513 /dev/urandom > block-and-one
            head -c 200000 /dev/urandom > sub/big
            ln file sub/second-name
            ln -s ../file sub/symlink
            ln -s /nowhere/at/all dangling
            mkfifo sub/fifo
            chmod 4755 block
            chmod 000 empty
            printf "long\n" > "sub/$long"
            mkdir -p "sub/deep/$long/$long"
            printf "deeper\n" > "sub/deep/$long/$long/file"
            ln -s "$long/$long/$long" sub/long-link
            printf "spaces\n" > "a name with spaces"
            printf "utf8\n" > "ünïcödé"
            chown 1000:2000 block-and-one
            chown 65536:65536 sub/big
            chown -h 7:8 sub/symlink
            chown 33:33 empty-dir
            touch -d "2001-02-03 04:05:06 UTC" file sub/deep
            python3 -I -c "import socket; s = socket.socket(socket.AF_UNIX); s.bind(\"sub/socket\")"
        ) || return 1
        attrs=yes
        python3 -I -c "
import os, sys
os.setxattr(sys.argv[1] + \"/file\", \"user.note\", b\"kept\")
os.setxattr(sys.argv[1] + \"/sub\", \"user.b\", b\"2\")
os.setxattr(sys.argv[1] + \"/sub\", \"user.a\", bytes(range(256)))" "$1" 2>/dev/null || attrs=no
    }
    # Two trees are one: names, kinds, modes, owners, times, links, the names
    # of one file, sizes, bytes and, where there are any, attributes.
    same_tree() {
        listing "$1" > one.list
        listing "$2" > other.list
        diff one.list other.list || { echo "$2 is another tree than $1"; return 1; }
        diff -r --no-dereference "$1" "$2" 2>&1 | grep -v "socket\|fifo" | grep . &&
            { echo "a file of $2 is another than in $1"; return 1; }
        [ $attrs = yes ] || return 0
        attributes "$1" > one.attrs
        attributes "$2" > other.attrs
        diff one.attrs other.attrs || { echo "the attributes of $2 are others than those of $1"; return 1; }
    }
}

tar_tree_case() {
    cd "$D" || exit 1
    mkdir out
    make_tree tree || { echo "the tree could not be made"; exit 1; }

    said=$("$UNIT" tar tree a.tar) || { echo "$said"; exit 1; }
    echo "$said"
    bad=0
    [ "$(field entries "$said")" = 19 ] || { echo "not 19 entries"; bad=1; }
    [ "$(field sockets "$said")" = 1 ] || { echo "the socket was not left out and counted"; bad=1; }
    [ "$(field attributes-left "$said")" = 0 ] || { echo "attributes were left out"; bad=1; }
    size=$(stat -c %s a.tar)
    [ "$(field bytes "$said")" = "$size" ] && [ $((size % 512)) = 0 ] || { echo "the archive is $size bytes"; bad=1; }
    sum=$(sha256sum < a.tar)
    [ "$(field sha256 "$said")" = "${sum%% *}" ] || { echo "the digest is not the file's"; bad=1; }

    # one tree, one archive
    "$UNIT" tar tree b.tar >/dev/null && cmp a.tar b.tar || { echo "a second archive of the tree differs"; bad=1; }

    # GNU tar reads it as the tree it is: names, kinds, modes, owners, times,
    # links, the two names of one file, sizes, bytes, attributes
    tar --version | grep -q GNU || { echo "tar here is not GNU tar: nothing else was compared"; exit $bad; }
    tar -xpf a.tar -C out --same-owner --xattrs --xattrs-include="user.*" || { echo "GNU tar could not unpack it"; exit 1; }
    listing tree > tree.list
    listing out > out.list
    diff tree.list out.list || { echo "unpacked, the tree is another"; bad=1; }
    [ "$(wc -l < tree.list)" = 19 ] || { echo "the tree does not have 19 entries"; bad=1; }
    diff -r --no-dereference tree out 2>&1 | grep -v "socket\|fifo" | grep . && { echo "unpacked, a file is another"; bad=1; }
    if [ $attrs = yes ]; then
        attributes tree > tree.attrs
        attributes out > out.attrs
        # three attributes, one of them seen under both names of its file
        diff tree.attrs out.attrs && [ "$(wc -l < tree.attrs)" = 4 ] || { echo "the attributes did not arrive"; bad=1; }
    else
        echo "no user attributes on this filesystem: none were written"
    fi

    # and that tree, made by another program in another order and with other
    # inodes, gives the archive again, byte for byte
    "$UNIT" tar out c.tar >/dev/null && cmp a.tar c.tar || { echo "the unpacked tree gives another archive"; bad=1; }

    if command -v bsdtar >/dev/null; then
        [ "$(bsdtar -tf a.tar | LC_ALL=C sort)" = "$(tar -tf a.tar | LC_ALL=C sort)" ] ||
            { echo "bsdtar lists other names than GNU tar"; bad=1; }
    else
        echo "no bsdtar here: GNU tar alone read the archive"
    fi
    exit $bad
}
t_tar_tree() { in_namespace_with_ids "$(declare -f tar_helpers tar_tree_case); tar_helpers; tar_tree_case"; }

tar_overlay_case() {
    cd "$D" || exit 1
    mkdir -p upper/kept upper/opaque
    printf "new\n" > upper/kept/file
    printf "its own\n" > upper/opaque/file
    mknod upper/gone c 0 0 || { echo "this kernel lets no one but root make a whiteout"; exit 77; }
    mknod upper/kept/gone-too c 0 0
    python3 -I -c "import os; os.setxattr(\"upper/opaque\", \"user.overlay.opaque\", b\"y\")" 2>/dev/null ||
        { echo "no user attributes on this filesystem"; exit 77; }
    bad=0

    # as an overlay's upper directory: each mark the image's way, in the
    # place of the name it stands for
    said=$("$UNIT" tar upper o.tar overlay) || { echo "$said"; exit 1; }
    got=$(tar -tvf o.tar --numeric-owner | awk "{ print substr(\$1, 1, 1), \$3, \$NF }")
    want="- 0 .wh.gone
d 0 kept/
- 4 kept/file
- 0 kept/.wh.gone-too
d 0 opaque/
- 0 opaque/.wh..wh..opq
- 8 opaque/file"
    [ "$got" = "$want" ] || { echo "as an overlay:"; echo "$got"; bad=1; }
    [ "$(field attributes-left "$said")" = 0 ] || { echo "the overlay's own attribute was counted as left out"; bad=1; }

    # as a tree of its own: a device is a device, and nothing is a mark
    said=$("$UNIT" tar upper p.tar) || { echo "$said"; exit 1; }
    got=$(tar -tvf p.tar --numeric-owner | awk "{ print substr(\$1, 1, 1), \$NF }")
    want="c gone
d kept/
- kept/file
c kept/gone-too
d opaque/
- opaque/file"
    [ "$got" = "$want" ] || { echo "as a tree:"; echo "$got"; bad=1; }

    # The kernel makes the device as whoever mounted the overlay, which is
    # host root and nobody of a container's range: its mark is written all
    # the same, as root's. Outside an overlay such a device is of no
    # container of that range.
    chown -R 1000:1000 upper && chown 0:0 upper/gone upper/kept/gone-too || exit 1
    said=$("$UNIT" tar upper r.tar overlay 1000 1000) || { echo "with a range of ids: $said"; bad=1; }
    got=$(tar -tvf r.tar --numeric-owner | awk "{ print \$2, \$NF }" | paste -sd" " -)
    [ "$got" = "0/0 .wh.gone 0/0 kept/ 0/0 kept/file 0/0 kept/.wh.gone-too 0/0 opaque/ 0/0 opaque/.wh..wh..opq 0/0 opaque/file" ] ||
        { echo "with a range of ids, the owners are: $got"; bad=1; }
    said=$("$UNIT" tar upper s.tar 1000 1000)
    [ $? = 1 ] && [ "$said" = "failed: gone: belongs to an id outside the container's range" ] ||
        { echo "a device of host root's in a tree of a range: $said"; bad=1; }
    chown -R 0:0 upper

    # What an overlay keeps in part in its base, a directory it moved with
    # redirect_dir, a file whose bytes metacopy left there, and a whiteout
    # that is an attribute, is no layer by the upper directory alone: each
    # ends the writing with the entry named. In a tree of its own they say
    # nothing.
    unread="is as an overlay with redirect_dir, metacopy or whiteouts in attributes leaves it, which is not written as a layer"
    for pair in moved:redirect:/kept meta:metacopy: white:whiteout:y opaque:opaque:x; do
        name=${pair%%:*} rest=${pair#*:}
        [ -e "upper/$name" ] || { if [ "$name" = moved ]; then mkdir upper/moved; else : > "upper/$name"; fi; }
        python3 -I -c "import os, sys; os.setxattr(sys.argv[1], \"user.overlay.\" + sys.argv[2], sys.argv[3].encode())" \
            "upper/$name" "${rest%%:*}" "${rest#*:}" || exit 1
        said=$("$UNIT" tar upper t.tar overlay)
        [ $? = 1 ] && [ "$said" = "failed: $name: $unread" ] || { echo "user.overlay.${rest%%:*} on $name: $said"; bad=1; }
        "$UNIT" tar upper u.tar > /dev/null || { echo "user.overlay.${rest%%:*} in a tree of its own ended the writing"; bad=1; }
        python3 -I -c "import os, sys; os.removexattr(sys.argv[1], \"user.overlay.\" + sys.argv[2])" "upper/$name" "${rest%%:*}"
    done
    exit $bad
}
t_tar_overlay() { in_namespace_with_ids "$(declare -f tar_helpers tar_overlay_case); tar_helpers; tar_overlay_case"; }

tar_ids_case() {
    cd "$D" || exit 1
    mkdir tree
    : > tree/root-of-the-range
    : > tree/another
    chown 1000:1000 tree/root-of-the-range
    chown 1500:1700 tree/another
    bad=0
    said=$("$UNIT" tar tree a.tar 1000 1000) || { echo "$said"; exit 1; }
    got=$(tar -tvf a.tar --numeric-owner | awk "{ print \$2, \$NF }")
    [ "$got" = "500/700 another
0/0 root-of-the-range" ] || { echo "less 1000:1000, the owners are:"; echo "$got"; bad=1; }

    # an id below the range is of no container of that range
    : > tree/host-roots
    said=$("$UNIT" tar tree b.tar 1000 1000)
    [ $? = 1 ] && [ "$said" = "failed: host-roots: belongs to an id outside the container's range" ] ||
        { echo "a file of an id below the range: $said"; bad=1; }
    exit $bad
}
t_tar_ids() { in_namespace_with_ids "$(declare -f tar_helpers tar_ids_case); tar_helpers; tar_ids_case"; }

tar_refusals_case() {
    cd "$D" || exit 1
    bad=0
    refused() { # what was said, what it has to be
        [ "$1" = "$2" ] || { echo "said: $1"; echo "not:  $2"; bad=1; }
    }
    # a name an image would take for a mark
    mkdir -p marks/dir
    : > marks/dir/.wh.file
    refused "$("$UNIT" tar marks m.tar)" \
        "failed: dir/.wh.file: has a name that begins with .wh., which in an image marks what a layer removes"

    # a name longer than a path may be: 18 directories of 240 letters
    mkdir deep
    (
        cd deep || exit 1
        part=$(printf "d%.0s" $(seq 1 240))
        for i in $(seq 1 18); do mkdir "$part" && cd "$part" || exit 1; done
    ) || { echo "the deep tree could not be made"; exit 1; }
    said=$("$UNIT" tar deep d.tar)
    case $said in
        "failed: d"*": has an entry whose name is too long for an archive"|"failed: d"*": has a name too long for an archive") ;;
        *) echo "a name too long: $(printf "%s" "$said" | cut -c1-60)...$(printf "%s" "$said" | tail -c 70)"; bad=1 ;;
    esac

    # nowhere to write
    mkdir one
    : > one/file
    refused "$("$UNIT" tar one /dev/full)" "failed: file: the archive could not be written"
    exit $bad
}
t_tar_refusals() { in_namespace_with_ids "$(declare -f tar_helpers tar_refusals_case); tar_helpers; tar_refusals_case"; }

check 'a tree is one archive, which GNU tar unpacks to a tree that gives it again' t_tar_tree
check "an overlay's marks are written the way an image has them" t_tar_overlay
check "ids are written less the start of a container's range, and none from outside it" t_tar_ids
check 'what an archive cannot hold ends the writing, with the entry named' t_tar_refusals

# What lightbox cp sends and makes (ROADMAP C.1), as root of a user namespace
# with ids: one entry of a directory under another name at the archive's top;
# a name that begins with .wh. taken as a name, which an image would read as
# a mark; no setuid bit made; every entry the owner's that is given, or root's
# where the archive says nothing else; a link made as a link and not followed,
# and a link in the way of the copy replaced and not written through.
t_tar_copy() {
    in_namespace_with_ids '
        mkdir -p "$D/src/d/sub" "$D/out1" "$D/out2" "$D/out3" "$D/elsewhere" || exit 1
        echo a > "$D/src/d/file" && chmod 4755 "$D/src/d/file" && chown 5:6 "$D/src/d/file" &&
            echo b > "$D/src/d/sub/x" && ln -s /etc/passwd "$D/src/d/link" && echo w > "$D/src/d/.wh.kept" &&
            echo s > "$D/src/single" && chown 9:9 "$D/src/single" && chmod 2755 "$D/src/single" || exit 1
        out=$("$UNIT" tar-one "$D/src" d renamed "$D/a1" plain); echo "a tree as renamed: $out"
        [ "$out" = "entries 6" ] || exit 1
        out=$("$UNIT" untar-copy "$D/a1" "$D/out1" nosetid owner 7 8); echo "unpacked: $out"
        [ "$out" = "entries 6
devices 0" ] || exit 1
        got=$(stat -c "%n %a %u:%g" "$D/out1/renamed" "$D/out1/renamed/file" "$D/out1/renamed/.wh.kept" | sed "s#$D/##" | paste -sd"|")
        echo "$got"
        [ "$got" = "out1/renamed 755 7:8|out1/renamed/file 755 7:8|out1/renamed/.wh.kept 644 7:8" ] || exit 1
        [ -L "$D/out1/renamed/link" ] && [ "$(readlink "$D/out1/renamed/link")" = /etc/passwd ] &&
            [ "$(cat "$D/out1/renamed/sub/x")" = b ] || { echo "the link or the file below is not what it was"; exit 1; }
        # a file of its own, every owner root and no set-id bit in the archive
        out=$("$UNIT" tar-one "$D/src" single one "$D/a2" plain root nosetid) && [ "$out" = "entries 1" ] || exit 1
        "$UNIT" untar-copy "$D/a2" "$D/out2" >/dev/null || exit 1
        got=$(stat -c "%a %u:%g" "$D/out2/one"); echo "one: $got, $(cat "$D/out2/one")"
        [ "$got" = "755 0:0" ] && [ "$(cat "$D/out2/one")" = s ] || exit 1
        # without plain a .wh. name is refused, as an image would take it for a mark
        out=$("$UNIT" tar-one "$D/src" d renamed "$D/a3") && { echo "a .wh. name was written as an image writes"; exit 1; }
        case $out in *".wh."*) ;; *) echo "$out"; exit 1 ;; esac
        # a link where the copy goes: taken away, and nothing made where it led
        ln -s "$D/elsewhere" "$D/out3/renamed" || exit 1
        "$UNIT" untar-copy "$D/a1" "$D/out3" nosetid >/dev/null || exit 1
        [ -d "$D/out3/renamed" ] && [ ! -L "$D/out3/renamed" ] && [ -z "$(ls -A "$D/elsewhere")" ] ||
            { echo "the link in the way was written through: $(ls -A "$D/elsewhere")"; exit 1; }'
}
check 'what lightbox cp sends and makes: one entry renamed, names as names, no set-id bit, owners given' t_tar_copy

# I.3: an archive unpacked into a directory, by a process whose root that
# directory is. The cases run as the root of a user namespace, as I.2's do:
# only a root makes a directory its root and gives files to other ids.
# tests/tar_archives.py writes the archives no tar program does.

untar_helpers() {
    # the names in a tree, on one line
    names() { (cd "$1" && find . -mindepth 1 -printf "%P\n" | LC_ALL=C sort | paste -sd" "); }
    # what was got and what it has to be
    is() { # what it is about, got, wanted
        [ "$2" = "$3" ] || { echo "$1: $2"; echo "$1, not: $3"; bad=1; }
    }
}

untar_tree_case() {
    cd "$D" || exit 1
    mkdir out pieces
    make_tree tree || { echo "the tree could not be made"; exit 1; }
    wrote=$("$UNIT" tar tree a.tar) || { echo "$wrote"; exit 1; }
    said=$("$UNIT" untar a.tar out) || { echo "$said"; exit 1; }
    echo "$said"
    bad=0
    is "entries, devices, attributes left" \
        "$(field entries "$said") $(field devices "$said") $(field attributes-left "$said")" "19 0 0"
    is "the bytes read and their digest" "$(field bytes "$said") $(field sha256 "$said")" \
        "$(stat -c %s a.tar) $(field sha256 "$wrote")"
    same_tree tree out || bad=1
    "$UNIT" tar out b.tar >/dev/null && cmp a.tar b.tar || { echo "the unpacked tree gives another archive"; bad=1; }

    # the archive as a pipe may give it, a few bytes at a time
    "$UNIT" untar a.tar pieces tree 0 0 7 >/dev/null && same_tree tree pieces ||
        { echo "read in pieces of 7 bytes, it is another tree"; bad=1; }

    # over a tree that is there: every entry takes the place of what is at its name
    printf "changed\n" > out/file
    : > out/sub/symlink.new && mv -f out/sub/symlink.new out/sub/symlink
    "$UNIT" untar a.tar out >/dev/null && same_tree tree out || { echo "unpacked over itself, it is another tree"; bad=1; }
    exit $bad
}
t_untar_tree() {
    in_namespace_with_ids "$(declare -f tar_helpers untar_helpers untar_tree_case); tar_helpers; untar_helpers; untar_tree_case"
}

untar_ids_case() {
    cd "$D" || exit 1
    mkdir tree shifted archives made range none
    (
        cd tree || exit 1
        : > roots
        : > others
        mkdir dir
        ln -s roots link
        mkfifo pipe
        chown 500:700 others
        chown 65535:65535 dir
        chown -h 5:6 link
        chown 9:10 pipe
    ) || { echo "the tree could not be made"; exit 1; }
    bad=0
    "$UNIT" tar tree a.tar >/dev/null || exit 1
    said=$("$UNIT" untar a.tar shifted tree 1 1) || { echo "$said"; exit 1; }
    is "with a start of 1:1" "$(cd shifted && stat -c "%n %u:%g" * | paste -sd" ")" \
        "dir 65536:65536 link 6:7 others 501:701 pipe 10:11 roots 1:1"
    # and written less the start again, it is the archive that was unpacked
    "$UNIT" tar shifted b.tar 1 1 >/dev/null && cmp a.tar b.tar || { echo "written less 1:1, it is another archive"; bad=1; }

    python3 -I "$HERE/tar_archives.py" archives "$D" || exit 1
    # the directories an archive has no entry for belong to the root of the range
    "$UNIT" untar archives/missing-directories.tar made tree 1 1 >/dev/null
    is "directories without an entry" "$(stat -c %u:%g made/p made/p/q/r made/s/t | paste -sd" ")" "1:1 1:1 1:1"

    # an id that is not one of a range's 65536, and the one that is no id
    said=$("$UNIT" untar archives/id-outside-range.tar range tree 1 1)
    is "an id of 65536 in a range" "$said" "failed: out: belongs to an id that does not fit the container's range"
    is "and what is in the tree after it" "$(names range) $(stat -c %u:%g range/in)" "in 65536:65536"
    said=$("$UNIT" untar archives/id-no-id.tar none)
    is "the id 4294967295" "$said" "failed: file: belongs to an id that does not fit the container's range"
    exit $bad
}
t_untar_ids() {
    in_namespace_with_ids "HERE=$(printf %q "$HERE"); $(declare -f tar_helpers untar_helpers untar_ids_case)
        tar_helpers; untar_helpers; untar_ids_case"
}

untar_others_case() {
    cd "$D" || exit 1
    make_tree tree || { echo "the tree could not be made"; exit 1; }
    # a smaller tree for the formats without a place for a long name: its
    # longest is 126 bytes, which ustar keeps in two of a header's fields
    p=$(printf "p%.0s" $(seq 1 60))
    q=$(printf "q%.0s" $(seq 1 60))
    mkdir -p small/dir "small/$p/$q" || exit 1
    printf "small\n" > small/dir/file
    printf "split\n" > "small/$p/$q/file"
    ln -s dir/file small/link
    ln small/dir/file small/second-name
    chown 12:34 small/dir/file
    # and one for the oldest format, whose names end at 99 bytes
    mkdir -p seventh/dir || exit 1
    printf "seventh\n" > seventh/dir/file
    ln -s dir/file seventh/link
    ln seventh/dir/file seventh/second-name
    chown 12:34 seventh/link
    bad=0
    n=0
    # the program and the format in words, the archive, the tree it is of,
    # and "attributes" or "times" where the format keeps those too
    unpacks() {
        n=$((n + 1))
        mkdir "out.$n"
        [ -s "$2" ] || { echo "$1: no archive was written"; bad=1; return; }
        said=$("$UNIT" untar "$2" "out.$n") || { echo "$1: $said"; bad=1; return; }
        held=$attrs
        case " ${4:-} " in *" attributes "*) ;; *) attrs=no ;; esac
        same_tree "$3" "out.$n" || { echo "$1: unpacked, it is not the tree"; bad=1; }
        attrs=$held
        case " ${4:-} " in *" times "*)
            (cd "$3" && find . -mindepth 1 ! -type s -printf "%P %T@\n" | LC_ALL=C sort) > one.times
            (cd "out.$n" && find . -mindepth 1 -printf "%P %T@\n" | LC_ALL=C sort) > other.times
            diff one.times other.times || { echo "$1: the times are not the tree's to the nanosecond"; bad=1; } ;;
        esac
    }

    if tar --version 2>/dev/null | grep -q GNU; then
        tar --format=gnu -cf gnu.tar -C tree . 2>/dev/null
        unpacks "GNU tar, its own format" gnu.tar tree
        tar --format=pax --xattrs --xattrs-include="user.*" -cf gnu-pax.tar -C tree . 2>/dev/null
        unpacks "GNU tar, pax" gnu-pax.tar tree "attributes times"
        tar --format=ustar -cf gnu-ustar.tar -C small . 2>/dev/null
        unpacks "GNU tar, ustar" gnu-ustar.tar small
        tar --format=v7 -cf gnu-v7.tar -C seventh . 2>/dev/null
        unpacks "GNU tar, the format of Seventh Edition Unix" gnu-v7.tar seventh
    else
        echo "tar here is not GNU tar: none of its archives was unpacked"
    fi
    if command -v bsdtar >/dev/null; then
        # bsdtar writes a socket's name where GNU tar leaves it out, and no
        # program has a kind of entry for one: the trees it is given have none
        python3 -I -c "import os; os.unlink(\"tree/sub/socket\")"
        # its own choice is pax where an entry needs it and ustar where not,
        # and ustar has a time in whole seconds, which same_tree compares:
        # to the nanosecond the times are the tree's with --format=pax alone
        # (found by CI's first run of this case, on 2026-11-23)
        bsdtar -cf bsd.tar -C tree . 2>/dev/null
        unpacks "bsdtar, its own choice" bsd.tar tree "attributes"
        bsdtar --format=pax -cf bsd-pax.tar -C tree . 2>/dev/null
        unpacks "bsdtar, pax" bsd-pax.tar tree "attributes times"
        bsdtar --format=gnutar -cf bsd-gnu.tar -C tree . 2>/dev/null
        unpacks "bsdtar, GNU tar's format" bsd-gnu.tar tree
        bsdtar --format=ustar -cf bsd-ustar.tar -C small . 2>/dev/null
        unpacks "bsdtar, ustar" bsd-ustar.tar small
    else
        echo "no bsdtar here: none of its archives was unpacked"
    fi
    [ $n -gt 0 ] || exit 77
    exit $bad
}
t_untar_others() {
    in_namespace_with_ids "$(declare -f tar_helpers untar_helpers untar_others_case); tar_helpers; untar_helpers; untar_others_case"
}

untar_taken_case() {
    cd "$D" || exit 1
    mkdir archives
    python3 -I "$HERE/tar_archives.py" archives "$D" || exit 1
    bad=0
    unpack() { # an archive, into a directory of its name: sets $said
        mkdir "$1"
        said=$("$UNIT" untar "archives/$1.tar" "$1") || { echo "$1: $said"; bad=1; return 1; }
    }
    part=$(printf "n%.0s" $(seq 1 200))
    long=$part/$part/$part/file
    link=$(printf "t%.0s" $(seq 1 300))

    # pax: what its records say of a name, a link, a size, the ids and a
    # time is taken before what the header says, and its attributes are set
    if unpack pax-all; then
        is "pax: size, ids and time of the file with a long name" "$(stat -c "%s %u:%g %.9Y" "pax-all/$long")" \
            "5 1234:4321 1234567890.123456789"
        is "pax: its content" "$(cat "pax-all/$long")" 12345
        is "pax: a link to a long name" "$(readlink pax-all/long-link)" "$link"
        is "pax: a time before 1970, of a link" "$(stat -c %.9Y pax-all/long-link)" "-1.250000000"
        is "pax: a record that says nothing" "$(cat pax-all/empty-record)" e
        is "pax: entries" "$(field entries "$said")" 4
        # one attribute is carried; SELinux's and an overlay's are left
        case $(field attributes-left "$said") in
            2) is "pax: the attributes" \
                   "$(python3 -I -c "import os, sys; print([(a, os.getxattr(sys.argv[1], a)) for a in os.listxattr(sys.argv[1])])" "pax-all/$long")" \
                   "[('user.note', b'with\\x00every\\nbyte')]" ;;
            3) echo "no user attributes on this filesystem: the one of the archive was left" ;;
            *) echo "pax: attributes left: $(field attributes-left "$said")"; bad=1 ;;
        esac
    fi
    if unpack gnu; then
        is "GNU: a long name" "$(cat "gnu/$long")" gnu
        is "GNU: a link to a long name" "$(readlink gnu/long-link)" "$link"
        is "GNU: numbers in base 256" "$(stat -c "%s %u:%g %Y" gnu/numbers)" "3 1234:4321 -86400"
    fi
    if unpack ustar-prefix; then
        p=$(printf "p%.0s" $(seq 1 60))
        q=$(printf "q%.0s" $(seq 1 60))
        x=$(printf "x%.0s" $(seq 1 100))
        y=$(printf "y%.0s" $(seq 1 155))
        is "ustar: a name in two fields" "$(names ustar-prefix)" "$p $p/$q $p/$q/file $y $y/$x"
    fi
    if unpack old; then
        is "the kinds from before ustar" "$(cd old && stat -c "%n %F %a" olddir olddir/file contiguous | paste -sd" ")" \
            "olddir directory 750 olddir/file regular file 644 contiguous regular file 644"
    fi
    if unpack names; then
        is "names with . and // in them, and the root's own" "$(names names)" "a a/b a/b/c a/b/d a/b/d/e"
    fi
    if unpack global-records; then
        is "records for a whole archive" "$(names global-records)" file
    fi
    if unpack missing-directories; then
        is "directories without an entry" "$(cd missing-directories && stat -c "%n %a" p p/q/r s/t | paste -sd" ")" \
            "p 755 p/q/r 755 s/t 755"
        is "a second name in one of them" "$(stat -c "%h %s" missing-directories/s/t/second)" "2 4"
    fi
    if unpack replaced; then
        is "what is at a name is replaced" "$(cd replaced && stat -c "%n %F" x y y/in kept kept/first | paste -sd" ")" \
            "x regular file y directory y/in regular file kept directory kept/first regular file"
        is "a directory stays for a directory, with the later mode and time" "$(stat -c "%a %Y" replaced/kept)" \
            "750 1111111111"
    fi
    if unpack tape-record; then
        is "zeros after the end, to a tape's record" "$(field bytes "$said") $(names tape-record)" "10240 only"
    fi
    if unpack devices; then
        is "devices are counted and not made" "$(field devices "$said") $(field entries "$said") $(names devices)" "2 1 beside"
    fi
    exit $bad
}
t_untar_taken() {
    in_namespace_with_ids "HERE=$(printf %q "$HERE"); $(declare -f tar_helpers untar_helpers untar_taken_case)
        tar_helpers; untar_helpers; untar_taken_case"
}

untar_marks_case() {
    cd "$D" || exit 1
    mkdir -p upper/kept upper/opaque archives again roots
    printf "new\n" > upper/kept/file
    printf "its own\n" > upper/opaque/file
    mknod upper/gone c 0 0 || { echo "this kernel lets no one but root make a whiteout"; exit 77; }
    mknod upper/kept/gone-too c 0 0
    chown 5:6 upper/gone
    python3 -I -c "import os; os.setxattr(\"upper/opaque\", \"user.overlay.opaque\", b\"y\")" 2>/dev/null ||
        { echo "no user attributes on this filesystem"; exit 77; }
    bad=0
    "$UNIT" tar upper o.tar overlay >/dev/null || exit 1

    # Into an overlay's upper directory each mark is the overlay's own again,
    # and the directory gives the archive it was unpacked from. Whose the
    # device was is not written: the kernel makes it as whoever mounted the
    # overlay, and its mark is root's.
    said=$("$UNIT" untar o.tar again upper-user) || { echo "$said"; exit 1; }
    is "the marks of names" "$(stat -c "%n %F %t:%T %u:%g" again/gone again/kept/gone-too | paste -sd" ")" \
        "again/gone character special file 0:0 0:0 again/kept/gone-too character special file 0:0 0:0"
    is "the mark of a directory" \
        "$(python3 -I -c "import os; print(os.getxattr(\"again/opaque\", \"user.overlay.opaque\"))")" "b'y'"
    is "the names" "$(names again)" "gone kept kept/file kept/gone-too opaque opaque/file"
    is "entries" "$(field entries "$said")" 7
    "$UNIT" tar again o2.tar overlay >/dev/null && cmp o.tar o2.tar || { echo "the upper directory gives another archive"; bad=1; }

    # As root mounts an overlay, a directory's mark is an attribute that
    # only the root of the machine sets.
    said=$("$UNIT" untar o.tar roots upper)
    is "as root's overlay, in a user namespace" "$said" \
        "failed: opaque: could not mark its directory as one that hides its base's"

    # Into one tree, over what a layer under it left there: what a mark
    # names is taken out, and all that is in a directory with one.
    mkdir -p flat/kept flat/opaque/deep/er
    : > flat/gone
    : > flat/kept/gone-too
    : > flat/kept/stays
    : > flat/opaque/deep/er/low
    "$UNIT" untar o.tar flat >/dev/null || { echo "the upper directory's archive was not unpacked into a tree"; bad=1; }
    is "an upper directory's archive over a tree" "$(names flat)" "kept kept/file kept/stays opaque opaque/file"

    # A mark is about the layers under its own, wherever in its archive it
    # comes: what the archive itself has under the name stays.
    python3 -I "$HERE/tar_archives.py" archives "$D" || exit 1
    for order in first last; do
        mkdir "tree-$order"
        "$UNIT" untar archives/layer-under.tar "tree-$order" >/dev/null &&
            said=$("$UNIT" untar "archives/layer-marks-$order.tar" "tree-$order") ||
            { echo "with the marks $order: $said"; bad=1; continue; }
        is "with the marks $order" "$(names "tree-$order")" "d d/own d/sub d/sub/own stays x x/new"
        is "with the marks $order, entries" "$(field entries "$said")" 12
    done
    # and one at the top is about the whole tree, which an overlay's upper
    # directory has no way to say: its base is always under it
    mkdir tree-new upper-new
    "$UNIT" untar archives/layer-under.tar tree-new >/dev/null && "$UNIT" untar archives/layer-all-new.tar tree-new >/dev/null
    is "with a mark at the top" "$(names tree-new)" alone
    said=$("$UNIT" untar archives/layer-all-new.tar upper-new upper-user)
    is "a mark at the top of an upper directory" "$said" \
        "failed: : could not mark its directory as one that hides its base's"
    exit $bad
}
t_untar_marks() {
    in_namespace_with_ids "HERE=$(printf %q "$HERE"); $(declare -f tar_helpers untar_helpers untar_marks_case)
        tar_helpers; untar_helpers; untar_marks_case"
}

untar_refusals_case() {
    cd "$D" || exit 1
    chmod 755 .
    mkdir archives jail plain
    printf "outside\n" > jail/secret
    python3 -I "$HERE/tar_archives.py" archives "$D/jail" || exit 1
    bad=0
    # an archive, what is said of it, and what its root has afterwards
    refused() {
        mkdir "jail/$1"
        said=$("$UNIT" untar "archives/$1.tar" "jail/$1")
        [ $? = 1 ] || { echo "$1: it was not refused"; bad=1; }
        is "$1" "$said" "failed: $2"
        is "$1: its root" "$(names "jail/$1")" "${3:-}"
    }

    # names that lead out of the root, or would if they were followed
    refused dotdot              "../outside: has .. in its name"
    refused dotdot-inside       "a/b/../../../outside: has .. in its name" a
    refused dotdot-pax          "a/../../outside: has .. in its name"
    refused dotdot-long         "a/../../outside: has .. in its name"
    refused absolute            "/outside: has a name that begins at the root"
    refused absolute-outside    "$(printf "%s" "$D/jail/made" | cut -c1-100): has a name that begins at the root"
    refused no-name             ": has no name"
    refused unprintable         "a?[2Jb??/../c: has .. in its name"
    refused pax-name-too-long   "short: has a name too long for a path"
    refused long-name-too-long  ": what follows has a name too long for a path"
    refused link-out            "out/through: could not be made" out
    refused second-name-dotdot  "h: is a second name of a file named with .."
    refused second-name-absolute "h: is a second name of a file named from the root"
    refused second-name-through "h: is a second name of a file that is not in the tree" up
    refused second-name-of-directory "h: is a second name of a file that is not in the tree" d

    # archives that end before they say so, and ones that say what is not so
    refused cut-in-content      "big: the archive ends before it says so" "big first"
    refused cut-in-header       "first: the archive ends before it says so" first
    refused cut-before-end      "only: the archive ends before it says so" only
    refused cut-in-end          "only: the archive ends before it says so" only
    refused cut-in-records      "first: the archive ends before it says so" first
    refused size-too-large      "liar: the archive ends before it says so" liar
    refused size-too-small      "liar: what follows is no header of an archive" liar
    refused empty               ": the archive ends before it says so"
    refused not-an-archive      ": what follows is no header of an archive"
    refused bad-checksum        ": what follows is no header of an archive"
    refused zeros-then-entry    "first: what follows is no header of an archive" first
    refused more-after-end      "only: the archive has more after its end" only
    refused bad-number          "file: has a number that is no number"
    refused blank-number        "file: has a number that is no number"
    refused negative-size       "file: has a number that is no number"
    refused kind                "strange: is of a kind this reader does not know"
    refused kind-volume         "label: is of a kind this reader does not know"
    refused pax-broken          "after: has pax records that cannot be read"
    refused pax-length-lies     "after: has pax records that cannot be read"
    refused pax-no-equals       "after: has pax records that cannot be read"
    refused pax-name-with-nul   "after: has pax records that cannot be read"
    refused pax-number          "after: has a number that is no number"
    refused pax-sparse          "holes: is a file with holes written GNU's way, which is not read"
    refused pax-too-many-records ": what follows has more pax records than are read for one entry"

    # names with .wh. in them that are no marks of a layer
    refused mark-of-nothing     ".wh.: has a name with .wh. in it that is no mark of a layer"
    refused mark-of-dot         ".wh..: has a name with .wh. in it that is no mark of a layer"
    refused mark-aufs           ".wh..wh.plnk: has a name with .wh. in it that is no mark of a layer"
    refused mark-on-the-way     "a/.wh.b/c: has a name with .wh. in it that is no mark of a layer"
    refused mark-directory      ".wh.dir: has a name with .wh. in it that is no mark of a layer"
    refused mark-link           "d/.wh..wh..opq: has a name with .wh. in it that is no mark of a layer"
    refused mark-of-dotdot      "d/.wh...: has a name with .wh. in it that is no mark of a layer" d

    # What is unpacked: a link is replaced by the entry of its name and
    # never written through, and what a link names is looked up under the root.
    for a in link-up link-replaced second-name-of-link; do
        mkdir "jail/$a"
        "$UNIT" untar "archives/$a.tar" "jail/$a" >/dev/null || { echo "$a was refused"; bad=1; }
    done
    is "a file through a link to .." "$(names jail/link-up) $(cat jail/link-up/through)" "through up inside"
    is "a file at the name of a link" \
        "$(cd jail/link-replaced && stat -c "%n %F" s t target | paste -sd" ") $(cat jail/link-replaced/target)" \
        "s regular file t regular file target regular file original"
    is "a second name of a link" "$(stat -c "%F %h" jail/second-name-of-link/h)" "symbolic link 2"

    # beside the roots nothing was made, and what was there is as it was
    is "the directory the roots are in" \
        "$(find jail -mindepth 1 -maxdepth 1 ! -type d | paste -sd" ") $(cat jail/secret) $(stat -c %h jail/secret) $(ls | paste -sd" ")" \
        "jail/secret outside 1 archives jail plain"

    # and who may not make a directory its root unpacks nothing
    said=$(setpriv --reuid=1000 --regid=1000 --clear-groups "$UNIT" untar archives/names.tar plain 2>&1)
    is "as a user who is no root" "$said" "failed: : the directory could not be made the root of the process that unpacks"
    is "and its directory" "$(names plain)" ""
    exit $bad
}
t_untar_refusals() {
    in_namespace_with_ids "HERE=$(printf %q "$HERE"); $(declare -f tar_helpers untar_helpers untar_refusals_case)
        tar_helpers; untar_helpers; untar_refusals_case"
}

check 'what the writer wrote is unpacked to the same tree, which gives the same bytes' t_untar_tree
check "ids are made the start of a container's range more, and none that does not fit it" t_untar_ids
check 'archives of GNU tar and of bsdtar are unpacked to the trees they are of' t_untar_others
check 'what tar programs write in ways of their own is read' t_untar_taken
check "a layer's marks become an overlay's own, or take out what they name" t_untar_marks
check 'what is no archive of a tree is refused, and nothing is made outside the root' t_untar_refusals

# I.4: the JSON an image's index, its manifest and its configuration are
# written in. tests/json has the three of Alpine 3.22 for amd64 as Docker
# Hub served them on 2026-11-22, byte for byte: each is named by its SHA-256
# in the one before it, which the first case holds them to.
json_helpers() {
    bad=0
    # the value at a path of a file: file, path, what is said of it
    says() {
        said=$("$UNIT" json-read "$1" "$2" 2>&1)
        [ "$said" = "ok
$3" ] || { echo "${1##*/} at '$2': '$said', not '$3'"; bad=1; }
    }
    # a text, given as printf writes it, and what is said of it
    text_says() { # what the text is, the text, what is said
        printf -- "$2" > "$D/text"
        said=$("$UNIT" json-read "$D/text" 2>&1)
        [ "$said" = "$3" ] || { echo "$1: '$said', not '$3'"; bad=1; }
    }
    taken() { text_says "$1" "$2" ok; }
    refused() { text_says "$1" "$2" "refused: $3"; }
}

t_json_image() {
    local dir=$HERE/json digest size
    json_helpers
    index=$dir/alpine-index.json manifest=$dir/alpine-manifest.json config=$dir/alpine-config.json

    says "$index" /schemaVersion 'number 2 whole'
    says "$index" /mediaType 'string application/vnd.oci.image.index.v1+json'
    [ "$("$UNIT" json-read "$index" /manifests | sed -n 2p)" = 'array 16' ] || { echo "the index has not 16 manifests"; bad=1; }
    says "$index" /manifests/0/mediaType 'string application/vnd.oci.image.manifest.v1+json'
    says "$index" /manifests/0/platform 'object 2
  architecture: string
  os: string'
    says "$index" /manifests/0/platform/architecture 'string amd64'
    says "$index" /manifests/0/platform/os 'string linux'
    says "$index" /manifests/2/platform/variant 'string v6'
    says "$index" /manifests/16 none
    # a name with dots in it, and a text whose every / is written \/
    says "$index" /manifests/0/annotations/org.opencontainers.image.url 'string https://hub.docker.com/_/alpine'
    # the manifest is the blob the index names, by its digest and its size
    digest=$("$UNIT" sha256 "$manifest")
    size=$(($(wc -c < "$manifest")))
    says "$index" /manifests/0/digest "string sha256:$digest"
    says "$index" /manifests/0/digest 'string sha256:9db2934886712d877c932e07249c75a59e6ca27adfbccc05261987a17bef2d63'
    says "$index" /manifests/0/size "number $size whole"

    says "$manifest" '' 'object 5
  schemaVersion: number
  mediaType: string
  config: object
  layers: array
  annotations: object'
    says "$manifest" /mediaType 'string application/vnd.oci.image.manifest.v1+json'
    says "$manifest" /config/mediaType 'string application/vnd.oci.image.config.v1+json'
    says "$manifest" /layers 'array 1
  object'
    says "$manifest" /layers/0/mediaType 'string application/vnd.oci.image.layer.v1.tar+gzip'
    says "$manifest" /layers/0/digest 'string sha256:710f3da1112f360bed5d2908205aeee86b9d04ecd471354cf7049a2f0bdb5c72'
    says "$manifest" /layers/0/size 'number 3794375 whole'
    says "$manifest" /layers/1 none
    says "$manifest" /annotations 'object 7
  com.docker.official-images.bashbrew.arch: string
  org.opencontainers.image.base.name: string
  org.opencontainers.image.created: string
  org.opencontainers.image.revision: string
  org.opencontainers.image.source: string
  org.opencontainers.image.url: string
  org.opencontainers.image.version: string'
    says "$manifest" /annotations/org.opencontainers.image.version 'string 3.22.8'
    # and the configuration the blob the manifest names
    digest=$("$UNIT" sha256 "$config")
    size=$(($(wc -c < "$config")))
    says "$manifest" /config/digest "string sha256:$digest"
    says "$manifest" /config/size "number $size whole"

    says "$config" /architecture 'string amd64'
    says "$config" /os 'string linux'
    says "$config" /rootfs/type 'string layers'
    says "$config" /rootfs/diff_ids 'array 1
  string'
    says "$config" /rootfs/diff_ids/0 'string sha256:fdc5834cb53a4bde074c41b5baf85f9d5cece29df379fecafea8c396ba8c29d9'
    says "$config" /config/Env/0 'string PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    says "$config" /history/1/created_by 'string CMD ["/bin/sh"]'
    says "$config" /history/1/empty_layer true
    says "$config" /history/0/empty_layer none
    # a name in other letters' case is not taken for the name, and not passed over
    says "$manifest" /Layers 'other case'
    says "$config" /config/env 'other case'
    says "$config" /Config/Env 'other case'

    [ "$("$UNIT" json-is "$manifest" /layers/0/mediaType application/vnd.oci.image.layer.v1.tar+gzip)" = same ] ||
        { echo "the layer's media type is not what it is"; bad=1; }
    [ "$("$UNIT" json-is "$manifest" /layers/0/mediaType application/vnd.oci.image.layer.v1.tar)" = other ] ||
        { echo "the layer's media type is one it only begins with"; bad=1; }
    return $bad
}
check "the values of a registry's index, manifest and configuration are read" t_json_image

t_json_values() {
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    json_helpers
    hex_at() { "$UNIT" json-read "$D/text" "$1" | sed 1d | od -An -tx1 | tr -d ' \n'; }
    hex_of() { printf "$1" | od -An -tx1 | tr -d ' \n'; }
    same_hex() { # what, path, the bytes as printf writes them
        [ "$(hex_at "$2")" = "$(hex_of "string $3\n")" ] || { echo "$1: $(hex_at "$2"), not $(hex_of "string $3\n")"; bad=1; }
    }

    # a string's escapes, each resolved: the eight of two characters, and
    # \uXXXX to UTF-8 of one byte to four, the last from a surrogate pair
    printf '%s' '{"two":"\"\\\/\b\f\n\r\t","u":"\u0041\u007f\u00e9\u20AC\uffff\ud83d\uDE00","raw":"' > "$D/text"
    printf 'A\177\303\251\342\202\254\360\237\230\200","mixed":"a\\u0062c"}' >> "$D/text"
    same_hex "the escapes of two characters" /two '"\\/\b\f\n\r\t'
    same_hex "the escapes of four digits" /u 'A\177\303\251\342\202\254\357\277\277\360\237\230\200'
    same_hex "UTF-8 as it is written" /raw 'A\177\303\251\342\202\254\360\237\230\200'
    # into no fewer bytes than it has and one for its NUL, and never a part of it
    says "$D/text" /mixed 'string abc'
    for pair in '4:3 abc' '65536:3 abc' '3:none' '1:none' '0:none'; do
        said=$("$UNIT" json-text "$D/text" /mixed "${pair%%:*}")
        [ "$said" = "${pair#*:}" ] || { echo "abc into ${pair%%:*} bytes: '$said', not '${pair#*:}'"; bad=1; }
    done
    printf '["","\\u00e9x"]' > "$D/text"
    for pair in '0 1:0 ' '1 4:3 éx' '1 3:none' '1 2:none'; do
        want=${pair#*:} args=${pair%%:*}
        said=$("$UNIT" json-text "$D/text" "/${args% *}" "${args#* }")
        [ "$said" = "$want" ] || { echo "element ${args% *} into ${args#* } bytes: '$said', not '$want'"; bad=1; }
    done
    # a text is another text or the same, by what it says and not by how it is written
    printf '{"s":"a\\u0062c","n":12,"e":""}' > "$D/text"
    for pair in '/s abc:same' '/s ABC:other' '/s ab:other' '/s abcd:other' '/s :other' '/n 12:other' '/e :same' '/x abc:none'; do
        args=${pair%%:*}
        said=$("$UNIT" json-is "$D/text" "${args% *}" "${args#* }")
        [ "$said" = "${pair#*:}" ] || { echo "'${args#* }' against ${args% *}: $said, not ${pair#*:}"; bad=1; }
    done

    # a number is given as it is written, and is a whole one when digits are all of it
    printf '[0,7,18446744073709551615,18446744073709551616,-1,-0,1.0,1e3,10,123456789012345678901234567890,0.5E-3]' > "$D/text"
    n=0
    for want in '0 whole' '7 whole' '18446744073709551615 whole' 18446744073709551616 -1 -0 1.0 1e3 '10 whole' \
                123456789012345678901234567890 0.5E-3; do
        says "$D/text" "/$n" "number $want"
        n=$((n + 1))
    done

    # a path is RFC 6901's: ~1 for /, ~0 for ~, a name that is empty, digits
    # that are a name in an object and an index in an array
    printf '{"a/b":1,"m~n":2,"":{"":3},"0":4,"~1":5,"list":[10,[20,21],{"x":30}],"deep":{"a":{"b":[null,true,false]}}}' > "$D/text"
    says "$D/text" /a~1b 'number 1 whole'
    says "$D/text" /m~0n 'number 2 whole'
    says "$D/text" / 'object 1
  : number'
    says "$D/text" // 'number 3 whole'
    says "$D/text" /0 'number 4 whole'
    says "$D/text" /~01 'number 5 whole'
    says "$D/text" /list 'array 3
  number
  array
  object'
    says "$D/text" /list/0 'number 10 whole'
    says "$D/text" /list/1/1 'number 21 whole'
    says "$D/text" /list/2/x 'number 30 whole'
    says "$D/text" /deep/a/b/0 null
    says "$D/text" /deep/a/b/1 true
    says "$D/text" /deep/a/b/2 false
    for path in /list/3 /list/01 /list/00 /list/- /list/+1 /list/1.0 /list/x /list/ /list/18446744073709551616 \
                /list/0/0 /list/2/y /a/b /m~n/x /nothing a list /deep/a/b/3 /deep/a/b/0/x; do
        says "$D/text" "$path" none
    done

    # A member whose name is the path's but for the case of its letters, with
    # the long s and the Kelvin sign that fold to s and k: the lookup says so,
    # whether or not the path's own name is there too.
    printf '{"layers":[1],"Layers":[2],"digest":"d","size":{"Size":1},"layer\\u017f2":0,"\\u212aey":0,"\303\211":0,"x":0}' > "$D/text"
    for path in /layers /Layers /LAYERS /Digest /DIGEST /size/size /layers2 /Layers2 /key /Key; do
        says "$D/text" "$path" 'other case'
    done
    says "$D/text" /digest 'string d'
    says "$D/text" /size/Size 'number 1 whole'
    says "$D/text" /x 'number 0 whole'
    says "$D/text" "$(printf '/\303\211')" 'number 0 whole'
    # letters beyond ASCII are another name in another case, as they are to Go
    says "$D/text" "$(printf '/\303\251')" none
    says "$D/text" /X 'other case'

    rm -rf -- "$D"
    return $bad
}
check "a string's escapes are resolved, a number is whole or is not, and a path is RFC 6901's" t_json_values

t_json_strict() {
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    json_helpers
    local no_value='what is here is no value' ends='the text ends before its value does'
    local no_number='a number that is not written the way JSON has them' more='there is more after the value'
    local no_name="a member's name has to be a string" no_colon="there is no colon after a member's name"
    local in_object='there is no comma and no closing brace after a member'
    local in_array='there is no comma and no closing bracket after an element'
    local open='a string that does not end' control='a control character in a string, where only an escape may say one'
    local escape='an escape that JSON does not have' utf8='bytes that are no UTF-8' half='half of a surrogate pair'
    local nul='the character U+0000, which is not read' twice='a name that is there twice in one object'
    local deep='arrays and objects are deeper inside one another than is read'

    # what is JSON, and stays so
    taken "an object with nothing in it" '{}'
    taken "an array with nothing in it" ' [ ] '
    taken "a string alone" '"a"'
    taken "a number alone" '\n-0.5e+10\n'
    taken "a word alone" 'null'
    taken "blanks of every kind" ' \t\r\n{ "a" :\t[ 1 ,\r\n2 ] , "b" : { } } \n'
    taken "numbers in every form" '[0,-0,1,10,1.5,-1.5,1e5,1E5,1e+5,1e-5,0.0,0e0,123456789012345678901234567890]'
    taken "one name in two objects" '{"a":{"a":1},"b":{"a":2},"c":[{"a":3},{"a":4}]}'
    taken "two names that differ in their case" '{"a":1,"A":2}'
    taken "DEL, which is no control character to JSON" '"\177"'

    # no value, or more than one
    refused "no text" '' "1:1: there is no value"
    refused "blanks alone" ' \n\t ' "2:3: there is no value"
    refused "a byte order mark" '\357\273\277{}' "1:1: $no_value"
    refused "a comment" '// c\n{}' "1:1: $no_value"
    refused "two values" '1 2' "1:3: $more"
    refused "two objects" '{}{}' "1:3: $more"
    refused "a letter after the value" '{}\n x' "2:2: $more"
    refused "a NUL after the value" '{}\000' "1:3: $more"
    refused "a word that is none" 'nul' "1:1: $no_value"
    refused "a word in capitals" 'True' "1:1: $no_value"
    refused "NaN" 'NaN' "1:1: $no_value"
    refused "Infinity" '[Infinity]' "1:2: $no_value"
    refused "a string in single quotes" "'a'" "1:1: $no_value"
    refused "a form feed for a blank" '[\f1]' "1:2: $no_value"

    # numbers
    refused "a number that begins with 0" '01' "1:1: $no_number"
    refused "a sign alone" '[-]' "1:2: $no_number"
    refused "minus Infinity" '-Infinity' "1:1: $no_number"
    refused "a point with nothing after it" '[1.]' "1:2: $no_number"
    refused "an exponent with nothing after it" '1e' "1:1: $no_number"
    refused "an exponent with a sign alone" '[1e+]' "1:2: $no_number"
    refused "a point with nothing before it" '.5' "1:1: $no_value"
    refused "a plus sign" '+1' "1:1: $no_value"
    refused "a number in hex" '0x10' "1:2: $more"

    # arrays and objects
    refused "an object that does not end" '{' "1:2: $ends"
    refused "an array that does not end" '[1,' "1:4: $ends"
    refused "a member without its value" '{"a":' "1:6: $ends"
    refused "a comma before an array's end" '[1,]' "1:4: $no_value"
    refused "a comma before an object's end" '{"a":1,}' "1:8: $no_name"
    refused "a name without quotes" '{a:1}' "1:2: $no_name"
    refused "a number for a name" '{1:1}' "1:2: $no_name"
    refused "no colon" '{"a" 1}' "1:6: $no_colon"
    refused "no comma in an object" '{"a":1 "b":2}' "1:8: $in_object"
    refused "no comma in an array" '[1 2]' "1:4: $in_array"
    refused "an array closed as an object" '[1}' "1:3: $in_array"
    refused "an object closed as an array" '{"a":1]' "1:7: $in_object"
    refused "a closing bracket alone" ']' "1:1: $no_value"

    # strings
    refused "a string that does not end" '"abc' "1:1: $open"
    refused "a string that ends in a backslash" '"abc\\' "1:5: $open"
    refused "an escape there is none of" '"a\\qb"' "1:3: $escape"
    refused "an escape of three digits" '"\\u12g4"' "1:2: $escape"
    refused "the first half of a pair alone" '"\\ud800"' "1:2: $half"
    refused "the first half and a letter" '"\\ud800\\u0041"' "1:2: $half"
    refused "the second half alone" '"a\\udc00"' "1:3: $half"
    refused "the two halves the wrong way round" '"\\udc00\\ud800"' "1:2: $half"
    refused "U+0000 as an escape" '{"a":"x\\u0000y"}' "1:8: $nul"
    refused "U+0000 in a name" '{"\\u0000":1}' "1:3: $nul"
    refused "a tab in a string" '"a\tb"' "1:3: $control"
    refused "a line's end in a string" '["a\nb"]' "1:4: $control"
    refused "a NUL in a string" '"a\000b"' "1:3: $control"
    refused "a byte that is no UTF-8" '"\377"' "1:2: $utf8"
    refused "a byte of a longer character alone" '"a\200"' "1:3: $utf8"
    refused "a form longer than the shortest" '"\300\200"' "1:2: $utf8"
    refused "another, of three bytes" '"\340\200\200"' "1:2: $utf8"
    refused "a surrogate written as UTF-8" '"\355\240\200"' "1:2: $utf8"
    refused "a character above U+10FFFF" '"\364\220\200\200"' "1:2: $utf8"
    refused "a character cut short" '"\342\202"' "1:2: $utf8"
    refused "a character cut short in a name" '{"\303":1}' "1:3: $utf8"

    # a name twice in one object, however it is written, and where the second is
    refused "a name twice" '{"a":1,"a":2}' "1:8: $twice"
    refused "a name twice, once as an escape" '{"a":1,"b":2,"\\u0061":3}' "1:14: $twice"
    refused "a name twice in an object inside" '{"b":{"x":1,"y":2,"x":3},"c":0}' "1:19: $twice"
    refused "a name twice, lines apart" '{"a":1,\n "b":2,\n "a":3}' "3:2: $twice"
    refused "a name three times" '{"k":1,"a":0,"k":2,"k":3}' "1:14: $twice"
    refused "two names twice" '{"p":1,"q":2,"q":3,"p":4}' "1:14: $twice"
    refused "a name twice, once as a surrogate pair" '{"\\ud83d\\ude00":1,"\360\237\230\200":2}' "1:19: $twice"
    refused "the empty name twice" '[{"":1,"":2}]' "1:8: $twice"

    # 32 arrays and objects inside one another are read, and no more
    nested() { # how many, what opens one, what the innermost has in it, what closes one
        local i text=$3
        for i in $(seq 1 "$1"); do text="$2$text$4"; done
        printf '%s' "$text" > "$D/text"
        "$UNIT" json-read "$D/text"
    }
    for depth in 1 31 32; do
        [ "$(nested $depth '[' '' ']')" = ok ] || { echo "$depth arrays inside one another are not read"; bad=1; }
        [ "$(nested $depth '{"a":' 0 '}')" = ok ] || { echo "$depth objects inside one another are not read"; bad=1; }
    done
    [ "$(nested 32 '[' '"a"' ']')" = ok ] || { echo "a string in 32 arrays is not read"; bad=1; }
    said=$(nested 33 '[' '' ']')
    [ "$said" = "refused: 1:33: $deep" ] || { echo "33 arrays inside one another: '$said'"; bad=1; }
    said=$(nested 33 '{"a":' 0 '}')
    [ "$said" = "refused: 1:161: $deep" ] || { echo "33 objects inside one another: '$said'"; bad=1; }
    said=$(nested 32 '[' '{}' ']')
    [ "$said" = "refused: 1:33: $deep" ] || { echo "an object in 32 arrays: '$said'"; bad=1; }

    # 1048576 bytes are read, and not one more
    { printf '"'; head -c 1048574 /dev/zero | tr '\0' a; printf '"'; } > "$D/text"
    said=$("$UNIT" json-read "$D/text" | head -c 40)
    [ "$said" = ok ] || { echo "a text of 1048576 bytes: '$said'"; bad=1; }
    printf ' ' >> "$D/text"
    said=$("$UNIT" json-read "$D/text")
    [ "$said" = "refused: 1:1048577: the text is longer than is read" ] || { echo "a text of 1048577 bytes: '$said'"; bad=1; }

    # An object of 100000 members is checked for a name twice in no more
    # time than its names take to sort; the last of them, there before, is
    # found where it is.
    seq 1 100000 | awk 'BEGIN { printf "{" } { printf "%s\"%d\":0", (NR > 1 ? "," : ""), ($1 * 7919) % 100000 } END { printf "}" }' > "$D/text"
    said=$("$UNIT" json-read "$D/text" /7919 /99999)
    [ "$said" = "ok
number 0 whole
number 0 whole" ] || { echo "an object of 100000 members: '$said'"; bad=1; }
    size=$(($(wc -c < "$D/text")))
    { head -c $((size - 1)) "$D/text"; printf ',"75\\u0030":1}'; } > "$D/again"
    said=$("$UNIT" json-read "$D/again")
    [ "$said" = "refused: 1:$((size + 1)): $twice" ] || { echo "and with one of them twice: '$said', not at 1:$((size + 1))"; bad=1; }

    rm -rf -- "$D"
    return $bad
}
check 'a text that is no JSON, or says one thing twice, is refused with where' t_json_strict

# What Python's reader takes, held as strictly as this one, this one takes,
# and every value at every path is the same: texts that are JSON, texts of
# one with bytes changed, and texts of pieces put together.
t_json_python() {
    command -v python3 >/dev/null || { echo "no python3 to compare with"; return 77; }
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    local bad=0
    python3 -I "$HERE/json_texts.py" "$UNIT" "$D" 3000 1 > "$D/said" 2>&1 || { cat "$D/said"; bad=1; }
    rm -rf -- "$D"
    return $bad
}
check "what Python's reader takes of 3000 texts, and gives, is what this one does" t_json_python

# L.3: a layer that is compressed is unpacked by the inflater, lightc's gzip
# decoder in a child that can do nothing else, where the host's gzip was. It
# gives what gzip -dc gives: of one member, with a name in its header or
# none, of two, which are one stream, and of one with zeros after it, as a
# tar archive is padded. What is not gzip, or is wrong, is refused, with
# where: the first byte after a member that begins no other, the fourth
# byte of a CRC-32 that does not match, and for a blob that ends before its
# stream does, an empty one too, its end. What it gave until then is what
# the stream gave; the process that unpacks holds it to its digest.
t_inflate() {
    command -v gzip >/dev/null || { echo "no gzip here to make the streams with"; return 77; }
    local D size byte bad=0
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    seq 1 100000 > "$D/text" && head -c 1048576 /dev/urandom > "$D/random" &&
        gzip -c "$D/text" > "$D/named.gz" && gzip -c < "$D/random" > "$D/random.gz" &&
        cat "$D/named.gz" "$D/random.gz" > "$D/two.gz" && cat "$D/text" "$D/random" > "$D/two" &&
        { cat "$D/named.gz" && head -c 10240 /dev/zero; } > "$D/zeros.gz" &&
        { cat "$D/named.gz" && printf more; } > "$D/more.gz" || { rm -rf -- "$D"; return 1; }
    size=$(stat -c %s "$D/named.gz")
    head -c $((size - 12)) "$D/named.gz" > "$D/cut.gz" && : > "$D/empty" && cp "$D/named.gz" "$D/crc.gz" &&
        byte=$(od -An -tu1 -j $((size - 8)) -N 1 "$D/crc.gz" | tr -d ' ') &&
        printf "$(printf '\\%03o' $((byte ^ 255)))" | dd of="$D/crc.gz" bs=1 seek=$((size - 8)) conv=notrunc status=none ||
        { rm -rf -- "$D"; return 1; }
    expect() { # file, what it gives (a file, or <file for the start of one), how, offset
        local rc got
        "$UNIT" inflate "$D/$1" > "$D/out" 2> "$D/err"
        rc=$?
        printf '%s: exit %s, %s\n' "$1" "$rc" "$(sed -n 3p "$D/err")"
        got=$(sed -n 2p "$D/err")
        [ "$got" = "$3 $4" ] || { echo "  that is $got, and not $3 $4"; bad=1; }
        [ "$rc" = "$([ "$3" = ok ] && echo 0 || echo 1)" ] || { echo "  exit $rc"; bad=1; }
        case $2 in
            "<"*) head -c "$(stat -c %s "$D/out")" "$D/${2#<}" | cmp -s - "$D/out" || { echo "  what it gave is not the start of ${2#<}"; bad=1; } ;;
            *) cmp -s "$D/out" "$D/$2" || { echo "  what it gave is not $2"; bad=1; } ;;
        esac
    }
    expect named.gz text ok "$size"
    expect random.gz random ok "$(stat -c %s "$D/random.gz")"
    expect two.gz two ok "$(stat -c %s "$D/two.gz")"
    expect zeros.gz text ok $((size + 10240))
    expect more.gz text wrong "$size"
    expect crc.gz text wrong $((size - 5))
    expect cut.gz "<text" cut $((size - 12))
    expect empty empty cut 0
    grep -qx "said: its blob ends at offset 0, before its gzip stream does" "$D/err" ||
        { echo "  an empty blob is not said to end before its stream does"; bad=1; }
    expect text empty wrong 0
    grep -qx "said: it is not gzip, or its gzip stream is wrong, at offset 0" "$D/err" ||
        { echo "  what is not gzip is not said to be"; bad=1; }
    rm -rf -- "$D"
    return $bad
}
check 'the inflater gives what gzip -dc gives, and says where a stream is wrong or cut' t_inflate

# The inflater is held to that before it reads a byte: its blob and its two
# pipes, and no other descriptor, and seccomp's strict mode, in which read,
# write, exit and rt_sigreturn are its calls and any other ends it, with
# SIGKILL. It is seen here as it waits to read a FIFO that gets its stream
# only then. One that is ended so says nothing, and is said to have ended
# without a result, by its signal.
t_inflater_confined() {
    command -v gzip >/dev/null || { echo "no gzip here to make the stream with"; return 77; }
    local D unit pid i fds bad=0
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkfifo "$D/fifo" && seq 1 1000 | gzip -c > "$D/in.gz" || { rm -rf -- "$D"; return 1; }
    started() { # an inflater on the FIFO, once it is confined: its process in pid
        exec 3<> "$D/fifo"
        "$UNIT" inflate "$D/fifo" > "$D/out" 2> "$D/err" 3>&- &
        unit=$!
        for i in $(seq 1 100); do
            pid=$(sed -n 's/^inflater //p' "$D/err")
            [ -n "$pid" ] && grep -q '^Seccomp:[[:space:]]*1$' "/proc/$pid/status" 2>/dev/null && return 0
            sleep 0.1
        done
        echo "no inflater was seen in strict mode: $(cat "$D/err")"
        return 1
    }
    if started; then
        grep -E '^(Seccomp|Seccomp_filters):' "/proc/$pid/status" | tr -s '\t' ' '
        fds=$(find "/proc/$pid/fd" -mindepth 1 -printf '%l\n' | sed 's/:\[[0-9]*\]$//' | sort | paste -sd ' ' -)
        echo "its descriptors: $fds"
        [ "$fds" = "$D/fifo pipe pipe" ] || { echo "the inflater holds more, or less, than its blob and two pipes"; bad=1; }
        cat "$D/in.gz" >&3
        exec 3>&-
        wait "$unit" || { echo "unit inflate failed: $(cat "$D/err")"; bad=1; }
        seq 1 1000 | cmp -s - "$D/out" || { echo "what it gave is not the stream"; bad=1; }
    else
        bad=1
    fi
    if started; then
        kill -KILL "$pid"
        exec 3>&-
        wait "$unit" && { echo "an inflater that was ended was taken"; bad=1; }
        sed -n '2,3p' "$D/err"
        [ "$(sed -n 2p "$D/err")" = "ended 0" ] &&
            grep -qx "said: the process that unpacks its gzip stream ended without a result, by signal 9" "$D/err" ||
            { echo "an inflater that was ended is not said to be"; bad=1; }
    else
        bad=1
    fi
    rm -rf -- "$D"
    return $bad
}
check 'the inflater holds its blob and two pipes alone, in seccomp'"'"'s strict mode' t_inflater_confined

# I.6: the snapshot an import makes of an image's layers, where the container
# is an overlay. tests/image_make.py puts tar archives the writer wrote into
# an image; the snapshot is the layers unpacked one over the other, kept with
# the layers it was unpacked from, by which a second import finds it and
# unpacks nothing. A snapshot that an export wrote as that layer is found by
# what export keeps of it. A layer that is compressed gives the same
# snapshot, and one that cannot be unpacked leaves none.
image_base_case() {
    cd "$D" || exit 1
    attrs=no
    arch=amd64
    [ "$(uname -m)" = aarch64 ] && arch=arm64
    mkdir -p one/bin one/lib two/lib two/srv three/added merged store other exported/bases/0123456789ab/rootfs gz bad archives
    echo tool > one/bin/tool && ln -s tool one/bin/link && echo gone > one/lib/gone && echo keep > one/lib/keep &&
        chown 12:34 one/lib/keep && echo new > two/srv/new && echo third > three/added/file || exit 1
    mknod two/lib/gone c 0 0 || { echo "this kernel lets no one but root make a whiteout"; exit 77; }
    "$UNIT" tar one one.tar > /dev/null && "$UNIT" tar two two.tar overlay > /dev/null && "$UNIT" tar three three.tar > /dev/null &&
        python3 -I "$HERE/image_make.py" image "$arch" one.tar two.tar three.tar || exit 1
    digest=$(sha256sum < one.tar)
    digest=${digest%% *}
    bad=0

    # the first layer, a snapshot
    said=$("$UNIT" image-base "$D/store" "$D/image" 1) || { echo "$said"; exit 1; }
    id=$(printf "%s\n" "$said" | sed -n "s/^took //p")
    [ -n "$id" ] && [ "$(field entries "$said")" = 6 ] || { echo "the first layer: $said"; exit 1; }
    same_tree one "store/bases/$id/rootfs" || { echo "the snapshot is not the layer unpacked"; bad=1; }
    is "its source" "$(cat "store/bases/$id/source")" "sha256:$digest"
    is "the layers it keeps" "$(cat "store/bases/$id/image")" "sha256:$digest"
    is "the snapshots" "$(ls -A store/bases)" "$id"
    # a second time it is found, and nothing is unpacked
    is "a second time" "$("$UNIT" image-base "$D/store" "$D/image" 1 | paste -sd" " -)" "found $id entries 0 devices 0"
    is "the snapshots still" "$(ls -A store/bases)" "$id"

    # all three, one over the other, are another snapshot: a mark took out what it names
    said=$("$UNIT" image-base "$D/store" "$D/image" 3) || { echo "$said"; exit 1; }
    all=$(printf "%s\n" "$said" | sed -n "s/^took //p")
    [ -n "$all" ] && [ "$all" != "$id" ] || { echo "three layers: $said"; exit 1; }
    cp -a one/. merged/ && rm merged/lib/gone && cp -a two/srv merged/ && cp -a three/added merged/ || exit 1
    is "three layers" "$(names "store/bases/$all/rootfs")" "$(names merged)"
    is "what three layers took out" "$(ls "store/bases/$all/rootfs/lib")" keep
    is "their source" "$(cat "store/bases/$all/source")" "sha256:$digest and the layers over it"
    is "how many layers it keeps" "$(wc -l < "store/bases/$all/image")" 3
    is "three layers a second time" "$("$UNIT" image-base "$D/store" "$D/image" 3 | sed -n 1p)" "found $all"
    # and no snapshot of a base directory, whatever is asked for under its source's text
    is "the first of two is not the three" "$("$UNIT" image-base "$D/store" "$D/image" 2 | sed -n 1p | cut -d" " -f1)" took

    # a snapshot that an export here wrote as that layer is the layer unpacked
    printf "sha256:%s %s\n" "$digest" "$(($(wc -c < one.tar)))" > exported/bases/0123456789ab/layer
    is "a snapshot that was exported as the layer" "$("$UNIT" image-base "$D/exported" "$D/image" 1 | sed -n 1p)" "found 0123456789ab"
    is "and no other" "$("$UNIT" image-base "$D/exported" "$D/image" 3 | sed -n 1p | cut -d" " -f1)" took

    # a compressed layer is the same snapshot
    if command -v gzip >/dev/null; then
        cp -r image compressed && python3 -I "$HERE/image_edit.py" compressed gzip || exit 1
        said=$("$UNIT" image-base "$D/gz" "$D/compressed" 1) || { echo "a compressed layer: $said"; exit 1; }
        same_tree one "gz/bases/$(printf "%s\n" "$said" | sed -n "s/^took //p")/rootfs" || { echo "a compressed layer is another snapshot"; bad=1; }
        # and found by the layer as it is unpacked, however it was packed
        is "the layer, compressed, where it is a snapshot already" "$("$UNIT" image-base "$D/store" "$D/compressed" 1 | sed -n 1p)" "found $id"
    else
        echo "no gzip here: no compressed layer was unpacked"
    fi

    # a layer that is no archive of a tree leaves no snapshot, and no half of one
    python3 -I "$HERE/tar_archives.py" archives "$D/other" && python3 -I "$HERE/image_make.py" hostile "$arch" one.tar archives/dotdot.tar || exit 1
    said=$("$UNIT" image-base "$D/bad" "$D/hostile" 2 2>&1)
    [ $? = 1 ] || { echo "a hostile layer was unpacked: $said"; bad=1; }
    case $said in *"Error: layer 2 of the image cannot be unpacked: "*"has .. in its name"*) ;; *) echo "a hostile layer: $said"; bad=1 ;; esac
    is "what a hostile layer left" "$(ls -A bad/bases 2>/dev/null)" ""
    is "outside the snapshot" "$(ls -A other)" ""
    exit $bad
}
t_image_base() {
    in_namespace_with_ids "HERE=$(printf %q "$HERE"); $(declare -f tar_helpers untar_helpers image_base_case)
        tar_helpers; untar_helpers; image_base_case"
}
check "an image's layers are unpacked into a snapshot once, which is found by them after" t_image_base

# I.12: the process that unpacks is held to what unpacking needs before it
# reads a byte of the archive. Every archive of I.3's cases gives what it
# gave, which those cases show, as each is unpacked by such a process now.
# Here: of the first 1024 descriptors it has three, the archive's, the
# root's and the pipe it answers on, however many the command had open; and
# a call the reader never makes ends it, which the command says as a failure
# of the unpacking, with nothing more made.
untar_held_case() {
    cd "$D" || exit 1
    mkdir -p tree/sub out.1 out.2 out.3 && echo x > tree/sub/file || exit 1
    "$UNIT" tar tree a.tar > /dev/null || exit 1
    bad=0
    exec 5< a.tar 6< a.tar 9< /dev/null
    said=$("$UNIT" untar-held descriptors a.tar out.1) || { echo "with more descriptors open: $said"; bad=1; }
    [ "$(cat out.1/sub/file 2>/dev/null)" = x ] || { echo "it was not unpacked"; bad=1; }
    exec 5<&- 6<&- 9<&-
    said=$("$UNIT" untar-held call a.tar out.2)
    rc=$?
    echo "$said"
    [ $rc -ne 0 ] && [ "$said" = "failed: : the process that unpacks made a system call that unpacking does not make, and was ended" ] ||
        { echo "a call the reader does not make: status $rc"; bad=1; }
    [ -z "$(ls -A out.2)" ] || { echo "it made something before the call"; bad=1; }
    # and the same archive as the reader has it
    "$UNIT" untar a.tar out.3 > /dev/null && [ "$(cat out.3/sub/file)" = x ] || { echo "the archive is not unpacked as it was"; bad=1; }
    exit $bad
}
t_untar_held() {
    in_namespace_with_ids "$(declare -f untar_held_case); untar_held_case"
}
check 'the process that unpacks has three descriptors, and a call the reader never makes ends it' t_untar_held

# An overlay of a container is mounted with redirect_dir and metacopy off
# (ROADMAP I.14), whatever the host's settings are, and an upper directory
# from before is looked through for what either left: a directory with a
# redirect, a file with a metacopy, under either name an overlay keeps them
# by, found where it is and named by its path. An opaque directory and a
# whiteout are what an overlay without the two leaves too, and are whole.
t_overlay_whole() {
    local said bad=0 d
    d=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    said=$("$UNIT" overlay-options "$d" 0123456789ab /up /work)
    echo "$said"
    [ "$said" = "lowerdir=$d/bases/0123456789ab/rootfs,upperdir=/up,workdir=/work,redirect_dir=off,metacopy=off" ] ||
        { echo "the options are not the three directories and the two off"; bad=1; }
    mkdir -p "$d/up/etc" "$d/up/opt/deep/er" "$d/up/srv" && echo x > "$d/up/opt/deep/er/file" && echo y > "$d/up/srv/file" &&
        ln -s nowhere "$d/up/link" && mkfifo "$d/up/fifo" || { rm -rf -- "$d"; return 1; }
    attr() { python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], sys.argv[2], sys.argv[3].encode())' "$@"; }
    unattr() { python3 -I -c 'import os, sys; os.removexattr(sys.argv[1], sys.argv[2])' "$@"; }
    if ! command -v python3 >/dev/null || ! attr "$d/up/srv" user.overlay.opaque y 2>/dev/null; then
        echo "no python3, or no user.* attribute can be set here"; rm -rf -- "$d"; return 77
    fi
    is() { # what it is about, what is said, the status that goes with it
        said=$("$UNIT" overlay-whole "$d/up")
        local rc=$?
        [ "$said" = "$2" ] && [ $rc -eq "$3" ] || { echo "$1: $said, status $rc"; bad=1; }
    }
    is "a tree with an opaque directory, a link and a pipe" "whole" 0
    attr "$d/up/opt/deep" user.overlay.redirect /elsewhere
    is "a directory with a redirect" "not whole: opt/deep" 1
    unattr "$d/up/opt/deep" user.overlay.redirect
    attr "$d/up/opt/deep/er/file" user.overlay.metacopy ""
    is "a file with a metacopy" "not whole: opt/deep/er/file" 1
    unattr "$d/up/opt/deep/er/file" user.overlay.metacopy
    attr "$d/up" user.overlay.redirect /x
    is "the top with a redirect" "not whole: ." 1
    unattr "$d/up" user.overlay.redirect
    is "the same tree again" "whole" 0
    chmod 000 "$d/up/opt"
    if [ "$(id -u)" != 0 ]; then is "a directory that cannot be read" "cannot read" 2; fi
    chmod 755 "$d/up/opt"
    rm -rf -- "$d"
    return $bad
}
check 'an overlay is mounted with redirect_dir and metacopy off, and an upper directory is looked through for either' t_overlay_whole

# What the iptables rules need of the kernel (ROADMAP R.3), from a /proc/net
# and a directory of modules of the case's own: an extension the kernel has
# registered, or can load as a module or has built in, is there; one that is
# neither is named with its module and its option. MASQUERADE only counts
# with ip_masq, and physdev, which only --link needs, is said apart. A name
# is found where a piece of a long list of modules ends in it, and not where
# it is the end of another module's name.
t_firewall_kernel() {
    local d bad=0
    d=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkdir -p "$d/proc" "$d/mods" "$d/none" || return 1
    is() { # what, proc_net, modules, masq, said, status
        local said rc
        said=$("$UNIT" firewall-kernel "$2" "$3" "$4")
        rc=$?
        printf '%s: %s\n' "$1" "$said"
        [ "$said" = "$5" ] && [ $rc -eq "$6" ] || { echo "  expected: $5, status $6; status $rc"; bad=1; }
    }
    printf 'REJECT\nMASQUERADE\nERROR\n' > "$d/proc/ip_tables_targets"
    printf 'physdev\naddrtype\nconntrack\nudp\ntcp\nicmp\n' > "$d/proc/ip_tables_matches"
    is "all registered" "$d/proc" "$d/none" true "all there" 0
    printf 'MASQUERADE\nERROR\n' > "$d/proc/ip_tables_targets"
    printf 'kernel/net/netfilter/xt_tcpudp.ko\n' > "$d/mods/modules.builtin"
    printf 'kernel/net/ipv4/netfilter/ipt_REJECT.ko.zst: kernel/net/ipv4/netfilter/nf_reject_ipv4.ko.zst\n' > "$d/mods/modules.dep"
    is "REJECT not registered and a module to load" "$d/proc" "$d/mods" true "all there" 0
    printf 'kernel/net/ipv4/netfilter/nf_reject_ipv4.ko:\nkernel/net/netfilter/xyz_ipt_REJECT.ko:\nkernel/net/ipv4/netfilter/ipt_REJECTED.ko:\n' \
        > "$d/mods/modules.dep"
    is "REJECT neither registered nor a module" "$d/proc" "$d/mods" true \
        "missing: REJECT target (ipt_REJECT, CONFIG_IP_NF_TARGET_REJECT)" 1
    # no /proc/net to read, as without root: the lists of modules alone
    printf 'kernel/net/netfilter/xt_tcpudp.ko\nkernel/net/netfilter/xt_conntrack.ko\nkernel/net/netfilter/xt_addrtype.ko\n' \
        > "$d/mods/modules.builtin"
    printf 'kernel/net/ipv4/netfilter/ipt_REJECT.ko:\n' > "$d/mods/modules.dep"
    is "the lists alone, and no physdev" "$d/none" "$d/mods" false \
        "all there
links: physdev match (xt_physdev, CONFIG_NETFILTER_XT_MATCH_PHYSDEV)" 0
    is "the same with ip_masq" "$d/none" "$d/mods" true \
        "missing: MASQUERADE target (xt_MASQUERADE, CONFIG_NETFILTER_XT_TARGET_MASQUERADE)
links: physdev match (xt_physdev, CONFIG_NETFILTER_XT_MATCH_PHYSDEV)" 1
    printf 'kernel/net/ipv4/netfilter/ipt_MASQUERADE.ko:\nkernel/net/netfilter/xt_physdev.ko:\n' >> "$d/mods/modules.dep"
    is "MASQUERADE by its old name" "$d/none" "$d/mods" true "all there" 0
    # a long list, whose first piece ends inside the name
    { head -c 65590 /dev/zero | tr '\0' 'a'; printf '/ipt_REJECT.ko:\n'; } > "$d/mods/modules.dep"
    is "a name across the end of a piece" "$d/none" "$d/mods" false \
        "all there
links: physdev match (xt_physdev, CONFIG_NETFILTER_XT_MATCH_PHYSDEV)" 0
    is "nothing to read" "$d/none" "$d/none" true "not known" 2
    rm -rf -- "$d"
    return $bad
}
check 'what the iptables rules need of the kernel is found registered, built in or as a module, or named' t_firewall_kernel

# What start does with a cgroup_root that a reboot emptied (ROADMAP F.5), as
# root of a user, a mount and a cgroup namespace of the case's own: an empty
# directory, or none, gets cgroup2 mounted, and is said so; one that has it
# is left as it is, with no second mount; a directory with something in it is
# refused, as setup refuses it, and nothing is mounted.
t_start_cgroup2_root() {
    unshare -r --mount --cgroup true 2>/dev/null || { echo "user and cgroup namespaces are not available to this user"; return 77; }
    local dir rc
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkdir -p "$dir/store" "$dir/empty" "$dir/full" && : > "$dir/full/file" || { rm -rf -- "$dir"; return 1; }
    unshare -r --mount --cgroup -- bash -c '
        UNIT=$1; D=$2; bad=0
        at() { awk -v m="$1" '"'"'$5 == m { n++ } END { print n + 0 }'"'"' /proc/self/mountinfo; }
        said=$("$UNIT" cgroup2-root "$D/store" "$D/empty" 2>&1); rc=$?; echo "empty: $said"
        [ $rc -eq 0 ] && [ "$said" = "Mounted cgroup2 at $D/empty
cgroup2" ] && [ "$(stat -f -c %T "$D/empty")" = cgroup2fs ] || { echo "  not mounted, or not said"; bad=1; }
        said=$("$UNIT" cgroup2-root "$D/store" "$D/empty" 2>&1); rc=$?; echo "again: $said"
        [ $rc -eq 0 ] && [ "$said" = cgroup2 ] && [ "$(at "$D/empty")" = 1 ] || { echo "  mounted again"; bad=1; }
        said=$("$UNIT" cgroup2-root "$D/store" "$D/none" 2>&1); rc=$?; echo "none: $said"
        [ $rc -eq 0 ] && [ "$(stat -f -c %T "$D/none")" = cgroup2fs ] || { echo "  not made and mounted"; bad=1; }
        said=$("$UNIT" cgroup2-root "$D/store" "$D/full" 2>&1); rc=$?; echo "full: $said"
        [ $rc -ne 0 ] && [ "$(at "$D/full")" = 0 ] || { echo "  a directory with a file in it was mounted on"; bad=1; }
        case $said in *"cgroup_root $D/full is not a cgroup v2 hierarchy (it is a directory that is not empty)"*) ;;
            *) echo "  not refused as setup refuses it"; bad=1 ;; esac
        exit $bad
    ' _ "$UNIT" "$dir"
    rc=$?
    rm -rf -- "$dir"
    return $rc
}
check 'start mounts cgroup2 on an empty cgroup_root, once, and refuses one with something in it' t_start_cgroup2_root

# The gid map of a container of --userns with the host's groups of devices
# that only their group may open (ROADMAP G.2): its range, then a line of one
# gid each at 65536 and on, written as one text; never the host's gid 0, nor
# a group inside the range, which the kernel would refuse. exec reads the
# gids inside of those lines back from a gid_map, padded as the kernel pads
# it, and nothing else: not the range, not a line of more than one gid, not
# one past the devices' window.
t_userns_device_groups() {
    local said bad=0 f
    is() { # what, want, words...
        local what=$1 want=$2
        shift 2
        said=$("$UNIT" "$@")
        [ "$said" = "$want" ] || { printf '%s: %s\n  expected: %s\n' "$what" "$said" "$want"; bad=1; }
    }
    is "a range alone" "0 2147549183 65536" gidmap 2147549183
    is "two groups" "0 2147549183 65536
65536 993 1
65537 44 1" gidmap 2147549183 993 44
    is "the host's gid 0" refused gidmap 2147549183 993 0
    is "a group inside the range" refused gidmap 100000 100005
    is "the gid after the range" "0 100000 65536
65536 165536 1" gidmap 100000 165536
    f=$(mktemp "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    printf '%10s %10s %10s\n' 0 2147549183 65536 65536 993 1 65537 44 1 65538 7 2 65552 9 1 70000 5 1 > "$f"
    is "read back, padded" "65536
65537" devgroups "$f"
    rm -f -- "$f"
    return $bad
}
check 'a gid map has the range and a line of each device'"'"'s group, and exec reads them back' t_userns_device_groups

# What --gpu finds of a host's (ROADMAP G.3), in a tree of the case's own that
# stands for it: the render nodes of /dev/dri, NVIDIA's GPUs, control node and
# nvidia-uvm with its tools, and /dev/kfd, each at its own path, in the order
# of their names; not a card node, nvidia-modeset, nvidia-caps, which is a
# directory, or a name that only begins as one does. A host with none of them
# has none, and one with more than a container may have is said so.
t_gpu_devices() {
    local r said bad=0 i
    r=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkdir -p "$r/dev/dri" "$r/dev/nvidia-caps" "$r/none/dev" || return 1
    for f in dri/renderD129 dri/renderD128 dri/card0 dri/renderDx nvidia1 nvidia0 nvidiactl nvidia-modeset nvidia-uvm \
             nvidia-uvm-tools nvidiax kfd null; do : > "$r/dev/$f"; done
    said=$("$UNIT" gpu "$r")
    printf '%s\n' "$said" | sed "s#$r#<r>#g"
    [ "$said" = "$r/dev/dri/renderD128 -> /dev/dri/renderD128
$r/dev/dri/renderD129 -> /dev/dri/renderD129
$r/dev/kfd -> /dev/kfd
$r/dev/nvidia-uvm -> /dev/nvidia-uvm
$r/dev/nvidia-uvm-tools -> /dev/nvidia-uvm-tools
$r/dev/nvidia0 -> /dev/nvidia0
$r/dev/nvidia1 -> /dev/nvidia1
$r/dev/nvidiactl -> /dev/nvidiactl" ] || { echo "not what --gpu gives"; bad=1; }
    [ -z "$("$UNIT" gpu "$r/none")" ] || { echo "a host without a GPU has one"; bad=1; }
    for i in $(seq 0 16); do : > "$r/dev/dri/renderD$((200 + i))"; done
    said=$("$UNIT" gpu "$r") && { echo "more than a container may have was taken"; bad=1; }
    [ "$said" = 'more than 16' ] || { echo "$said"; bad=1; }
    rm -rf -- "$r"
    return $bad
}
check 'what --gpu finds of a host'"'"'s: render nodes, NVIDIA'"'"'s and kfd, and not a display'"'"'s' t_gpu_devices

# NVIDIA's libraries for a box of --gpu (ROADMAP G.3), in a tree of the case's
# own that stands for a host with NVIDIA's driver: the version the module says,
# each library of that version from the first directory that has it, the
# host's links that lead to it and no other, and nvidia-smi; not a library of
# another version, a link to one, or a link out of the directory. A host
# without the module has none, and one without its libcuda is said so. A
# root with musl's loader in /lib is told from one without.
t_nvidia_libraries() {
    local r said bad=0 lib v=550.54.14
    case $(uname -m) in
        x86_64) lib=usr/lib/x86_64-linux-gnu ;;
        aarch64) lib=usr/lib/aarch64-linux-gnu ;;
        *) echo "no directory of libraries is known here for $(uname -m)"; return 77 ;;
    esac
    r=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    mkdir -p "$r/proc/driver/nvidia" "$r/$lib" "$r/usr/lib64" "$r/usr/bin" "$r/none" "$r/nocuda/proc/driver/nvidia" || return 1
    printf 'NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  %s  Release Build  (dvs-builder@U16)  Thu Feb 22 2024\nGCC version:  gcc 12.2.0\n' \
        "$v" > "$r/proc/driver/nvidia/version"
    cp "$r/proc/driver/nvidia/version" "$r/nocuda/proc/driver/nvidia/version"
    for f in libcuda libnvidia-ml libnvidia-ptxjitcompiler; do : > "$r/$lib/$f.so.$v"; done
    : > "$r/$lib/libcuda.so.535.104.05"
    : > "$r/usr/lib64/libnvidia-nvvm.so.$v"
    ln -s "libcuda.so.$v" "$r/$lib/libcuda.so.1"
    ln -s libcuda.so.1 "$r/$lib/libcuda.so"
    ln -s libcuda.so.535.104.05 "$r/$lib/libcuda.so.2"
    ln -s "/elsewhere/libnvidia-ml.so.$v" "$r/$lib/libnvidia-ml.so.2"
    ln -s "libnvidia-ml.so.$v" "$r/$lib/libnvidia-ml.so.1"
    ln -s "libnvidia-nvvm.so.$v" "$r/usr/lib64/libnvidia-nvvm.so.4"
    : > "$r/usr/bin/nvidia-smi"
    said=$("$UNIT" nvidia "$r" | sed "s#$r#<r>#g" | sort)
    printf '%s\n' "$said"
    [ "$said" = "$(printf '%s\n' "file <r>/$lib/libcuda.so.$v libcuda.so.$v" "file <r>/$lib/libnvidia-ml.so.$v libnvidia-ml.so.$v" \
        "file <r>/$lib/libnvidia-ptxjitcompiler.so.$v libnvidia-ptxjitcompiler.so.$v" \
        "file <r>/usr/bin/nvidia-smi nvidia-smi bin" "file <r>/usr/lib64/libnvidia-nvvm.so.$v libnvidia-nvvm.so.$v" \
        "link libcuda.so libcuda.so.1" "link libcuda.so.1 libcuda.so.$v" "link libnvidia-ml.so.1 libnvidia-ml.so.$v" \
        "link libnvidia-nvvm.so.4 libnvidia-nvvm.so.$v" "version $v" | sort)" ] || { echo "not what a box of --gpu is given"; bad=1; }
    [ "$("$UNIT" nvidia "$r/none")" = none ] || { echo "a host without the module has libraries"; bad=1; }
    said=$("$UNIT" nvidia "$r/nocuda") && { echo "a host without libcuda gave libraries"; bad=1; }
    [ "$said" = "version $v
missing libcuda.so.$v" ] || { echo "$said"; bad=1; }
    mkdir -p "$r/alpine/lib" "$r/debian/lib" && : > "$r/alpine/lib/ld-musl-x86_64.so.1" && : > "$r/debian/lib/ld-linux.so.2" || bad=1
    [ "$("$UNIT" musl "$r/alpine")" = musl ] && [ "$("$UNIT" musl "$r/debian")" = 'not musl' ] &&
        [ "$("$UNIT" musl "$r/none")" = 'not musl' ] || { echo "musl is not told from glibc"; bad=1; }
    rm -rf -- "$r"
    return $bad
}
check 'NVIDIA'"'"'s libraries of the module'"'"'s version, with the host'"'"'s links to them, and musl told from glibc' t_nvidia_libraries

# A container's monitor (ROADMAP M.1), with a child that waits to be killed in
# the place of init: the child is the monitor's and not the command's; killed
# through its pidfd it is not reaped while the command holds the control
# pipe, so that its pid is still its own; then the monitor reaps it, sees the
# signal that ended it, and holds nothing of the command's but its standard
# streams, which are /dev/null.
t_monitor() {
    local f said
    f=$(mktemp -u "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    said=$(timeout -k 5 30 "$UNIT" monitor "$f")
    printf '%s\n' "$said"
    rm -f -- "$f"
    [ "$said" = "not the command's child
ended, as its pidfd says
a zombie until the command is done
status 137 fds 0 1 2
reaped" ]
}
check 'a monitor is init'"'"'s parent, reaps it once the command is done, and holds nothing of the command'"'"'s' t_monitor

# The monitor goes into a cgroup of lightbox's own before it clones init
# (ROADMAP M.1). Given a directory that is no cgroup it says so to start,
# with the errno, ends, and clones nothing; and it makes no cgroup.procs
# there, as a write that made the file would have joined nothing and said
# nothing.
t_monitor_cgroup() {
    local d said
    d=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    said=$(timeout -k 5 30 "$UNIT" monitor-cgroup "$d/record" "$d")
    printf '%s\n' "$said"
    [ "$said" = "said the container's monitor cannot go into the cgroup $d (errno 2)
the monitor ended with status 1" ] && [ -z "$(ls -A "$d")" ]
    local rc=$?
    rmdir -- "$d"
    return $rc
}
check 'a monitor that cannot go into its cgroup says so to start, clones nothing and makes no file' t_monitor_cgroup

# A port as -p and a box's .conf give it (ROADMAP N.1): 127.0.0.1 unless an
# address is given, 0.0.0.0 for every address, and kept with its address
# named; /tcp, which it is without; and what is no port refused, each with
# its reason: UDP, which is not published, a port without the box's, one
# out of 1 to 65535 or with a zero in front, an address that is none, a
# multicast or broadcast address, and too many parts.
t_port_spec() {
    local bad=0 t want got
    while IFS='|' read -r t want; do
        got=$("$UNIT" portspec "$t")
        [ "$got" = "$want" ] || { echo "$t: $got, not: $want"; bad=1; }
    done <<'END'
8080:80|port 127.0.0.1:8080:80
127.0.0.1:8080:80|port 127.0.0.1:8080:80
0.0.0.0:443:8443|port 0.0.0.0:443:8443
10.1.2.3:22:22/tcp|port 10.1.2.3:22:22
223.255.255.254:65535:65535|port 223.255.255.254:65535:65535
8080:80/udp|port 127.0.0.1:8080:80/udp
223.255.255.254:65535:65535/udp|port 223.255.255.254:65535:65535/udp
8080:80/UDP|refused: a port is written [<address>:]<host port>:<box port>[/tcp|/udp]
8080:80/|refused: a port is written [<address>:]<host port>:<box port>[/tcp|/udp]
8080|refused: a port names the host's port and the box's: <host port>:<box port>
:80|refused: a port is a number from 1 to 65535
0:80|refused: a port is a number from 1 to 65535
80:65536|refused: a port is a number from 1 to 65535
080:80|refused: a port is a number from 1 to 65535
1.2.3:80:80|refused: the address of a port is an IPv4 address of the host's, or 0.0.0.0 for all of them
224.0.0.1:80:80|refused: the address of a port is the host's own, and no multicast or broadcast address
255.255.255.255:1:1|refused: the address of a port is the host's own, and no multicast or broadcast address
a:b:c:d|refused: a port is written [<address>:]<host port>:<box port>[/tcp|/udp]
8080:80/sctp|refused: a port is written [<address>:]<host port>:<box port>[/tcp|/udp]
8080:80/udp/tcp|refused: a port is written [<address>:]<host port>:<box port>[/tcp|/udp]
END
    return $bad
}
check 'a port is [<address>:]<host port>:<box port>[/tcp|/udp], on 127.0.0.1 unless an address is given' t_port_spec

# The relay of a box's ports (ROADMAP N.1), between two listeners of
# loopback's, the second standing for the box's port, as an ordinary user,
# where it keeps its ids: it says it is ready once its filter is in, which
# /proc then shows with no_new_privs; bytes go both ways, a megabyte in a
# pattern that a byte out of place breaks, and each side's end comes through
# to the other; a connection to a box's port where nothing listens is
# closed; and it is ended by the case's SIGKILL, and by no call its filter
# has not, as a relay that made one would have been.
t_relay() {
    local said
    said=$(timeout -k 5 60 "$UNIT" relay)
    printf '%s\n' "$said"
    [ "$said" = "ready
seccomp 2, no_new_privs 1
ping came through
pong came back
1048576 bytes came through as they were sent
the end came through, and the answer to it
a port where nothing listens: the connection is closed
ended by SIGKILL, and by nothing before it" ]
}
check 'the relay of a box'"'"'s ports copies both ways under its filter, and passes each end on' t_relay

# The relay of a box's UDP port (ROADMAP N.10), between sockets of loopback's,
# one standing for the box's port, as an ordinary user: it says it is ready
# under its filter; a client's datagram reaches the box from the box's
# loopback, and the answer reaches the client from the host's port, which a
# connected socket takes alone; a second client has a flow of its own, and
# each keeps its own; the longest datagram goes both ways whole; with flows
# of 300 ms and 3 s, one the box never answered ends first and one it
# answered lasts, and then ends; a box's port where nothing is ends the flow
# and not the relay; and with lightbox's own times, a client more than
# RELAY_FLOWS ends the flow of the first, which would end soonest, and no
# other. Ended by the case's SIGKILL, and by no call its filter has not.
t_relay_udp() {
    local said
    said=$(timeout -k 5 90 "$UNIT" relay-udp)
    printf '%s\n' "$said"
    [ "$said" = "ready
seccomp 2, no_new_privs 1
ping came through, from the box's loopback
pong came back, from the host's port
a second client has a flow of its own
a client's next datagram goes by its flow
65507 bytes came through in one datagram, both ways
a flow the box did not answer ended, and one it answered lasted
and the one it answered ended in its own time
a port where nothing is: the flow ended, and the next datagram has another
ended by SIGKILL, and by nothing before it
a client more than the flows has one, in the place of another
the flow that ended is the first's, which would have ended soonest
ended by SIGKILL, and by nothing before it" ]
}
check 'the relay of a box'"'"'s UDP port keeps a flow for each client, answers from the host'"'"'s port, and ends flows in time' t_relay_udp

# The head of what a box sends its proxy through the relay of its login
# (ROADMAP N.8), and what the proxy is sent in its place: the relay's login
# in the place of the box's, Connection: close on a request, and what is for
# this hop alone left out; the body a request's Content-Length says, and none
# on a CONNECT. Refused, with the status the box is answered with, is a head
# whose lines or whose body would end where a proxy might see them end
# elsewhere, one too long, and TRACE and TRACK, which a proxy may answer with
# the login. "^" stands for a CR.
t_proxy_head() {
    local bad=0
    head_is() { # what the box sends, as printf takes it; what proxyhead says
        local got
        got=$(printf "$1" | "$UNIT" proxyhead - | tr '\r' '^')
        [ "$got" = "$2" ] || { printf '%s\n  says: %s\n  not:  %s\n' "$1" "$got" "$2"; bad=1; }
    }
    refused() { head_is "$1" "refused $2"; }
    head_is 'GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\nProxy-Authorization: Basic Ym94OmJveA==\r\nproxy-connection: keep-alive\r\nConnection: Upgrade, X-A\r\nKeep-Alive: 5\r\nTE: trailers\r\nUpgrade: h2c\r\nX-A: 1\r\nAccept: */*\r\n\r\n' "request 207 body 0
GET http://a.test/x HTTP/1.1^
Host: a.test^
X-A: 1^
Accept: */*^
Proxy-Authorization: Basic dXNlcjpwYXNz^
Connection: close^
^"
    head_is 'POST http://a.test/ HTTP/1.0\r\nContent-Length:  5 \r\n\r\nhello, and more' "request 53 body 5
POST http://a.test/ HTTP/1.0^
Content-Length:  5 ^
Proxy-Authorization: Basic dXNlcjpwYXNz^
Connection: close^
^"
    head_is 'PUT http://a.test/ HTTP/1.1\r\nX-Name: caf\303\251\tok\r\nContent-Length: 007\r\n\r\n' "request 70 body 7
PUT http://a.test/ HTTP/1.1^
X-Name: café	ok^
Content-Length: 007^
Proxy-Authorization: Basic dXNlcjpwYXNz^
Connection: close^
^"
    head_is 'CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\nbytes of TLS' "tunnel 49
CONNECT a.test:443 HTTP/1.1^
Host: a.test:443^
Proxy-Authorization: Basic dXNlcjpwYXNz^
^"
    head_is 'connect a.test:443 HTTP/1.1\r\n\r\n' "tunnel 31
connect a.test:443 HTTP/1.1^
Proxy-Authorization: Basic dXNlcjpwYXNz^
^"
    head_is 'GET http://a.test/ HTTP/1.1\r\nHost: a' more
    head_is 'GET http://a.test/ HTTP/1.1\r' more
    refused 'GET http://a/ HTTP/1.1\nHost: a\n\n' '400: a line ends with an LF that has no CR before it'
    refused 'GET http://a/ HTTP/1.1\r\nHost: a\n\r\n' '400: a line ends with an LF that has no CR before it'
    refused 'GET http://a/ HTTP/1.1\r\nHost: a\rX: b\r\n\r\n' '400: a CR has no LF after it'
    refused 'GET http://a/ HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n' "400: a header's line is folded onto the one before it"
    refused 'GET http://a/ HTTP/1.1\r\n\tHost: a\r\n\r\n' "400: a header's line is folded onto the one before it"
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length : 5\r\n\r\n' "400: a header's name is not a token, or has a space before its colon"
    refused 'POST http://a/ HTTP/1.1\r\nTransfer-Encoding\t: chunked\r\n\r\n' "400: a header's name is not a token, or has a space before its colon"
    refused 'GET http://a/ HTTP/1.1\r\nNo colon here\r\n\r\n' "400: a header's line is not <name>: <value>"
    refused 'GET http://a/ HTTP/1.1\r\n: value\r\n\r\n' "400: a header's line is not <name>: <value>"
    refused 'GET http://a/ HTTP/1.1\r\nX: a\001b\r\n\r\n' "400: a header's value has a control character"
    refused 'GET http://a/ HTTP/1.1\r\nX: a\177\r\n\r\n' "400: a header's value has a control character"
    refused 'GET http://a/ HTTP/1.1\r\nX: a\000b\r\n\r\n' "400: a header's value has a control character"
    refused 'POST http://a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n' '501: Transfer-Encoding is not relayed: a body goes with Content-Length'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: 1\r\ntransfer-encoding: identity\r\n\r\n' '501: Transfer-Encoding is not relayed: a body goes with Content-Length'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\n' '400: Content-Length is given twice'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\n' '400: Content-Length is not a number'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: -1\r\n\r\n' '400: Content-Length is not a number'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: +1\r\n\r\n' '400: Content-Length is not a number'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: 0x10\r\n\r\n' '400: Content-Length is not a number'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length:\r\n\r\n' '400: Content-Length is not a number'
    refused 'POST http://a/ HTTP/1.1\r\nContent-Length: 1234567890123456789\r\n\r\n' '400: Content-Length is not a number'
    refused 'CONNECT a:443 HTTP/1.1\r\nContent-Length: 0\r\n\r\n' '400: a CONNECT has no body'
    refused 'TRACE http://a/ HTTP/1.1\r\n\r\n' '405: TRACE and TRACK are not relayed: a proxy may answer with the login'
    refused 'trace http://a/ HTTP/1.1\r\n\r\n' '405: TRACE and TRACK are not relayed: a proxy may answer with the login'
    refused 'TRACK http://a/ HTTP/1.1\r\n\r\n' '405: TRACE and TRACK are not relayed: a proxy may answer with the login'
    local line='400: the request line is not <method> <target> HTTP/1.1, or HTTP/1.0'
    refused 'GET http://a/ HTTP/2.0\r\n\r\n' "$line"
    refused 'GET http://a/ http/1.1\r\n\r\n' "$line"
    refused 'GET http://a/\r\n\r\n' "$line"
    refused 'GET  http://a/ HTTP/1.1\r\n\r\n' "$line"
    refused 'GET http://a/ HTTP/1.1 \r\n\r\n' "$line"
    refused 'GET http://a/b c HTTP/1.1\r\n\r\n' "$line"
    refused 'G(T http://a/ HTTP/1.1\r\n\r\n' "$line"
    refused 'GET http://a/\001 HTTP/1.1\r\n\r\n' "$line"
    refused '\r\nGET http://a/ HTTP/1.1\r\n\r\n' "$line"
    refused 'ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFG http://a/ HTTP/1.1\r\n\r\n' "$line"
    # a head of 8192 bytes, and one of 8193, of which the relay has read
    # 8192 with no end
    local long
    long=$(printf '%*s' 8161 '' | tr ' ' a)
    head_is "GET http://a/ HTTP/1.1\r\nX: $long\r\n\r\n" "$(printf 'request 8192 body 0\nGET http://a/ HTTP/1.1^\nX: %s^\nProxy-Authorization: Basic dXNlcjpwYXNz^\nConnection: close^\n^' "$long")"
    refused "GET http://a/ HTTP/1.1\r\nX: ${long}a\r\n\r\n" '431: the head is longer than 8192 bytes'
    return $bad
}
check "what the relay of a box's login sends its proxy, and what it refuses" t_proxy_head

# The file of --proxy-login (ROADMAP N.8): <user>:<password> on a line, with
# its end of line or without, in base64 as Basic sends it; a password may
# have a colon and a space. Refused: a file others may read or write, one
# that is not a file, an empty one, one with no user, more than one line, a
# control character, and more than 256 bytes. No refusal says what it holds.
t_proxy_login() {
    local dir bad=0 got
    dir=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    login_is() { # what the file holds, as printf takes it; its mode; what proxylogin says
        printf "$1" > "$dir/login"
        chmod "$2" "$dir/login"
        got=$("$UNIT" proxylogin "$dir/login")
        [ "$got" = "$3" ] || { printf '%s (%s)\n  says: %s\n  not:  %s\n' "$1" "$2" "$got" "$3"; bad=1; }
        case $got in *secret*|*alice*) echo "a refusal says what the file holds: $got"; bad=1 ;; esac
    }
    login_is 'alice:secret\n' 600 'login YWxpY2U6c2VjcmV0'
    login_is 'alice:secret' 400 'login YWxpY2U6c2VjcmV0'
    login_is 'alice:secret\r\n' 600 'login YWxpY2U6c2VjcmV0'
    login_is 'alice:se:cr et' 600 'login YWxpY2U6c2U6Y3IgZXQ='
    login_is 'alice:' 600 'login YWxpY2U6'
    login_is 'alice:secret\n' 640 'refused: may be read or written by others than its owner: chmod 600 it'
    login_is 'alice:secret\n' 604 'refused: may be read or written by others than its owner: chmod 600 it'
    login_is 'alice:secret\n' 620 'refused: may be read or written by others than its owner: chmod 600 it'
    login_is '' 600 'refused: the file is empty: a login is <user>:<password>'
    login_is '\n' 600 'refused: the file is empty: a login is <user>:<password>'
    login_is 'alice' 600 'refused: a login is <user>:<password>, the user not empty'
    login_is ':secret' 600 'refused: a login is <user>:<password>, the user not empty'
    login_is 'alice:secret\n\n' 600 'refused: a login is one line, with no control character'
    login_is 'alice:secret\nbob:other\n' 600 'refused: a login is one line, with no control character'
    login_is 'alice:sec\tret' 600 'refused: a login is one line, with no control character'
    login_is 'alice:sec\177ret' 600 'refused: a login is one line, with no control character'
    login_is "alice:$(printf '%*s' 250 '' | tr ' ' s)" 600 "login $(printf 'alice:%s' "$(printf '%*s' 250 '' | tr ' ' s)" | base64 -w 0)"
    login_is "alice:$(printf '%*s' 251 '' | tr ' ' s)" 600 'refused: a login is at most 256 bytes'
    login_is "alice:$(printf '%*s' 300 '' | tr ' ' s)" 600 'refused: a login is at most 256 bytes'
    got=$("$UNIT" proxylogin "$dir")
    [ "$got" = 'refused: is not a file' ] || { echo "a directory: $got"; bad=1; }
    got=$("$UNIT" proxylogin "$dir/none")
    [ "$got" = 'refused: cannot open the file' ] || { echo "no file: $got"; bad=1; }
    rm -rf -- "$dir"
    return $bad
}
check 'the file of --proxy-login is one line of <user>:<password>, its owner'"'"'s alone' t_proxy_login

# The relay of a box's login (ROADMAP N.8), between a listener of loopback's
# and one that stands for the proxy, as an ordinary user, where it keeps its
# ids: it says it is ready once its filter is in. A request goes with the
# relay's login in the place of the box's, its body, and not the request the
# box sent after it; its answer and its end come back. A CONNECT goes with
# the login, and what the box sent after it waits for the proxy's 200, then
# comes through, both ways. What the box sent after a CONNECT that the proxy
# refuses never comes, on a connection the proxy keeps; the box's end ends
# it. What the relay refuses itself is answered with its status, and the
# proxy asked nothing. It is ended by the case's SIGKILL, and by no call its
# filter has not.
t_proxy_relay() {
    local said
    said=$(timeout -k 5 60 "$UNIT" proxyrelay)
    printf '%s\n' "$said"
    [ "$said" = "ready
seccomp 2, no_new_privs 1
a request: its head with the relay's login, its body, and nothing after it
its answer came back, and its end
a CONNECT: its head with the relay's login, and nothing of the box's before the proxy answered
then what the box had sent came through
and the proxy's answer and bytes came back, and its end
a refused CONNECT: what the box sent after it never came
and the refusal came back
the box's end closed it
refused by the relay, with 405, and the proxy asked nothing
refused by the relay, with 400, and the proxy asked nothing
refused by the relay, with 501, and the proxy asked nothing
ended by SIGKILL, and by nothing before it" ]
}
check "the relay of a box's login puts it on what goes to the proxy, under its filter, and sends nothing past a request" t_proxy_relay

# The monitor keeps a --ttl from the host as well (ROADMAP M.1): a child that
# never ends by itself, as an init that something stopped would not, is ended
# by the monitor its grace and a margin of 3 s past the deadline, which here
# is 1 s with no grace, and the monitor says that it expired.
t_monitor_ttl() {
    local f said ms
    f=$(mktemp -u "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    said=$(timeout -k 5 30 "$UNIT" monitor-ttl "$f" 1s)
    printf '%s\n' "$said"
    rm -f -- "$f"
    ms=$(printf '%s\n' "$said" | sed -n 's/^after ms //p')
    [ "$(printf '%s\n' "$said" | head -n 1)" = 'status 137 expired fds 0 1 2' ] && [ "${ms:-0}" -ge 3900 ] && [ "$ms" -lt 6000 ]
}
check 'the monitor ends a child past its --ttl, its grace and a margin, and says it expired' t_monitor_ttl

# ─── A box's log (ROADMAP M.3) ──────────────────────────────────────────────

# A log's size is a size of 1M or more, as a limit is written, or max.
t_log_size() {
    local pair got
    for pair in 1M=1048576 1024K=1048576 16M=16777216 16m=16777216 1G=1073741824 \
                max=18446744073709551615 1023K=refused 0=refused 512=refused 16X=refused \
                MAX=refused -1M=refused =refused; do
        got=$("$UNIT" logsize "${pair%%=*}")
        [ "$got" = "${pair#*=}" ] || { echo "logsize ${pair%%=*}: $got"; return 1; }
    done
}
check 'a log'"'"'s size is 1M or more, as a limit is written, or max' t_log_size

# The writer stamps each line with the time it began to arrive, a line that
# comes in pieces once; lightbox's own lines begin a line of their own; and
# what a start before left in the middle of a line is ended first.
t_log_stamps() {
    local d st want
    d=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    st='2026-12-04T22:00:00.123Z'
    "$UNIT" logwrite "$d/l" 0 'one\ntw' 'o\n' 'thr' 'ee' 'say:said' '\n\nfour' 'say:after' 'cut'
    want="$st one
$st two
$st three
$st lightbox: said
$st 
$st 
$st four
$st lightbox: after
$st cut"
    [ "$(cat "$d/l")" = "$want" ] || { cat "$d/l"; rm -rf -- "$d"; return 1; }
    "$UNIT" logwrite "$d/l" 0 'next\n'
    [ "$(tail -n 2 "$d/l")" = "$st cut
$st next" ] || { tail -n 2 "$d/l"; rm -rf -- "$d"; return 1; }
    rm -rf -- "$d"
}
check 'the log'"'"'s writer stamps each line once, however it comes, and lightbox'"'"'s lines begin their own' t_log_stamps

# At half its cap the log is copied to .1, in the place of the one before,
# and emptied in place: both are under half, and nothing is lost but what
# .1 had. A log over half at the start is all of .1. Where .1 cannot be
# made the log is emptied all the same, and says so.
t_log_rotation() {
    local d st
    d=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    st='2026-12-04T22:00:00.123Z'
    # each line is 36 bytes: two fit under 100
    "$UNIT" logwrite "$d/l" 100 'aaaaaaaaaa\n' 'bbbbbbbbbb\n' 'cccccccccc\n' 'dddddddddd\n' 'eeeeeeeeee\n'
    [ "$(cat "$d/l.1")" = "$st cccccccccc
$st dddddddddd" ] && [ "$(cat "$d/l")" = "$st eeeeeeeeee" ] ||
        { head -n 9 "$d/l.1" "$d/l"; rm -rf -- "$d"; return 1; }
    [ ! -e "$d/l.1.new" ] && [ "$(stat -c %a "$d/l.1")" = 600 ] || { ls -l "$d"; rm -rf -- "$d"; return 1; }
    head -c 300 /dev/zero | tr '\0' x > "$d/big"
    "$UNIT" logwrite "$d/big" 100 'after\n'
    [ "$(wc -c < "$d/big.1")" = 301 ] && [ "$(cat "$d/big")" = "$st after" ] ||
        { wc -c "$d/big.1" "$d/big"; rm -rf -- "$d"; return 1; }
    mkdir "$d/x.1"; : > "$d/x.1/in"
    "$UNIT" logwrite "$d/x" 100 'aaaaaaaaaa\n' 'bbbbbbbbbb\n' 'cccccccccc\n'
    [ "$(cat "$d/x")" = "$st lightbox: the log's older lines could not be kept as console.log.1, and are gone
$st cccccccccc" ] && [ -e "$d/x.1/in" ] && [ ! -e "$d/x.1.new" ] || { cat "$d/x"; ls -l "$d"; rm -rf -- "$d"; return 1; }
    rm -rf -- "$d"
}
check 'the log is copied to .1 and emptied in place at half its cap, and emptied where .1 cannot be made' t_log_rotation

# --since takes a time in UTC, to the second or with a fraction, a date, or a
# duration back from now; a date that is not, and a time without its Z, are
# refused.
t_log_since() {
    local pair got
    # 1764885600000 ms is 2025-12-04T22:00:00Z
    for pair in 10m=2025-12-04T21:50:00.000Z 1h=2025-12-04T21:00:00.000Z 1.5s=2025-12-04T21:59:58.500Z \
                2026-12-04=2026-12-04T00:00:00.000Z 2026-12-04T22:00:00Z=2026-12-04T22:00:00.000Z \
                2026-12-04T22:00:00.5Z=2026-12-04T22:00:00.500Z 2026-12-04T22:00:00.123456789Z=2026-12-04T22:00:00.123Z \
                2024-02-29=2024-02-29T00:00:00.000Z 2026-02-29=refused 2026-02-30=refused 2026-13-01=refused \
                2026-12-04T22:00:00=refused 2026-12-04T24:00:00Z=refused 2026-12-04T22:00Z=refused \
                2026-12-04T22:00:00.Z=refused 2026-12-04T22:00:00+01:00=refused 1969-12-31=refused \
                yesterday=refused 0=refused; do
        got=$("$UNIT" since "${pair%%=*}" 1764885600000)
        [ "$got" = "${pair#*=}" ] || { echo "since ${pair%%=*}: $got"; return 1; }
    done
}
check '--since takes a time in UTC, a date, or a duration back from now, and refuses the rest' t_log_since

# logs takes the stamps away unless asked, however the log is read in
# pieces; --since shows the lines from that time on, a line without a stamp
# being as old as the one before it, and older than any where none was
# before it, as in a log of 0.11.
t_log_filter() {
    local log size got
    log='an unstamped line, of 0.11
2026-12-04T21:00:00.000Z early
2026-12-04T22:00:00.000Z on time
a line of init'"'"'s own
2026-12-04T22:00:00.001Z late
2026-12-04T22:00:01.000Z cut'
    for size in 1 3 24 25 26 4096; do
        got=$(printf '%s' "$log" | "$UNIT" logread - 0 "$size")
        [ "$got" = 'an unstamped line, of 0.11
early
on time
a line of init'"'"'s own
late
cut' ] || { echo "pieces of $size:"; printf '%s
' "$got"; return 1; }
        got=$(printf '%s' "$log" | "$UNIT" logread - 1 "$size")
        [ "$got" = "$log" ] || { echo "--timestamps, pieces of $size:"; printf '%s
' "$got"; return 1; }
        got=$(printf '%s' "$log" | "$UNIT" logread 2026-12-04T22:00:00.000Z 0 "$size")
        [ "$got" = 'on time
a line of init'"'"'s own
late
cut' ] || { echo "--since, pieces of $size:"; printf '%s
' "$got"; return 1; }
    done
    got=$(printf '%s' "$log" | "$UNIT" logread 2026-12-04T22:00:00.001Z 1 7)
    [ "$got" = '2026-12-04T22:00:00.001Z late
2026-12-04T22:00:01.000Z cut' ] || { printf '%s
' "$got"; return 1; }
    got=$(printf 'no stamp
none at all
' | "$UNIT" logread 2026-12-04T22:00:00.000Z 0 5)
    [ -z "$got" ] || { printf '%s
' "$got"; return 1; }
    got=$(printf '2026-12-04T22:00:00.000Z

short
' | "$UNIT" logread - 0 2)
    [ "$got" = '2026-12-04T22:00:00.000Z

short' ] || { printf '%s
' "$got"; return 1; }
}
check 'logs takes the stamps away, in any pieces, and --since shows the lines from its time on' t_log_filter

# The monitor writes the log of init and its hook from a pipe (ROADMAP M.3),
# init in a PID namespace of a user namespace of its own: what the hook said
# is there when start would ask for it, the log is held while init runs and
# let go once all is written, both files stay under half of the cap with each
# line stamped, and the monitor keeps the log alone of it all. The service
# writes once the log has been read as start would read it, which the
# harness says by record.asked, and says by record.done that it has: what
# the hook said is not rotated away before it is looked for.
relay_stop() {
    local said
    cat > "$D/hook" <<'HOOK'
#!/bin/sh
echo printed by the hook
echo complained by the hook >&2
d=${0%/*}
(while [ ! -e "$d/record.asked" ]; do sleep 0.05; done
 i=0; while [ $i -lt 300 ]; do echo "a line of the service, number $i, which fills the log to its cap"; i=$((i + 1)); done
 echo "the service's last line"; : > "$d/record.done") &
HOOK
    chmod +x "$D/hook"
    : > "$D/log"
    said=$(timeout -k 2 30 unshare -r "$UNIT" logrelay "$D/log" 4096 "$D/hook" "$D/record" stop 2>&1)
    printf '%s\n' "$said" | grep -v '^a line of the service'
    printf '%s\n' "$said" | sed -n '1,4p' | grep -qx 'hook 0' &&
        [ "$(printf '%s\n' "$said" | sed -n '/^the log when start/,/^the log is/p' | sed -n '2,3p')" = 'printed by the hook
complained by the hook' ] || { echo "the hook's lines are not in the log when start asks"; return 1; }
    printf '%s\n' "$said" | grep -qx 'the log is held while init runs' && printf '%s\n' "$said" | grep -qx 'init ended' &&
        printf '%s\n' "$said" | grep -qx 'the log is written' || return 1
    printf '%s\n' "$said" | grep -Eqx 'status 0 fds 0 1 2 [0-9]+' || { echo "the monitor holds more than the log"; return 1; }
    [ "$(printf '%s\n' "$said" | tail -n 1)" = "the service's last line" ] || { echo "not the last line"; return 1; }
    [ "$(wc -c < "$D/log")" -le 4096 ] && [ "$(wc -c < "$D/log.1")" -le 4096 ] || { wc -c "$D/log" "$D/log.1"; return 1; }
    ! grep -vqE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z ' "$D/log" "$D/log.1" ||
        { echo "a line without its stamp"; return 1; }
    [ "$(stat -c %a "$D/log.1")" = 600 ] || { echo "console.log.1 has mode $(stat -c %a "$D/log.1")"; return 1; }
}
t_log_relay() {
    unshare -r --pid --fork true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    ( relay_stop )
    rc=$?
    rm -rf -- "$D"
    return $rc
}
check 'the monitor writes the log from a pipe, stamped and capped, and holds it until all is written' t_log_relay

# With its monitor killed, init writes the log (ROADMAP M.3): it says so, on a
# line of its own, and what its service writes after is there; it still
# ends when it is asked to, and the log is not held.
relay_killed() {
    local said after
    cat > "$D/hook" <<'HOOK'
#!/bin/sh
echo printed by the hook
(i=0; while :; do echo "tick $i"; i=$((i + 1)); sleep 0.2; done) &
HOOK
    chmod +x "$D/hook"
    : > "$D/log"
    said=$(timeout -k 2 30 unshare -r "$UNIT" logrelay "$D/log" 4096 "$D/hook" "$D/record" kill-monitor 2>&1)
    printf '%s\n' "$said"
    printf '%s\n' "$said" | grep -qx "lightbox: the container's monitor is gone; init writes its log from here on, without its cap" ||
        { echo "init does not say that it took the log over"; return 1; }
    after=$(printf '%s\n' "$said" | sed -n '/^the log at the end/,$p' | sed -n '/monitor is gone/,$p' | grep -c '^tick [0-9]*$')
    [ "$after" -ge 3 ] || { echo "$after lines of the service after init took the log over"; return 1; }
    printf '%s\n' "$said" | grep -qx 'init ended' && printf '%s\n' "$said" | grep -qx 'the log is written'
}
t_log_relay_without_its_monitor() {
    unshare -r --pid --fork true 2>/dev/null || { echo "user namespaces are not available to this user"; return 77; }
    D=$(mktemp -d "${TMPDIR:-/tmp}/lightbox-unit.XXXXXX") || return 1
    ( relay_killed )
    rc=$?
    rm -rf -- "$D"
    return $rc
}
check 'with its monitor killed, init writes the log, says so, and still ends when asked' t_log_relay_without_its_monitor

summary unit
