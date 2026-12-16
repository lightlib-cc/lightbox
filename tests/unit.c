/*
 * Unit harness (ROADMAP 3.1).
 *
 * Calls lightbox's own helpers from the command line, so tests/unit_cases.sh
 * can drive them with real programs. Built from lightbox.c itself, like the
 * seccomp harness, so it runs the code lightbox runs and not a copy.
 *
 *   unit run     <program> [args...]          run_cmd
 *   unit quiet   <program> [args...]          run_cmd_quiet
 *   unit capture <size> <program> [args...]   run_cmd_capture, into <size> bytes
 *   unit input   <text> <program> [args...]   run_cmd_input, with <text> as its input; then
 *                                             "left open <n>": descriptors it left open
 *   unit names <name>                         host_port_name and link_chain_name, a line each
 *   unit owner <name> <alias>                 port_owner_of_alias: ours or foreign
 *   unit subid <subuid text> <subgid text> [<uid>:<gid>...]
 *                                             subid_ranges of lightbox's lines, "range <start> <count>"
 *                                             each or "bad line <n>", then userns_choose with those
 *                                             ranges taken: "chose <uid> <gid>" or "none: <why>"
 *   unit userns-start <text>                  userns_start_ok: "ok <n>" or "refused"
 *   unit volume-maps <uid> <gid> <uid_start> <gid_start>
 *                                             volume_maps for a source of uid and gid: its two lines,
 *                                             "uid_map <line>" and "gid_map <line>", or "plain"
 *   unit userns-volume <uid_start> <gid_start> <src:dst>
 *                                             open_userns_volume of a container with that range, as
 *                                             start takes it, attached at dst in this mount namespace:
 *                                             "attached", or "refused: <why>"
 *   unit port owner|remove <ifname> <name>    host_port_owner: absent, ours, foreign or unknown;
 *                                             remove_own_port: "result <n>"
 *   unit rtnl <request> [args...]             one rtnetlink request, "result <n>" or what it found:
 *                                             index <ifname>; alias <ifname>; name <index>;
 *                                             veth <ifname> <peer> <pid> [<address>];
 *                                             bridge <ifname> [<gateway>], with the MAC address of
 *                                             lightbox's of that address where it is given;
 *                                             attach <ifname> <alias> <bridge>; isolate <ifname>;
 *                                             pin <ifname> <address> (rtnl_port_pin);
 *                                             neigh <ifname> <address> [<address6>] (rtnl_neigh_pin
 *                                             at the MAC address of <address>);
 *                                             forget <ifname> <address> (rtnl_neigh_forget);
 *                                             mac <ifname>; setmac <ifname> <address>;
 *                                             up <ifname>; delete <ifname>;
 *                                             addr <ifname> <address> <prefix>; route <gateway> <ifname>;
 *                                             wan (the default route's interface, or none);
 *                                             inside <address> <prefix> <gateway> [<address6> <gateway6>]
 *                                             [peers <address>...] (container_interface_up, the
 *                                             peers' IPv6 addresses in address6's /64)
 *   unit chain <text>                         link_chain_ok: ok or refused
 *   unit firewall links <name> [<link>...]    firewall_links_text for a container with those links;
 *                                             links-into-64 gives it 64 bytes to write into
 *   unit firewall setup <subnet> <gw> <bridge> <ip_masq>
 *                                             firewall_setup_text for that network
 *   unit firewall setup6 <subnet> <gw> <bridge> <ip_masq> <subnet6>
 *                                             firewall_setup_text6 with that subnet6, into as
 *                                             much as setup gives it
 *   unit firewall nft-setup <subnet> <gw> <bridge> <ip_masq> [<fwmark>]
 *                                             nft_setup_text, with bridge_accept_fwmark if given
 *   unit firewall nft-setup6 <subnet> <gw> <bridge> <ip_masq> <subnet6> [<fwmark>]
 *                                             the same with ipv6 = true and that subnet6
 *   unit firewall nft-record <name> [<link>...]
 *                                             nft_links_record for a container with those links
 *   unit firewall egress <name> <ip> [<dns>...]
 *                                             firewall_egress_text for a container of --net outside
 *   unit firewall egress6 <name> <ip6>        firewall_egress_text6 for one of --ipv6 at ip6
 *   unit firewall nft-egress <ip> [<dns>...]  nft_egress_record for it
 *   unit firewall nft-egress6 <subnet6> <ip> [<dns>...]
 *                                             the same for one of --ipv6, on 10.0.0.0/24 and that subnet6
 *   unit firewall both <name> <ip> <dns> <link>
 *                                             what a start gives iptables-restore for a container
 *                                             of --net outside with that name server and link
 *   unit nftegress add|remove <record>        nft_egress_text for that record, or "refused"
 *   unit nftlinks add|remove <record>         nft_links_text for that record, or "refused"; a line
 *                                             it would take lies right after the record's end
 *   unit fwmark <text>                        parse_fwmark: lines "mark <m>", "mask <k>", "as <text>",
 *                                             or "refused"
 *   unit portname <text>                      host_port_ok: ok or refused
 *   unit kernel <release>                     kernel_release_at_least the floor: "yes <major>.<minor>",
 *                                             "no <major>.<minor>", or "unreadable"
 *   unit config-source <given> <env> <etc> <home>
 *                                             config_source_of, "-" for no --config or no
 *                                             variable, 1 or 0 for a file in /etc or $HOME:
 *                                             given, env, etc, home or none
 *   unit dropping <listing>                   forward_drop_chains of what "nft list chains"
 *                                             printed: how many, and their names
 *   unit mount   <source> <target> <fstype> <flags> <data>     do_mount
 *   unit mkdirs  <path>                       make_dirs
 *   unit loopback                             loopback_up
 *   unit caps                                 drop_capabilities, then this process's own sets
 *   unit sandbox <program> [args...]          apply_sandbox, then the program in its place
 *   unit maskproc <place>                     mask_proc_paths
 *   unit noipv6  <pid>                        netns_ipv6, off
 *   unit ipv6on  <pid>                        netns_ipv6, on
 *   unit seconds <text>                       parse_seconds
 *   unit backoff <policy> failed|exited|expired <ran ms> <restarts>
 *                                             restart_backoff of a box of that --restart that
 *                                             ended so, after it ran that long, after that many
 *                                             restarts in a row: "wait <ms> after <restarts>",
 *                                             "none" or "given up"; "refused" for a policy that
 *                                             is none
 *   unit logrelay <log> <half> <hook> <record> stop|kill-monitor
 *                                             init_spawn_monitored with init's own life, in a
 *                                             PID namespace, and a relay to the log, rotated at
 *                                             half bytes: the log when start would have asked
 *                                             for it after the hook, whether the log is held,
 *                                             and then a stop, or the monitor killed and the
 *                                             log taken over by init; then the stop, and what
 *                                             the monitor said in the record (ROADMAP M.3)
 *   unit logsize <text>                       parse_log_size: the bytes, or "refused"
 *   unit logwrite <file> <half> <piece>...    a log_writer of the file, rotated at half bytes
 *                                             (0: never), stamped 2026-12-04T22:00:00.123Z,
 *                                             given each piece, \n in it a newline; a piece
 *                                             "say:<text>" is log_say's
 *   unit since   <text> <now ms>              log_since_parse: the stamp, or "refused"
 *   unit logread <since|-> 0|1 <piece size>   the standard input through a log_filter, in
 *                                             pieces of that size, with --timestamps or not
 *   unit number  <text> <min> <max>           lc_parse_int64, as lightbox reads a number:
 *                                             the number, or "refused"
 *   unit limit   mem|pids|cpu|oom <text>      the check that an option, a setting and a .conf
 *                                             share: "ok", for cpu "quota <n>", for oom
 *                                             "score <n>"; or "refused"
 *   unit text copy   <size> <text>            str_copy into <size> bytes
 *   unit text append <size> <a> <b>           str_append of <b> after <a>
 *   unit text join   <size> <a> <b>           lc_path_join, as lightbox joins two paths
 *                                             each: "whole <text>", or "cut <what is there>"
 *   unit config <dir> <name> [nodefaults]     container_config_load of <dir>/<name>/.conf: a line
 *                                             for each value, or "refused: <why>"; nodefaults
 *                                             is a lightbox.conf whose default_* are all unusable
 *   unit config-write <dir> <name> [<field>=<value>...]
 *                                             container_config_save of a configuration with these
 *                                             values put in unchecked, as no command would: mem,
 *                                             pids, cpu, io, link, src and dst for a volume, swap,
 *                                             ttl, id, profile, workdir, and restart, a policy or
 *                                             "broken". "written", or "refused: <why>"
 *   unit streams <file>                       reserve_standard_streams, then the number
 *                                             the next descriptor gets, written to <file>
 *   unit init    <how> confined|open <seconds> <hook script | -> <log file | -> [<grace>]
 *                                             the two sides of a start, see below
 *   unit stop    <pid> <seconds>              ask_init_to_stop, then wait as stop does:
 *                                             "asked" or "gone", then "ended" or "still there"
 *   unit pids    <file>                       each_listed_pid: a line for each, then the count
 *   unit remove  <file>                       lc_file_remove_durable, as lightbox removes a
 *                                             record: 0, or -1
 *   unit record  <run_dir> <name> <state>     record_container_state, which makes run_dir and the
 *                                             container's directory in it when they are missing
 *   unit reconcile <container_dir> <run_dir> <name>
 *                                             reconcile, as start, stop and rm call it for a
 *                                             container that ended without a stop: "cleared" or
 *                                             "nothing", then "state <what is on record now>"
 *   unit sha256 <file> [<piece>]              the SHA-256 of a file, given to lc_sha256_add in
 *                                             pieces of at most that many bytes, 65536 without
 *                                             one: its 64 hex digits
 *   unit sha256-name <text>                   lc_sha256_hex_valid: ok or refused
 *   unit inflate <file>                       the file unpacked by the inflater of a compressed
 *                                             layer, on standard output; on standard error
 *                                             "inflater <pid>" once it is started, and at its
 *                                             end "<how> <offset>" and "said: <what it says>",
 *                                             how being ok, wrong, cut, unread, unwritten,
 *                                             confine or ended. Exit 0 for ok, else 1
 *   unit tar <dir> <archive> [overlay] [<uid_start> <gid_start>]
 *                                             tar_write_tree of what is in <dir> into the file
 *                                             <archive>, as an overlay's upper directory with
 *                                             "overlay" and with ids less the two starts: lines
 *                                             "entries <n>", "sockets <n>", "attributes-left <n>",
 *                                             "bytes <n>" and "sha256 <digest>" of the archive;
 *                                             or "failed: <entry>: <why>" and status 1
 *   unit tar-one <dir> <name> <as> <archive> [plain] [root] [nosetid]
 *                                             tar_write_one of <name> in <dir>, as <as>, with
 *                                             lightbox cp's options: "entries <n>", or "failed: ..."
 *   unit untar-copy <archive> <dir> [nosetid] [owner <uid> <gid>]
 *                                             tar_read_tree into <dir> as lightbox cp unpacks:
 *                                             "entries <n>" and "devices <n>", or "failed: ..."
 *   unit untar <archive> <dir> [tree|upper|upper-user [<uid_start> <gid_start> [<piece>]]]
 *                                             tar_read_tree of the file <archive> into <dir>: as
 *                                             one tree, or as an overlay's upper directory, root's
 *                                             or one mounted with userxattr; with ids the two
 *                                             starts more; the archive given in pieces of at most
 *                                             <piece> bytes. Lines "entries <n>", "devices <n>",
 *                                             "attributes-left <n>", "bytes <n>" and
 *                                             "sha256 <digest>" of what was read; or
 *                                             "failed: <entry>: <why>" and status 1
 *   unit json-read <file> [<path>...]         json_check of the file's text, of which a byte more
 *                                             than is read is taken: "ok", or "refused:
 *                                             <line>:<column>: <why>" and status 1. Then json_at
 *                                             for each path, written as RFC 6901 has one: "none",
 *                                             "other case", or the value's kind and what it says:
 *                                             "string <text>", "number <as written>" with " whole"
 *                                             after one json_whole takes, "true", "false", "null",
 *                                             and "array <count>" or "object <count>" with a line
 *                                             "  <kind>" or "  <name>: <kind>" for each of what
 *                                             is in it, which json_first and json_next give
 *   unit json-text <file> <path> <size>       json_text of the value at a path into <size> bytes:
 *                                             "<length> <text>", or "none"
 *   unit json-is <file> <path> <text>         json_text_is of it: same or other
 *   unit image-base <lightbox_dir> <image> <count>
 *                                             image_open of the image in a directory, and image_base
 *                                             of its first <count> layers, with lightbox's files in
 *                                             <lightbox_dir>: "took <id>" or "found <id>", and
 *                                             "entries <n>", "devices <n>" of what was unpacked; what
 *                                             is no image, or cannot be unpacked, is said as import
 *                                             says it, with status 1
 *   unit overlay-options <lightbox_dir> <id> <upper> <work>
 *                                             overlay_options of a snapshot: the options, or
 *                                             "refused" and status 1
 *   unit overlay-whole <dir>                  overlay_upper_whole: "whole", "not whole: <path>"
 *                                             with status 1, or "cannot read" with status 2
 *   unit monitor <record>                     init_spawn_monitored with a child that waits to be
 *                                             killed, which it then is: whether it is the
 *                                             command's child, a zombie until the command is done,
 *                                             what the monitor wrote to record, whether it reaped
 *   unit monitor-ttl <record> <duration>      the same with that --ttl and no grace, and a child
 *                                             that never ends: what the monitor wrote, and when
 *   unit portspec <text>                      parse_port_spec: "port <text it is kept as>", or
 *                                             "refused: <why>" with status 1
 *   unit relay                                relay_run between two listeners of loopback's, the
 *                                             second standing for the box's port: a line for each
 *                                             thing it was seen to do, as t_relay lists them
 *   unit relay-udp                            relay_run of a UDP port between sockets of
 *                                             loopback's, one standing for the box's port: a line
 *                                             for each thing it was seen to do, as t_relay_udp
 *                                             lists them
 *   unit proxyhead <file>|-                   proxy_head_read of the bytes of the file, with the
 *                                             login dXNlcjpwYXNz: "more"; "refused <status>:
 *                                             <why>"; or "tunnel <head>" or "request <head> body
 *                                             <n>", and on the next line what the proxy is sent
 *   unit proxylogin <file>                    proxy_login_read: "login <base64>", or "refused:
 *                                             <why>" with status 1
 *   unit proxyrelay                           proxy_relay_run between a listener of loopback's
 *                                             and one that stands for the proxy: a line for each
 *                                             thing it was seen to do, as t_proxy_relay lists them
 *   unit monitor-cgroup <record> <dir>        the same with <dir> as the monitor's cgroup: what
 *                                             init_spawn_monitored said, and how the monitor
 *                                             ended, its status or "not the command's child"
 *   unit gpu <root>                           gpu_devices under root: "<host> -> <path>" a line
 *                                             each, or "more than <n>" with status 1
 *   unit nvidia <root>                        nvidia_libraries under root: "version <v>", then
 *                                             "file <host> <name>[ bin]" and "link <name> <target>"
 *                                             lines; "none", or "missing <name>" with status 1
 *   unit musl <rootfs>                        root_has_musl: "musl" or "not musl"
 *   unit gidmap <gid_start> [<group>...]      userns_gid_map: the gid map of a container of
 *                                             --userns with its devices' groups, a line each
 *                                             as "<inside> <outside> <count>", or "refused"
 *   unit devgroups <file>                     gid_map_device_groups of a gid_map's text: the gids
 *                                             inside of the devices' groups, a line each
 *   unit cgroup2-root <store> <cgroup_root>   ensure_cgroup2_for_start with the store's lock in
 *                                             <store>: what it says, then "cgroup2"; or its error
 *   unit firewall-kernel <proc_net> <modules> true|false
 *                                             iptables_kernel_missing with ip_masq as given:
 *                                             "all there", "missing: <what>" with status 1, or
 *                                             "not known" with status 2; then "links: <what>"
 *                                             where a container with --link lacks something
 *   unit volspec <spec>                       parse_volume_spec: "<src> -> <dst> ro|rw",
 *                                             or "invalid: <what is wrong>"
 *   unit volumes <root> <spec>... [-- <probe>...]
 *                                             the volumes as init takes and attaches them, see below
 *   unit sealed [words...]                    run_sealed, as exec begins: then what this process
 *                                             runs from, its seals, its name, its words, and
 *                                             whether its own binary can be opened for writing
 *   unit sealed-readonly [words...]           the same from readonly_clone, the way exec takes
 *                                             where an executable memfd is refused
 *   unit relay <ptmx> -- <command...>         what exec does about a command's standard streams,
 *                                             without a container: see below
 *   unit controllers <listed> <mem> <pids> <swap|-> <io|->
 *                                             controllers_check for a container with those
 *                                             limits and a cgroup.controllers of <listed>:
 *                                             "have <controller>..." after the warnings, on
 *                                             standard error, or "refused: <why>"
 *   unit address <text>                       parse_ipv4: the address as format_ipv4 writes it,
 *                                             or "refused"
 *   unit network <subnet> <gw> [<address>...] container_network_parse: "subnet <net>/<bits>
 *                                             broadcast <b> gateway <g>", or "<setting> <what is
 *                                             wrong>"; then for each address "<address>: " and
 *                                             what address_with_prefix gives, or why
 *                                             address_unusable refuses it
 *   unit nameservers <resolv.conf>            name_servers_of: a line for each, then the count
 *   unit dnslist <text>                       name_servers_listed: the same for the dns setting
 *   unit userspec <text>                      parse_user_spec: "name <n>", "uid <n>",
 *                                             "uid <n> gid <m>" or "invalid"
 *   unit identity <passwd> <group> <exec's options...>
 *                                             resolve_identity for those options, from the two
 *                                             files: "uid <n> gid <m> name <x> home <h> groups ..."
 *   unit command <passwd> <group> <exec's options and command...>
 *                                             the same, and then run_command in the harness's
 *                                             place, without taking the identity on
 *
 * For mount, "-" stands for an argument that is not given, and the flags are
 * names joined by commas: ro, nosuid, nodev, noexec, remount, bind, rec,
 * private.
 *
 * Each prints "result <n>" on stdout once the helper has returned; capture
 * prints "captured <text>" after it. The harness itself exits 0, so a case
 * reads the helper's verdict from the output and not from the exit status.
 *
 * init clones a real init into a PID namespace of its own, without a
 * container around it, and plays the command that starts it: init_begin and
 * init_main on one side, init_spawn, init_go, await_report and init_abandon
 * on the other, as cmd_start uses them. It needs the right to make a PID
 * namespace, which the root of a user namespace has. <how> is what the
 * command does:
 *
 *   whole           both bytes, and waits <seconds> for the hook
 *   late-first-byte the same, after a second in which it sends nothing and
 *                   prints "init waits", or "init went ahead" if init
 *                   reported in that second
 *   no-first-byte   closes its pipes without sending the first byte
 *   deaf            closes its end of the report pipe before the first byte
 *   no-second-byte  closes its pipes once init has reported that it is ready
 *   leave           as whole, and then ends like a start that worked: it
 *                   prints "left" and leaves init running
 *
 * With a log file, init gets /dev/null and that file as its standard streams
 * once it is ready, as in a container; with "-" it keeps the harness's. When
 * UNIT_EXIT names a file, init has it as the record of how it ends, as in a
 * container, and writes its exit status there as its last act.
 * <grace> is how many seconds init gives its processes when a SIGTERM comes
 * without a number of its own; 10 when it is not given.
 *
 * relay runs a command the way exec does once it is in a container: a first
 * process as the one that ran exec, which keeps the terminal's modes and
 * attends to a second, the worker, which gives the command a pseudo-terminal
 * from <ptmx>, or pipes, or its own streams, and carries them until the
 * command ends. The harness ends with the command's exit status.
 *
 * volumes does to <root> what init does to a container's root filesystem,
 * as far as volumes go: open_volume for each spec, pivot_root into <root>,
 * the old root taken away, attach_volumes. It then prints "attached" and
 * answers each probe from inside: "cat:<path>" with the file's text,
 * "ls:<path>" with a line for each entry, "write:<path>" with "written" or
 * "refused". It needs a mount namespace to itself, since the pivot moves the
 * root of every process in it, and <root> on a mount of that namespace.
 *
 * It prints what it sees, a line each: "init <pid>", "ready", "hook <exit
 * status>", "hook-timeout", "closed", "signal <n>" and "abandoned" when one of
 * the signals a start holds back arrives. Then, unless init is expected to
 * end by itself, "sent SIGTERM"; and "init-exit <status>", or "init-stays"
 * when init is still there five seconds later.
 */

#define main lightbox_main
#include "../lightbox.c"
#include <lightc/socket.h>
#undef main

static void put(const char *s) { print_str(STDOUT, s); }

/* How many descriptors this process has open, from /proc/self/fd: its
 * entries, as getdents64 gives them, but for "." and "..". The record's
 * length is at byte 16 and its name at 19. */
static int open_descriptors(void) {
    enum { RECLEN_AT = 16, NAME_AT = 19 };
    lc_sysret fd = lc_kernel_open_file("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    char buf[4096];
    int count = 0;
    for (;;) {
        lc_sysret n = lc_kernel_read_directory((int32_t)fd, buf, sizeof(buf));
        if (n <= 0)
            break;
        for (lc_sysret pos = 0; pos < n; ) {
            uint16_t reclen;
            lc_bytes_copy(&reclen, buf + pos + RECLEN_AT, sizeof(reclen));
            if (reclen == 0)
                break;
            if (buf[pos + NAME_AT] != '.')
                count++;
            pos += reclen;
        }
    }
    lc_kernel_close_file((int32_t)fd);
    return count;
}

static void put_result(int result) {
    char buf[16];
    fmt_int(buf, result);
    put("result ");
    put(buf);
    put("\n");
}

static int number_arg(const char *text) {
    int number;
    if (!parse_int_in(text, INT32_MIN, INT32_MAX, &number))
        die2("unit: not a number: ", text);
    return number;
}

/* "<label> <number>" */
static void put_number(const char *label, int number) {
    char buf[16];
    fmt_int(buf, number);
    put(label);
    put(" ");
    put(buf);
    put("\n");
}

static void put_line(const char *label, const char *text) {
    put(label);
    put(text);
    put("\n");
}

/* a number of 64 bits on a line of its own: the harness prints ints */
static void put_int64(int64_t number) {
    (void)LC_PRINT_LINE(STDOUT, number);
}

/* a line of an id map, "<inside> <outside> <count>", after label */
static void put_map_line(const char *label, const lc_id_range *map) {
    (void)LC_PRINT_LINE(STDOUT, label, map->inside, " ", map->outside, " ", map->count);
}

static uint32_t ipv4_arg(const char *text) {
    uint32_t addr;
    if (!parse_ipv4(text, &addr))
        die2("unit: not an IPv4 address: ", text);
    return addr;
}

/* "unit rtnl <request> [args...]" */
static int unit_rtnl(int argc, char **argv) {
    const char *op = argv[0];
    if (argc >= 4 && streq(op, "inside")) {
        int at = argc;              /* where "peers" is, if it is */
        for (int i = 4; i < argc; i++)
            if (streq(argv[i], "peers")) { at = i; break; }
        uint8_t addr6[16], gw6[16];
        if ((at != 4 && at != 6) || (at == 6 && (!parse_ipv6(argv[4], addr6) || !parse_ipv6(argv[5], gw6))) ||
            argc - at - 1 > MAX_LINKS)
            die("unit: rtnl inside <address> <prefix> <gateway> [<IPv6 address> <IPv6 gateway>] [peers <address>...]");
        uint32_t peers[MAX_LINKS];
        uint8_t peers6[MAX_LINKS][16];
        int npeers = at < argc ? argc - at - 1 : 0;
        container_network net = { .prefix = number_arg(argv[2]) };
        lc_bytes_copy(net.prefix6, addr6, 8);
        for (int i = 0; i < npeers; i++) {
            peers[i] = ipv4_arg(argv[at + 1 + i]);
            address6_of(&net, peers[i], peers6[i]);
        }
        put_result(container_interface_up(ipv4_arg(argv[1]), number_arg(argv[2]), ipv4_arg(argv[3]),
                                          at == 6 ? addr6 : NULL, gw6, peers, peers6, npeers));
        return 0;
    }
    rtnl nl;
    int rc = rtnl_open(&nl);
    if (rc < 0) {
        put_result(rc);
        return 0;
    }
    char text[256];
    if (argc == 2 && streq(op, "index")) {
        rc = rtnl_link_get(&nl, argv[1], NULL, 0);
        if (rc > 0) { put_number("index", rc); rc = 0; }
    } else if (argc == 2 && streq(op, "alias")) {
        rc = rtnl_link_get(&nl, argv[1], text, sizeof(text));
        if (rc > 0) { put_line("alias ", text); rc = 0; }
    } else if (argc == 2 && streq(op, "name")) {
        char name[IFNAME_TEXT_MAX];
        rc = rtnl_link_name(&nl, number_arg(argv[1]), name);
        if (rc == 0) put_line("name ", name);
    } else if ((argc == 4 || argc == 5) && streq(op, "veth")) {
        uint8_t mac[MAC_LEN];
        if (argc == 5)
            mac_of(ipv4_arg(argv[4]), mac);
        rc = rtnl_veth_add(&nl, argv[1], argv[2], number_arg(argv[3]), argc == 5 ? mac : NULL);
    } else if ((argc == 2 || argc == 3) && streq(op, "bridge")) {
        uint8_t mac[MAC_LEN];
        if (argc == 3)
            mac_of(ipv4_arg(argv[2]), mac);
        rc = rtnl_bridge_add(&nl, argv[1], argc == 3 ? mac : NULL);
    } else if (argc == 3 && streq(op, "pin")) {
        uint8_t mac[MAC_LEN];
        mac_of(ipv4_arg(argv[2]), mac);
        rc = rtnl_port_pin(&nl, argv[1], mac);
    } else if ((argc == 3 || argc == 4) && streq(op, "neigh")) {
        uint32_t addr = ipv4_arg(argv[2]);
        uint8_t mac[MAC_LEN], v4[4] = { (uint8_t)(addr >> 24), (uint8_t)(addr >> 16), (uint8_t)(addr >> 8),
                                         (uint8_t)addr }, v6[16];
        mac_of(addr, mac);
        if (argc == 4 && !parse_ipv6(argv[3], v6))
            die2("unit: not an IPv6 address: ", argv[3]);
        int index = rtnl_link_get(&nl, argv[1], NULL, 0);
        rc = index < 0 ? index : rtnl_neigh_pin(&nl, index, false, v4, mac);
        if (rc == 0 && argc == 4)
            rc = rtnl_neigh_pin(&nl, index, true, v6, mac);
    } else if (argc == 3 && streq(op, "forget")) {
        uint8_t mac[MAC_LEN];
        mac_of(ipv4_arg(argv[2]), mac);
        int index = rtnl_link_get(&nl, argv[1], NULL, 0);
        rc = index < 0 ? index : rtnl_neigh_forget(&nl, index, mac);
    } else if (argc == 2 && streq(op, "mac")) {
        uint8_t mac[MAC_LEN];
        char text[MAC_TEXT_MAX];
        rc = rtnl_link_address(&nl, argv[1], mac);
        if (rc > 0) { format_mac(text, mac); put_line("mac ", text); rc = 0; }
    } else if (argc == 3 && streq(op, "setmac")) {
        uint8_t mac[MAC_LEN];
        mac_of(ipv4_arg(argv[2]), mac);
        int index = rtnl_link_get(&nl, argv[1], NULL, 0);
        rc = index < 0 ? index : rtnl_link_set_address(&nl, index, mac);
    } else if (argc == 4 && streq(op, "attach")) {
        int master = rtnl_link_get(&nl, argv[3], NULL, 0);
        rc = master < 0 ? master : rtnl_link_attach(&nl, argv[1], argv[2], master);
    } else if (argc == 2 && streq(op, "isolate")) {
        rc = rtnl_port_isolate(&nl, argv[1]);
    } else if (argc == 2 && streq(op, "up")) {
        rc = rtnl_link_up(&nl, argv[1]);
    } else if (argc == 2 && streq(op, "delete")) {
        rc = rtnl_link_delete(&nl, argv[1]);
    } else if (argc == 4 && streq(op, "addr")) {
        int index = rtnl_link_get(&nl, argv[1], NULL, 0);
        rc = index < 0 ? index : rtnl_addr_add(&nl, index, ipv4_arg(argv[2]), number_arg(argv[3]));
    } else if (argc == 4 && streq(op, "addr6")) {
        uint8_t addr6[16];
        if (!parse_ipv6(argv[2], addr6))
            die2("unit: not an IPv6 address: ", argv[2]);
        int index = rtnl_link_get(&nl, argv[1], NULL, 0);
        rc = index < 0 ? index : rtnl_addr6_add(&nl, index, addr6, number_arg(argv[3]));
    } else if (argc == 3 && streq(op, "route")) {
        int index = rtnl_link_get(&nl, argv[2], NULL, 0);
        rc = index < 0 ? index : rtnl_default_route_add(&nl, ipv4_arg(argv[1]), index);
    } else if (argc == 1 && streq(op, "wan")) {
        char name[IFNAME_TEXT_MAX];
        rc = rtnl_default_route_index(&nl);
        if (rc == 0) put("wan none\n");
        else if (rc > 0 && (rc = rtnl_link_name(&nl, rc, name)) == 0) put_line("wan ", name);
    } else {
        rtnl_close(&nl);
        die("unit: rtnl index|alias|name|veth|bridge|attach|isolate|pin|neigh|forget|mac|setmac|up|delete|addr|route|"
            "wan|inside ...");
    }
    rtnl_close(&nl);
    put_result(rc);
    return 0;
}

/* a text helper's verdict and what it left in the buffer */
static void put_text(bool whole, const char *text) {
    put_line(whole ? "whole " : "cut ", text);
}

static void put_config(const container_config *config) {
    put_number("version", config->version);
    put_line("mem ", config->mem);
    put_line("pids ", config->pids);
    put_line("cpu ", config->cpu);
    put_number("oom_score", config->oom_score);
    put_number("privileged", config->privileged);
    put_number("readonly", config->read_only);
    put_line("seccomp ", config->seccomp_allow ? "allow" : "deny");
    char mode[NET_MODE_TEXT_MAX];
    config_net_text(mode, config);
    put_line("net ", mode);
    put(config->ndns ? "dns " : "dns -");
    for (int i = 0; i < config->ndns; i++) {
        if (i)
            put(",");
        put(config->dns[i]);
    }
    put("\n");
    put_line("io ", config->io[0] ? config->io : "-");
    put_line("swap ", config->swap[0] ? config->swap : "-");
    put_line("base ", config->base[0] ? config->base : "-");
    if (config->ttl[0]) {
        put("ttl ");
        put(config->ttl);
        put(" ");
        put_int64(config->ttl_ms);
    } else {
        put("ttl -\n");
    }
    char restart[RESTART_TEXT_MAX];
    restart_policy_text(restart, config->restart, config->restart_tries);
    put_line("restart ", restart);
    put_line("log_size ", config->log_size[0] ? config->log_size : "-");
    put_line("id ", config->id[0] ? config->id : "-");
    put_line("profile ", config->profile == PROFILE_AGENT ? "agent" : "-");
    put_line("workdir ", config->workdir[0] ? config->workdir : "-");
    if (config->userns) {
        char u[11], g[11];
        format_u32(u, config->uid_start);
        format_u32(g, config->gid_start);
        put("userns ");
        put(u);
        put_line(" ", g);
    } else {
        put("userns -\n");
    }
    for (int i = 0; i < config->nvols; i++) {
        put("vol ");
        put(config->vols[i].src);
        put(" -> ");
        put(config->vols[i].dst);
        put(config->vols[i].ro ? " ro\n" : " rw\n");
    }
    for (int i = 0; i < config->nlinks; i++)
        put_line("link ", config->links[i]);
}

/* A field of a configuration set to a value as it is, however long it is
 * allowed to be and whatever is in it. */
static void set_unchecked(container_config *config, const char *assignment) {
    static const char *const fields[] = { "mem=", "pids=", "cpu=", "io=", "link=", "src=", "dst=", "swap=", "ttl=", "id=", "profile=", "workdir=",
                                          "restart=", "log_size=" };
    size_t which = 0, len = 0;
    for (; which < sizeof(fields) / sizeof(fields[0]); which++) {
        len = lc_string_length(fields[which]);
        if (lc_string_starts_with(assignment, lc_string_length(assignment), fields[which], len))
            break;
    }
    const char *value = assignment + len;
    bool fits = false;
    switch (which) {
        case 0: fits = str_copy(config->mem, value, sizeof(config->mem)); break;
        case 1: fits = str_copy(config->pids, value, sizeof(config->pids)); break;
        case 2: fits = str_copy(config->cpu, value, sizeof(config->cpu)); break;
        case 3: fits = str_copy(config->io, value, sizeof(config->io)); break;
        case 4: fits = config->nlinks < MAX_LINKS &&
                       str_copy(config->links[config->nlinks], value, sizeof(config->links[0]));
                config->nlinks++;
                break;
        case 5: fits = config->nvols < MAX_VOLS &&
                       str_copy(config->vols[config->nvols].src, value, MAX_PATH);
                break;
        case 6: fits = config->nvols < MAX_VOLS &&
                       str_copy(config->vols[config->nvols].dst, value, MAX_PATH);
                config->nvols++;
                break;
        case 7: fits = str_copy(config->swap, value, sizeof(config->swap)); break;
        /* the text as it is, and what it means when it is a duration */
        case 8: fits = str_copy(config->ttl, value, sizeof(config->ttl));
                if (!parse_duration_ms(value, &config->ttl_ms))
                    config->ttl_ms = 0;
                break;
        case 9: fits = str_copy(config->id, value, sizeof(config->id)); break;
        /* agent, the one profile there is */
        case 10: config->profile = PROFILE_AGENT; fits = streq(value, "agent"); break;
        case 11: fits = str_copy(config->workdir, value, sizeof(config->workdir)); break;
        /* a policy, or "broken": on-failure with no tries, which no reader takes */
        case 12: if (streq(value, "broken")) {
                     config->restart = RESTART_ON_FAILURE;
                     config->restart_tries = 0;
                     fits = true;
                 } else {
                     fits = parse_restart_policy(value, &config->restart, &config->restart_tries);
                 }
                 break;
        case 13: fits = str_copy(config->log_size, value, sizeof(config->log_size)); break;
        default: break;
    }
    if (!fits)
        die2("unit: cannot set ", assignment);
}

static uint64_t mount_flags_named(const char *names) {
    static const struct { const char *name; uint64_t flag; } known[] = {
        { "ro", MS_RDONLY }, { "nosuid", MS_NOSUID }, { "nodev", MS_NODEV }, { "noexec", MS_NOEXEC },
        { "remount", MS_REMOUNT }, { "bind", MS_BIND }, { "rec", MS_REC }, { "private", MS_PRIVATE },
    };
    uint64_t flags = 0;
    if (streq(names, "-"))
        return 0;
    for (const char *p = names; *p; ) {
        char word[16];
        size_t len = 0;
        while (p[len] && p[len] != ',') len++;
        if (len >= sizeof(word))
            die2("unit: unknown mount flag in ", names);
        lc_bytes_copy(word, p, len);
        word[len] = '\0';
        bool found = false;
        for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
            if (streq(word, known[i].name)) { flags |= known[i].flag; found = true; }
        }
        if (!found)
            die2("unit: unknown mount flag: ", word);
        p += len;
        if (*p == ',') p++;
    }
    return flags;
}

static const char *given(const char *arg) { return streq(arg, "-") ? NULL : arg; }

/* The lines of /proc/self/status that say what this process may do. */
static void put_own_privileges(void) {
    static char status[8192];
    if (read_file("/proc/self/status", status, sizeof(status)) <= 0)
        die("unit: cannot read /proc/self/status");
    for (char *line = status; *line; ) {
        char *end = line;
        while (*end && *end != '\n') end++;
        char after = *end;
        *end = '\0';
        size_t len = lc_string_length(line);
        if (lc_string_starts_with(line, len, "Cap", 3) ||
            lc_string_starts_with(line, len, "NoNewPrivs:", 11) ||
            lc_string_starts_with(line, len, "Seccomp:", 8)) {
            put(line);
            put("\n");
        }
        line = after ? end + 1 : end;
    }
}

/* What init is in the harness: all of a container's init but the container. */
/* ─── The relay of a box's ports (ROADMAP N.1) ─────────────────────────── */

/* Wait up to 5 s for fd to have something to read, or to take a write. */
static bool unit_ready(int32_t fd, int16_t events) {
    lc_pollfd one = { .fd = fd, .events = events, .revents = 0 };
    lc_timespec limit = { .seconds = 5, .nanoseconds = 0 };
    return lc_kernel_ppoll(&one, 1, &limit, NULL, 0) == 1;
}

/* A blocking socket connected to that port of loopback's, or -1. */
static int32_t unit_connect(int port) {
    lc_result made = lc_socket_open(LC_AF_INET, LC_SOCK_STREAM, 0);
    if (made.error)
        return -1;
    lc_socket_address to = lc_socket_address_create(127, 0, 0, 1, (uint16_t)port);
    lc_result connected = lc_socket_connect((int32_t)made.value, &to);
    if (connected.error) {
        lc_socket_close((int32_t)made.value);
        return -1;
    }
    return (int32_t)made.value;
}

/* What fd sends within 5 s, up to len bytes: how many, 0 at its end, -1 on none. */
static lc_sysret unit_read_some(int32_t fd, char *buf, size_t len) {
    if (!unit_ready(fd, POLLIN))
        return -1;
    return lc_kernel_read_bytes(fd, buf, len);
}

/* A field of /proc/<pid>/status, such as "Seccomp", into out. */
static void unit_status_field(int pid, const char *field, char *out, size_t size) {
    char path[64];
    static char text[4096];
    out[0] = '\0';
    if (!proc_pid_path(path, sizeof(path), pid, "/status") || read_file(path, text, sizeof(text)) <= 0)
        return;
    size_t flen = lc_string_length(field);
    for (const char *line = text; *line; ) {
        if (lc_string_starts_with(line, lc_string_length(line), field, flen) && line[flen] == ':') {
            const char *v = line + flen + 1;
            while (*v == ' ' || *v == '\t')
                v++;
            size_t n = 0;
            while (v[n] && v[n] != '\n' && n + 1 < size) {
                out[n] = v[n];
                n++;
            }
            out[n] = '\0';
            return;
        }
        while (*line && *line != '\n')
            line++;
        if (*line)
            line++;
    }
}

static int unit_relay(void) {
    lc_sysret box = relay_listen(LC_INADDR_LOOPBACK, 0, false);
    lc_sysret front = relay_listen(LC_INADDR_LOOPBACK, 0, false);
    int32_t ready[2];
    if (box < 0 || front < 0 || lc_kernel_create_pipe(ready, O_CLOEXEC) < 0)
        die("unit: cannot listen on loopback");
    int box_port = relay_port_of((int32_t)box), front_port = relay_port_of((int32_t)front);
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        lc_kernel_close_file(ready[0]);
        lc_kernel_close_file((int32_t)box);
        int32_t keep[2] = { (int32_t)front, ready[1] };
        close_all_but(keep, 2);
        int32_t listener = (int32_t)front;
        port_spec to = { .addr = LC_INADDR_LOOPBACK, .box_port = (uint16_t)box_port };
        relay_run(&listener, &to, 1, -1, ready[1], NULL);
    }
    lc_kernel_close_file(ready[1]);
    lc_kernel_close_file((int32_t)front);
    char byte = 0;
    if (pid < 0 || !unit_ready(ready[0], POLLIN) || lc_kernel_read_bytes(ready[0], &byte, 1) != 1 || byte != 'R') {
        put("the relay did not say it was ready\n");
        return 1;
    }
    put("ready\n");
    char seccomp[16], nnp[16];
    unit_status_field((int)pid, "Seccomp", seccomp, sizeof(seccomp));
    unit_status_field((int)pid, "NoNewPrivs", nnp, sizeof(nnp));
    put("seccomp ");
    put(seccomp);
    put(", no_new_privs ");
    put(nnp);
    put("\n");

    /* one connection, through to the box's port */
    int32_t client = unit_connect(front_port);
    lc_result accepted = client >= 0 && unit_ready((int32_t)box, POLLIN)
        ? lc_socket_accept_flags((int32_t)box, NULL, NULL, 0) : (lc_result){ .error = LC_ERR_AGAIN };
    lc_sysret server = accepted.error ? -1 : accepted.value;
    if (server < 0) {
        put("no connection came through to the box's port\n");
        return 1;
    }
    static char buf[65536];
    lc_sysret n;
    if (lc_kernel_write_bytes(client, "ping", 4) == 4 && (n = unit_read_some((int32_t)server, buf, sizeof(buf))) == 4 &&
        lc_bytes_compare(buf, "ping", 4) == 0)
        put("ping came through\n");
    if (lc_kernel_write_bytes((int32_t)server, "pong", 4) == 4 && (n = unit_read_some(client, buf, sizeof(buf))) == 4 &&
        lc_bytes_compare(buf, "pong", 4) == 0)
        put("pong came back\n");

    /* a megabyte, written as it is taken and read as it comes, in a pattern
     * that a byte out of its place breaks */
    const size_t total = 1048576;
    size_t sent = 0, got = 0;
    bool same = true;
    while (got < total) {
        lc_pollfd two[2] = { { .fd = sent < total ? client : -1, .events = POLLOUT, .revents = 0 },
                                    { .fd = (int32_t)server, .events = POLLIN, .revents = 0 } };
        lc_timespec limit = { .seconds = 5, .nanoseconds = 0 };
        if (lc_kernel_ppoll(two, 2, &limit, NULL, 0) <= 0)
            break;
        if (two[0].revents & POLLOUT) {
            char chunk[4096];
            size_t len = total - sent < sizeof(chunk) ? total - sent : sizeof(chunk);
            for (size_t i = 0; i < len; i++)
                chunk[i] = (char)((sent + i) % 251);
            lc_sysret w = lc_kernel_write_bytes(client, chunk, len);
            if (w <= 0)
                break;
            sent += (size_t)w;
        }
        if (two[1].revents & POLLIN) {
            lc_sysret r = lc_kernel_read_bytes((int32_t)server, buf, sizeof(buf));
            if (r <= 0)
                break;
            for (lc_sysret i = 0; i < r; i++)
                if (buf[i] != (char)((got + (size_t)i) % 251))
                    same = false;
            got += (size_t)r;
        }
    }
    if (got == total && same) {
        char digits[24];
        fmt_int(digits, (int)total);
        put_line(digits, " bytes came through as they were sent");
    }

    /* the end of what the client sends, and an answer to it */
    (void)lc_socket_shutdown(client, LC_SHUT_WRITE);
    bool ended = unit_read_some((int32_t)server, buf, sizeof(buf)) == 0;
    bool answered = lc_kernel_write_bytes((int32_t)server, "bye", 3) == 3;
    lc_kernel_close_file((int32_t)server);
    answered = answered && unit_read_some(client, buf, sizeof(buf)) == 3 && lc_bytes_compare(buf, "bye", 3) == 0 &&
               unit_read_some(client, buf, sizeof(buf)) == 0;
    if (ended && answered)
        put("the end came through, and the answer to it\n");
    lc_kernel_close_file(client);

    /* a box's port where nothing listens: the connection is closed */
    lc_kernel_close_file((int32_t)box);
    client = unit_connect(front_port);
    n = client >= 0 ? unit_read_some(client, buf, sizeof(buf)) : -1;
    if (n == 0 || n == -104 /* ECONNRESET */)
        put("a port where nothing listens: the connection is closed\n");
    if (client >= 0)
        lc_kernel_close_file(client);

    /* the relay still runs, and ends by this kill alone: no call it made was
     * one its filter has not */
    (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
    int32_t status = 0;
    if (lc_kernel_wait_for_child((int32_t)pid, &status, 0) == pid)
        put((status & 0x7f) == SIGKILL ? "ended by SIGKILL, and by nothing before it\n"
                                       : (status & 0x7f) == LC_SIGSYS ? "ended by its filter\n" : "ended otherwise\n");
    return 0;
}

/* ─── The relay of a box's UDP ports (ROADMAP N.10) ─────────────────────── */

/* A UDP socket bound to that port of loopback's, 0 for any, or -1. */
static int32_t unit_udp(int port) {
    lc_result made = lc_socket_open(LC_AF_INET, LC_SOCK_DGRAM, 0);
    if (made.error)
        return -1;
    lc_socket_address at = lc_socket_address_create(127, 0, 0, 1, (uint16_t)port);
    if (lc_socket_bind((int32_t)made.value, &at).error) {
        lc_socket_close((int32_t)made.value);
        return -1;
    }
    return (int32_t)made.value;
}

/* A client: a UDP socket connected to that port of loopback's, which takes
 * datagrams from there alone, or -1. */
static int32_t unit_udp_client(int port) {
    int32_t fd = unit_udp(0);
    lc_socket_address to = lc_socket_address_create(127, 0, 0, 1, (uint16_t)port);
    if (fd >= 0 && lc_socket_connect(fd, &to).error) {
        lc_socket_close(fd);
        return -1;
    }
    return fd;
}

/* A datagram that came within 5 s: its length, or -1; who sent it in *from. */
static lc_sysret unit_datagram(int32_t fd, char *buf, size_t len, lc_socket_address *from) {
    if (!unit_ready(fd, POLLIN))
        return -1;
    lc_result got = lc_socket_receive_from(fd, buf, len, from);
    return got.error ? -1 : (lc_sysret)got.value;
}

/* The port the box saw a client's datagram come from, once it came whole:
 * the text sent, or 0 where none came. */
static uint16_t unit_udp_from(int32_t box, int32_t client, const char *text) {
    static char buf[64];
    size_t len = lc_string_length(text);
    lc_socket_address from = { 0 };
    if (lc_kernel_write_bytes(client, text, len) != (lc_sysret)len ||
        unit_datagram(box, buf, sizeof(buf), &from) != (lc_sysret)len || lc_bytes_compare(buf, text, len) != 0 ||
        from.addr != lc_host_to_network_32(LC_INADDR_LOOPBACK))
        return 0;
    return lc_network_to_host_16(from.port);
}

static void unit_sleep_ms(int64_t ms) {
    lc_timespec t = { .seconds = ms / 1000, .nanoseconds = ms % 1000 * 1000000 };
    (void)lc_kernel_sleep(&t);
}

/* A relay of one UDP port, from a socket of loopback's to box_port, with
 * those times of its flows: its pid, or -1, and the host's port in *front. */
static lc_sysret unit_udp_relay(int box_port, const int64_t *flow_ms, int *front) {
    lc_sysret fd = relay_listen(LC_INADDR_LOOPBACK, 0, true);
    int32_t ready[2];
    if (fd < 0 || lc_kernel_create_pipe(ready, O_CLOEXEC) < 0)
        die("unit: cannot bind a UDP socket of loopback's");
    *front = relay_port_of((int32_t)fd);
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        int32_t keep[2] = { (int32_t)fd, ready[1] };
        close_all_but(keep, 2);
        int32_t listener = (int32_t)fd;
        port_spec port = { .addr = LC_INADDR_LOOPBACK, .host_port = (uint16_t)*front, .box_port = (uint16_t)box_port,
                           .udp = true };
        relay_run(&listener, &port, 1, -1, ready[1], flow_ms);
    }
    lc_kernel_close_file(ready[1]);
    lc_kernel_close_file((int32_t)fd);
    char byte = 0;
    bool said = pid > 0 && unit_ready(ready[0], POLLIN) && lc_kernel_read_bytes(ready[0], &byte, 1) == 1 && byte == 'R';
    lc_kernel_close_file(ready[0]);
    return said ? pid : -1;
}

/* Kill the relay: how it ended, by that kill alone where no call it made
 * was one its filter has not. */
static void unit_relay_end(lc_sysret pid) {
    (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
    int32_t status = 0;
    if (lc_kernel_wait_for_child((int32_t)pid, &status, 0) == pid)
        put((status & 0x7f) == SIGKILL ? "ended by SIGKILL, and by nothing before it\n"
                                       : (status & 0x7f) == LC_SIGSYS ? "ended by its filter\n" : "ended otherwise\n");
}

static int unit_relay_udp(void) {
    int32_t box = unit_udp(0);
    if (box < 0)
        die("unit: cannot bind a UDP socket of loopback's");
    int box_port = relay_port_of(box), front_port = 0;
    /* a flow the box did not answer lasts 300 ms, one it did 3 s */
    static const int64_t quick[2] = { 300, 3000 };
    lc_sysret pid = unit_udp_relay(box_port, quick, &front_port);
    if (pid < 0) {
        put("the relay did not say it was ready\n");
        return 1;
    }
    put("ready\n");
    char seccomp[16], nnp[16];
    unit_status_field((int)pid, "Seccomp", seccomp, sizeof(seccomp));
    unit_status_field((int)pid, "NoNewPrivs", nnp, sizeof(nnp));
    put("seccomp ");
    put(seccomp);
    put(", no_new_privs ");
    put(nnp);
    put("\n");

    /* a client, whose datagram the box gets from its own loopback, and whose
     * socket takes the answer from the host's port alone */
    static char buf[65536];
    lc_socket_address from = { 0 };
    int32_t a = unit_udp_client(front_port), b = unit_udp_client(front_port);
    if (a < 0 || b < 0)
        die("unit: cannot make a client of UDP");
    uint16_t a_port = unit_udp_from(box, a, "ping");
    if (a_port)
        put("ping came through, from the box's loopback\n");
    lc_socket_address back = lc_socket_address_create(127, 0, 0, 1, a_port);
    if (lc_socket_send_to(box, "pong", 4, &back).error == 0 && unit_datagram(a, buf, sizeof(buf), &from) == 4 &&
        lc_bytes_compare(buf, "pong", 4) == 0)
        put("pong came back, from the host's port\n");

    /* a second client is a flow of its own, and the first keeps its own */
    uint16_t b_port = unit_udp_from(box, b, "two");
    if (b_port && b_port != a_port)
        put("a second client has a flow of its own\n");
    if (a_port && unit_udp_from(box, a, "again") == a_port)
        put("a client's next datagram goes by its flow\n");

    /* the longest datagram there is, both ways, in a pattern that a byte out
     * of its place breaks */
    const size_t longest = 65507;
    for (size_t i = 0; i < longest; i++)
        buf[i] = (char)(i % 251);
    lc_sysret n = lc_kernel_write_bytes(a, buf, longest) == (lc_sysret)longest
        ? unit_datagram(box, buf, sizeof(buf), &from) : -1;
    bool same = n == (lc_sysret)longest;
    for (size_t i = 0; same && i < longest; i++)
        same = buf[i] == (char)(i % 251);
    same = same && !lc_socket_send_to(box, buf, longest, &back).error;
    for (size_t i = 0; same && i < longest; i++)
        buf[i] = 0;
    same = same && unit_datagram(a, buf, sizeof(buf), &from) == (lc_sysret)longest;
    for (size_t i = 0; same && i < longest; i++)
        same = buf[i] == (char)(i % 251);
    if (same)
        put("65507 bytes came through in one datagram, both ways\n");

    /* the second client's flow, which the box never answered, ends first;
     * the first's lasts, and ends in its own time */
    unit_sleep_ms(1500);
    uint16_t b_again = unit_udp_from(box, b, "late"), a_again = unit_udp_from(box, a, "late");
    if (b_again && b_again != b_port && a_again == a_port)
        put("a flow the box did not answer ended, and one it answered lasted\n");
    (void)lc_socket_send_to(box, "ok", 2, &back);
    (void)unit_datagram(a, buf, sizeof(buf), &from);
    unit_sleep_ms(3500);
    a_again = unit_udp_from(box, a, "later");
    if (a_again && a_again != a_port)
        put("and the one it answered ended in its own time\n");

    /* a box's port where nothing is: the flow ends, and the relay goes on */
    a_port = a_again;
    lc_kernel_close_file(box);
    (void)lc_kernel_write_bytes(a, "lost", 4);
    unit_sleep_ms(300);
    box = unit_udp(box_port);
    uint16_t after = box >= 0 ? unit_udp_from(box, a, "after") : 0;
    if (after && after != a_port)
        put("a port where nothing is: the flow ended, and the next datagram has another\n");
    unit_relay_end(pid);
    lc_kernel_close_file(a);
    lc_kernel_close_file(b);

    /* RELAY_FLOWS clients at once, by the times of lightbox's own; one more
     * ends the flow that would end soonest, the first's, and no other */
    pid = unit_udp_relay(box_port, NULL, &front_port);
    static int32_t clients[RELAY_FLOWS + 1];
    static uint16_t seen[RELAY_FLOWS + 1];
    bool all = pid > 0;
    for (int i = 0; all && i <= RELAY_FLOWS; i++) {
        clients[i] = unit_udp_client(front_port);
        all = clients[i] >= 0 && (seen[i] = unit_udp_from(box, clients[i], "hello")) != 0;
        for (int j = 0; all && j < i; j++)
            all = seen[j] != seen[i];
    }
    if (all)
        put("a client more than the flows has one, in the place of another\n");
    if (all && unit_udp_from(box, clients[RELAY_FLOWS], "still") == seen[RELAY_FLOWS] &&
        unit_udp_from(box, clients[RELAY_FLOWS - 1], "still") == seen[RELAY_FLOWS - 1] &&
        unit_udp_from(box, clients[0], "back") != seen[0])
        put("the flow that ended is the first's, which would have ended soonest\n");
    if (pid > 0)
        unit_relay_end(pid);
    return 0;
}

/* ─── The relay of a box's login at its proxy (ROADMAP N.8) ─────────────── */

#define UNIT_LOGIN "dXNlcjpwYXNz"      /* user:pass */

static int unit_proxyhead(const char *path) {
    /* no more than the relay reads before it has the end of a head */
    static uint8_t in[PROXY_HEAD_MAX], out[PROXY_OUT_MAX];
    lc_sysret fd = streq(path, "-") ? 0 : lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        die2("unit: cannot open ", path);
    size_t len = 0;
    for (lc_sysret n = 1; n > 0 && len < sizeof(in); ) {
        n = lc_kernel_read_bytes((int32_t)fd, in + len, sizeof(in) - len);
        if (n < 0)
            die2("unit: cannot read ", path);
        len += (size_t)n;
    }
    proxy_head h = proxy_head_read(in, (uint32_t)len, UNIT_LOGIN, out);
    char a[24], b[24];
    switch (h.kind) {
        case PROXY_MORE:
            put("more\n");
            return 0;
        case PROXY_REFUSED:
            fmt_int(a, h.status);
            put("refused ");
            put(a);
            put_line(": ", h.why);
            return 0;
        case PROXY_TUNNEL:
        case PROXY_REQUEST:
            fmt_int(a, (int)h.head);
            fmt_int(b, (int)h.body);
            put(h.kind == PROXY_TUNNEL ? "tunnel " : "request ");
            put(a);
            if (h.kind == PROXY_REQUEST) {
                put(" body ");
                put(b);
            }
            put("\n");
            lc_print_string(STDOUT, (const char *)out, h.out);
            return 0;
    }
    return 1;
}

static int unit_proxylogin(const char *path) {
    char b64[PROXY_LOGIN_B64 + 1];
    const char *why = proxy_login_read(path, b64);
    if (why) {
        put_line("refused: ", why);
        return 1;
    }
    put_line("login ", b64);
    return proxy_login_b64_ok(b64) ? 0 : 1;
}

/* What fd sends until it is quiet for quiet_ms, or ends, up to max bytes:
 * how many, with *ended where it ended. */
static size_t unit_gather(int32_t fd, char *buf, size_t max, int quiet_ms, bool *ended) {
    size_t got = 0;
    *ended = false;
    while (got < max) {
        lc_pollfd one = { .fd = fd, .events = POLLIN, .revents = 0 };
        lc_timespec limit = { .seconds = quiet_ms / 1000, .nanoseconds = (int64_t)(quiet_ms % 1000) * 1000000 };
        if (lc_kernel_ppoll(&one, 1, &limit, NULL, 0) != 1)
            break;
        lc_sysret n = lc_kernel_read_bytes(fd, buf + got, max - got);
        if (n <= 0) {
            *ended = true;
            break;
        }
        got += (size_t)n;
    }
    return got;
}

static bool unit_same(const char *got, size_t len, const char *want) {
    size_t n = lc_string_length(want);
    return len == n && lc_bytes_compare(got, want, n) == 0;
}

/* What came, said where it is not what was looked for */
static void unit_said(const char *what, const char *got, size_t len) {
    put(what);
    put(": [");
    for (size_t i = 0; i < len; i++) {
        char c = got[i];
        if (c == '\r')
            put("\\r");
        else if (c == '\n')
            put("\\n");
        else
            lc_print_char(STDOUT, c);
    }
    put("]\n");
}

/* A connection the stand-in proxy takes, or -1 when none comes within ms */
static int32_t unit_proxy_take(int32_t listener, int ms) {
    lc_pollfd one = { .fd = listener, .events = POLLIN, .revents = 0 };
    lc_timespec limit = { .seconds = ms / 1000, .nanoseconds = (int64_t)(ms % 1000) * 1000000 };
    if (lc_kernel_ppoll(&one, 1, &limit, NULL, 0) != 1)
        return -1;
    lc_result accepted = lc_socket_accept_flags(listener, NULL, NULL, 0);
    return accepted.error ? -1 : (int32_t)accepted.value;
}

static int unit_proxyrelay(void) {
    lc_sysret proxy = relay_listen(LC_INADDR_LOOPBACK, 0, false);
    lc_sysret front = relay_listen(LC_INADDR_LOOPBACK, 0, false);
    int32_t ready[2];
    if (proxy < 0 || front < 0 || lc_kernel_create_pipe(ready, O_CLOEXEC) < 0)
        die("unit: cannot listen on loopback");
    int proxy_port = relay_port_of((int32_t)proxy), front_port = relay_port_of((int32_t)front);
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        lc_kernel_close_file(ready[0]);
        lc_kernel_close_file((int32_t)proxy);
        int32_t keep[2] = { (int32_t)front, ready[1] };
        close_all_but(keep, 2);
        static char login[] = UNIT_LOGIN;
        proxy_relay_run((int32_t)front, LC_INADDR_LOOPBACK, (uint16_t)proxy_port, login, ready[1]);
    }
    lc_kernel_close_file(ready[1]);
    lc_kernel_close_file((int32_t)front);
    char byte = 0;
    if (pid < 0 || !unit_ready(ready[0], POLLIN) || lc_kernel_read_bytes(ready[0], &byte, 1) != 1 || byte != 'R') {
        put("the relay did not say it was ready\n");
        return 1;
    }
    put("ready\n");
    char seccomp[16], nnp[16];
    unit_status_field((int)pid, "Seccomp", seccomp, sizeof(seccomp));
    unit_status_field((int)pid, "NoNewPrivs", nnp, sizeof(nnp));
    put("seccomp ");
    put(seccomp);
    put(", no_new_privs ");
    put(nnp);
    put("\n");
    static char buf[65536];
    bool ended;
    size_t n;

    /* a request with a body, the box's own login and a second request after
     * it: the proxy has the head with the relay's login, the body, and no
     * more */
    int32_t client = unit_connect(front_port);
    static const char asked[] = "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n"
                                "Proxy-Authorization: Basic Ym94OmJveA==\r\nConnection: keep-alive\r\n"
                                "Content-Length: 4\r\n\r\nbodyGET http://smuggled.test/ HTTP/1.1\r\n\r\n";
    int32_t server = client >= 0 && lc_kernel_write_bytes(client, asked, sizeof(asked) - 1) == (lc_sysret)(sizeof(asked) - 1)
                     ? unit_proxy_take((int32_t)proxy, 5000) : -1;
    n = server >= 0 ? unit_gather(server, buf, sizeof(buf), 500, &ended) : 0;
    if (unit_same(buf, n, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n"
                          "Proxy-Authorization: Basic " UNIT_LOGIN "\r\nConnection: close\r\n\r\nbody"))
        put("a request: its head with the relay's login, its body, and nothing after it\n");
    else
        unit_said("the proxy had", buf, n);
    static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    if (server >= 0 && lc_kernel_write_bytes(server, answer, sizeof(answer) - 1) == (lc_sysret)(sizeof(answer) - 1))
        lc_kernel_close_file(server);
    n = client >= 0 ? unit_gather(client, buf, sizeof(buf), 2000, &ended) : 0;
    if (unit_same(buf, n, answer) && ended)
        put("its answer came back, and its end\n");
    else
        unit_said("the box had", buf, n);
    if (client >= 0)
        lc_kernel_close_file(client);

    /* a CONNECT, and what the box sent after it, which waits for the 200 */
    client = unit_connect(front_port);
    static const char tunnel[] = "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\nhello";
    server = client >= 0 && lc_kernel_write_bytes(client, tunnel, sizeof(tunnel) - 1) == (lc_sysret)(sizeof(tunnel) - 1)
             ? unit_proxy_take((int32_t)proxy, 5000) : -1;
    n = server >= 0 ? unit_gather(server, buf, sizeof(buf), 500, &ended) : 0;
    if (unit_same(buf, n, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n"
                          "Proxy-Authorization: Basic " UNIT_LOGIN "\r\n\r\n"))
        put("a CONNECT: its head with the relay's login, and nothing of the box's before the proxy answered\n");
    else
        unit_said("the proxy had", buf, n);
    static const char open[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    if (server >= 0 && lc_kernel_write_bytes(server, open, sizeof(open) - 1) == (lc_sysret)(sizeof(open) - 1)) {
        n = unit_gather(server, buf, sizeof(buf), 500, &ended);
        if (unit_same(buf, n, "hello"))
            put("then what the box had sent came through\n");
        else
            unit_said("the proxy had", buf, n);
        (void)lc_kernel_write_bytes(server, "world", 5);
        (void)lc_socket_shutdown(server, LC_SHUT_WRITE);
    }
    n = client >= 0 ? unit_gather(client, buf, sizeof(buf), 2000, &ended) : 0;
    if (unit_same(buf, n, "HTTP/1.1 200 Connection established\r\n\r\nworld") && ended)
        put("and the proxy's answer and bytes came back, and its end\n");
    else
        unit_said("the box had", buf, n);
    if (client >= 0)
        lc_kernel_close_file(client);
    if (server >= 0)
        lc_kernel_close_file(server);

    /* a CONNECT the proxy refuses, on a connection it keeps: the bytes the
     * box sent after it never come */
    client = unit_connect(front_port);
    static const char refused[] = "CONNECT example.test:25 HTTP/1.1\r\n\r\nGET http://smuggled.test/ HTTP/1.1\r\n\r\n";
    server = client >= 0 && lc_kernel_write_bytes(client, refused, sizeof(refused) - 1) == (lc_sysret)(sizeof(refused) - 1)
             ? unit_proxy_take((int32_t)proxy, 5000) : -1;
    n = server >= 0 ? unit_gather(server, buf, sizeof(buf), 300, &ended) : 0;
    static const char no[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    if (server >= 0 && lc_kernel_write_bytes(server, no, sizeof(no) - 1) == (lc_sysret)(sizeof(no) - 1)) {
        size_t more = unit_gather(server, buf + n, sizeof(buf) - n, 500, &ended);
        if (more == 0 && unit_same(buf, n, "CONNECT example.test:25 HTTP/1.1\r\nProxy-Authorization: Basic " UNIT_LOGIN "\r\n\r\n"))
            put("a refused CONNECT: what the box sent after it never came\n");
        else
            unit_said("the proxy had", buf, n + more);
    }
    n = client >= 0 ? unit_gather(client, buf, sizeof(buf), 500, &ended) : 0;
    if (unit_same(buf, n, no))
        put("and the refusal came back\n");
    else
        unit_said("the box had", buf, n);
    if (client >= 0)
        lc_kernel_close_file(client);
    n = server >= 0 ? unit_gather(server, buf, sizeof(buf), 2000, &ended) : 0;
    if (n == 0 && ended)
        put("the box's end closed it\n");
    if (server >= 0)
        lc_kernel_close_file(server);

    /* what the relay refuses itself, with no connection to the proxy */
    static const char *const own[] = { "TRACE http://example.test/ HTTP/1.1\r\n\r\n",
                                       "GET http://example.test/ HTTP/1.1\nHost: example.test\n\n",
                                       "POST http://example.test/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" };
    static const char *const status[] = { "HTTP/1.1 405 ", "HTTP/1.1 400 ", "HTTP/1.1 501 " };
    for (size_t i = 0; i < 3; i++) {
        client = unit_connect(front_port);
        size_t len = lc_string_length(own[i]);
        n = client >= 0 && lc_kernel_write_bytes(client, own[i], len) == (lc_sysret)len
            ? unit_gather(client, buf, sizeof(buf), 2000, &ended) : 0;
        int32_t none = unit_proxy_take((int32_t)proxy, 300);
        if (none < 0 && ended && n > 13 && lc_bytes_compare(buf, status[i], 13) == 0) {
            put("refused by the relay, with ");
            lc_print_string(STDOUT, status[i] + 9, 3);
            put(", and the proxy asked nothing\n");
        } else {
            unit_said("the box had", buf, n);
        }
        if (none >= 0)
            lc_kernel_close_file(none);
        if (client >= 0)
            lc_kernel_close_file(client);
    }

    /* the relay still runs, and ends by this kill alone */
    (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
    int32_t wstatus = 0;
    if (lc_kernel_wait_for_child((int32_t)pid, &wstatus, 0) == pid)
        put((wstatus & 0x7f) == SIGKILL ? "ended by SIGKILL, and by nothing before it\n"
                                        : (wstatus & 0x7f) == LC_SIGSYS ? "ended by its filter\n" : "ended otherwise\n");
    return 0;
}

/* A child for the monitor to clone: it waits to be killed. */
static int unit_sleeper(void *arg) {
    (void)arg;
    for (;;) {
        lc_timespec long_time = { .seconds = 3600, .nanoseconds = 0 };
        lc_kernel_sleep(&long_time);
    }
    return 0;
}

/* What the monitor saw, into the file that the name is (ROADMAP M.1): the
 * exit code of its child, and the descriptors it holds. */
static bool unit_monitor_ended(struct monitor_end *end) {
    const char *record = end->name;
    char text[256], digits[16];
    bool cut = false;
    fmt_int(digits, lc_wait_status_exit_code(end->status));
    size_t pos = str_append(text, 0, "status ", sizeof(text), &cut);
    pos = str_append(text, pos, digits, sizeof(text), &cut);
    if (end->expired)
        pos = str_append(text, pos, " expired", sizeof(text), &cut);
    pos = str_append(text, pos, " fds", sizeof(text), &cut);
    lc_sysret dir = lc_kernel_open_file("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    char buf[2048];
    lc_sysret n = dir < 0 ? -1 : lc_kernel_read_directory((int32_t)dir, buf, sizeof(buf));
    for (lc_sysret at = 0; n > 0 && at < n; ) {
        uint16_t reclen;
        lc_bytes_copy(&reclen, buf + at + 16, sizeof(reclen));
        if (reclen == 0)
            break;
        const char *entry = buf + at + 19;
        at += reclen;
        int fd;
        if (entry[0] == '.' || !parse_int_in(entry, 0, 1 << 20, &fd) || fd == (int)dir)
            continue;
        pos = str_append(text, pos, " ", sizeof(text), &cut);
        pos = str_append(text, pos, entry, sizeof(text), &cut);
    }
    str_append(text, pos, "\n", sizeof(text), &cut);
    (void)lc_file_write_all(record, text, lc_string_length(text));
    return false;
}

static int unit_init_child(void *arg) {
    const struct child_args *ca = (const struct child_args *)arg;
    init_begin(ca);
    return init_ends(ca, init_main(ca));
}

/* Give init five seconds to end. */
static bool unit_init_ended(struct init_link *link, lc_wait_status *status) {
    for (int i = 0; i < 100; i++) {
        if (child_ended(link->pid, status)) {
            link->pid = -1;
            return true;
        }
        lc_timespec nap = { .seconds = 0, .nanoseconds = 50000000 };
        lc_kernel_sleep(&nap);
    }
    return false;
}

static void unit_close(int32_t *fd) {
    lc_kernel_close_file(*fd);
    *fd = -1;
}

/* What the log says now, without its stamps: console.log.1, then the log */
static void put_log(const char *log) {
    char older[MAX_PATH];
    struct log_filter f;
    log_filter_start(&f, NULL, false);
    if (LC_FORMAT(older, sizeof(older), log, ".1").error)
        return;
    const char *paths[2] = { older, log };
    for (int i = 0; i < 2; i++) {
        lc_sysret fd = lc_kernel_open_file(paths[i], O_RDONLY | O_CLOEXEC, 0);
        static char in[4096], out[4096 + LOG_STAMP_LEN];
        for (lc_sysret n; fd >= 0 && (n = lc_kernel_read_retry((int32_t)fd, in, sizeof(in))) > 0; )
            (void)lc_kernel_write_all(STDOUT, out, log_filter_feed(&f, in, (size_t)n, out));
        if (fd >= 0)
            lc_kernel_close_file((int32_t)fd);
    }
    char rest[LOG_STAMP_LEN];
    (void)lc_kernel_write_all(STDOUT, rest, log_filter_end(&f, rest));
}

static void put_pid(int pid) {
    char buf[16];
    fmt_int(buf, pid);
    put(buf);
    put("\n");
}

static void unit_init(const char *how, bool confined, int seconds, const char *script, const char *log,
                      int grace) {
    int32_t signal_fd = hold_signals();
    if (signal_fd < 0)
        die("unit: cannot hold signals back");

    int32_t null_fd = -1, log_fd = -1, exit_fd = -1;
    if (log && !open_container_streams(log, &null_fd, &log_fd))
        die2("unit: cannot open ", log);
    const char *exit_record = env_get(caller_env, "UNIT_EXIT");
    if (exit_record && (exit_fd = open_exit_record(exit_record)) < 0)
        die2("unit: cannot open ", exit_record);

    struct init_link link = INIT_LINK_NONE;
    struct child_args ca = {
        .starter_signals = signal_fd,
        .null_fd = null_fd,
        .log_fd = log_fd,
        .relay_fd = -1, .host_mnt_fd = -1,
        .exit_fd = exit_fd,
        .name = "unit",
        .root = "/",
        .hook = script,
        .stop_grace = grace,
        .privileged = !confined,
    };
    const char *failed = init_spawn(&link, &ca, CLONE_NEWPID, unit_init_child);
    close_container_streams(&null_fd, &log_fd);
    if (exit_fd >= 0)
        lc_kernel_close_file(exit_fd);
    if (failed) {
        init_abandon(&link);
        die2("unit: ", failed);
    }
    put_number("init", link.pid);

    bool ends_by_itself = false;
    bool ready = false;
    struct start_report report = { 0, 0 };
    int stop_signal = 0;

    if (streq(how, "late-first-byte")) {
        /* the command is still setting up the cgroup and the network: init
         * must not have built anything, let alone say that it is ready */
        if (await_report(link.report_rd, signal_fd, 1, &report, &stop_signal) == AWAIT_TIMEOUT)
            put("init waits\n");
        else
            put("init went ahead\n");
    }

    if (streq(how, "no-first-byte")) {
        unit_close(&link.go_wr);
        ends_by_itself = true;
    } else {
        if (streq(how, "deaf")) {
            unit_close(&link.report_rd);
            ends_by_itself = true;
        }
        if (!init_go(&link))
            put("the first byte could not be sent\n");
    }

    if (link.report_rd >= 0 && link.go_wr >= 0) {
        switch (await_report(link.report_rd, signal_fd, 5, &report, &stop_signal)) {
            case AWAIT_REPORT:
                ready = report.what == START_READY;
                put(ready ? "ready\n" : "a report that is not START_READY\n");
                break;
            case AWAIT_CLOSED:
                put("closed\n");
                ends_by_itself = true;
                break;
            case AWAIT_TIMEOUT:
                put("not ready within 5 seconds\n");
                break;
            case AWAIT_SIGNAL:
                put_number("signal", stop_signal);
                init_abandon(&link);
                put("abandoned\n");
                return;
            case AWAIT_FAILED:
            default:
                put("the wait failed\n");
                break;
        }
    }

    if (ready && streq(how, "no-second-byte")) {
        unit_close(&link.go_wr);
        ends_by_itself = true;
    } else if (ready) {
        if (!init_go(&link))
            put("the second byte could not be sent\n");
        switch (await_report(link.report_rd, signal_fd, seconds, &report, &stop_signal)) {
            case AWAIT_REPORT:
                if (report.what == START_HOOK_DONE)
                    put_number("hook", report.status);
                else
                    put("a report that is not START_HOOK_DONE\n");
                ends_by_itself = report.status != 0;
                break;
            case AWAIT_CLOSED:
                put("closed\n");
                ends_by_itself = true;
                break;
            case AWAIT_TIMEOUT:
                put("hook-timeout\n");
                break;
            case AWAIT_SIGNAL:
                put_number("signal", stop_signal);
                init_abandon(&link);
                put("abandoned\n");
                return;
            case AWAIT_FAILED:
            default:
                put("the wait failed\n");
                break;
        }
    }

    if (streq(how, "leave") && !ends_by_itself) {
        init_link_close(&link);
        put("left\n");
        return;
    }

    if (!ends_by_itself) {
        lc_kernel_send_signal(link.pid, SIGTERM);
        put("sent SIGTERM\n");
    }
    lc_wait_status status;
    if (unit_init_ended(&link, &status))
        put_number("init-exit", lc_wait_status_exit_code(&status));
    else
        put("init-stays\n");
    init_abandon(&link);
}

/* One look at the new root from inside it. */
static void unit_probe(const char *probe) {
    size_t len = lc_string_length(probe);
    put(probe);
    if (lc_string_starts_with(probe, len, "cat:", 4)) {
        static char text[512];
        put(" = ");
        put(read_file(probe + 4, text, sizeof(text)) >= 0 ? text : "(cannot be read)\n");
    } else if (lc_string_starts_with(probe, len, "write:", 6)) {
        lc_sysret fd = lc_kernel_open_file(probe + 6, O_WRONLY | O_CREAT, 0644);
        put(fd >= 0 ? " = written\n" : " = refused\n");
        if (fd >= 0)
            lc_kernel_close_file((int32_t)fd);
    } else if (lc_string_starts_with(probe, len, "ls:", 3)) {
        put(" =\n");
        lc_sysret fd = lc_kernel_open_file(probe + 3, O_RDONLY | O_DIRECTORY, 0);
        static char entries[4096];
        for (;;) {
            lc_sysret n = fd < 0 ? 0 : lc_kernel_read_directory((int32_t)fd, entries, sizeof(entries));
            if (n <= 0)
                break;
            for (lc_sysret pos = 0; pos < n; ) {
                uint16_t reclen;
                lc_bytes_copy(&reclen, entries + pos + 16, sizeof(reclen));
                const char *name = entries + pos + 19;
                if (!streq(name, ".") && !streq(name, "..")) {
                    put("  ");
                    put(name);
                    put("\n");
                }
                if (reclen == 0)
                    break;
                pos += reclen;
            }
        }
        if (fd >= 0)
            lc_kernel_close_file((int32_t)fd);
    } else {
        put(" is not a probe\n");
    }
}

static void put_int(int number) {
    char buf[16];
    fmt_int(buf, number);
    put(buf);
}

/* What the process that run_sealed returns in is running from. */
static void unit_report_sealed(int argc, char **argv) {
    static char link[256];
    lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, "/proc/self/exe", link, sizeof(link) - 1);
    link[n > 0 ? n : 0] = '\0';
    put("exe ");
    put(link);
    put("\n");

    lc_sysret fd = lc_kernel_open_file("/proc/self/exe", O_RDONLY | O_CLOEXEC, 0);
    lc_sysret seals = fd >= 0 ? lc_kernel_fcntl((int32_t)fd, F_GET_SEALS, 0) : -1;
    if (fd >= 0)
        lc_kernel_close_file((int32_t)fd);
    /* the seals as the kernel numbers them, for the case to compare with what it expects:
     * 1 no more seals, 2 no shrinking, 4 no growing, 8 no writing */
    put("seals ");
    if (seals >= 0)
        put_int((int)seals);
    else
        put("none");
    put("\n");

    lc_statfs fs;
    put(lc_kernel_statfs("/proc/self/exe", &fs) >= 0 && (fs.flags & ST_RDONLY) ? "mount read-only\n" : "mount writable\n");
    put(runs_sealed() ? "sealed yes\n" : "sealed no\n");

    static char name[64];
    if (read_file("/proc/self/comm", name, sizeof(name)) > 0) {
        put("name ");
        put(name);
    }
    put("words");
    for (int i = 2; i < argc; i++) {
        put(" [");
        put(argv[i]);
        put("]");
    }
    put("\n");
    const char *kept = env_get(caller_env, "KEPT");
    put("kept ");
    put(kept ? kept : "(not in the environment)");
    put("\n");

    /* the binary this process runs, as another process would reach it */
    fd = lc_kernel_open_file("/proc/self/exe", O_WRONLY, 0);
    if (fd < 0) {
        put("write refused at open\n");
    } else {
        put(lc_kernel_write_bytes((int32_t)fd, "x", 1) == 1 ? "write DONE\n" : "write refused\n");
        lc_kernel_close_file((int32_t)fd);
    }
}

/* exec's own parsing and resolving, with the account files where the case
 * put them instead of in a container. */
static void unit_request(int argc, char **argv, struct exec_request *req, struct identity *id) {
    static const char *const shell[] = { "/bin/sh", NULL };
    int command = parse_exec_options(argc, argv, 4, req);
    req->argv = command < argc ? (const char *const *)(uintptr_t)(argv + command) : shell;
    request_term(req);
    resolve_identity(req, argv[2], argv[3], id);
}

/* "unit tar": the archive into a file, hashed and counted on its way */
struct unit_tar_sink {
    int32_t    fd;
    lc_sha256_context hash;
    uint64_t   bytes;
};

static int unit_tar_write(void *to, const void *data, size_t len) {
    struct unit_tar_sink *sink = to;
    lc_sha256_add(&sink->hash, data, len);
    sink->bytes += len;
    return lc_kernel_write_all(sink->fd, data, len) < 0 ? -1 : 0;
}

/* "unit untar": the archive from a file, in pieces of no more than a length.
 * "unit untar-held": the same, and the first read, which is made in the
 * process that unpacks once it is held to what unpacking needs (ROADMAP
 * I.12), looks at that: with "descriptors", how many it has open of the
 * first 1024, which statx, one of its calls, tells, and the archive cannot
 * be read unless they are three; with "call", a call that the reader never
 * makes, getpid, which its filter ends it at. */
struct unit_tar_source {
    int32_t  fd;
    uint32_t piece;
    int      probe;     /* 0, or 1 descriptors, 2 a call */
    bool     probed;
};

/* set by "untar-held" for "untar" */
static struct unit_tar_source *unit_source;

static int64_t unit_tar_read(void *from, void *data, size_t len) {
    struct unit_tar_source *source = from;
    if (source->probe && !source->probed) {
        source->probed = true;
        if (source->probe == 2)
            (void)lc_kernel_get_process_id();
        int open = 0;
        for (int32_t fd = 0; fd < 1024; fd++) {
            lc_file_info st;
            if (!lc_file_stat_fd(fd, &st).error)
                open++;
        }
        if (open != 3)
            return -1;
    }
    return lc_kernel_read_retry(source->fd, data, source->piece && source->piece < len ? source->piece : len);
}

/* "unit json-read" and the two beside it: a file's text, checked, or the refusal said and status 1 */
static char unit_json_bytes[JSON_TEXT_MAX + 1];
static char unit_json_string[65536];

static json_value unit_json_root(const char *path) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY, 0);
    if (fd < 0)
        die2("unit: cannot open ", path);
    lc_sysret len = lc_kernel_read_all((int32_t)fd, unit_json_bytes, sizeof(unit_json_bytes));
    if (len < 0)
        die2("unit: cannot read ", path);
    json_value root;
    json_refusal why;
    if (json_check(unit_json_bytes, (size_t)len, &root, &why) != 0) {
        char line[16], column[16];
        fmt_int(line, (int)why.line);
        fmt_int(column, (int)why.column);
        put("refused: ");
        put(line);
        put(":");
        put(column);
        put(": ");
        put(why.why ? why.why : "(no reason given)");
        put("\n");
        lc_kernel_exit(1);
    }
    return root;
}

static const char *unit_json_kind(json_value v) {
    switch (json_kind_of(v)) {
    case JSON_NULL:   return "null";
    case JSON_FALSE:  return "false";
    case JSON_TRUE:   return "true";
    case JSON_NUMBER: return "number";
    case JSON_STRING: return "string";
    case JSON_ARRAY:  return "array";
    case JSON_OBJECT: return "object";
    }
    return "(no kind)";
}

static void unit_json_put(json_value v) {
    json_kind kind = json_kind_of(v);
    put(unit_json_kind(v));
    if (kind == JSON_STRING) {
        put(" ");
        put(json_text(v, unit_json_string, sizeof(unit_json_string)) < 0 ? "(cannot be given)" : unit_json_string);
    } else if (kind == JSON_NUMBER) {
        uint64_t whole;
        put(" ");
        (void)lc_kernel_write_all(STDOUT, v.text, v.len);
        if (json_whole(v, &whole)) {
            /* and the number it took is the one that is written */
            char digits[24];
            int at = (int)sizeof(digits);
            digits[--at] = '\0';
            do { digits[--at] = (char)('0' + whole % 10); whole /= 10; } while (whole);
            size_t len = sizeof(digits) - 1 - (size_t)at;
            put(len != v.len || lc_bytes_compare(digits + at, v.text, len) != 0 ? " whole, but another number"
                                                                                : " whole");
        }
    } else if (kind == JSON_ARRAY || kind == JSON_OBJECT) {
        put(" ");
        put_int64((int64_t)json_count(v));
        json_item item;
        for (bool more = json_first(v, &item); more; more = json_next(&item)) {
            put("  ");
            if (item.named) {
                put(json_text(item.name, unit_json_string, sizeof(unit_json_string)) < 0 ? "(cannot be given)"
                                                                                         : unit_json_string);
                put(": ");
            }
            put_line("", unit_json_kind(item.value));
        }
        return;
    }
    put("\n");
}

int main(int argc, char **argv, char **envp) {
    caller_argv = argv;
    caller_env = envp;
    if (argc >= 3 && streq(argv[1], "run")) {
        put_result(run_cmd(argv[2], (const char *const *)(argv + 2)));
        return 0;
    }
    if (argc >= 3 && streq(argv[1], "quiet")) {
        put_result(run_cmd_quiet(argv[2], (const char *const *)(argv + 2)));
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "capture")) {
        static char captured[4096];
        int size = number_arg(argv[2]);
        if (size < 1 || size > (int)sizeof(captured))
            die("unit: capture size must be 1 to 4096");
        put_result(run_cmd_capture(argv[3], (const char *const *)(argv + 3), captured, (size_t)size));
        put("captured ");
        put(captured);
        put("\n");
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "input")) {
        int before = open_descriptors();
        put_result(run_cmd_input(argv[3], (const char *const *)(argv + 3), argv[2], false));
        put_number("left open", open_descriptors() - before);
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "subid")) {
        static subid_range uids[SUBID_RANGES_MAX], gids[SUBID_RANGES_MAX];
        static uint32_t taken[64][2];
        int line = 0, nu, ng;
        nu = subid_ranges(argv[2], USERNS_OWNER, uids, SUBID_RANGES_MAX, &line);
        if (nu < 0) {
            put_number("bad uid line", line);
            return 0;
        }
        ng = subid_ranges(argv[3], USERNS_OWNER, gids, SUBID_RANGES_MAX, &line);
        if (ng < 0) {
            put_number("bad gid line", line);
            return 0;
        }
        for (int i = 0; i < nu; i++) {
            char s[11], c[11];
            format_u32(s, uids[i].start);
            format_u32(c, uids[i].count);
            put("uid range ");
            put(s);
            put_line(" ", c);
        }
        int ntaken = 0;
        for (int i = 4; i < argc && ntaken < 64; i++, ntaken++) {
            char *colon = argv[i];
            while (*colon && *colon != ':') colon++;
            if (!*colon)
                die("unit: subid ... <uid>:<gid>");
            *colon = '\0';
            if (!parse_u32_text(argv[i], &taken[ntaken][0]) || !parse_u32_text(colon + 1, &taken[ntaken][1]))
                die("unit: subid ... <uid>:<gid>");
        }
        uint32_t u = 0, g = 0;
        const char *why = userns_choose(uids, nu, gids, ng, (const uint32_t (*)[2])taken, ntaken, &u, &g);
        if (why) {
            put_line("none: ", why);
        } else {
            char su[11], sg[11];
            format_u32(su, u);
            format_u32(sg, g);
            put("chose ");
            put(su);
            put_line(" ", sg);
        }
        return 0;
    }
    if (argc == 3 && streq(argv[1], "userns-start")) {
        uint32_t start = 0;
        if (userns_start_ok(argv[2], &start)) {
            char s[11];
            format_u32(s, start);
            put_line("ok ", s);
        } else {
            put("refused\n");
        }
        return 0;
    }
    if (argc == 6 && streq(argv[1], "volume-maps")) {
        uint32_t ids[4];
        for (int i = 0; i < 4; i++)
            if (!parse_u32_text(argv[2 + i], &ids[i]))
                die2("unit: not a number: ", argv[2 + i]);
        lc_id_range uids, gids;
        if (!volume_maps(ids[0], ids[1], ids[2], ids[3], &uids, &gids)) {
            put("plain\n");
            return 0;
        }
        put_map_line("uid_map ", &uids);
        put_map_line("gid_map ", &gids);
        return 0;
    }
    if (argc == 5 && streq(argv[1], "userns-volume")) {
        uint32_t uid_start, gid_start;
        static volume_spec spec;
        if (!parse_u32_text(argv[2], &uid_start) || !parse_u32_text(argv[3], &gid_start))
            die("unit: a first uid and gid are numbers");
        if (parse_volume_spec(argv[4], &spec) != NULL)
            die2("unit: not a volume: ", argv[4]);
        struct volume_mount vol;
        const char *wrong = open_userns_volume(&spec, uid_start, gid_start, &vol);
        if (wrong) {
            put_line("refused: ", wrong);
            return 0;
        }
        int rc = attach_tree(vol.tree, spec.dst);
        if (rc < 0) {
            char digits[16];
            fmt_int(digits, -rc);
            put_line("not attached, errno ", digits);
            return 1;
        }
        put("attached\n");
        return 0;
    }
    if (argc == 4 && streq(argv[1], "owner")) {
        port_owner owner = port_owner_of_alias(argv[3], argv[2]);
        put(owner == PORT_OURS ? "ours\n" : owner == PORT_FOREIGN ? "foreign\n" : "other\n");
        return 0;
    }
    if (argc == 5 && streq(argv[1], "port") && streq(argv[2], "owner")) {
        port_owner owner = host_port_owner(argv[3], argv[4]);
        put(owner == PORT_OURS ? "ours\n" : owner == PORT_FOREIGN ? "foreign\n" :
            owner == PORT_ABSENT ? "absent\n" : "unknown\n");
        return 0;
    }
    if (argc == 5 && streq(argv[1], "port") && streq(argv[2], "remove")) {
        put_result(remove_own_port(argv[3], argv[4]));
        return 0;
    }
    if (argc >= 3 && streq(argv[1], "rtnl"))
        return unit_rtnl(argc - 2, argv + 2);
    if (argc == 3 && streq(argv[1], "ipv6")) {
        uint8_t addr[16];
        char text[IPV6_TEXT_MAX];
        if (!parse_ipv6(argv[2], addr)) {
            put("invalid\n");
            return 0;
        }
        format_ipv6(text, addr);
        put_line("", text);
        return 0;
    }
    if (argc == 5 && streq(argv[1], "subnet6")) {
        container_network net;
        const char *setting;
        if (container_network_parse(argv[3], "10.0.0.1", &net, &setting) != NULL)
            die("unit: subnet6 <subnet6> <IPv4 subnet with 10.0.0.1 in it> <IPv4 address>");
        const char *wrong = subnet6_parse(argv[2], net.prefix6);
        if (wrong) {
            put_line("wrong: ", wrong);
            return 0;
        }
        net.has6 = true;
        char text[CIDR6_TEXT_MAX], addr[IPV6_TEXT_MAX];
        uint8_t six[16];
        uint32_t v4;
        subnet6_text(text, &net);
        put_line("", text);
        if (!parse_ipv4(argv[4], &v4))
            die("unit: subnet6 <subnet6> <IPv4 subnet> <IPv4 address>");
        address6_of(&net, v4, six);
        format_ipv6(addr, six);
        put_line("", addr);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "chain")) {
        put(link_chain_ok(argv[2]) ? "ok\n" : "refused\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "names")) {
        char port[IFNAME_TEXT_MAX], chain[IFNAME_TEXT_MAX];
        host_port_name(argv[2], port);
        link_chain_name(argv[2], chain);
        put_line("", port);
        put_line("", chain);
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "firewall")) {
        static char text[NFT_SETUP_TEXT_MAX];
        static container_config config;
        bool fits = false;
        cfg_global_init();
        if (streq(argv[2], "links") || streq(argv[2], "links-into-64")) {
            container_config_init(&config);
            for (int i = 4; i < argc && config.nlinks < MAX_LINKS; i++)
                if (!str_copy(config.links[config.nlinks++], argv[i], sizeof(config.links[0])))
                    die("unit: a link that is too long");
            fits = firewall_links_text(argv[3], &config, text, streq(argv[2], "links") ? sizeof(text) : 64);
        } else if (streq(argv[2], "setup") && argc == 7) {
            container_network net;
            const char *setting;
            if (container_network_parse(argv[3], argv[4], &net, &setting) != NULL ||
                !str_copy(cfg_global.bridge, argv[5], sizeof(cfg_global.bridge)))
                die("unit: firewall setup <subnet> <gw> <bridge> <true|false>");
            cfg_global.ip_masq = streq(argv[6], "true");
            fits = firewall_setup_text(&net, text, sizeof(text));
        } else if (streq(argv[2], "setup6") && argc == 8) {
            container_network net;
            const char *setting;
            if (container_network_parse(argv[3], argv[4], &net, &setting) != NULL ||
                !str_copy(cfg_global.bridge, argv[5], sizeof(cfg_global.bridge)) ||
                subnet6_parse(argv[7], net.prefix6) != NULL)
                die("unit: firewall setup6 <subnet> <gw> <bridge> <true|false> <subnet6>");
            net.has6 = true;
            cfg_global.ip_masq = streq(argv[6], "true");
            fits = firewall_setup_text6(&net, text, FIREWALL_TEXT_MAX);
        } else if (streq(argv[2], "egress6") && argc == 5) {
            container_config_init(&config);
            config.net = NET_OUTSIDE;
            config.ipv6 = true;
            fits = firewall_egress_text6(argv[3], argv[4], &config, text, sizeof(text));
        } else if ((streq(argv[2], "nft-setup") && (argc == 7 || argc == 8)) ||
                   (streq(argv[2], "nft-setup6") && (argc == 8 || argc == 9))) {
            container_network net;
            const char *setting;
            bool six = streq(argv[2], "nft-setup6");
            if (container_network_parse(argv[3], argv[4], &net, &setting) != NULL ||
                !str_copy(cfg_global.bridge, argv[5], sizeof(cfg_global.bridge)))
                die("unit: firewall nft-setup <subnet> <gw> <bridge> <true|false> [<fwmark>],\n"
                    "      firewall nft-setup6 <subnet> <gw> <bridge> <true|false> <subnet6> [<fwmark>]");
            cfg_global.ip_masq = streq(argv[6], "true");
            const char *mark = six ? (argc == 9 ? argv[8] : NULL) : (argc == 8 ? argv[7] : NULL);
            if (six) {
                if (subnet6_parse(argv[7], net.prefix6) != NULL)
                    die2("unit: subnet6_parse refuses ", argv[7]);
                net.has6 = true;
            }
            if (mark) {
                if (!parse_fwmark(mark, &cfg_global.accept_fwmark, &cfg_global.accept_fwmask))
                    die("unit: a fwmark that parse_fwmark refuses");
                cfg_global.accept_fwmark_set = true;
            }
            fits = nft_setup_text(&net, text, sizeof(text));
        } else if (streq(argv[2], "egress") && argc >= 5) {
            container_config_init(&config);
            config.net = NET_OUTSIDE;
            for (int i = 5; i < argc && config.ndns < MAX_DNS; i++)
                if (!str_copy(config.dns[config.ndns++], argv[i], sizeof(config.dns[0])))
                    die("unit: a name server that is too long");
            fits = firewall_egress_text(argv[3], argv[4], "", &config, text, sizeof(text));
        } else if (streq(argv[2], "egress-proxy") && argc == 7) {
            int port;
            container_config_init(&config);
            config.net = NET_PROXY;
            if (!parse_int_in(argv[6], 0, 99999, &port))
                die("unit: firewall egress-proxy <name> <ip> <gw> <port>");
            config.proxy_port = (int)port;
            fits = firewall_egress_text(argv[3], argv[4], argv[5], &config, text, sizeof(text));
        } else if (streq(argv[2], "both") && argc == 7) {
            static char links_text[FIREWALL_TEXT_MAX], egress_text[FIREWALL_TEXT_MAX];
            container_config_init(&config);
            config.net = NET_OUTSIDE;
            config.ndns = 1;
            config.nlinks = 1;
            if (!str_copy(config.dns[0], argv[5], sizeof(config.dns[0])) ||
                !str_copy(config.links[0], argv[6], sizeof(config.links[0])))
                die("unit: firewall both <name> <ip> <dns> <link>");
            fits = firewall_links_text(argv[3], &config, links_text, sizeof(links_text)) &&
                   firewall_egress_text(argv[3], argv[4], "", &config, egress_text, sizeof(egress_text)) &&
                   firewall_rules_text(false, links_text, egress_text, text, sizeof(text));
        } else if (streq(argv[2], "nft-egress") || (streq(argv[2], "nft-egress6") && argc >= 5)) {
            container_config_init(&config);
            config.net = NET_OUTSIDE;
            int first = 4;
            if (streq(argv[2], "nft-egress6")) {
                /* the built-in subnet, 10.0.0.0/24, and this subnet6 */
                cfg_global.ipv6 = true;
                if (!str_copy(cfg_global.subnet6, argv[3], sizeof(cfg_global.subnet6)))
                    die("unit: a subnet6 that is too long");
                config.ipv6 = true;
                argv++;
                argc--;
            }
            for (int i = first; i < argc && config.ndns < MAX_DNS; i++)
                if (!str_copy(config.dns[config.ndns++], argv[i], sizeof(config.dns[0])))
                    die("unit: a name server that is too long");
            fits = nft_egress_record("unit", argv[3], "", &config, text, sizeof(text));
        } else if (streq(argv[2], "nft-egress-proxy") && argc == 7) {
            int port;
            container_config_init(&config);
            config.net = NET_PROXY;
            if (!parse_int_in(argv[6], 0, 99999, &port))
                die("unit: firewall nft-egress-proxy <name> <ip> <gw> <port>");
            config.proxy_port = (int)port;
            fits = nft_egress_record(argv[3], argv[4], argv[5], &config, text, sizeof(text));
        } else if (streq(argv[2], "nft-record")) {
            container_config_init(&config);
            for (int i = 4; i < argc && config.nlinks < MAX_LINKS; i++)
                if (!str_copy(config.links[config.nlinks++], argv[i], sizeof(config.links[0])))
                    die("unit: a link that is too long");
            fits = nft_links_record(argv[3], &config, text, sizeof(text));
        } else {
            die("unit: firewall links <name> [<link>...] | firewall setup <subnet> <gw> <bridge> <true|false>");
        }
        put(fits ? text : "too long\n");
        return 0;
    }
    if (argc == 4 && streq(argv[1], "nftegress")) {
        static char text[FIREWALL_TEXT_MAX];
        put(nft_egress_text(argv[3], streq(argv[2], "remove"), true, text, sizeof(text)) ? text : "refused\n");
        return 0;
    }
    if (argc == 4 && streq(argv[1], "nftlinks")) {
        /* the record, and right after its end a line lightbox would take:
         * a parser that reads past the end takes it */
        static char record[FIREWALL_TEXT_MAX], text[FIREWALL_TEXT_MAX];
        static const char beyond[] = "vb-111111111111 vb-222222222222\n";
        size_t len = lc_string_length(argv[3]);
        if (len + 1 + sizeof(beyond) > sizeof(record))
            die("unit: nftlinks add|remove <record>");
        lc_bytes_copy(record, argv[3], len + 1);
        lc_bytes_copy(record + len + 1, beyond, sizeof(beyond));
        put(nft_links_text(record, streq(argv[2], "remove"), text, sizeof(text)) ? text : "refused\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "fwmark")) {
        uint32_t mark, mask;
        if (!parse_fwmark(argv[2], &mark, &mask)) {
            put("refused\n");
            return 0;
        }
        char text[24], m[24], k[24];
        fwmark_text(text, mark, mask);
        fwmark_text(m, mark, 0xffffffffu);
        fwmark_text(k, mask, 0xffffffffu);
        put_line("mark ", m);
        put_line("mask ", k);
        put_line("as ", text);
        return 0;
    }
    if (argc == 6 && streq(argv[1], "config-source")) {
        static const char *const names[] = { "given", "env", "etc", "home", "none" };
        config_source source = config_source_of(streq(argv[2], "-") ? NULL : argv[2],
                                                streq(argv[3], "-") ? NULL : argv[3],
                                                streq(argv[4], "1"), streq(argv[5], "1"));
        put_line("", names[source]);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "kernel")) {
        int major, minor;
        bool ok = kernel_release_at_least(argv[2], KERNEL_FLOOR_MAJOR, KERNEL_FLOOR_MINOR, &major, &minor);
        if (major < 0) {
            put("unreadable\n");
            return 0;
        }
        char a[16], b[16];
        fmt_int(a, major);
        fmt_int(b, minor);
        put(ok ? "yes " : "no ");
        put(a);
        put(".");
        put_line("", b);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "portname")) {
        put(host_port_ok(argv[2]) ? "ok\n" : "refused\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "dropping")) {
        static char listing[65536], chains[1024];
        if (!str_copy(listing, argv[2], sizeof(listing)))
            die("unit: dropping <listing>");
        put_number("chains", (int)forward_drop_chains(listing, chains, sizeof(chains)));
        put_line("", chains);
        return 0;
    }
    if (argc == 7 && streq(argv[1], "mount")) {
        put_result(do_mount(given(argv[2]), argv[3], given(argv[4]), mount_flags_named(argv[5]), given(argv[6])));
        return 0;
    }
    if (argc == 3 && streq(argv[1], "mkdirs")) {
        put_result(make_dirs(argv[2]));
        return 0;
    }
    if (argc == 2 && streq(argv[1], "loopback")) {
        put_result(loopback_up());
        return 0;
    }
    if (argc == 2 && streq(argv[1], "caps")) {
        drop_capabilities();
        put_own_privileges();
        return 0;
    }
    if (argc >= 3 && streq(argv[1], "sandbox")) {
        apply_sandbox(false);
        exec_program(argv[2], (const char *const *)(argv + 2), TOOL_ENV);
        die2("unit: cannot execute ", argv[2]);
    }
    if (argc == 3 && streq(argv[1], "maskproc")) {
        mask_proc_paths(argv[2]);
        put_result(0);
        return 0;
    }
    if (argc == 3 && (streq(argv[1], "noipv6") || streq(argv[1], "ipv6on"))) {
        put_result(netns_ipv6(number_arg(argv[2]), streq(argv[1], "ipv6on")));
        return 0;
    }
    if (argc == 6 && streq(argv[1], "backoff")) {
        container_config config;
        container_config_init(&config);
        if (!parse_restart_policy(argv[2], &config.restart, &config.restart_tries)) {
            put("refused\n");
            return 0;
        }
        lc_result ran = lc_parse_int64(argv[4], lc_string_length(argv[4]), 0, INT64_MAX);
        int restarts = number_arg(argv[5]);
        if (ran.error || (!streq(argv[3], "failed") && !streq(argv[3], "exited") && !streq(argv[3], "expired")))
            die("unit: backoff <policy> failed|exited|expired <ran ms> <restarts>");
        int64_t wait = 0;
        int got = restart_backoff(&config, streq(argv[3], "failed"), streq(argv[3], "expired"), ran.value,
                                  &restarts, &wait);
        if (got == 0)
            (void)LC_PRINT_LINE(STDOUT, "wait ", wait, " after ", restarts);
        else
            put(got == -2 ? "given up\n" : "none\n");
        return 0;
    }
    if (argc == 7 && streq(argv[1], "logrelay")) {
        const char *log = argv[2], *record = argv[5];
        bool kill_monitor = streq(argv[6], "kill-monitor");
        lc_result half = lc_parse_int64(argv[3], lc_string_length(argv[3]), 0, INT64_MAX);
        if (half.error || (!kill_monitor && !streq(argv[6], "stop")))
            die("unit: logrelay <log> <half> <hook> <record> stop|kill-monitor");
        int32_t signal_fd = hold_signals();
        int32_t null_fd = -1, log_fd = -1;
        lc_sysret relay_fd = -1;
        if (signal_fd < 0 || !open_container_streams(log, &null_fd, &log_fd) ||
            (relay_fd = lc_kernel_open_file(log, O_RDWR | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0)) < 0)
            die2("unit: cannot open ", log);
        struct init_link link = INIT_LINK_NONE;
        struct child_args ca = {
            .starter_signals = signal_fd, .null_fd = null_fd, .log_fd = log_fd, .relay_fd = (int32_t)relay_fd,
            .host_mnt_fd = -1, .log_path = log, .log_half = (uint64_t)half.value, .exit_fd = -1, .name = record, .root = "/",
            .hook = argv[4], .stop_grace = 2, .privileged = 1,
        };
        const char *failed = init_spawn_monitored(&link, &ca, CLONE_NEWPID, unit_init_child, unit_monitor_ended, NULL);
        close_container_streams(&null_fd, &log_fd);
        lc_kernel_close_file((int32_t)relay_fd);
        if (failed)
            die2("unit: ", failed);
        struct start_report report = { 0, 0 };
        int stop_signal = 0;
        if (!init_go(&link) || await_report(link.report_rd, signal_fd, 5, &report, &stop_signal) != AWAIT_REPORT ||
            report.what != START_READY || !init_go(&link) ||
            await_report(link.report_rd, signal_fd, 10, &report, &stop_signal) != AWAIT_REPORT ||
            report.what != START_HOOK_DONE) {
            init_abandon(&link);
            die("unit: init did not run its hook");
        }
        put_number("hook", report.status);
        init_log_written(&link);
        put("the log when start would have asked for it:\n");
        put_log(log);
        put(log_wait_written(log, 200) ? "the log is not held while init runs\n" : "the log is held while init runs\n");
        /* a service of the hook's that waits for <record>.asked, and makes
         * <record>.done once it has written all it writes */
        char flag[MAX_PATH];
        if (!kill_monitor && !LC_FORMAT(flag, sizeof(flag), record, ".asked").error) {
            lc_sysret made = lc_kernel_open_file(flag, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            if (made >= 0)
                lc_kernel_close_file((int32_t)made);
            if (!LC_FORMAT(flag, sizeof(flag), record, ".done").error)
                for (int i = 0; i < 100 && !lc_file_exists(flag).value; i++)
                    lc_time_sleep_milliseconds(100);
        }
        int32_t pid = link.pid;
        lc_sysret pidfd = lc_kernel_pidfd_open(pid, 0);
        char path[64], status[512];
        int monitor = 0;
        if (proc_pid_path(path, sizeof(path), pid, "/status") && read_file(path, status, sizeof(status)) > 0) {
            int64_t at = lc_string_find_substring(status, lc_string_length(status), "PPid:\t", 6);
            for (int64_t i = at + 6; at >= 0 && status[i] >= '0' && status[i] <= '9'; i++)
                monitor = monitor * 10 + (status[i] - '0');
        }
        link.pid = -1;
        init_link_close(&link);         /* start is done with init */
        if (kill_monitor) {
            (void)lc_kernel_send_signal(monitor, SIGKILL);
            lc_time_sleep_milliseconds(1500);
            put("the log a while after the monitor was killed:\n");
            put_log(log);
        }
        put(pidfd >= 0 && ask_init_to_stop((int32_t)pidfd, 2) && readable_within((int32_t)pidfd, 2000 + STOP_MARGIN_MS)
            ? "init ended\n" : "init did not end\n");
        put(log_wait_written(log, 5000) ? "the log is written\n" : "the log is still held\n");
        /* the record is made, and then written */
        static char text[256];
        bool said = false;
        for (int i = 0; !kill_monitor && i < 50 && !(said = read_file(record, text, sizeof(text)) > 0); i++)
            lc_time_sleep_milliseconds(100);
        put(kill_monitor ? "" : said ? text : "the monitor said nothing\n");
        put("the log at the end:\n");
        put_log(log);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "logsize")) {
        uint64_t bytes;
        if (parse_log_size(argv[2], &bytes))
            (void)LC_PRINT_LINE(STDOUT, bytes);
        else
            put("refused\n");
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "logwrite")) {
        lc_result half = lc_parse_int64(argv[3], lc_string_length(argv[3]), 0, INT64_MAX);
        lc_sysret fd = lc_kernel_open_file(argv[2], O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (half.error || fd < 0)
            die("unit: logwrite <file> <half> <piece>...");
        struct log_writer w;
        log_writer_open(&w, (int32_t)fd, argv[2], (uint64_t)half.value);
        w.stamp = "2026-12-04T22:00:00.123Z";
        for (int i = 4; i < argc; i++) {
            static char piece[8192];
            size_t n = 0;
            for (const char *c = argv[i]; *c && n < sizeof(piece); c++) {
                if (c[0] == '\\' && c[1] == 'n') {
                    piece[n++] = '\n';
                    c++;
                } else {
                    piece[n++] = *c;
                }
            }
            if (n > 4 && lc_bytes_compare(piece, "say:", 4) == 0) {
                piece[n] = '\0';
                log_say(&w, piece + 4);
            } else {
                log_write_stamped(&w, piece, n);
            }
        }
        lc_kernel_close_file((int32_t)fd);
        return 0;
    }
    if (argc == 4 && streq(argv[1], "since")) {
        lc_result now = lc_parse_int64(argv[3], lc_string_length(argv[3]), 0, INT64_MAX);
        char since[UTC_TEXT_LEN + 1];
        if (!now.error && log_since_parse(argv[2], now.value, since))
            put_line("", since);
        else
            put("refused\n");
        return 0;
    }
    if (argc == 5 && streq(argv[1], "logread")) {
        struct log_filter f;
        log_filter_start(&f, streq(argv[2], "-") ? NULL : argv[2], streq(argv[3], "1"));
        int size = number_arg(argv[4]);
        if (size < 1 || size > 4096)
            die("unit: logread <since|-> 0|1 <piece size>");
        static char in[4096], out[4096 + LOG_STAMP_LEN];
        for (;;) {
            lc_sysret n = lc_kernel_read_all(STDIN, in, (size_t)size);
            if (n <= 0)
                break;
            size_t m = log_filter_feed(&f, in, (size_t)n, out);
            (void)lc_kernel_write_all(STDOUT, out, m);
        }
        size_t m = log_filter_end(&f, out);
        (void)lc_kernel_write_all(STDOUT, out, m);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "seconds")) {
        int seconds = -1;
        bool ok = parse_seconds(argv[2], &seconds);
        put_result(ok ? seconds : -1);
        return 0;
    }
    if (argc == 5 && streq(argv[1], "number")) {
        lc_result min = lc_parse_int64(argv[3], lc_string_length(argv[3]), INT64_MIN, INT64_MAX);
        lc_result max = lc_parse_int64(argv[4], lc_string_length(argv[4]), INT64_MIN, INT64_MAX);
        if (min.error || max.error)
            die("unit: number <text> <min> <max>");
        lc_result number = lc_parse_int64(argv[2], lc_string_length(argv[2]), min.value, max.value);
        if (number.error) {
            put("refused\n");
            return 0;
        }
        put_int64(number.value);
        return 0;
    }
    /* keeper <file>: exec --timeout's worker ending its cgroup without
     * cgroup.kill, with a file of PIDs standing in for cgroup.procs */
    if (argc == 3 && streq(argv[1], "keeper")) {
        lc_sysret fd = lc_kernel_open_file(argv[2], O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0)
            die2("unit: cannot open ", argv[2]);
        struct exec_keeper k = { .kill_fd = -1, .procs_fd = (int32_t)fd, .caller_fd = -1, .deadline = 0 };
        keeper_end(&k);
    }
    /* runner <text>: is the run that a .runner of this text names there? */
    if (argc == 3 && streq(argv[1], "runner")) {
        put(runner_alive(argv[2]) ? "alive\n" : "gone\n");
        return 0;
    }
    /* json <hex>: the bytes the hex digits are, as a JSON string of the
     * audit log; "-" for none */
    if (argc == 3 && streq(argv[1], "json")) {
        static char bytes[4096], quoted[JSON_QUOTED_MAX(sizeof(bytes)) + 2];
        size_t n = 0;
        for (const char *h = streq(argv[2], "-") ? "" : argv[2]; h[0] && h[1] && n < sizeof(bytes); h += 2) {
            int hi = h[0] <= '9' ? h[0] - '0' : h[0] - 'a' + 10;
            int lo = h[1] <= '9' ? h[1] - '0' : h[1] - 'a' + 10;
            bytes[n++] = (char)(hi * 16 + lo);
        }
        size_t counted = json_quote(NULL, bytes, n);
        size_t len = json_quote(quoted, bytes, n);
        if (counted != len || len > JSON_QUOTED_MAX(n))
            die("unit: json_quote counted a length that it did not write, or above its bound");
        quoted[len++] = '\n';
        (void)lc_kernel_write_all(STDOUT, quoted, len);
        return 0;
    }
    /* utc <seconds> <nanoseconds>: a time as the audit log writes it */
    if (argc == 4 && streq(argv[1], "utc")) {
        int64_t parts[2];
        for (int i = 0; i < 2; i++) {
            const char *t = argv[2 + i];
            bool minus = t[0] == '-';
            int64_t v = 0;
            for (t += minus; *t; t++)
                v = v * 10 + (*t - '0');
            parts[i] = minus ? -v : v;
        }
        char out[UTC_TEXT_LEN + 1];
        format_utc(out, parts[0], parts[1]);
        put_line("", out);
        return 0;
    }
    /* auditline start <box> <box_id|-> <exec_id> <via> <uid> <loginuid> <user|-> <workdir|->
     *           <timeout|-> <number of env> <env>... [argv...]
     * auditline end <box> <box_id|-> <exec_id> <status> <ms> <yes|no>:
     * the line, with "T" for the time */
    if (argc >= 3 && streq(argv[1], "auditline")) {
        static char line[1 << 20];
        size_t len = 0, counted = 0;
#define DASH(i) (streq(argv[i], "-") ? NULL : argv[i])
        if (streq(argv[2], "start") && argc >= 13) {
            int nenv = 0;
            for (const char *t = argv[12]; *t; t++)
                nenv = nenv * 10 + (*t - '0');
            if (13 + nenv > argc)
                die("unit: fewer env than counted");
            struct audit_start a = {
                .box = argv[3], .box_id = DASH(4), .exec_id = argv[5], .via = argv[6],
                .uid = 0, .loginuid = -1, .user = DASH(9), .workdir = DASH(10), .timeout = DASH(11),
                .env = (const char *const *)(argv + 13), .nenv = nenv,
                .argv = (const char *const *)(argv + 13 + nenv),
            };
            for (int k = 0; k < 2; k++) {
                const char *t = argv[7 + k];
                bool minus = t[0] == '-';
                int64_t v = 0;
                for (t += minus; *t; t++)
                    v = v * 10 + (*t - '0');
                if (k == 0) a.uid = minus ? -v : v; else a.loginuid = minus ? -v : v;
            }
            counted = audit_start_line(NULL, &a, "T");
            len = audit_start_line(line, &a, "T");
        } else if (streq(argv[2], "end") && argc == 9) {
            int status = 0;
            int64_t ms = 0;
            for (const char *t = argv[6]; *t; t++)
                status = status * 10 + (*t - '0');
            for (const char *t = argv[7]; *t; t++)
                ms = ms * 10 + (*t - '0');
            struct audit_end e = { .box = argv[3], .box_id = DASH(4), .exec_id = argv[5],
                                   .status = status, .duration_ms = ms, .timed_out = streq(argv[8], "yes") };
            counted = audit_end_line(NULL, &e, "T");
            len = audit_end_line(line, &e, "T");
        } else {
            die("unit: auditline start ... or auditline end ...");
        }
#undef DASH
        if (counted != len)
            die("unit: an audit line is not as long as counted");
        (void)lc_kernel_write_all(STDOUT, line, len);
        return 0;
    }
    /* auditfilter <box> <piece> <file>: the lines of the file about the box,
     * read in pieces of that many bytes */
    if (argc == 5 && streq(argv[1], "auditfilter")) {
        int piece = 0;
        for (const char *t = argv[3]; *t; t++)
            piece = piece * 10 + (*t - '0');
        static char buf[4096], kept[4096 + NAME_MAX_LEN + 16];
        if (piece < 1 || piece > (int)sizeof(buf))
            die("unit: a piece of 1 to 4096 bytes");
        lc_sysret fd = lc_kernel_open_file(argv[4], O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0)
            die2("unit: cannot open ", argv[4]);
        struct audit_filter f;
        audit_filter_start(&f, argv[2]);
        for (;;) {
            lc_sysret n = lc_kernel_read_retry((int32_t)fd, buf, (size_t)piece);
            if (n <= 0)
                break;
            size_t len = audit_filter(&f, buf, (size_t)n, kept);
            (void)lc_kernel_write_all(STDOUT, kept, len);
        }
        return 0;
    }
    if (argc == 3 && streq(argv[1], "duration")) {
        int64_t ms;
        if (parse_duration_ms(argv[2], &ms))
            put_int64(ms);
        else
            put("refused\n");
        return 0;
    }
    if (argc == 4 && streq(argv[1], "limit")) {
        int number = 0;
        if (streq(argv[2], "mem"))
            put(mem_limit_ok(argv[3]) ? "ok\n" : "refused\n");
        else if (streq(argv[2], "swap"))
            put(swap_limit_ok(argv[3]) ? "ok\n" : "refused\n");
        else if (streq(argv[2], "io"))
            put(io_limit_ok(argv[3]) ? "ok\n" : "refused\n");
        else if (streq(argv[2], "pids"))
            put(pids_limit_ok(argv[3]) ? "ok\n" : "refused\n");
        else if (streq(argv[2], "cpu") && parse_cpu_limit(argv[3], &number))
            put_number("quota", number);
        else if (streq(argv[2], "oom") && parse_oom_score(argv[3], &number))
            put_number("score", number);
        else
            put("refused\n");
        return 0;
    }
    if (argc == 7 && streq(argv[1], "controllers")) {
        static container_config config;
        container_config_init(&config);
        if (!str_copy(config.mem, argv[3], sizeof(config.mem)) ||
            !str_copy(config.pids, argv[4], sizeof(config.pids)) ||
            !str_copy(config.swap, streq(argv[5], "-") ? "" : argv[5], sizeof(config.swap)) ||
            !str_copy(config.io, streq(argv[6], "-") ? "" : argv[6], sizeof(config.io)) ||
            !str_copy(config.cpu, "1", sizeof(config.cpu)))
            die("unit: controllers <listed> <mem> <pids> <swap|-> <io|->");
        bool have[CTL_COUNT];
        const char *lacking = controllers_check(argv[2], &config, have);
        if (lacking) {
            put_line("refused: ", lacking);
            return 0;
        }
        put("have");
        for (int i = 0; i < CTL_COUNT; i++) {
            if (have[i]) {
                put(" ");
                put(CONTROLLER_NAMES[i]);
            }
        }
        put("\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "address")) {
        uint32_t addr;
        char text[IPV4_TEXT_MAX];
        if (!parse_ipv4(argv[2], &addr)) {
            put("refused\n");
            return 0;
        }
        format_ipv4(text, addr);
        put(text);
        put("\n");
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "network")) {
        container_network net;
        const char *setting;
        const char *wrong = container_network_parse(argv[2], argv[3], &net, &setting);
        if (wrong) {
            put(setting);
            put(" ");
            put(wrong);
            put("\n");
            return 0;
        }
        char text[CIDR_TEXT_MAX];
        subnet_text(text, &net);
        put("subnet ");
        put(text);
        format_ipv4(text, net.broadcast);
        put(" broadcast ");
        put(text);
        format_ipv4(text, net.gateway);
        put(" gateway ");
        put(text);
        put("\n");
        for (int i = 4; i < argc; i++) {
            uint32_t addr;
            put(argv[i]);
            put(": ");
            const char *why = parse_ipv4(argv[i], &addr) ? address_unusable(&net, addr) : "not an address";
            if (!why)
                address_with_prefix(text, addr, &net);
            put(why ? why : text);
            put("\n");
        }
        return 0;
    }
    if (argc >= 5 && streq(argv[1], "text")) {
        static char buf[4096];
        int size = number_arg(argv[3]);
        if (size < 1 || size > (int)sizeof(buf))
            die("unit: text size must be 1 to 4096");
        lc_bytes_fill(buf, 'x', sizeof(buf));       /* so that what was not written shows */
        buf[size - 1] = '\0';
        if (argc == 5 && streq(argv[2], "copy")) {
            put_text(str_copy(buf, argv[4], (size_t)size), buf);
        } else if (argc == 6 && streq(argv[2], "append")) {
            bool cut = false;
            size_t pos = str_append(buf, 0, argv[4], (size_t)size, &cut);
            if (cut)
                die("unit: text append: the first text has to fit");
            str_append(buf, pos, argv[5], (size_t)size, &cut);
            put_text(!cut, buf);
        } else if (argc == 6 && streq(argv[2], "join")) {
            put_text(!lc_path_join(buf, (size_t)size, argv[4], argv[5]).error, buf);
        } else {
            die("unit: text copy|append|join");
        }
        return 0;
    }
    if ((argc == 4 || argc == 5) && streq(argv[1], "config")) {
        static container_config config;
        cfg_global_init();
        if (argc == 5) {
            cfg_global.default_mem[0] = cfg_global.default_pids[0] = cfg_global.default_cpu[0] = '\0';
            cfg_global.default_oom_ok = false;
        }
        str_copy_or_die(cfg_global.container_dir, argv[2], MAX_PATH, "the directory");
        const char *wrong = container_config_load(argv[3], &config);
        if (wrong)
            put_line("refused: ", wrong);
        else
            put_config(&config);
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "config-write")) {
        static container_config config;
        cfg_global_init();
        str_copy_or_die(cfg_global.container_dir, argv[2], MAX_PATH, "the directory");
        container_config_init(&config);
        if (container_config_fill_defaults(&config) != NULL)
            die("unit: no defaults");
        for (int i = 4; i < argc; i++)
            set_unchecked(&config, argv[i]);
        const char *wrong = container_config_save(argv[3], &config);
        put_line(wrong ? "refused: " : "written", wrong ? wrong : "");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "remove")) {
        put_result(lc_file_remove_durable(argv[2]).error ? -1 : 0);
        return 0;
    }
    if (argc == 5 && streq(argv[1], "record")) {
        char text[32];
        bool cut = false;
        cfg_global_init();
        str_copy_or_die(cfg_global.run_dir, argv[2], MAX_PATH, "the directory");
        size_t pos = str_append(text, 0, argv[4], sizeof(text), &cut);
        str_append(text, pos, "\n", sizeof(text), &cut);
        if (cut)
            die("unit: record <run_dir> <name> <state>");
        put_result(record_container_state(argv[3], text));
        return 0;
    }
    if (argc == 5 && streq(argv[1], "reconcile")) {
        char state[32];
        cfg_global_init();
        str_copy_or_die(cfg_global.container_dir, argv[2], MAX_PATH, "the directory");
        str_copy_or_die(cfg_global.run_dir, argv[3], MAX_PATH, "the directory");
        /* a cgroup tree that is not there: the container has nothing in it */
        path_join_or_die(cfg_global.cgroup_base, MAX_PATH, argv[3], "no-cgroups");
        put(reconcile(argv[4]) ? "cleared\n" : "nothing\n");
        get_container_state(argv[4], state, sizeof(state));
        put_line("state ", state);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "streams")) {
        /* whatever of 0, 1 and 2 the caller left closed: the file must not land there */
        reserve_standard_streams();
        lc_sysret fd = lc_kernel_open_file(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0)
            return 1;
        char digits[16];
        int len = fmt_int(digits, (int)fd);
        lc_kernel_write_bytes((int32_t)fd, digits, (size_t)len);
        lc_kernel_close_file((int32_t)fd);
        return 0;
    }
    if (argc == 4 && streq(argv[1], "monitor-ttl")) {
        /* the same with a --ttl of argv[3] ms and no grace, and a child that
         * never ends by itself: the monitor ends it, a margin past the deadline */
        static container_config config;
        if (!parse_duration_ms(argv[3], &config.ttl_ms))
            return 2;
        struct init_link link = INIT_LINK_NONE;
        struct child_args ca = { .null_fd = -1, .log_fd = -1, .relay_fd = -1, .host_mnt_fd = -1, .exit_fd = -1, .starter_signals = -1, .name = argv[2],
                                 .config = &config, .stop_grace = 0 };
        int64_t began = lc_time_boottime_ms();
        const char *failed = init_spawn_monitored(&link, &ca, 0, unit_sleeper, unit_monitor_ended, NULL);
        if (failed)
            die2("unit: ", failed);
        link.pid = -1;
        init_link_close(&link);
        /* the record is made, and then written */
        static char text[256];
        bool said = false;
        for (int i = 0; i < 200 && !(said = read_file(argv[2], text, sizeof(text)) > 0); i++) {
            lc_timespec tenth = { .seconds = 0, .nanoseconds = 100000000 };
            lc_kernel_sleep(&tenth);
        }
        put(said ? text : "the monitor said nothing\n");
        char ms[24];
        fmt_int(ms, (int)(lc_time_boottime_ms() - began));
        put_line("after ms ", ms);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "portspec")) {
        port_spec port;
        const char *wrong = parse_port_spec(argv[2], &port);
        if (wrong) {
            put_line("refused: ", wrong);
            return 1;
        }
        char text[PORT_TEXT_MAX];
        port_spec_text(text, &port);
        put_line("port ", text);
        return 0;
    }
    if (argc == 2 && streq(argv[1], "relay"))
        return unit_relay();
    if (argc == 2 && streq(argv[1], "relay-udp"))
        return unit_relay_udp();
    if (argc == 3 && streq(argv[1], "proxyhead"))
        return unit_proxyhead(argv[2]);
    if (argc == 3 && streq(argv[1], "proxylogin"))
        return unit_proxylogin(argv[2]);
    if (argc == 2 && streq(argv[1], "proxyrelay"))
        return unit_proxyrelay();
    if (argc == 4 && streq(argv[1], "monitor-cgroup")) {
        /* a cgroup the monitor cannot go into: start is told, and no init is cloned */
        struct init_link link = INIT_LINK_NONE;
        struct child_args ca = { .null_fd = -1, .log_fd = -1, .relay_fd = -1, .host_mnt_fd = -1, .exit_fd = -1, .starter_signals = -1, .name = argv[2] };
        const char *failed = init_spawn_monitored(&link, &ca, 0, unit_sleeper, unit_monitor_ended, argv[3]);
        put_line("said ", failed ? failed : "nothing: init was cloned");
        lc_wait_status status;
        if (lc_process_wait_pid(-1, 0, &status).error) {
            put("the monitor is not the command's child\n");
        } else {
            char digits[16];
            fmt_int(digits, lc_wait_status_exit_code(&status));
            put_line("the monitor ended with status ", digits);
        }
        return failed ? 0 : 1;
    }
    if (argc == 3 && streq(argv[1], "monitor")) {
        /* init_spawn_monitored with a child that waits to be killed */
        struct init_link link = INIT_LINK_NONE;
        struct child_args ca = { .null_fd = -1, .log_fd = -1, .relay_fd = -1, .host_mnt_fd = -1, .exit_fd = -1, .starter_signals = -1, .name = argv[2] };
        const char *failed = init_spawn_monitored(&link, &ca, 0, unit_sleeper, unit_monitor_ended, NULL);
        if (failed)
            die2("unit: ", failed);
        int32_t status;
        put(lc_kernel_wait_for_child(link.pid, &status, WNOHANG) == -10 /* ECHILD */ ? "not the command's child\n"
                                                                                   : "the command's child\n");
        (void)lc_kernel_pidfd_send_signal(link.pidfd, SIGKILL, NULL, 0);
        lc_pollfd one = { .fd = link.pidfd, .events = POLLIN, .revents = 0 };
        lc_timespec limit = { .seconds = 5, .nanoseconds = 0 };
        put(lc_kernel_ppoll(&one, 1, &limit, NULL, 0) == 1 ? "ended, as its pidfd says\n" : "not ended\n");
        /* not reaped while the command holds the control pipe: the pid is still init's */
        char path[64], stat[256];
        if (proc_pid_path(path, sizeof(path), link.pid, "/stat") && read_file(path, stat, sizeof(stat)) > 0) {
            const char *paren = stat;
            for (const char *p = stat; *p; p++)
                if (*p == ')')
                    paren = p;
            put(paren[1] == ' ' && paren[2] == 'Z' ? "a zombie until the command is done\n" : "not a zombie\n");
        } else {
            put("gone before the command was done\n");
        }
        int32_t pid = link.pid;
        link.pid = -1;
        init_link_close(&link);
        /* the record is made, and then written */
        static char text[256];
        bool said = false;
        for (int i = 0; i < 50 && !(said = read_file(argv[2], text, sizeof(text)) > 0); i++) {
            lc_timespec tenth = { .seconds = 0, .nanoseconds = 100000000 };
            lc_kernel_sleep(&tenth);
        }
        put(said ? text : "the monitor said nothing\n");
        put(proc_pid_path(path, sizeof(path), pid, "/stat") && lc_file_exists(path).value ? "still there\n" : "reaped\n");
        return 0;
    }
    if ((argc == 7 || argc == 8) && streq(argv[1], "init")) {
        int seconds = 0, grace = STOP_TIMEOUT_DEFAULT;
        bool confined = streq(argv[3], "confined");
        if ((!confined && !streq(argv[3], "open")) || !parse_seconds(argv[4], &seconds) ||
            (argc == 8 && !parse_seconds(argv[7], &grace)))
            die("unit: init <how> confined|open <seconds> <hook script | -> <log file | -> [<grace>]");
        unit_init(argv[2], confined, seconds, given(argv[5]), given(argv[6]), grace);
        return 0;
    }
    if (argc == 4 && streq(argv[1], "stop")) {
        int seconds = 0;
        if (!parse_seconds(argv[3], &seconds))
            die("unit: stop <pid> <seconds>");
        lc_sysret pidfd = lc_kernel_pidfd_open(number_arg(argv[2]), 0);
        if (pidfd < 0)
            die2("unit: no process ", argv[2]);
        put(ask_init_to_stop((int32_t)pidfd, seconds) ? "asked\n" : "gone\n");
        put(readable_within((int32_t)pidfd, (int64_t)seconds * 1000 + STOP_MARGIN_MS) ? "ended\n" : "still there\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "volspec")) {
        volume_spec vol = {0};
        const char *wrong = parse_volume_spec(argv[2], &vol);
        if (wrong) {
            put("invalid: ");
            put(wrong);
        } else {
            put(vol.src);
            put(" -> ");
            put(vol.dst);
            put(vol.ro ? " ro" : " rw");
        }
        put("\n");
        return 0;
    }
    if (argc >= 3 && streq(argv[1], "volumes")) {
        static struct volume_mount volumes[MAX_VOLS];
        static volume_spec specs[MAX_VOLS];
        const char *root = argv[2];
        int count = 0, i = 3;

        require_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        for (; i < argc && !streq(argv[i], "--"); i++) {
            if (count == MAX_VOLS)
                die("unit: too many volumes");
            if (parse_volume_spec(argv[i], &specs[count]) != NULL)
                die2("unit: not a volume: ", argv[i]);
            open_volume(&specs[count], &volumes[count]);
            count++;
        }

        /* into the root as build_container goes into a container's */
        require_mount(root, root, NULL, MS_BIND | MS_REC, NULL);
        if (lc_kernel_chdir(root) < 0)
            die2("unit: cannot change to ", root);
        lc_kernel_mkdirat(AT_FDCWD, ".old_root", 0755);
        if (lc_kernel_pivot_root(".", ".old_root") < 0)
            die("unit: pivot_root failed");
        cleanup_old_root_or_die();
        lc_kernel_chdir("/");

        attach_volumes(volumes, count);
        put("attached\n");
        for (i++; i < argc; i++)
            unit_probe(argv[i]);
        return 0;
    }
    /* relay <pty> [<duration>] -- <command>: with a duration, the deadline of
     * exec's --timeout, after which the worker is killed and "relay: timed
     * out" is the last line on standard output */
    bool limited = argc >= 6 && streq(argv[1], "relay") && streq(argv[4], "--");
    if ((argc >= 5 && streq(argv[1], "relay") && streq(argv[3], "--")) || limited) {
        int64_t limit_ms = 0;
        if (limited && !parse_duration_ms(argv[3], &limit_ms))
            die2("unit: not a duration: ", argv[3]);
        int64_t deadline = limited ? lc_time_monotonic_ms() + limit_ms : 0;
        char **command_argv = argv + (limited ? 5 : 4);
        lc_termios modes;
        bool restore = lc_kernel_device_control(STDIN, TCGETS, &modes) >= 0;
        int32_t signal_fd = hold_relay_signals();
        if (signal_fd < 0)
            die("unit: cannot hold signals back");

        lc_sysret worker = lc_kernel_fork();
        if (worker < 0)
            die("unit: fork failed");
        if (worker == 0) {
            lc_kernel_close_file(signal_fd);
            static struct exec_streams streams;
            prepare_streams(&streams, argv[2], (int)lc_kernel_getuid(), -1);
            int32_t worker_signals = hold_relay_signals();
            lc_sysret command = lc_kernel_fork();
            if (command < 0 || worker_signals < 0)
                die("unit: cannot start the command");
            if (command == 0) {
                take_streams(&streams);
                exec_program(command_argv[0], (const char *const *)(uintptr_t)command_argv,
                             (const char *const *)(uintptr_t)envp);
                die2("unit: cannot execute ", command_argv[0]);
            }
            lc_kernel_exit(serve_command(&streams, (int32_t)command, worker_signals, NULL));
        }

        bool timed_out;
        int code = finish_exec((int32_t)worker, signal_fd, restore ? &modes : NULL, NULL, deadline, &timed_out);
        if (timed_out)
            put_line("relay: ", "timed out");
        return code;
    }
    if (argc >= 2 && streq(argv[1], "sealed")) {
        run_sealed();
        unit_report_sealed(argc, argv);
        return 0;
    }
    if (argc >= 2 && streq(argv[1], "sealed-readonly")) {
        if (!runs_sealed()) {
            lc_sysret clone = readonly_clone();
            if (clone < 0)
                die("unit: no read-only clone of the binary");
            lc_kernel_execveat((int32_t)clone, "", argv, envp, AT_EMPTY_PATH);
            die("unit: the read-only clone could not be executed");
        }
        unit_report_sealed(argc, argv);
        return 0;
    }
    if ((argc == 3 || argc == 4) && streq(argv[1], "sha256")) {
        static uint8_t piece[65536];
        int size = (int)sizeof(piece);
        if (argc == 4 && !parse_int_in(argv[3], 1, (int)sizeof(piece), &size))
            die("unit: a piece is 1 to 65536 bytes");
        lc_sysret fd = lc_kernel_open_file(argv[2], O_RDONLY, 0);
        if (fd < 0)
            die2("unit: cannot open ", argv[2]);
        lc_sha256_context ctx;
        lc_sha256_start(&ctx);
        for (;;) {
            lc_sysret n = lc_kernel_read_retry((int32_t)fd, piece, (size_t)size);
            if (n < 0)
                die2("unit: cannot read ", argv[2]);
            if (n == 0)
                break;
            lc_sha256_add(&ctx, piece, (size_t)n);
        }
        uint8_t digest[LC_SHA256_BYTES];
        char hex[LC_SHA256_HEX + 1];
        lc_sha256_finish(&ctx, digest);
        lc_sha256_hex(digest, hex);
        /* what lc_sha256_hex writes is what lc_sha256_hex_valid takes */
        if (!lc_sha256_hex_valid(hex, lc_string_length(hex)))
            die("unit: lc_sha256_hex wrote what lc_sha256_hex_valid refuses");
        put(hex);
        put("\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "inflate")) {
        static uint8_t piece[65536];
        static const char *const hows[INFLATE_FAILURES] = {
            [INFLATE_OK] = "ok", [INFLATE_WRONG] = "wrong", [INFLATE_CUT] = "cut", [INFLATE_UNREAD] = "unread",
            [INFLATE_UNWRITTEN] = "unwritten", [INFLATE_CONFINE] = "confine", [INFLATE_ENDED] = "ended",
        };
        lc_sysret fd = lc_kernel_open_file(argv[2], O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0)
            die2("unit: cannot open ", argv[2]);
        image_inflater inflater;
        if (image_inflate_start((int32_t)fd, &inflater) != 0)
            die("unit: cannot start the inflater");
        lc_kernel_close_file((int32_t)fd);
        print_str(STDERR, "inflater ");
        lc_print_unsigned(STDERR, (uint64_t)inflater.pid);
        lc_print_char(STDERR, '\n');
        lc_sysret n;
        while ((n = lc_kernel_read_retry(inflater.data, piece, sizeof(piece))) > 0)
            if (lc_kernel_write_all(STDOUT, piece, (size_t)n) != n)
                die("unit: cannot write what the inflater unpacked");
        lc_kernel_close_file(inflater.data);
        image_inflated how = image_inflate_end(&inflater);
        if (n < 0)
            die("unit: cannot read what the inflater unpacked");
        print_str(STDERR, hows[how.failure]);
        lc_print_char(STDERR, ' ');
        lc_print_unsigned(STDERR, how.at);
        print_str(STDERR, "\nsaid: ");
        image_inflate_say(&how);
        lc_print_char(STDERR, '\n');
        return how.failure == INFLATE_OK ? 0 : 1;
    }
    if (argc >= 4 && argc <= 7 && streq(argv[1], "tar")) {
        static tar_writer w;
        static struct unit_tar_sink to;
        int at = 4;
        if (at < argc && streq(argv[at], "overlay")) {
            w.overlay = true;
            at++;
        }
        if (at != argc && (at + 2 != argc || !parse_u32_text(argv[at], &w.uid_start) ||
                           !parse_u32_text(argv[at + 1], &w.gid_start)))
            die("usage: unit tar <dir> <archive> [overlay] [<uid_start> <gid_start>]");
        lc_sysret dirfd = lc_kernel_open_file(argv[2], O_RDONLY | O_DIRECTORY, 0);
        if (dirfd < 0)
            die2("unit: cannot open the directory ", argv[2]);
        lc_sysret out = lc_kernel_open_file(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out < 0)
            die2("unit: cannot write ", argv[3]);
        to.fd = (int32_t)out;
        lc_sha256_start(&to.hash);
        w.sink = unit_tar_write;
        w.to = &to;
        if (tar_write_tree(&w, (int32_t)dirfd) != 0) {
            put("failed: ");
            put(w.failed_at);
            put(": ");
            put(w.failure ? w.failure : "(no reason given)");
            put("\n");
            return 1;
        }
        uint8_t digest[LC_SHA256_BYTES];
        char hex[LC_SHA256_HEX + 1];
        lc_sha256_finish(&to.hash, digest);
        lc_sha256_hex(digest, hex);
        put("entries ");
        put_int64((int64_t)w.entries);
        put("sockets ");
        put_int64((int64_t)w.sockets);
        put("attributes-left ");
        put_int64((int64_t)w.attributes_left);
        put("bytes ");
        put_int64((int64_t)to.bytes);
        put_line("sha256 ", hex);
        return 0;
    }
    if (argc == 5 && streq(argv[1], "untar-held")) {
        static struct unit_tar_source from;
        static char *again[5];
        if (!streq(argv[2], "descriptors") && !streq(argv[2], "call"))
            die("usage: unit untar-held descriptors|call <archive> <dir>");
        from.probe = streq(argv[2], "descriptors") ? 1 : 2;
        unit_source = &from;
        again[0] = argv[0], again[1] = "untar", again[2] = argv[3], again[3] = argv[4], again[4] = NULL;
        argv = again;
        argc = 4;
    }
    if (argc >= 6 && streq(argv[1], "tar-one")) {
        static tar_writer w;
        static struct unit_tar_sink to;
        for (int i = 6; i < argc; i++) {
            if (streq(argv[i], "plain"))
                w.plain = true;
            else if (streq(argv[i], "root"))
                w.owners_root = true;
            else if (streq(argv[i], "nosetid"))
                w.no_setid = true;
            else
                die("usage: unit tar-one <dir> <name> <as> <archive> [plain] [root] [nosetid]");
        }
        lc_sysret dirfd = lc_kernel_open_file(argv[2], O_RDONLY | O_DIRECTORY, 0);
        lc_sysret out = lc_kernel_open_file(argv[5], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dirfd < 0 || out < 0)
            die("unit: cannot open the directory or the archive");
        to.fd = (int32_t)out;
        lc_sha256_start(&to.hash);
        w.sink = unit_tar_write;
        w.to = &to;
        if (tar_write_one(&w, (int32_t)dirfd, argv[3], argv[4]) != 0) {
            put("failed: ");
            put(w.failed_at);
            put(": ");
            put(w.failure ? w.failure : "(no reason given)");
            put("\n");
            return 1;
        }
        put("entries ");
        put_int64((int64_t)w.entries);
        return 0;
    }
    if (argc >= 4 && streq(argv[1], "untar-copy")) {
        static tar_reader r;
        static struct unit_tar_source source;
        r.into = TAR_INTO_COPY;
        for (int i = 4; i < argc; i++) {
            if (streq(argv[i], "nosetid"))
                r.no_setid = true;
            else if (streq(argv[i], "owner") && i + 2 < argc && parse_u32_text(argv[i + 1], &r.owner_uid) &&
                     parse_u32_text(argv[i + 2], &r.owner_gid)) {
                r.owner_given = true;
                i += 2;
            } else
                die("usage: unit untar-copy <archive> <dir> [nosetid] [owner <uid> <gid>]");
        }
        lc_sysret in = lc_kernel_open_file(argv[2], O_RDONLY, 0);
        lc_sysret dirfd = lc_kernel_open_file(argv[3], O_RDONLY | O_DIRECTORY, 0);
        if (in < 0 || dirfd < 0)
            die("unit: cannot open the archive or the directory");
        source.fd = (int32_t)in;
        r.source = unit_tar_read;
        r.from = &source;
        r.source_fd = (int32_t)in;
        if (tar_read_tree(&r, (int32_t)dirfd) != 0) {
            put("failed: ");
            put(r.failed_at);
            put(": ");
            put(r.failure ? r.failure : "(no reason given)");
            put("\n");
            return 1;
        }
        put("entries ");
        put_int64((int64_t)r.entries);
        put("devices ");
        put_int64((int64_t)r.devices);
        return 0;
    }
    if (argc >= 4 && argc <= 8 && streq(argv[1], "untar")) {
        static tar_reader r;
        static struct unit_tar_source plain;
        struct unit_tar_source *source = unit_source ? unit_source : &plain;
        bool usage = argc == 6;
        if (argc >= 5) {
            if (streq(argv[4], "upper"))
                r.into = TAR_INTO_UPPER;
            else if (streq(argv[4], "upper-user"))
                r.into = TAR_INTO_UPPER_USERXATTR;
            else if (!streq(argv[4], "tree"))
                usage = true;
        }
        if (argc >= 7 && (!parse_u32_text(argv[5], &r.uid_start) || !parse_u32_text(argv[6], &r.gid_start)))
            usage = true;
        if (argc == 8 && (!parse_u32_text(argv[7], &source->piece) || !source->piece))
            usage = true;
        if (usage)
            die("usage: unit untar <archive> <dir> [tree|upper|upper-user [<uid_start> <gid_start> [<piece>]]]");
        lc_sysret in = lc_kernel_open_file(argv[2], O_RDONLY, 0);
        if (in < 0)
            die2("unit: cannot read ", argv[2]);
        lc_sysret dirfd = lc_kernel_open_file(argv[3], O_RDONLY | O_DIRECTORY, 0);
        if (dirfd < 0)
            die2("unit: cannot open the directory ", argv[3]);
        source->fd = (int32_t)in;
        r.source = unit_tar_read;
        r.from = source;
        r.source_fd = (int32_t)in;
        if (tar_read_tree(&r, (int32_t)dirfd) != 0) {
            put("failed: ");
            put(r.failed_at);
            put(": ");
            put(r.failure ? r.failure : "(no reason given)");
            put("\n");
            return 1;
        }
        char hex[LC_SHA256_HEX + 1];
        lc_sha256_hex(r.digest, hex);
        put("entries ");
        put_int64((int64_t)r.entries);
        put("devices ");
        put_int64((int64_t)r.devices);
        put("attributes-left ");
        put_int64((int64_t)r.attributes_left);
        put("bytes ");
        put_int64((int64_t)r.bytes);
        put_line("sha256 ", hex);
        return 0;
    }
    if (argc >= 3 && streq(argv[1], "json-read")) {
        json_value root = unit_json_root(argv[2]);
        put("ok\n");
        for (int i = 3; i < argc; i++) {
            json_value v;
            int there = json_at(root, argv[i], &v);
            if (there == 1)
                unit_json_put(v);
            else
                put(there == 0 ? "none\n" : "other case\n");
        }
        return 0;
    }
    if (argc == 5 && streq(argv[1], "json-text")) {
        json_value root = unit_json_root(argv[2]), v;
        int size = number_arg(argv[4]);
        if (size < 0 || size > (int)sizeof(unit_json_string))
            die("unit: json-text takes 0 to 65536 bytes");
        if (json_at(root, argv[3], &v) != 1) {
            put("none\n");
            return 0;
        }
        /* a byte after what it may write into, which has to stay */
        if (size < (int)sizeof(unit_json_string))
            unit_json_string[size] = '#';
        int64_t len = json_text(v, unit_json_string, (size_t)size);
        if (size < (int)sizeof(unit_json_string) && unit_json_string[size] != '#')
            die("unit: json_text wrote past its size");
        if (len < 0) {
            if (size > 0 && unit_json_string[0] != '\0')
                die("unit: json_text left a text it refused");
            put("none\n");
            return 0;
        }
        char digits[16];
        fmt_int(digits, (int)len);
        put(digits);
        put(" ");
        put_line("", unit_json_string);
        return 0;
    }
    if (argc == 5 && streq(argv[1], "json-is")) {
        json_value root = unit_json_root(argv[2]), v;
        if (json_at(root, argv[3], &v) != 1) {
            put("none\n");
            return 0;
        }
        put(json_text_is(v, argv[4]) ? "same\n" : "other\n");
        return 0;
    }
    if (argc == 5 && streq(argv[1], "image-base")) {
        static image img;
        image_unpacked unpacked = { 0 };
        char id[BASE_ID_TEXT];
        bool took = false;
        cfg_global_init();
        str_copy_or_die(cfg_global.lightbox_dir, argv[2], sizeof(cfg_global.lightbox_dir), "lightbox_dir");
        image_open(argv[3], &img);
        if (image_base(&img, number_arg(argv[4]), id, &took, &unpacked) != 0)
            return 1;
        put_line(took ? "took " : "found ", id);
        put("entries ");
        put_int64((int64_t)unpacked.entries);
        put("devices ");
        put_int64((int64_t)unpacked.devices);
        return 0;
    }
    if (argc == 6 && streq(argv[1], "overlay-options")) {
        static char options[4 * MAX_PATH];
        cfg_global_init();
        str_copy_or_die(cfg_global.lightbox_dir, argv[2], sizeof(cfg_global.lightbox_dir), "lightbox_dir");
        if (!overlay_options(options, sizeof(options), argv[3], argv[4], argv[5])) {
            put("refused\n");
            return 1;
        }
        put_line(options, "");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "gpu")) {
        static device_spec found[MAX_DEVICES];
        int n = gpu_devices(argv[2], found, MAX_DEVICES);
        if (n < 0) {
            put("more than " STRINGIFY(MAX_DEVICES) "\n");
            return 1;
        }
        for (int i = 0; i < n; i++) {
            put(found[i].host);
            put_line(" -> ", found[i].path);
        }
        return 0;
    }
    if (argc == 3 && streq(argv[1], "nvidia")) {
        static nvidia_files nv;
        int rc = nvidia_libraries(argv[2], &nv);
        if (rc == 0) {
            put("none\n");
            return 0;
        }
        put_line("version ", nv.version);
        if (rc < 0) {
            put_line("missing ", nv.missing);
            return 1;
        }
        for (int i = 0; i < nv.nfiles; i++) {
            put("file ");
            put(nv.files[i].host);
            put(" ");
            put(nv.files[i].name);
            put(nv.files[i].bin ? " bin\n" : "\n");
        }
        for (int i = 0; i < nv.nlinks; i++) {
            put("link ");
            put(nv.links[i].name);
            put_line(" ", nv.links[i].target);
        }
        return 0;
    }
    if (argc == 3 && streq(argv[1], "musl")) {
        put(root_has_musl(argv[2]) ? "musl\n" : "not musl\n");
        return 0;
    }
    if (argc >= 3 && streq(argv[1], "gidmap")) {
        uint32_t start, groups[MAX_DEVICES + 4];
        size_t n = 0;
        if (!parse_u32_text(argv[2], &start))
            return 2;
        for (int i = 3; i < argc && n < sizeof(groups) / sizeof(groups[0]); i++)
            if (!parse_u32_text(argv[i], &groups[n++]))
                return 2;
        lc_id_range map[1 + MAX_DEVICES];
        size_t lines = n > MAX_DEVICES ? 0 : userns_gid_map(map, start, groups, n);
        if (lines == 0) {
            put("refused\n");
            return 1;
        }
        for (size_t i = 0; i < lines; i++)
            put_map_line("", &map[i]);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "devgroups")) {
        static char text[4096];
        if (read_file(argv[2], text, sizeof(text)) < 0)
            return 2;
        uint32_t inside[MAX_DEVICES];
        int n = gid_map_device_groups(text, inside, MAX_DEVICES);
        for (int i = 0; i < n; i++) {
            char digits[11];
            format_u32(digits, inside[i]);
            put_line(digits, "");
        }
        return 0;
    }
    if (argc == 4 && streq(argv[1], "cgroup2-root")) {
        /* the store's lock in a directory of the case's, and cgroup_root */
        if (!str_copy(cfg_global.container_dir, argv[2], sizeof(cfg_global.container_dir)) ||
            !str_copy(cfg_global.cgroup_root, argv[3], sizeof(cfg_global.cgroup_root)))
            return 2;
        ensure_cgroup2_for_start();
        put("cgroup2\n");
        return 0;
    }
    if (argc == 5 && streq(argv[1], "firewall-kernel")) {
        static char missing[512], links[256];
        cfg_global.ip_masq = streq(argv[4], "true");
        int rc = iptables_kernel_missing(argv[2], argv[3], missing, sizeof(missing), links, sizeof(links));
        if (rc < 0)
            put("not known\n");
        else if (rc == 0)
            put_line("missing: ", missing);
        else
            put("all there\n");
        if (links[0])
            put_line("links: ", links);
        return rc < 0 ? 2 : rc == 0 ? 1 : 0;
    }
    if (argc == 3 && streq(argv[1], "overlay-whole")) {
        static char found[MAX_PATH];
        int whole = overlay_upper_whole(argv[2], found, sizeof(found));
        if (whole < 0) {
            put("cannot read\n");
            return 2;
        }
        if (whole == 0) {
            put_line("not whole: ", found);
            return 1;
        }
        put("whole\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "sha256-name")) {
        put(lc_sha256_hex_valid(argv[2], lc_string_length(argv[2])) ? "ok\n" : "refused\n");
        return 0;
    }
    if (argc == 3 && (streq(argv[1], "nameservers") || streq(argv[1], "dnslist"))) {
        char found[MAX_DNS][16];
        int count = streq(argv[1], "dnslist") ? name_servers_listed(argv[2], found)
                                              : name_servers_of(argv[2], found);
        for (int i = 0; i < count; i++) {
            put(found[i]);
            put("\n");
        }
        put_result(count);
        return 0;
    }
    if (argc == 3 && streq(argv[1], "userspec")) {
        struct exec_request req = { .as = AS_ROOT, .gid = -1 };
        if (!parse_user_spec(argv[2], &req)) {
            put("invalid\n");
        } else if (req.as == AS_NAME) {
            put("name ");
            put(req.user);
            put("\n");
        } else {
            put("uid ");
            put_int(req.uid);
            if (req.gid >= 0) {
                put(" gid ");
                put_int(req.gid);
            }
            put("\n");
        }
        return 0;
    }
    if (argc >= 4 && (streq(argv[1], "identity") || streq(argv[1], "command"))) {
        struct exec_request req = { .as = AS_ROOT, .gid = -1 };
        static struct identity id;
        unit_request(argc, argv, &req, &id);
        if (streq(argv[1], "command"))
            run_command(&req, &id);
        put("uid ");
        put_int(id.uid);
        put(" gid ");
        put_int(id.gid);
        put(" name ");
        put(id.name[0] ? id.name : "-");
        put(" home ");
        put(id.home[0] ? id.home : "-");
        put(" groups");
        for (int i = 0; i < id.ngroups; i++) {
            put(" ");
            put_int((int)id.groups[i]);
        }
        put("\n");
        return 0;
    }
    if (argc == 3 && streq(argv[1], "pids")) {
        put_result(each_listed_pid(argv[2], put_pid));
        return 0;
    }
    die("usage: unit run|quiet <program> [args...] | unit capture <size> <program> [args...]\n"
        "       unit mount <source> <target> <fstype> <flags> <data> | unit mkdirs <path> | unit loopback\n"
        "       unit caps | unit sandbox <program> [args...] | unit maskproc <place> | unit noipv6 <pid>\n"
        "       unit seconds <text> | unit streams <file> | unit init <how> confined|open <seconds> <hook script | -> <log file | -> [<grace>]\n"
        "       unit stop <pid> <seconds> | unit pids <file> | unit userspec <text>\n"
        "       unit volspec <spec> | unit volumes <root> <spec>... [-- <probe>...]\n"
        "       unit nameservers <resolv.conf> | unit dnslist <text>\n"
        "       unit sealed [words...] | unit sealed-readonly [words...]\n"
        "       unit relay <ptmx> -- <command...>\n"
        "       unit identity|command <passwd> <group> <exec's options...>");
}
