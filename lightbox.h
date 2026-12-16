#ifndef LIGHTBOX_H
#define LIGHTBOX_H

#include <lightc/syscall.h>
#include <lightc/types.h>
#include <lightc/string.h>
#include <lightc/print.h>
#include <lightc/format.h>
#include <lightc/io.h>
#include <lightc/digest.h>
#include <lightc/event.h>
#include <lightc/parse.h>
#include <lightc/path.h>
#include <lightc/process.h>
#include <lightc/random.h>
#include <lightc/time.h>
#include <lightc/userns.h>

#include "lightbox_sys.h"

/* mount(2) goes through lightc's wrapper. On x86_64 that wrapper has the
 * right syscall number from lightc 0.1.1 on; before, it called sendfile. */
#if LC_VERSION_MAJOR == 0 && (LC_VERSION_MINOR < 1 || (LC_VERSION_MINOR == 1 && LC_VERSION_PATCH < 1))
#error "lightbox needs lightc 0.1.1 or later"
#endif

/* What --version says: the release, set when it is tagged, and "-dev" after
 * it on the way to the next one. */
#define LIGHTBOX_VERSION "0.14.1-dev"

#define MAX_PATH         512
#define NAME_MAX_LEN     30
#define MAX_VOLS         16
#define MAX_LINKS        8
#define MAX_DEVICES      16     /* LB_DEV_EXTRA_MAX of lightbox_devices.h (ROADMAP G.1) */
#define MAX_DNS          3       /* as many as a resolver reads from resolv.conf */
#define MAX_PORTS        16      /* -p of create (ROADMAP N.1) */
#define RELAY_FLOWS      256     /* UDP flows of a box's relay at once (ROADMAP N.10) */
#define PORT_TEXT_MAX    32      /* "255.255.255.255:65535:65535/udp" and its NUL */
#define MAX_BOX_ENV      32      /* --env of create (ROADMAP N.6) */
#define BOX_ENV_MAX      1024    /* one KEY=VALUE of it, and its NUL */
#define PROXY_LOGIN_MAX  256     /* --proxy-login's <user>:<password> (ROADMAP N.8) */
#define PROXY_LOGIN_B64  344     /* the same in base64, as Basic sends it: 4 for each 3 */

/* What a container may reach (ROADMAP 8.5, 8.6): today's network, the
 * internet and its name servers only, nothing at all, or one port of the
 * gateway, or since 0.14 of another machine (ROADMAP N.7), where a proxy
 * listens. A .conf without the line is of a container made before 0.8,
 * which has today's. */
enum { NET_NAT = 0, NET_OUTSIDE = 1, NET_NONE = 2, NET_PROXY = 3 };
#define NET_MODE_TEXT_MAX 28    /* "proxy:255.255.255.255:65535" and its NUL */

/* What a box's monitor does when the box ends by itself (ROADMAP M.2): no
 * restart; one after an end that was a failure, at most a number of times in
 * a row; or one after every end but a stop's, and a start at boot unless a
 * stop stopped it. An end at the end of --ttl is never restarted. A .conf
 * without the line is of a box with none, as every box before 0.12 was. */
enum { RESTART_NO = 0, RESTART_ON_FAILURE = 1, RESTART_ALWAYS = 2 };
#define RESTART_TRIES_DEFAULT 5         /* on-failure without :<n> */
#define RESTART_TRIES_MAX     1000
#define RESTART_TEXT_MAX      16        /* "on-failure:1000" and its NUL */
#define RESTART_BACKOFF_MS    1000      /* the first wait before a restart, doubled at each in a row */
#define RESTART_BACKOFF_MAX_MS 60000    /* the longest, and the time a box runs to count from 0 again */

/* The largest legal container .conf: MAX_VOLS volumes and MAX_DEVICES
 * devices of two MAX_PATH paths each, MAX_LINKS links and the scalar keys.
 * The reader and the writer of a .conf use a buffer of exactly this size, so
 * a config is never cut on the way in or out; one that does not fit is an
 * error. */
#define CONF_MAX         40960
_Static_assert(CONF_MAX > MAX_VOLS * (2 * MAX_PATH + 8) + MAX_DEVICES * (2 * MAX_PATH + 12) +
                          MAX_LINKS * (NAME_MAX_LEN + 8) + MAX_PORTS * (PORT_TEXT_MAX + 8) + 512,
               "CONF_MAX is too small for the largest legal container config");

/* The limits as text, the way they are given and the way the file has them. */
#define MEM_TEXT_MAX    24      /* "<number>[K|M|G|T]" or "max" */
#define PIDS_TEXT_MAX   12      /* a count or "max" */
#define CPU_TEXT_MAX    12      /* CPUs, "2" or "0.5" */
/* --ttl as it is kept: a duration as parse_duration_ms takes it */
#define DURATION_TEXT_MAX 24
#define IO_TEXT_MAX     128     /* a line for io.max */

#define PIDS_LIMIT_MAX  4194304         /* the most processes Linux numbers */
#define CPU_LIMIT_MAX   512             /* CPUs */
#define CPU_PERIOD_US   100000          /* cpu.max: the period a quota is of */
#define OOM_SCORE_MIN   (-1000)
#define OOM_SCORE_MAX   1000
#define OOM_SCORE_UNSET (OOM_SCORE_MAX + 1)     /* not given: lightbox.conf's */

/* Which firewall lightbox puts its rules in, as Docker's firewall-backend. */
typedef enum { FIREWALL_IPTABLES, FIREWALL_NFTABLES } firewall_backend_kind;

typedef struct {
    char lightbox_dir[MAX_PATH];
    char rootfs[MAX_PATH];
    char container_dir[MAX_PATH];
    char run_dir[MAX_PATH];
    char cgroup_root[MAX_PATH];
    char cgroup_base[MAX_PATH];
    char bridge[32];
    char subnet[20];
    char gw[16];
    /* IPv6 for boxes of --ipv6 (ROADMAP N.3), which the host opts in to;
     * subnet6 is the /64 of fd00::/8 they and the bridge are on, as written */
    bool ipv6;
    char subnet6[48];
    /* A default_* setting that cannot be used is an empty string here, and
     * default_oom_ok is false: said once when the settings are read, and
     * refused by the command that would have needed it. */
    char default_mem[MEM_TEXT_MAX];
    char default_pids[PIDS_TEXT_MAX];
    char default_cpu[CPU_TEXT_MAX];
    int  default_oom;
    bool default_oom_ok;
    /* What --profile agent gives a box that no option gives a limit or a
     * lifetime (ROADMAP 8.10), empty when it cannot be used, as above.
     * agent_ttl is "none" for no lifetime, and agent_ttl_ok false when it
     * cannot be used. */
    char agent_mem[MEM_TEXT_MAX];
    char agent_pids[PIDS_TEXT_MAX];
    char agent_cpu[CPU_TEXT_MAX];
    char agent_ttl[DURATION_TEXT_MAX];
    bool agent_ttl_ok;
    int  start_timeout;     /* seconds start waits for the init hook; 0: not at all */
    char log_size[MEM_TEXT_MAX];    /* how much of its log a box keeps, as written (ROADMAP M.3) */
    int  stop_timeout;      /* seconds a container gets to end when it is asked to */
    char dns[64];           /* name servers for new containers, as written; empty: the host's */
    /* The firewall, as Docker's daemon.json has these: */
    bool firewall;              /* lightbox makes its rules (Docker: "iptables") */
    bool ip_forward;            /* setup turns IPv4 forwarding on, where firewall has it make the rules ("ip-forward") */
    bool ip_forward_no_drop;    /* and then leaves the FORWARD policy as it is ("ip-forward-no-drop") */
    bool ip_masq;               /* what leaves by anything but the bridge is masqueraded ("ip-masq") */
    firewall_backend_kind firewall_backend;     /* "firewall-backend" */
    /* With nftables, what lightbox's rules accept before they drop anything:
     * packets whose mark, under the mask, is this ("bridge-accept-fwmark"). */
    bool     accept_fwmark_set;
    uint32_t accept_fwmark;
    uint32_t accept_fwmask;
} global_config;

extern global_config cfg_global;

/* Where the settings come from: --config, then $LIGHTBOX_CONFIG, then
 * /etc/lightbox/lightbox.conf; or the built-in values. Where lightbox looked
 * before 0.6, $HOME/.config/lightbox/lightbox.conf, is not read: CONFIG_HOME
 * is a file there with nothing named and none in /etc, which ends the
 * command. */
#define CONFIG_ETC_FILE  "/etc/lightbox/lightbox.conf"
#define CONFIG_HOME_FILE ".config/lightbox/lightbox.conf"
typedef enum { CONFIG_GIVEN, CONFIG_ENV, CONFIG_ETC, CONFIG_HOME, CONFIG_NONE } config_source;
config_source config_source_of(const char *given, const char *from_env, bool etc_there, bool home_there);

/*
 * What a container is configured with: the content of its .conf.
 *
 * lightbox_container.c holds the one reader and the one writer of that
 * file. Everything else works on this structure and never on the file's
 * text, so there is one place that decides what a value may be.
 */

typedef struct {
    char src[MAX_PATH];
    char dst[MAX_PATH];
    bool ro;
} volume_spec;

/* A device of the host's that a container is given (ROADMAP G.1): its node
 * on the host, whose numbers are read at each start, as the kernel may give
 * one others after a boot; where it is in the container, under /dev; and
 * whether it is given to read alone. */
typedef struct {
    char host[MAX_PATH];
    char path[MAX_PATH];
    bool ro;
} device_spec;

/*
 * A port of the host's that reaches one of the box's (ROADMAP N.1): TCP, or
 * UDP where udp (ROADMAP N.10), on the host's address addr, which is
 * 127.0.0.1 unless another is given and 0 for every address the host has,
 * and its port host_port, to the box's port box_port. The relay of the box's
 * ports takes each connection, or each flow of datagrams of one client, and
 * makes one to box_port on the box's own loopback, so that what the box
 * serves on its loopback alone is published too. The address is as
 * parse_ipv4 gives it, its first number the highest byte.
 */
typedef struct {
    uint32_t addr;
    uint16_t host_port;
    uint16_t box_port;
    bool     udp;
} port_spec;

/* A box's id (ROADMAP 8.9): 16 lowercase hex digits that create draws and
 * .conf keeps, which the audit log tells a box from a later one of its name
 * by. A box made before boxes had one has none. */
#define BOX_ID_LEN 16

/* --profile (ROADMAP 8.10): what a box was made with, kept in .conf as
 * profile=agent. Each setting the profile gave is kept under its own key
 * beside it, so that what the profile means later does not change a box
 * that is there. --workspace binds its directory here, and makes it where
 * every exec runs. */
#define PROFILE_NONE  0
#define PROFILE_AGENT 1
#define WORKSPACE_DIR "/workspace"

/* What init reports when --ttl ended the container, besides 0 for a stop and
 * 1 for a failure (ROADMAP 8.8): its state is then "expired". */
#define INIT_EXPIRED 2

typedef struct {
    int  version;               /* 0: a file from before it had the line */
    char mem[MEM_TEXT_MAX];
    char swap[MEM_TEXT_MAX];    /* empty: not given, which is none */
    char pids[PIDS_TEXT_MAX];
    char cpu[CPU_TEXT_MAX];
    char io[IO_TEXT_MAX];       /* empty: no limit */
    int  oom_score;
    bool privileged;
    bool read_only;
    bool seccomp_allow;         /* the allow-list profile; false: the deny-list */
    int  net;                   /* NET_NAT, NET_OUTSIDE, NET_NONE or NET_PROXY */
    int  proxy_port;            /* NET_PROXY: the port its proxy listens on */
    char proxy_addr[16];        /* NET_PROXY: its proxy's address, as format_ipv4 writes it, or "" for
                                 * the gateway's (ROADMAP N.7) */
    int  ndns;                  /* the name servers create gave it, which outside lets it ask */
    char dns[MAX_DNS][16];
    char base[13];              /* the snapshot it overlays; empty: a copy of its base */
    char copied[13];            /* the snapshot --base made that copy of, which may be gone; empty: none, or not known */
    char ttl[DURATION_TEXT_MAX];    /* --ttl as given; empty: none */
    char id[BOX_ID_LEN + 1];    /* empty: made before boxes had one */
    int  profile;               /* PROFILE_NONE, or PROFILE_AGENT: made with --profile agent */
    char workdir[MAX_PATH];     /* where exec runs a command without --workdir; empty: / */
    int64_t ttl_ms;             /* its lifetime from each start, or 0 */
    int  restart;               /* RESTART_NO, RESTART_ON_FAILURE or RESTART_ALWAYS */
    int  restart_tries;         /* RESTART_ON_FAILURE: at most this many restarts in a row */
    char log_size[MEM_TEXT_MAX];    /* --log-size as given; empty: lightbox.conf's (ROADMAP M.3) */
    bool userns;                /* uid and gid 0 are uid_start and gid_start on the host */
    uint32_t uid_start;
    uint32_t gid_start;
    int  nvols;
    volume_spec vols[MAX_VOLS];
    int  ndevs;
    device_spec devs[MAX_DEVICES];
    bool gpu;                   /* --gpu: the host's GPUs, found at each start (ROADMAP G.3) */
    bool ipv6;                  /* --ipv6: an address of subnet6 too, with its rules (ROADMAP N.3) */
    int  nports;
    port_spec ports[MAX_PORTS];
    int  nlinks;
    char links[MAX_LINKS][NAME_MAX_LEN + 1];
    int  nenv;                  /* --env of create: KEY=VALUE for the hook and every exec (ROADMAP N.6) */
    char env[MAX_BOX_ENV][BOX_ENV_MAX];
    bool proxy_login;           /* --proxy-login: a relay of its own puts its login on what it sends
                                 * its proxy; the login is in .proxy-login, never here (ROADMAP N.8) */
} container_config;

#define CONTAINER_CONFIG_VERSION 1

/* Is this a limit as an option, a setting and the file may give it? */
[[nodiscard]] bool mem_limit_ok(const char *text);      /* <number>[K|M|G|T] or max */
[[nodiscard]] bool swap_limit_ok(const char *text);     /* the same, or 0 */
/* The bytes such a limit is: all there are for max, none for a swap of 0 */
[[nodiscard]] bool limit_bytes(const char *text, uint64_t *bytes);
/* A line for io.max: <major>:<minor> and one or more of rbps, wbps, riops and
 * wiops, each =<number> or =max, with a space before each */
[[nodiscard]] bool io_limit_ok(const char *text);
[[nodiscard]] bool pids_limit_ok(const char *text);     /* 1 to PIDS_LIMIT_MAX, or max */
/* 0.01 to CPU_LIMIT_MAX CPUs with at most two decimals: the quota, in
 * microseconds of each CPU_PERIOD_US */
[[nodiscard]] bool parse_cpu_limit(const char *text, int *quota_us);
[[nodiscard]] bool parse_oom_score(const char *text, int *out);
/* "allow" or "deny", the seccomp profile, as an option and the file give it */
[[nodiscard]] bool parse_seccomp_profile(const char *text, bool *allow);
/* "nat", "outside", "none", "proxy:<port>" or "proxy:<address>:<port>", as
 * --net and the file give it, into the config's net, proxy_port and
 * proxy_addr: NULL, or what is wrong with it, NET_MODE_WRONG where it is none
 * of them; and the text of a config's */
#define NET_MODE_WRONG "net is not nat, outside, none, proxy:<port> or proxy:<address>:<port>"
[[nodiscard]] const char *config_set_net(container_config *config, const char *text);
void config_net_text(char out[NET_MODE_TEXT_MAX], const container_config *config);
/* "no", "always", "on-failure" or "on-failure:<n>", n from 1 to
 * RESTART_TRIES_MAX, as --restart and the file give it, and the text of one,
 * which always names n */
[[nodiscard]] bool parse_restart_policy(const char *text, int *policy, int *tries);
void restart_policy_text(char out[RESTART_TEXT_MAX], int policy, int tries);
/* Whether a monitor restarts a box that ended, failed or not, at the end of
 * its --ttl or not, after *restarts restarts in a row: 0, with the wait
 * before it in *wait_ms; -1 for none, by the policy or as the end was the
 * --ttl's; -2 where on-failure's tries are used up. A box that ran
 * RESTART_BACKOFF_MAX_MS since its start counts from 0 again, which
 * *restarts says afterwards. */
[[nodiscard]] int restart_backoff(const container_config *config, bool failed, bool expired, int64_t ran_ms,
                                  int *restarts, int64_t *wait_ms);

/*
 * A volume as it is written: src:dst[:ro]. NULL when it is one, with both
 * paths normalised in vol; otherwise what is wrong with it. An option and
 * the file are both read through this, so they agree on what a volume is.
 */
[[nodiscard]] const char *parse_volume_spec(const char *spec, volume_spec *vol);
/* The destination alone, in the one spelling it is stored in. */
[[nodiscard]] const char *parse_volume_destination(const char *text, char dst[MAX_PATH]);

/*
 * A port as -p and the file give it (ROADMAP N.1): [<address>:]<host
 * port>:<box port>[/tcp], 127.0.0.1 without an address and 0.0.0.0 for every
 * address. NULL when it is one, or what is wrong with it. The text it is
 * kept and shown as is <address>:<host port>:<box port>, the address always
 * named. config_add_port refuses a second port on the same port of the host.
 */
[[nodiscard]] const char *parse_port_spec(const char *spec, port_spec *port);
void port_spec_text(char out[PORT_TEXT_MAX], const port_spec *port);
[[nodiscard]] const char *config_add_port(container_config *config, const port_spec *port);
/* A KEY=VALUE of create's --env, held to what a .conf line can be (ROADMAP N.6). */
[[nodiscard]] const char *config_add_env(container_config *config, const char *text);

/* nobody's uid and gid, which a host tool and the relay of a box's ports run as */
#define NOBODY_ID 65534u

/*
 * The relay of a box's published ports (lightbox_relay.c). relay_listen: a
 * TCP socket that listens on that address and port of the host's, or a UDP
 * socket bound there where udp, made as start makes it, or the negative
 * errno; relay_port_of: the port one has, for a socket that was given port
 * 0. relay_run, in a process of its own that holds nothing else:
 * listeners[i] relayed to ports[i].box_port, of ports[i]'s protocol, on the
 * loopback of the network namespace netns (-1: the one it is in), once it is
 * confined, which it says by a byte on ready. It ends only with an error.
 * flow_ms: how long a UDP flow lasts that the box has not answered, and one
 * it has, after its last datagram; NULL, lightbox's own, which the unit
 * cases shorten.
 */
lc_sysret relay_listen(uint32_t addr, uint16_t port, bool udp);
int relay_port_of(int32_t fd);
[[noreturn]] void relay_run(const int32_t *listeners, const port_spec *ports, int n, int32_t netns, int32_t ready,
                            const int64_t flow_ms[2]);

/*
 * The relay of a box's login at its proxy (lightbox_relay.c, ROADMAP N.8).
 *
 * proxy_login_read: the login of a file of --proxy-login, a line of
 * <user>:<password>, into out in base64, as Basic sends it; NULL, or why not,
 * which never says what the file holds. proxy_login_b64_ok: whether a text is
 * one that it wrote.
 *
 * proxy_head_read: the head of a request the box sent, in[0..len): whether it
 * is all there, and what the proxy is sent in its place, in out, its
 * Proxy-Authorization the relay's own, Basic <login>. A head that is not one
 * whose end and whose body's end the relay and any proxy see alike, or that
 * would have the login shown back, is refused, with the status to answer.
 *
 * proxy_relay_run, in a process of its own that holds nothing else: what
 * comes to listener goes to to_addr:to_port, once it is confined, which it
 * says by a byte on ready, with login, which it writes over once it has its
 * own copy. It ends only with an error.
 */
#define PROXY_HEAD_MAX 8192     /* a head the box sends, its empty line's included */
#define PROXY_AUTH_HEADER "Proxy-Authorization: Basic "
#define PROXY_OUT_MAX  (PROXY_HEAD_MAX + sizeof(PROXY_AUTH_HEADER "\r\n") - 1 + PROXY_LOGIN_B64 + \
                        sizeof("Connection: close\r\n") - 1)
enum proxy_kind { PROXY_MORE, PROXY_REFUSED, PROXY_TUNNEL, PROXY_REQUEST };
typedef struct {
    enum proxy_kind kind;
    uint32_t    head;       /* the bytes of the box's head, to the end of its empty line */
    uint32_t    out;        /* the bytes of out */
    uint64_t    body;       /* PROXY_REQUEST: its Content-Length, or 0 */
    int         status;     /* PROXY_REFUSED: 400, 405, 431 or 501 */
    const char *why;        /* PROXY_REFUSED: why, for the box */
} proxy_head;
[[nodiscard]] const char *proxy_login_read(const char *path, char out[PROXY_LOGIN_B64 + 1]);
bool proxy_login_b64_ok(const char *text);
proxy_head proxy_head_read(const uint8_t *in, uint32_t len, const char *login, uint8_t out[PROXY_OUT_MAX]);
[[noreturn]] void proxy_relay_run(int32_t listener, uint32_t to_addr, uint16_t to_port, char *login, int32_t ready);
/* Write zeros over a secret, which no compiler leaves out */
void secret_wipe(void *p, size_t n);

/*
 * create's options as they were given (lightbox.c), before anything is asked
 * of a host: cfg has what they say, with no default of lightbox.conf's and
 * nothing of --profile agent's agent_* settings. The texts are the
 * arguments'. create_request_take ends the command on what is no option or
 * not a value of one, and create_request_settle on options that do not go
 * together; on_failure's function is run first.
 */
typedef struct {
    container_config cfg;
    const char *address;        /* the address it is to have, which the caller sets; NULL: any */
    const char *rootfs;         /* --rootfs; NULL: lightbox.conf's */
    const char *base_id;        /* --base */
    const char *workspace;
    const char *proxy_login;    /* --proxy-login: the file of the login, which create reads */
    bool net_given;
    bool agent;                 /* --profile agent */
    bool full_copy;             /* --copy */
    int  ndns;
    char dns[MAX_DNS][16];
} create_request;
void create_request_init(create_request *r);
void create_request_take(create_request *r, int argc, char **argv, int *i);
void create_request_settle(create_request *r);
/* create's option of this name without its dashes, "mem" for "--mem", and
 * whether it takes a value; NULL where create has none */
const char *create_option_of(const char *name, bool *takes_value);
/* The name servers a container was made to ask, by the resolv.conf create
 * kept (ROADMAP H.1): how many */
int container_name_servers(const char *name, char out[MAX_DNS][16]);

/* run- and 12 hex digits: the name run gives its box */
bool run_box_name(const char *name);

/* lightbox fleet (lightbox_fleet.c, ROADMAP Track H): boxes on other
 * machines over SSH. It reads no lightbox.conf: each host has its own. */
void cmd_fleet(int argc, char **argv, char **envp);

/* A configuration with nothing in it and no limit given yet. */
void container_config_init(container_config *config);
/* Give every limit that has not been given the default of lightbox.conf.
 * NULL, or the name of a default_* setting that was needed and cannot be
 * used. */
[[nodiscard]] const char *container_config_fill_defaults(container_config *config);

/*
 * Read a container's .conf. NULL, or what is wrong, with the file and the
 * line named; the text is good until the next call. A key the file does not
 * have keeps its default. A file with a version line is lightbox's own
 * writing and is read strictly: an unknown key, a second value for a key and
 * a line that is not key=value are all errors. One without the line is from
 * before, and those are passed over as they were then.
 */
[[nodiscard]] const char *container_config_load(const char *name, container_config *config);
/* the same for text in hand, which it cuts into lines; path is for the message */
[[nodiscard]] const char *container_config_parse(char *text, const char *path, container_config *config);
void container_config_load_or_die(const char *name, container_config *config);
/* Is there one at all? A create that was killed wrote none. */
[[nodiscard]] bool container_config_exists(const char *name);

/* Write it, replacing the file in one step. NULL, or what went wrong. */
[[nodiscard]] const char *container_config_save(const char *name, const container_config *config);

/* The volume at a destination: its index, or -1. */
int config_volume_at(const container_config *config, const char *dst);
/* NULL, or why the volume cannot be added: no room, or the destination is taken. */
[[nodiscard]] const char *config_add_volume(container_config *config, const volume_spec *vol);
/* --device <host>[:<path>][:ro] and a .conf's device line (ROADMAP G.1):
 * NULL, or what is wrong with it. The path in the container is the host's
 * where none is given, and is under /dev and none of the nodes every
 * container has. */
[[nodiscard]] const char *parse_device_spec(const char *spec, device_spec *dev);
[[nodiscard]] const char *config_add_device(container_config *config, const device_spec *dev);
/* What a device given to a container is on the host now: NULL with its
 * numbers, or why it is not given. Never a block device, nor one that gives
 * the host away; to a box of --profile agent a GPU's compute nodes alone. */
[[nodiscard]] const char *device_check(const device_spec *dev, bool agent, uint32_t *major, uint32_t *minor);
/* The same of what is known of a node already, as start has it of the mount
 * it took of the node: NULL, or why the node at host is not given. */
[[nodiscard]] const char *device_refused(const char *host, const lc_file_info *stx, bool agent);
/* Why a node on a mount with nodev is not given: the host's nodev is not
 * lifted for a container, and in a user namespace it could not be. */
[[nodiscard]] const char *device_on_nodev(const char *host);
/* What a container of --userns needs to open a node as it is given
 * (ROADMAP G.2), from its mode and group, which stx has: NULL with *gid 0
 * when anyone may, NULL with its group's gid when only its group may, which
 * the container is then given; or why the container cannot open it. */
[[nodiscard]] const char *device_userns_group(const char *host, const lc_file_info *stx, bool ro, uint32_t *gid);
/* The host's GPUs for compute, as --gpu gives them (ROADMAP G.3, lightbox_gpu.c):
 * the render nodes of /dev/dri, NVIDIA's nodes and /dev/kfd under root, ""
 * for the host itself, each at its own path, in the order of their names:
 * how many, or -1 for more than max. */
[[nodiscard]] int gpu_devices(const char *root, device_spec *out, int max);
/*
 * NVIDIA's libraries for a box of --gpu (ROADMAP G.3): where root has
 * NVIDIA's kernel module loaded, the version it says in
 * /proc/driver/nvidia/version, the files of that version that a CUDA program
 * and nvidia-smi load, found in the host's directories of libraries under
 * root, and the host's links to them. 1 with them; 0 with no module; -1 with
 * the module and no libcuda of its version, which missing names.
 * root_has_musl: whether a root filesystem has musl's loader in /lib.
 */
#define NVIDIA_VERSION_MAX 32
#define NVIDIA_NAME_MAX    96
#define NVIDIA_FILES_MAX   8
#define NVIDIA_LINKS_MAX   24
#define NVIDIA_DIR         "/run/lightbox/gpu"
typedef struct {
    char version[NVIDIA_VERSION_MAX];
    int  nfiles;
    struct { char host[MAX_PATH]; char name[NVIDIA_NAME_MAX]; bool bin; } files[NVIDIA_FILES_MAX];
    int  nlinks;
    struct { char name[NVIDIA_NAME_MAX]; char target[NVIDIA_NAME_MAX]; } links[NVIDIA_LINKS_MAX];
    char missing[NVIDIA_NAME_MAX];
} nvidia_files;
[[nodiscard]] int nvidia_libraries(const char *root, nvidia_files *out);
[[nodiscard]] bool root_has_musl(const char *rootfs);
/* Take out every volume at a destination: how many there were. */
int config_remove_volumes_at(container_config *config, const char *dst);

void print_str(int32_t fd, const char *s);

/*
 * The status lightbox ends with when it fails: 1, but for exec, whose status
 * is its command's (ROADMAP 8.7). There a failure of lightbox's is
 * EXEC_FAILED, as env and timeout have it, so that a driver can tell it from
 * what the command did: 126 is a command that could not be executed, 127 one
 * that is not there, and EXEC_TIMED_OUT one that --timeout ended. Every exit
 * that is a failure of lightbox's uses failure_status, die and die2 among them.
 */
#define EXEC_TIMED_OUT 124
#define EXEC_FAILED    125
extern int failure_status;
/* fn is run before a failure ends this process, die's or fail_now's; NULL: nothing */
void on_failure(void (*fn)(void));
[[noreturn]] void fail_now(void);
[[noreturn]] void die(const char *msg);
[[noreturn]] void die2(const char *prefix, const char *detail);
bool streq(const char *a, const char *b);

/*
 * Text that has to arrive whole. None of these cut: a source that does not
 * fit is not copied in part, and the caller is told and has to say what
 * happens then. lightc's lc_string_copy cuts, so str_copy is lightbox's;
 * paths are joined by lightc's lc_path_join, which cuts nothing either.
 *
 * str_copy leaves an empty string and returns false. str_append appends
 * nothing and sets *overflow, which stays set, so a text can be put
 * together from many pieces and asked once whether it is whole. The _or_die
 * forms end the process with the text named; they are for a command's own
 * arguments and settings, where too long is the user's to correct.
 */
[[nodiscard]] bool str_copy(char *dst, const char *src, size_t max);
size_t str_append(char *dst, size_t pos, const char *src, size_t max, bool *overflow);
void str_copy_or_die(char *dst, const char *src, size_t max, const char *what);
void path_join_or_die(char *buf, size_t bufsz, const char *a, const char *b);
/* "/proc/<pid><suffix>", for a pid above 0: lightc's lc_proc_path reads 0
 * as the caller itself */
[[nodiscard]] bool proc_pid_path(char *buf, size_t bufsz, int pid, const char *suffix);

/*
 * Numbers are lightc's (<lightc/parse.h>): a whole number in decimal, a
 * minus sign before one below 0, no zero in front but in "0", and nothing
 * else, so that no text is one number here and another, in octal, to a
 * program that reads a zero in front so. parse_int_in reads a C string into
 * an int from min to max.
 */
[[nodiscard]] bool parse_int_in(const char *s, int min, int max, int *out);

/* A time limit in whole seconds, as an option or a setting gives it: digits
 * only, 0 to SECONDS_MAX. */
#define SECONDS_MAX            86400
#define START_TIMEOUT_DEFAULT  30
#define STOP_TIMEOUT_DEFAULT   10
[[nodiscard]] bool parse_seconds(const char *s, int *out);

/*
 * A duration in milliseconds, above 0 and at most DURATION_MAX_MS, as
 * lightc's lc_parse_duration_ms reads one: a whole number, then up to three
 * digits after a point, and a unit, ms, s, m, h or d, or none for seconds.
 * "2s", "1.5m", "90" and "500ms" are durations; "0", ".5", "1.", "05s",
 * "1.2345s", "1.5ms", "-1", "+1", "1 s" and "2x" are not.
 */
#define DURATION_MAX_MS ((int64_t)365 * 86400 * 1000)
[[nodiscard]] bool parse_duration_ms(const char *text, int64_t *ms);
int fmt_int(char *buf, int val);

/* A C string as the content of a file, by lightc's lc_file_write_all_flags
 * with its flags: LC_FILE_WRITE_EXISTING for a file of the kernel's, of
 * /proc, /sys or a cgroup, which is never made where it is missing;
 * LC_FILE_WRITE_ATOMIC for a file given its content in one step, by a
 * rename, so that a reader finds the old content or the new, on the disk
 * when it returns; and with LC_FILE_WRITE_NO_SYNC as well for the records of
 * what is running, which no reboot outlives anyway, in MODE_PRIVATE_FILE. */
[[nodiscard]] lc_result write_text(const char *path, const char *text, int32_t mode, int32_t flags);

/* Modes for what lightbox creates. Container storage is for root alone: root
 * filesystems hold setuid binaries and secrets other local users must not
 * reach, and the records beside them say what each container may do. */
#define MODE_PRIVATE_DIR   0700
#define MODE_PRIVATE_FILE  0600
#define MODE_PUBLIC_FILE   0644

/* write_text's flags for a record of what is running, under the run
 * directory: whole or not there, and never synced, as no reboot outlives it */
#define WRITE_RECORD (LC_FILE_WRITE_ATOMIC | LC_FILE_WRITE_NO_SYNC)

/* Files in a root filesystem that is not this process's root: <root>/<dir>/<name>,
 * with every link on the way followed as that root's own processes would
 * follow it, so that nothing is read or written outside the root. dir is one
 * directory name, and is made if it is missing.
 *
 * Writing is atomic, and replaces a link of that name with the file. 0 or -1.
 * Reading gives the text and its length, 0 for a file that is not there, and
 * -1 for one that cannot be read, is not a regular file or does not fit. */
/* The cgroup device program of lightbox_devices.h, loaded (ROADMAP 8.4),
 * with a row for each device a container is given (ROADMAP G.1): its
 * descriptor, or -errno, -EINVAL for rows it may not have. A program the
 * kernel refuses is loaded once more for the verifier to say why, into log,
 * which is empty otherwise. */
struct lb_dev_row;
lc_sysret device_program_load(const struct lb_dev_row *extra, size_t nextra, char *log, uint32_t log_size);
/* Whether the kernel has no bpf system call at all, which anyone may ask:
 * then no device program is loaded, by root either (ROADMAP R.4). */
[[nodiscard]] bool bpf_call_missing(void);

[[nodiscard]] int write_file_in_root(const char *root, const char *dir, const char *name,
                                     const char *data, int32_t mode);
[[nodiscard]] int read_file_in_root(const char *root, const char *dir, const char *name,
                                    char *buf, size_t bufsz);
void cfg_global_init(void);
/* the value of a variable in an environment, or NULL */
const char *env_get(char **envp, const char *name);
/* given: the path --config names, or NULL */
void cfg_global_load(char **envp, const char *given);

/* At most bufsz - 1 bytes of a file, in one read, and a NUL: the length, or
 * -1. lightc's lc_file_read_all takes its buffer from the heap, which
 * lightbox does not use. */
int read_file(const char *path, char *buf, size_t bufsz);
/* access(2)'s X_OK, by faccessat2, or faccessat before Linux 5.8, so that
 * doctor works on a kernel below the floor to say so. Whether a file or a
 * directory is there is lightc's: lc_file_exists, lc_file_is_directory. */
bool path_executable(const char *path);
/* A release as uname gives it, "6.12.117-x": at least want_major.want_minor?
 * What it reads goes in major and minor, -1 each when it reads nothing. */
bool kernel_release_at_least(const char *release, int want_major, int want_minor, int *major, int *minor);
/* The kernel lightc and lightbox need. */
#define KERNEL_FLOOR_MAJOR 5
#define KERNEL_FLOOR_MINOR 10
/* mkdir -p, by lightc's lc_directory_create_all, mode 0755: 0, or -1 with
 * the failure reported */
[[nodiscard]] int make_dirs(const char *path);
/* ip link set lo up, in this process: 0, or -1 with the failure reported */
[[nodiscard]] int loopback_up(void);
void require_rm_rf(const char *path);

/* Running a program and waiting for it. The result is its exit status, 0 to
 * 255, or one of these when there is none; each of them has been reported on
 * stderr by the time the call returns. */
#define RUN_FORK_FAILED  256   /* no child process could be made */
#define RUN_EXEC_FAILED  257   /* the program could not be executed */
#define RUN_SIGNALED     258   /* a signal ended the program */
#define RUN_WAIT_FAILED  259   /* the program could not be waited for */

extern const char *const TOOL_ENV[];   /* what tools run with: a fixed PATH */

[[nodiscard]] int run_cmd(const char *prog, const char *const argv[]);
/* the same with the program's stdout and stderr sent to /dev/null */
[[nodiscard]] int run_cmd_quiet(const char *prog, const char *const argv[]);
/* the same with another environment than TOOL_ENV */
[[nodiscard]] int run_cmd_env(const char *prog, const char *const argv[], const char *const envp[]);
/* the same with the program's stdout collected in out as a string, cut to fit */
[[nodiscard]] int run_cmd_capture(const char *prog, const char *const argv[], char *out, size_t outsz);
/* the same, with what it says on stderr thrown away */
[[nodiscard]] int run_cmd_capture_quiet(const char *prog, const char *const argv[], char *out, size_t outsz);
/* the same with input as the program's standard input, at most RUN_INPUT_MAX bytes of it */
#define RUN_INPUT_MAX 32768
[[nodiscard]] int run_cmd_input(const char *prog, const char *const argv[], const char *input, bool quiet);
/* the same, with what it says on stdout and stderr both collected in out, cut to fit */
[[nodiscard]] int run_cmd_input_capture(const char *prog, const char *const argv[], const char *input,
                                        char *out, size_t outsz);

lc_sysret exec_program(const char *prog, const char *const argv[], const char *const envp[]);
/* lightc's wait for the child pid, again after each signal that ends it:
 * 0 with *status filled in, or -1. lc_wait_status_exit_code gives the exit
 * status a shell would. */
[[nodiscard]] int wait_child(int32_t pid, lc_wait_status *status);
/* Has the child pid ended? Reaped then, with how in *status, by lightc's
 * wait without waiting. */
[[nodiscard]] bool child_ended(int32_t pid, lc_wait_status *status);
/* Close every descriptor of this process but a, b and c, which are open and
 * different: what a child that reads bytes somebody else wrote holds before
 * it is confined (ROADMAP I.12 and L.3). 0, or -1. */
[[nodiscard]] int close_all_fds_but(int32_t a, int32_t b, int32_t c);
/* mount(2): 0, or -1 with the failure reported. A change of a mount's flags
 * (MS_REMOUNT | MS_BIND) keeps the restrictions the mount already has. */
[[nodiscard]] int do_mount(const char *source, const char *target,
                           const char *fstype, uint64_t flags, const char *data);
/* the same, ending the process on failure */
void require_mount(const char *source, const char *target,
                   const char *fstype, uint64_t flags, const char *data);
const char *tool_path_iptables(void);
const char *tool_path_iptables_restore(void);
const char *tool_path_ip6tables(void);
const char *tool_path_ip6tables_restore(void);
const char *tool_path_nft(void);
const char *tool_path_cp(void);
const char *tool_path_rm(void);
bool tool_available(const char *path);
void require_tool(const char *label, const char *path);
/* a macro's value as a string literal */
#define STRINGIFY_(x) #x
#define STRINGIFY(x)  STRINGIFY_(x)

void validate_name(const char *name);
/* [a-zA-Z0-9_-], 1 to NAME_MAX_LEN characters: what validate_name accepts */
bool name_is_valid(const char *name);

/* The most containers one listing holds. */
#define MAX_LISTED 1024
/* The containers under container_dir, sorted by name: every directory whose
 * name is a valid container name. Anything else there is not lightbox's and is
 * left out. Stores at most max names and returns how many; *more, if given,
 * says whether some did not fit. */
int list_containers(char names[][NAME_MAX_LEN + 1], int max, bool *more);
/* The entries of a directory that valid takes, directories only, sorted. */
int list_entries(const char *dir, bool (*valid)(const char *), char names[][NAME_MAX_LEN + 1], int max, bool *more);

/* ─── User namespaces (lightbox_userns.c) ───────────────────────────────── */

/* A container's own ids: USERNS_SIZE uids and gids from the ranges that
 * /etc/subuid and /etc/subgid give USERNS_OWNER, as Podman's --userns=auto
 * takes those of "containers". Its uid 0 is uid_start on the host. */
#define USERNS_SIZE      65536u
#define USERNS_OWNER     "lightbox"
#define SUBUID_FILE      "/etc/subuid"
#define SUBGID_FILE      "/etc/subgid"
#define SUBID_RANGES_MAX 256
typedef struct {
    uint32_t start;
    uint32_t count;
} subid_range;
/* A decimal number of at most 4294967295, without a zero in front. */
[[nodiscard]] bool parse_u32_text(const char *text, uint32_t *out);
/* A first id of a range: a number, not 0, whose range ends before 4294967295. */
[[nodiscard]] bool userns_start_ok(const char *text, uint32_t *start);
void format_u32(char out[11], uint32_t value);
/* The ranges that a subid file's text gives owner: how many, or -1 for a
 * line of owner's that is no usable range, whose number *line then has. */
int subid_ranges(const char *text, const char *owner, subid_range *out, int max, int *line);
/* The first range of USERNS_SIZE uids that overlaps none of the ntaken
 * taken[i][0], and the first of gids that overlaps none of taken[i][1].
 * NULL, or why there is none. */
const char *userns_choose(const subid_range *uids, int nu, const subid_range *gids, int ng,
                          const uint32_t taken[][2], int ntaken, uint32_t *uid_start, uint32_t *gid_start);
/* How many ranges of USERNS_SIZE uids and gids the two files give lightbox,
 * taken or not; -1 when one of them has a line that is no range. */
int userns_range_count(void);
/* The same from /etc/subuid, /etc/subgid and every container's .conf, under
 * the store's lock. NULL, or why there is none. */
const char *userns_allocate(uint32_t *uid_start, uint32_t *gid_start);
/* A line of a uid_map or gid_map is lightc's lc_id_range: count ids from
 * inside, in the namespace, are the ids from outside in the one it was made
 * in. To an idmapped mount, inside is the id a file has on its filesystem
 * and outside the one it shows. ID_MAP_LINE_MAX: the most bytes a line takes
 * as the kernel prints it back, "%10u %10u %10u\n", with its NUL and room. */
#define ID_MAP_LINE_MAX 36
/* The maps of a volume of a container with --userns whose source is owned
 * by owner_uid and owner_gid on the host: they are its root, uid_start and
 * gid_start, and no other id is mapped. False for a source of host root's,
 * uid 0 or gid 0, which no container may stand for. */
[[nodiscard]] bool volume_maps(uint32_t owner_uid, uint32_t owner_gid, uint32_t uid_start, uint32_t gid_start,
                               lc_id_range *uids, lc_id_range *gids);
/* uid_map and gid_map of a process in a new user namespace: 0, or minus an errno */
[[nodiscard]] int userns_write_maps(int pid, uint32_t uid_start, uint32_t gid_start);
/*
 * The host's groups of the devices a container of --userns is given, which
 * only their group may open (ROADMAP G.2): each is one more line of its gid
 * map, of one gid, at USERNS_DEVICE_GID and on, past its range, and its
 * processes hold them. No id 0 of the host's is ever one of them.
 * userns_gid_map: the map's lines, how many, 0 for a group that may not be
 * one or more than MAX_DEVICES; userns_write_maps_with: both maps, the gid
 * map with those lines; gid_map_device_groups: the gids inside of those
 * lines in the text of a gid_map, how many.
 */
#define USERNS_DEVICE_GID USERNS_SIZE
#define USERNS_MAP_TEXT_MAX (ID_MAP_LINE_MAX * (1 + MAX_DEVICES))
[[nodiscard]] size_t userns_gid_map(lc_id_range map[1 + MAX_DEVICES], uint32_t gid_start, const uint32_t *groups,
                                    size_t ngroups);
[[nodiscard]] int userns_write_maps_with(int pid, uint32_t uid_start, uint32_t gid_start, const uint32_t *groups,
                                         size_t ngroups);
int gid_map_device_groups(const char *text, uint32_t *inside, int max);
/* A user namespace with a container's maps, for idmapped mounts: a
 * descriptor, or minus an errno */
[[nodiscard]] int userns_fd_with(uint32_t uid_start, uint32_t gid_start);
/* The same with the maps given, a line each */
[[nodiscard]] int userns_fd_mapped(const lc_id_range *uids, const lc_id_range *gids);
/* An idmapped, nodev copy of the mount at path, attached nowhere; nosuid
 * unless privileged. Its descriptor, or minus an errno and *step the call. */
[[nodiscard]] int idmapped_tree(const char *path, int userns_fd, bool privileged, const char **step);
[[nodiscard]] int attach_tree(int tree, const char *target);

/* ─── SHA-256 (lightc's, ROADMAP I.1 and L.3) ───────────────────────────── */

/*
 * What a blob of an image is named by is <lightc/digest.h>'s since L.3:
 * lc_sha256_start, lc_sha256_add for each piece, of any length, so that a
 * layer is hashed while it is written or read, and lc_sha256_finish, which
 * begins the hash again. lc_sha256_hex writes a digest as the 64 lowercase
 * hex digits and their NUL that a blob's name and a descriptor have, and
 * lc_sha256_hex_valid says whether a text is one.
 */

/* ─── tar (lightbox_tar.c, ROADMAP I.2 and I.3) ─────────────────────────── */

/* The longest name an archive's entry may have from its root, a link's
 * target too, with the NUL: the kernel's own limit for a path. */
#define TAR_PATH_MAX 4096

/* Where an archive's bytes go, all of them and in order: 0, or anything else
 * to end the writing. */
typedef int (*tar_sink)(void *to, const void *data, size_t len);

/*
 * A tree written as a tar archive, the way a layer of an image is one. The
 * same tree gives the same bytes every time. The caller sets the first five
 * members; the others say afterwards what was written and what was not.
 */
typedef struct {
    tar_sink    sink;
    void       *to;
    /* Ids are written less these, and one that is not in the 65536 from a
     * start that is not 0 ends the writing: a container's with --userns has
     * its files under its own range, and an image has them from 0. */
    uint32_t    uid_start;
    uint32_t    gid_start;
    /* The tree is an overlay's upper directory: what it marks as taken out
     * of its base is written as an image marks it. */
    bool        overlay;
    /* For lightbox cp (ROADMAP C.1): names are taken as they are, one that
     * begins with .wh. too, which nothing reads as a mark then; every owner
     * is written as 0 with owners_root; and no setuid or setgid bit with
     * no_setid. */
    bool        plain;
    bool        owners_root;
    bool        no_setid;

    uint64_t    entries;            /* written */
    uint64_t    sockets;            /* left out: a socket is of a process that is gone */
    uint64_t    attributes_left;    /* extended attributes an archive does not carry */
    const char *failure;            /* NULL, or what ended the writing */
    char        failed_at[TAR_PATH_MAX];    /* and the entry it was at, from the tree's root */
} tar_writer;

/* The tree under a directory, which is not an entry itself, and the
 * archive's end: 0, or -1 with failure and failed_at set. */
[[nodiscard]] int tar_write_tree(tar_writer *w, int32_t dirfd);
/* One entry of a directory, name, and what is in it where it is one, at the
 * archive's top as as, and the archive's end: what lightbox cp sends. */
[[nodiscard]] int tar_write_one(tar_writer *w, int32_t dirfd, const char *name, const char *as);
/* Several, each by its path under the directory, which is its name in the
 * archive too, and the archive's end: what an image is sent as. */
[[nodiscard]] int tar_write_names(tar_writer *w, int32_t dirfd, const char *const *names, size_t count);

/* Where an archive's bytes come from, in order: how many were put at data,
 * at most len, 0 at the archive's end, or less than 0 to end the reading.
 * It is called in the process that unpacks, not in the caller's. */
typedef int64_t (*tar_source)(void *from, void *data, size_t len);

/* What the directory an archive is unpacked into is. An image marks what a
 * layer takes out of the ones under it with names that begin with .wh. */
typedef enum {
    TAR_INTO_TREE,              /* one tree for all layers: a mark takes out what it names */
    TAR_INTO_UPPER,             /* an overlay's upper directory: a mark becomes the overlay's own */
    TAR_INTO_UPPER_USERXATTR,   /* the same, for an overlay mounted with userxattr */
    TAR_INTO_COPY,              /* lightbox cp (ROADMAP C.1): a name is a name, and no mark */
} tar_into;

/*
 * An archive unpacked into a directory, by a process of its own whose root is
 * that directory: no name and no link of the archive leads out of it. The
 * caller, which has to be root there, sets the first five members; the others
 * say afterwards what was made and what was not.
 */
typedef struct {
    tar_source  source;
    void       *from;
    /* The one descriptor the source reads: the process that unpacks keeps
     * it, the root's and the pipe it answers on, and closes every other one
     * before it reads a byte (ROADMAP I.12). */
    int32_t     source_fd;
    /* Ids are made these more, and with a start that is not 0 one that is
     * not in the 65536 from it ends the unpacking. */
    uint32_t    uid_start;
    uint32_t    gid_start;
    tar_into    into;
    /* For lightbox cp (ROADMAP C.1): no setuid or setgid bit is made with
     * no_setid; and with owner_given every entry is owner_uid's and
     * owner_gid's, whatever the archive says. */
    bool        no_setid;
    bool        owner_given;
    uint32_t    owner_uid;
    uint32_t    owner_gid;

    uint64_t    entries;            /* made, or taken out by a mark */
    uint64_t    devices;            /* not made: a container's devices are lightbox's to give */
    uint64_t    attributes_left;    /* extended attributes that were not set */
    uint64_t    bytes;              /* read from the source, to its end */
    uint8_t     digest[LC_SHA256_BYTES];   /* and their SHA-256, when the unpacking did not fail */
    const char *failure;            /* NULL, or what ended the unpacking */
    /* and the entry it was at, as the archive names it, with a ? for each
     * byte that is not printable: empty before the first */
    char        failed_at[TAR_PATH_MAX];
} tar_reader;

/* The archive's entries under a directory, to the source's end: 0, or -1
 * with failure and failed_at set. What was made before a failure stays. */
[[nodiscard]] int tar_read_tree(tar_reader *r, int32_t dirfd);

/* ─── JSON, read (lightbox_json.c, ROADMAP I.4) ─────────────────────────── */

/*
 * What an image's index, manifest and configuration are written in. A text
 * is checked whole and strictly, json_check, and then its values are looked
 * up in it; nothing is built from it, and a value is its bytes in the text,
 * which has to stay where it is for as long as one is used.
 */
#define JSON_TEXT_MAX  ((size_t)1 << 20)    /* the longest text that is read */
#define JSON_DEPTH_MAX 32                   /* arrays and objects inside one another */

typedef enum { JSON_NULL, JSON_FALSE, JSON_TRUE, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT } json_kind;

typedef struct {
    const char *text;
    size_t      len;
} json_value;

/* Why a text is not read, and where: the bytes before the place, its line
 * from 1, and its column in the line, in bytes and from 1. */
typedef struct {
    const char *why;
    size_t      offset;
    size_t      line;
    size_t      column;
} json_refusal;

/* A text as RFC 8259 has one, and nothing that readers take differently: a
 * name twice in one object, bytes that are no UTF-8, half a surrogate pair,
 * \u0000, anything but blanks around the value. 0 and the value the text is,
 * or -1 and why not. */
[[nodiscard]] int json_check(const char *text, size_t len, json_value *root, json_refusal *why);

json_kind json_kind_of(json_value v);

/* An array's elements or an object's members, in the order they are written:
 *   for (bool more = json_first(v, &item); more; more = json_next(&item)) */
typedef struct {
    json_value name;    /* of a member, a string; of an element, nothing */
    json_value value;
    json_value rest;    /* what follows it in its array or object */
    bool       named;
} json_item;
[[nodiscard]] bool json_first(json_value in, json_item *item);
[[nodiscard]] bool json_next(json_item *item);
size_t json_count(json_value v);

/*
 * The value at a path from v, written as RFC 6901 has a path: "" is v,
 * "/layers/0/digest" the member digest of the first element of the member
 * layers; in a name, ~1 stands for / and ~0 for ~. 1 with the value, 0 when
 * nothing is there, and -1 when an object on the way has a member whose name
 * is the path's but for the case of its letters: Go's reader of JSON takes
 * that member for the field, so that the text says two things.
 */
[[nodiscard]] int json_at(json_value v, const char *path, json_value *out);

/* What a string says, its escapes resolved, with a NUL: its length, or -1
 * and an empty text for what is no string or does not fit. */
[[nodiscard]] int64_t json_text(json_value v, char *out, size_t size);
[[nodiscard]] bool json_text_is(json_value v, const char *text);
/* A number written with digits alone, 0 to 2^64 - 1: no sign, no fraction
 * and no exponent, which is how a size and a version are written. */
[[nodiscard]] bool json_whole(json_value v, uint64_t *number);

/* ─── JSON, printed (lightbox_meta.c) ───────────────────────────────────── */

void json_string(const char *s);
/* "key": with the comma that separates it from the member before it */
void json_key(const char *key, bool first);

/* Is this command one that fleet apply runs here, by --via fleet? (lightbox.c) */
[[nodiscard]] bool fleet_asks(void);

/* ─── Base snapshots (lightbox_base.c) ──────────────────────────────────── */

#define BASE_ID_LEN  12
#define BASE_ID_TEXT (BASE_ID_LEN + 1)
bool base_id_ok(const char *id);
/* The directory a snapshot was taken of, or the image it was unpacked from:
 * false where that cannot be read */
[[nodiscard]] bool base_source_read(const char *id, char source[MAX_PATH]);
void bases_dir_path(char out[MAX_PATH]);
/* <bases>/<id>/rootfs: false for an id that is not one */
bool base_rootfs_path(char out[MAX_PATH], const char *id);
/* A snapshot of a base directory taken now: 0, or -1 once said. */
int base_take(const char *source, char id[BASE_ID_TEXT]);
/* The two halves of that, for a snapshot that is filled another way: its id
 * drawn and <bases>/.<id>.new made, with its source line and its time on
 * record and nothing else in it; and that directory put in place under the
 * id. Each 0, or -1 once said, with the directory taken away. */
int base_begin(const char *source, char id[BASE_ID_TEXT], char fresh[MAX_PATH]);
int base_commit(const char *id, const char *fresh);
/* Every <bases>/.<id>.new that a command which was killed left, taken away
 * and said, where this process holds the store's lock (ROADMAP F.7);
 * base_begin does it first, and base rm. */
void bases_clear_unfinished(void);
/* A snapshot that was put in place and that nothing came to use, taken away */
void base_discard(const char *id);
/* The newest snapshot of a base directory, or one taken now, which took
 * says: 0, or -1 once said. */
int base_snapshot_for(const char *source, char id[BASE_ID_TEXT], bool *took);
int list_bases(char ids[][NAME_MAX_LEN + 1], int max);
/* <bases>/<id>/layer: the digest and the size of the snapshot written as a
 * layer of an image, which an export keeps (ROADMAP I.5). False when none
 * is kept, or what is there is no such record. */
[[nodiscard]] bool base_layer_read(const char *id, char digest[LC_SHA256_HEX + 1], uint64_t *size);
[[nodiscard]] int base_layer_keep(const char *id, const char *digest, uint64_t size);
/* The layers of an image that a snapshot was unpacked from, one over the
 * other: "sha256:<digest>" and a newline for each, the digest of the layer
 * as it is unpacked. Kept in a snapshot that is being made, in the directory
 * base_begin gave; and the snapshot that is those layers, if there is one. */
#define IMAGE_LAYERS_MAX    128
#define BASE_IMAGE_TEXT_MAX (IMAGE_LAYERS_MAX * (LC_SHA256_HEX + 8) + 1)
[[nodiscard]] int base_image_keep(const char *fresh, const char *layers);
[[nodiscard]] bool base_of_layers(const char *layers, char id[BASE_ID_TEXT]);
/* The mount options of an overlay of a snapshot with this upper and work
 * directory, or false where a path cannot go into them. */
bool overlay_options(char *out, size_t max, const char *id, const char *upper, const char *work);
/* What every overlay of a container is mounted with beside its directories
 * (ROADMAP I.14): no directory stands for one of the snapshot, and no file
 * keeps its bytes there, so that a container's files are all in its rootfs/
 * on every host, whatever the host's own settings for overlays are. */
#define OVERLAY_WHOLE_OPTIONS "redirect_dir=off,metacopy=off"
/* Whether an upper directory is all of what it stands for: 1 yes; 0 no, with
 * the path of the first entry that is not, a directory moved from the
 * snapshot or a file whose bytes are there, as an overlay mounted without
 * those options leaves them; -1 when it cannot be read through. */
int overlay_upper_whole(const char *upper, char *found, size_t max);
void cmd_base(int argc, char **argv);

/* ─── Images (lightbox_image.c, ROADMAP Track I) ────────────────────────── */

/* export <name> <dir>: a container that is not running as an OCI image
 * layout in a directory of its own */
void cmd_export(int argc, char **argv);

/*
 * Generations (ROADMAP I.10). A container that is exported is of a line,
 * which the first export names with 16 hex digits drawn then, and at a
 * generation of it: the first export is 1, and each export of a container
 * that was started since the one before is one more. A generation has a
 * token of its own, 8 hex digits drawn when it is made, and a container and
 * an image keep those of the generations they come from, the newest last:
 * by them one is known to continue the other, or not to.
 *
 *   <container>/.generation   "<line> <number> <token>,<token>,...\n"
 *   <container>/.changed      there when the container was started, or
 *                             reset, since its generation was written
 */
#define LINEAGE_HEX            16
#define GENERATION_HEX         8
#define GENERATIONS_KEPT       32
#define GENERATION_HISTORY_MAX (GENERATIONS_KEPT * (GENERATION_HEX + 1) + 1)

typedef struct {
    char     lineage[LINEAGE_HEX + 1];      /* empty: of no line */
    uint32_t number;                        /* of the newest generation: 1 and up */
    int      count;                         /* how many tokens are kept: at least 1 */
    char     tokens[GENERATIONS_KEPT][GENERATION_HEX + 1];
} generation;

/* what one generation is to another of its line, or that it is of none */
typedef enum {
    GENERATION_OF_ANOTHER_LINE,
    GENERATION_THE_SAME,
    GENERATION_CONTINUED,                   /* the second continues the first */
    GENERATION_CONTINUES,                   /* the first continues the second */
    GENERATION_APART,                       /* of one line, and neither continues the other */
} generation_relation;

/* A container's generation on record: false where it has none, or what is
 * there is none. */
[[nodiscard]] bool generation_read(const char *name, generation *g);
[[nodiscard]] int generation_keep(const char *name, const generation *g);
/* Of no line any more: what is on record is taken away */
void generation_forget(const char *name);
/* Whether the container was started, or reset, since its generation was written */
[[nodiscard]] bool generation_changed(const char *name);
/* On record that it was: 0, also for a container of no line, which keeps no
 * such record; -1 when it could not be written. And that record taken away. */
[[nodiscard]] int generation_started(const char *name);
void generation_unchanged(const char *name);
/* The tokens as an image carries them, "<token>,<token>,...", and taken from that */
void generation_history_text(const generation *g, char out[GENERATION_HISTORY_MAX]);
[[nodiscard]] bool generation_history_take(const char *text, generation *g);
generation_relation generation_compare(const generation *first, const generation *second);

/*
 * An image that import read (ROADMAP I.6): every blob of it was held to the
 * size and the SHA-256 it is named by, and its layers are open. The limits
 * are those its manifest carries, each empty where it carries none.
 */
typedef struct {
    char     digest[LC_SHA256_HEX + 1];     /* of the blob */
    char     diff_id[LC_SHA256_HEX + 1];    /* of the layer as it is unpacked, which the configuration names */
    uint64_t size;
    bool     gzip;                          /* the blob is the layer compressed */
    int32_t  fd;
} image_layer;

typedef struct {
    char        dir[MAX_PATH];
    char        manifest[LC_SHA256_HEX + 1];
    char        config[LC_SHA256_HEX + 1];
    int         nlayers;
    image_layer layers[IMAGE_LAYERS_MAX];
    char        name[NAME_MAX_LEN + 1];     /* what the container was called where it was exported */
    char        mem[MEM_TEXT_MAX];
    char        swap[MEM_TEXT_MAX];
    char        pids[PIDS_TEXT_MAX];
    char        cpu[CPU_TEXT_MAX];
    char        ttl[DURATION_TEXT_MAX];
    bool        lightbox;                   /* export wrote it: its annotations are lightbox's, of the version read here */
    generation  gen;                        /* the generation it is, of its container's line; of none where it names none */
    bool        command;                    /* its configuration names a command to start, which lightbox does not read */
} image;

/* The image in a directory, read and held to its digests. What is no image
 * that import takes ends the process, said; what an image says of its
 * container and import does not take is said too, as a note. */
void image_open(const char *dir, image *img);
/* The same for a directory an image was received into, which is the
 * command's own and is not named: what came is said to be wrong. */
void image_open_received(const char *dir, image *img);
/*
 * An image that is for another machine (ROADMAP H.3): its manifest and its
 * configuration are held to their digests, and its layers are there and of
 * their size, but not read, and none is open. What architecture it is for is
 * for the machine it is sent to. What is no image ends the process, said.
 */
void image_look(const char *dir, image *img);
/* The name of an image in a registry, with its digest: docker://<registry>/
 * <name>@sha256:<64 hex digits>, of letters, digits and what a shell reads as
 * no word of its own. NULL, with where the digits begin; or why it is none. */
[[nodiscard]] const char *image_reference(const char *text, const char **digest);
/* Such an image as an archive: its two files and the blobs it is made of, and
 * nothing else that its directory has. 0, or -1 once said, where it is not
 * the descriptor that failed. */
[[nodiscard]] int image_send(const image *img, int32_t fd);
/* The first count layers as base_image_keep and base_of_layers take them */
void image_layers_text(const image *img, int count, char out[BASE_IMAGE_TEXT_MAX]);

typedef struct {
    uint64_t entries, devices, attributes_left, bytes;
} image_unpacked;
/* count layers from the one at first, unpacked into a directory one over the
 * other, each held to the digest the configuration names for it as it is
 * unpacked; a compressed one through the inflater below. 0, or -1 once said,
 * with what was unpacked until then left for the caller to take away. */
[[nodiscard]] int image_unpack(const image *img, int first, int count, const char *dir, tar_into into,
                               uint32_t uid_start, uint32_t gid_start, image_unpacked *total);

/*
 * The snapshot that is the first count layers of an image, one unpacked over
 * the other: one that is here already, by the record it keeps of the layers
 * it was unpacked from, or of the layer an export wrote it as; or one made
 * now, in a directory that is put in place when it is whole. 0, with its id
 * and whether it was made now; -1 once said, with nothing kept.
 */
[[nodiscard]] int image_base(const image *img, int count, char id[BASE_ID_TEXT], bool *took, image_unpacked *total);
/* What of an image was left out when it was unpacked, and what of it lightbox
 * does not read, each as a note on standard output */
void image_notes(const image *img, const image_unpacked *unpacked);
/* Whether a directory is laid out as an image, and so is no root filesystem:
 * what create and base add are told is a base, by mistake */
bool image_layout_at(const char *dir);

/*
 * The inflater (ROADMAP L.3): a child that unpacks a compressed layer with
 * lightc's gzip decoder, and can do nothing else. It holds the layer's blob,
 * the pipe it writes what that unpacks to into and the pipe it says how it
 * went on, and no other descriptor, and is in seccomp's strict mode, in which
 * read, write, exit and rt_sigreturn are all it may call.
 *
 * image_inflate_start starts one on blob, from where blob stands: 0, with its
 * process and the other ends of its pipes, or -1. Once the caller has read
 * what it wants of data and closed it, image_inflate_end waits for it and
 * says how it went, and image_inflate_say says that on standard error as the
 * end of a line that names the layer.
 */
typedef struct {
    int32_t pid;
    int32_t data;               /* what the blob unpacks to, to be read */
    int32_t said;               /* how it went, which image_inflate_end reads */
} image_inflater;

typedef enum {
    INFLATE_OK,
    INFLATE_WRONG,              /* no gzip, or gzip that is wrong: at says where */
    INFLATE_CUT,                /* the blob ends before its stream does: at is its length */
    INFLATE_UNREAD,             /* the blob could not be read: error says why */
    INFLATE_UNWRITTEN,          /* what it unpacks to was not all read */
    INFLATE_CONFINE,            /* it could not be confined, and read nothing */
    INFLATE_ENDED,              /* it ended without saying how it went: error is the signal, or 0 */
    INFLATE_FAILURES
} image_inflate_failure;

typedef struct {
    uint32_t failure;           /* an image_inflate_failure */
    int32_t  error;
    uint64_t at;                /* an offset in the blob, from where it stood */
} image_inflated;

[[nodiscard]] int image_inflate_start(int32_t blob, image_inflater *inflater);
image_inflated image_inflate_end(image_inflater *inflater);
void image_inflate_say(const image_inflated *how);

/*
 * What a container is made of is in <container_dir>/<name>/ and is written
 * to stay: its root filesystem, its configuration, its address, its log,
 * and a mark while create has not finished with it.
 */
void container_dir_path(char *buf, const char *name);
void container_root(char *buf, const char *name);
void container_ip_path(char *buf, const char *name);
/* <run_dir>/<name>/firewall: there while the container may have link rules.
 * container_forget_run leaves it, and so its directory, in place. */
void container_firewall_path(char *buf, const char *name);
/* <run_dir>/<name>/egress: the same, for the rules of --net outside */
void container_egress_path(char *buf, const char *name);
void container_conf_path(char *buf, const char *name);
/* .proxy-login: the login of --proxy-login, which start alone reads (ROADMAP N.8) */
void container_login_path(char *buf, const char *name);
void container_creating_path(char *buf, const char *name);
/* .resolv: what create wrote in its resolv.conf, which reset writes again */
void container_resolv_path(char *buf, const char *name);
/* .runner: the run whose box it is */
void container_runner_path(char *buf, const char *name);
/* what the container's init, its hook and its services write to stdout and stderr */
void container_log_path(char *buf, const char *name);

/*
 * What is known about a container that is running, or was, is in
 * <run_dir>/<name>/: the PID of its init and that process's start time, the
 * state, and what init said when it ended. A reboot ends every container
 * and, with run_dir where it belongs, takes these along; a container
 * without them is stopped.
 */
void container_run_path(char *buf, const char *name);
void container_pid_path(char *buf, const char *name);
void container_pid_start_path(char *buf, const char *name);
void container_state_path(char *buf, const char *name);
void container_exit_path(char *buf, const char *name);
/* run_dir and the container's directory in it, for root alone: 0, or -1 with
 * the failure reported */
[[nodiscard]] int container_run_dir_make(const char *name);
/* every runtime record of the container, and their directory */
void container_forget_run(const char *name);

/* 0, or -1 when the state could not be written */
[[nodiscard]] int record_container_state(const char *name, const char *state);
/* the same, ending the process on failure */
void set_container_state(const char *name, const char *state);
/* what is on record; "stopped" when nothing is, or "creating" for a
 * container that create did not finish */
void get_container_state(const char *name, char *buf, size_t bufsz);
int get_container_pid(const char *name);
int get_container_pid_starttime(const char *name, char *buf, size_t bufsz);
/* a process's start time, field 22 of /proc/<pid>/stat, as digits: 0, or -1 */
[[nodiscard]] int proc_starttime(int pid, char *buf, size_t bufsz);
/* A box waiting to be restarted (ROADMAP M.2): record it, with its monitor's
 * pid, how the box ended, "exited" or "failed", and its restarts in a row: 0,
 * or -1. Read the monitor and the end back: false for none on record. The
 * restarts in a row, 0 for none. Forget both. */
[[nodiscard]] int container_record_restart(const char *name, int pid, const char *ended, int restarts);
[[nodiscard]] bool container_restart_waiter(const char *name, int *pid, char started[32], char ended[16]);
int container_restarts(const char *name);
void container_forget_restart(const char *name);
/* The monitor on record that waits, alive with the start time on record: its
 * pid, or 0 for none; how the box ended in ended, "failed" where unknown. */
int container_restart_monitor(const char *name, char ended[16]);
/* <container_dir>/<name>/.boot: a box of restart=always that boot starts */
void container_boot_path(char *buf, const char *name);
/* record a running init, its start time before its PID: 0, or -1 */
[[nodiscard]] int container_record_pid(const char *name, int pid);
/* forget which process init was and what it said when it ended */
void container_forget_pid(const char *name);
/* the exit status init reported; false when it reported none */
[[nodiscard]] bool container_exit_report(const char *name, int *status);

/* What the runtime files say about a container's init process. */
typedef enum {
    CONTAINER_NO_RECORD,   /* no PID is recorded */
    CONTAINER_RUNNING,     /* the recorded process is there */
    CONTAINER_DEAD,        /* a PID is recorded and that process is gone */
} container_liveness;

container_liveness container_probe(const char *name);
bool is_running(const char *name);
void container_shown_state(const char *name, container_liveness live, char *buf, size_t bufsz);

/*
 * Locks. Each is held from the call to the end of the process, and by
 * nothing the process starts.
 *
 * A command that changes a container takes that container's lock, so that
 * two of them do their work one after the other and each sees what the other
 * left. It waits for the lock, and says so when it has to. create and setup
 * take the lock of the whole store. A query takes a container's lock shared,
 * and only if it is free: a query never waits.
 */
void container_lock(const char *name);          /* ends the process when there is no such container */
void container_lock_if_free(const char *name);
/* The store's lock: the descriptor that holds it, to close when it may go,
 * or -1 when there is no store yet to lock. */
int32_t store_lock(void);
/* Whether this process holds the store's lock: it does from a store_lock()
 * that found a store until it ends. */
bool store_lock_held(void);
/* The store's lock let go, as store_lock gave it; -1 is nothing to let go. */
void store_unlock(int32_t fd);
/* A container's lock if no command holds it, without waiting: the
 * descriptor that holds it, or -1. */
int32_t container_lock_try(const char *name);

/* Ends the process, saying which command it was, unless it runs as root. */
void require_root(const char *command);

/* ─── Addresses ─────────────────────────────────────────────────────────── */

#define IPV4_TEXT_MAX      16       /* "255.255.255.255" and its end */
#define CIDR_TEXT_MAX      19       /* with "/32" */
#define SUBNET_PREFIX_MIN  8        /* the widest subnet containers can be on */
#define SUBNET_PREFIX_MAX  30       /* the narrowest: the bridge and one container */

/* The network containers are on, as the settings subnet and gw give it. */
typedef struct {
    uint32_t network;       /* the first address of the subnet, which is nobody's */
    uint32_t broadcast;     /* the last, which is everybody's */
    uint32_t gateway;       /* the bridge's */
    int      prefix;        /* how many bits of an address name the subnet */
    bool     has6;          /* ipv6 = true: the /64 of subnet6 (ROADMAP N.3) */
    uint8_t  prefix6[16];   /* its 64 bits, and 64 of 0 */
} container_network;

#define IPV6_TEXT_MAX      40       /* eight groups of four, seven colons, and its end */
#define CIDR6_TEXT_MAX     44       /* with "/64" */
/* subnet6's length, the one an IPv6 subnet has that its hosts make their
 * own addresses in; a box's and the bridge's IPv6 address have it */
#define SUBNET6_PREFIX 64

/* An IPv6 address as RFC 4291 writes it: up to eight groups of one to four
 * hex digits, with one "::" for a run of groups of 0. Not the forms with an
 * IPv4 address or a zone in them. */
[[nodiscard]] bool parse_ipv6(const char *text, uint8_t addr[16]);
/* As RFC 5952 writes it: lowercase, no 0 in front of a group, and the first
 * longest run of two groups of 0 or more as "::". */
void format_ipv6(char out[IPV6_TEXT_MAX], const uint8_t addr[16]);
/* NULL, or what is wrong with subnet6: a /64 of fd00::/8, nothing after its
 * 64 bits. */
const char *subnet6_parse(const char *text, uint8_t prefix[16]);
/* "<network>/64" */
void subnet6_text(char out[CIDR6_TEXT_MAX], const container_network *net);
/* The IPv6 address of whoever has the IPv4 address addr on the network: its
 * /64, and the part of addr that the IPv4 subnet does not name, so that the
 * bridge is ::1 where its IPv4 address ends in 1. */
void address6_of(const container_network *net, uint32_t addr, uint8_t out[16]);
/* The MAC address of lightbox's of a box's interface, and of the bridge by
 * the gateway's address: 02:6c and the four bytes of the IPv4 address, a
 * locally administered one (ROADMAP N.4). */
#define MAC_LEN 6
#define MAC_TEXT_MAX 18
void mac_of(uint32_t addr, uint8_t out[MAC_LEN]);
void format_mac(char out[MAC_TEXT_MAX], const uint8_t mac[MAC_LEN]);

/* Four numbers of 0 to 255 with dots between them and nothing else. A number
 * with a zero in front of it is refused. */
[[nodiscard]] bool parse_ipv4(const char *text, uint32_t *addr);
void format_ipv4(char out[IPV4_TEXT_MAX], uint32_t addr);
/* NULL, or what is wrong with the setting that *setting then names. */
const char *container_network_parse(const char *subnet, const char *gw, container_network *net,
                                    const char **setting);
/* From lightbox.conf; ends the process when the two settings are no network. */
void container_network_load_or_die(container_network *net);
/* NULL, or why no container can have this address on that network. */
const char *address_unusable(const container_network *net, uint32_t addr);
/* "<address>/<bits>": an address as an interface of that network is given it */
void address_with_prefix(char out[CIDR_TEXT_MAX], uint32_t addr, const container_network *net);
/* "<network>/<bits>": the subnet, however the setting spelled it */
void subnet_text(char out[CIDR_TEXT_MAX], const container_network *net);
/* The address a container was created with, as text that parse_ipv4 takes;
 * -1 when it has none on record, and ip is left as it was. */
int read_container_ip(const char *name, char *ip, size_t ipsz);

/* ─── The firewall ──────────────────────────────────────────────────────── */

/*
 * lightbox's rules are in chains of its own, as Docker's are, so that they
 * come before a host firewall's and are taken out whole:
 *
 *   filter  FORWARD -> LIGHTBOX-USER       the host's own rules, which lightbox never changes
 *           FORWARD -> LIGHTBOX-FORWARD    what the bridge forwards
 *           LIGHTBOX-FORWARD -> LIGHTBOX-LINKS -> LB-<name>, one chain for each running
 *                                          container with links
 *   nat     POSTROUTING -> LIGHTBOX-POSTROUTING
 */
/*
 * What a container is called where its name does not fit: the end of its
 * interface on the host, vb-<12 hex digits>, and the chain of its links,
 * LB-<the same digits>. The digits are 48 bits of an FNV-1a hash of the
 * name, the same for a name every time. In the container the interface is
 * eth0.
 */
#define IFNAME_TEXT_MAX  16
#define CONTAINER_IFNAME "eth0"
void host_port_name(const char *name, char out[IFNAME_TEXT_MAX]);
void link_chain_name(const char *name, char out[IFNAME_TEXT_MAX]);
/* Whose an interface on the host is, by the alias lightbox gives what it
 * makes for a container: lightbox:<name>. One without it is not lightbox's.
 * PORT_UNKNOWN: the kernel could not be asked. */
typedef enum { PORT_ABSENT, PORT_OURS, PORT_FOREIGN, PORT_UNKNOWN } port_owner;
port_owner host_port_owner(const char *ifname, const char *name);
/* The same from the interface's alias, "" when it has none. */
port_owner port_owner_of_alias(const char *alias, const char *name);
/* Is this a chain a record of link rules may name: LB- and what an iptables
 * chain name may hold, within its 28 characters? */
bool link_chain_ok(const char *chain);
/* The interface removed when it is this container's: 0 when none of the
 * container's is there afterwards, 1 when one of that name that is not
 * lightbox's was left alone, -1 when it could not be removed. */
int remove_own_port(const char *ifname, const char *name);

/* ─── rtnetlink (lightbox_netlink.c) ─────────────────────────────────────── */

/*
 * The kernel's configuration of interfaces, addresses and routes, asked over
 * a netlink socket: what lightbox had ip and nsenter do until 0.7. Each call
 * is one request: 0, or what it asks for, or minus the errno the kernel
 * refused it with (-ENODEV for an interface that is not there).
 */
typedef struct {
    int32_t  fd;
    uint32_t seq;
} rtnl;
[[nodiscard]] int rtnl_open(rtnl *nl);
void rtnl_close(rtnl *nl);
/* The interface's index; with alias, its alias as well, "" when it has none. */
[[nodiscard]] int rtnl_link_get(rtnl *nl, const char *ifname, char *alias, size_t alias_max);
/* The interface's index, and its hardware address into mac. */
[[nodiscard]] int rtnl_link_address(rtnl *nl, const char *ifname, uint8_t mac[MAC_LEN]);
[[nodiscard]] int rtnl_link_set_address(rtnl *nl, int index, const uint8_t mac[MAC_LEN]);
[[nodiscard]] int rtnl_link_name(rtnl *nl, int index, char out[IFNAME_TEXT_MAX]);
/* A veth pair, its peer made in the network namespace of process peer_pid,
 * with the hardware address peer_mac where it is not NULL. */
[[nodiscard]] int rtnl_veth_add(rtnl *nl, const char *ifname, const char *peer, int peer_pid,
                                const uint8_t *peer_mac);
/* A bridge, with the hardware address mac where it is not NULL. */
[[nodiscard]] int rtnl_bridge_add(rtnl *nl, const char *ifname, const uint8_t *mac);
/* The alias, and then the bridge of that index as the interface's master. */
[[nodiscard]] int rtnl_link_attach(rtnl *nl, const char *ifname, const char *alias, int master);
/* A bridge's port that does not reach its other isolated ports. */
[[nodiscard]] int rtnl_port_isolate(rtnl *nl, const char *ifname);
/* A bridge's port pinned to a box's MAC address: a static and sticky entry
 * of it, no learning and no flooding of unknown addresses to it, locked from
 * Linux 5.18 (ROADMAP N.4). */
[[nodiscard]] int rtnl_port_pin(rtnl *nl, const char *ifname, const uint8_t mac[MAC_LEN]);
/* A permanent neighbour of the interface of index: addr of IPv4, or with six
 * of IPv6, at mac. */
[[nodiscard]] int rtnl_neigh_pin(rtnl *nl, int index, bool six, const uint8_t *addr, const uint8_t mac[MAC_LEN]);
/* Every neighbour of the interface of index at mac, taken out. */
[[nodiscard]] int rtnl_neigh_forget(rtnl *nl, int index, const uint8_t mac[MAC_LEN]);
[[nodiscard]] int rtnl_link_up(rtnl *nl, const char *ifname);
[[nodiscard]] int rtnl_link_delete(rtnl *nl, const char *ifname);
[[nodiscard]] int rtnl_addr_add(rtnl *nl, int index, uint32_t addr, int prefix);
[[nodiscard]] int rtnl_default_route_add(rtnl *nl, uint32_t gateway, int index);
[[nodiscard]] int rtnl_addr6_add(rtnl *nl, int index, const uint8_t addr[16], int prefix);
[[nodiscard]] int rtnl_default_route6_add(rtnl *nl, const uint8_t gateway[16], int index);
/* The index of the interface of the main table's default route, 0 for none. */
[[nodiscard]] int rtnl_default_route_index(rtnl *nl);
/* Init, in the container's network namespace: eth0 up, with its address and
 * the default route through the gateway, and the gateway's and its links'
 * addresses as permanent neighbours, of IPv6 too with addr6 (ROADMAP N.4).
 * 0, or -1 once it has said why not. */
[[nodiscard]] int container_interface_up(uint32_t addr, int prefix, uint32_t gateway, const uint8_t *addr6,
                                         const uint8_t *gateway6, const uint32_t *peers,
                                         const uint8_t (*peers6)[16], int npeers);
#define FIREWALL_TEXT_MAX 4096
/* setup's nftables text: both families and the bridge's (ROADMAP N.3) */
#define NFT_SETUP_TEXT_MAX 8192
/* What iptables-restore is given: for a container's links, or for setup.
 * False when it does not fit. */
[[nodiscard]] bool firewall_links_text(const char *name, const container_config *config, char *out, size_t outsz);
[[nodiscard]] bool firewall_setup_text(const container_network *net, char *out, size_t outsz);
/* The same for ip6tables, with ipv6 = true (ROADMAP N.3). */
[[nodiscard]] bool firewall_setup_text6(const container_network *net, char *out, size_t outsz);
/* A container's link rules put in, with one process: 0, or -1 once said. */
int firewall_add_links(const char *name, const container_config *config);
/* What firewall_add_links put in, taken out: 0 when nothing of it is left. */
int firewall_remove_links(const char *name);
/* --net outside and --net proxy (ROADMAP 8.5, 8.6): what iptables-restore is
 * given for the container at ip, whose proxy is at gw, and under nftables
 * the record of its elements and the text that puts them in or takes them
 * out. False when it does not fit, or for another --net. */
[[nodiscard]] bool firewall_egress_text(const char *name, const char *ip, const char *gw,
                                        const container_config *config, char *out, size_t outsz);
/* The same for ip6tables, of a box of --net outside at ip6 (ROADMAP N.3). */
[[nodiscard]] bool firewall_egress_text6(const char *name, const char *ip6, const container_config *config,
                                         char *out, size_t outsz);
[[nodiscard]] bool nft_egress_record(const char *name, const char *ip, const char *gw,
                                     const container_config *config, char *out, size_t outsz);
[[nodiscard]] bool nft_egress_text(const char *record, bool removal, bool with6, char *out, size_t outsz);
/* Whether a --net has rules of its own: outside and proxy. */
bool net_has_rules(int mode);
/* NULL where a box of --ipv6 can have IPv6 on this host, or why not
 * (ROADMAP N.3). */
const char *ipv6_unusable(void);
/* Why the bridge's IPv6 and its rules cannot be made here, or NULL: the
 * first of ipv6_unusable's reasons, without those that change while the
 * host runs (ROADMAP N.3). */
const char *ipv6_unmakeable(void);
/* The IPv6 address of the box at the IPv4 address ip, where this host has
 * subnet6; false where it has none, or ip is no address of its network. */
bool box_ipv6_text(const char *ip, char out[IPV6_TEXT_MAX]);
/* The rules of --net outside or proxy for the container at ip put in: 0, or
 * -1 once said. Nothing for another --net. */
int firewall_add_egress(const char *name, const char *ip, const container_config *config);
/* What firewall_add_egress put in, taken out: 0 when nothing of it is left. */
int firewall_remove_egress(const char *name);
/* The texts of a container's links and of its --net outside as one, which
 * either may be empty: nft's in a row, iptables-restore's as one table with
 * every chain declared before any rule. False when it does not fit. */
[[nodiscard]] bool firewall_rules_text(bool nftables, const char *links, const char *egress, char *out, size_t outsz);
/* The links and the --net outside rules of a container, as a start puts them
 * in: with one process. 0, or -1 once said. */
int firewall_add_rules(const char *name, const char *ip, const container_config *config);
/* does iptables see what the bridge switches between containers? */
bool bridge_traffic_is_filtered(void);
/* does ip6tables, over IPv6 (ROADMAP N.3)? */
bool bridge_ipv6_traffic_is_filtered(void);

/*
 * The host's side of lightbox's network, which lives in the kernel only and
 * is gone after a reboot: the bridge, the firewall rules and forwarding.
 * start makes it again when it is not all there, as setup makes it.
 */
void ensure_host_network(const char *starting);
/* cgroup_root a cgroup v2 hierarchy for a start, mounted there as setup
 * mounts it where a reboot took the mount (ROADMAP F.5), under the store's
 * lock; and refused as setup refuses it where that cannot be done. */
void ensure_cgroup2_for_start(void);
/* The cgroup of the containers' monitors in cgroup_base (ROADMAP M.1): a
 * name with a dot, which no container's name has. */
#define MONITOR_CGROUP "lightbox.monitors"
/* What of it is not there, as "the bridge, the firewall rules", or NULL
 * when all of it is. The firewall is looked at only by root. */
const char *host_network_missing(void);
/* Forwarding is off, and with firewall = false lightbox leaves it so: it is
 * no part of lightbox's host network then, and containers reach this host
 * and nothing beyond it. */
bool host_forwarding_left_off(void);
/* setup --teardown, once no container runs: lightbox's firewall rules, in
 * either backend, the bridge, cgroup_base and the record of forwarding. */
void teardown_host(void);

/*
 * firewall_backend = nftables: two tables of lightbox's own, made whole by
 * setup and loaded as one transaction each time.
 *
 *   ip lightbox      forward       what comes back to the bridge, and nothing new
 *                    postrouting   masquerading of what leaves by anything but it
 *   bridge lightbox  forward       between two ports of the bridge, only what the
 *                    set links     pairs of ports in links allow
 *
 * The bridge-family chain sees what the bridge switches without br_netfilter.
 * A container's links are elements of links; its record in run_dir names
 * them, as "nftables" and a line for each link: its port and the other's.
 */
#define NFT_RECORD_HEAD "nftables\n"
/* A mark, or a mark and a mask, "0x10" or "16/0xf0": what a packet can carry. */
[[nodiscard]] bool parse_fwmark(const char *text, uint32_t *mark, uint32_t *mask);
/* "0x10/0xf0", or the mark alone when the mask is all of it. */
void fwmark_text(char out[24], uint32_t mark, uint32_t mask);
/* vb- and twelve lowercase hex digits: a name host_port_name gives. */
bool host_port_ok(const char *ifname);
[[nodiscard]] bool nft_setup_text(const container_network *net, char *out, size_t outsz);

/*
 * What the firewall needs of the kernel (ROADMAP R.3), asked without a rule
 * put in. iptables_kernel_missing: of the targets and matches of lightbox's
 * iptables rules, those the kernel has neither registered, as proc_net's
 * ip_tables_targets and ip_tables_matches list them, nor in the lists of the
 * modules directory, built in or to load; each with its module and its
 * CONFIG_ option, "; " between them. What setup needs goes in missing, what
 * a container with --link needs in links. 1 when setup has all it needs, 0
 * when something is missing, -1 when neither can be read, as without root
 * on a host whose modules are not listed. running_kernel_modules: the
 * modules directory of the running kernel; false when its release cannot
 * be read.
 */
[[nodiscard]] int iptables_kernel_missing(const char *proc_net, const char *modules, char *missing, size_t max,
                                          char *links, size_t links_max);
[[nodiscard]] bool running_kernel_modules(char out[MAX_PATH]);
/* Whether a module of that name is in the lists of the modules directory,
 * built in or to load; listed says whether either list could be read. */
[[nodiscard]] bool kernel_module_listed(const char *modules, const char *name, bool *listed);
/* nft --check of the rules setup puts in, which the kernel validates and
 * nothing commits: 1 taken, 0 refused with what nft said in said, -1 not
 * asked, as there is no nft or the bridge's name is not one nft takes. Only
 * root may ask; the kernel may load the modules the rules need, as it would
 * for setup. */
[[nodiscard]] int nft_kernel_check(const container_network *net, char *said, size_t max);
/* The record of a container's links, from its configuration. */
[[nodiscard]] bool nft_links_record(const char *name, const container_config *config, char *out, size_t outsz);
/* What nft is given for a record: its elements added, and with removal taken
 * out again, so that what is gone already does not stop the rest. False when
 * the record is not one lightbox writes, or the text does not fit. */
[[nodiscard]] bool nft_links_text(const char *record, bool removal, char *out, size_t outsz);
/* From what "nft list chains" printed, which this cuts into lines where it
 * stands: the base chains on the forward hook, of any table but lightbox's,
 * whose policy is drop, as "<family> <table> <chain>" with ", " between. */
size_t forward_drop_chains(char *listing, char *out, size_t outsz);
/* The same for this host, iptables' FORWARD among them: an empty text when
 * nothing drops what lightbox's nftables rules accept. */
void forward_drops_on_host(char *out, size_t outsz);

/* How exec can run from a copy of this binary that cannot be written to. */
typedef enum {
    SEAL_NONE,          /* not at all: exec refuses to run */
    SEAL_MEMFD,         /* a sealed copy in memory */
    SEAL_READONLY,      /* the binary itself, on a read-only mount of its own */
} seal_method;

/* which of them works here, found by doing all of it but the execution */
seal_method exec_seal_method(void);

void cmd_setup(void);
/* setup's part of the network again, and the link rules of the containers
 * that run: what a firewall's reload took */
void cmd_reload(int argc, char **argv);
/* the link rules and the rules of --net outside of the containers that run
 * but except, put in again; how many could not be */
int put_back_running_links(const char *except);
void cmd_doctor(int argc, char **argv);
void cmd_ls(int argc, char **argv);
void cmd_inspect(int argc, char **argv);
void cmd_logs(int argc, char **argv);

/* ─── The audit log (lightbox_audit.c, ROADMAP 8.9) ─────────────────────── */

/* <lightbox_dir>/audit.log */
void audit_log_path(char *buf);

/* s[0..len) as a JSON string in ASCII; out NULL: counted only. At most
 * JSON_QUOTED_MAX(len) bytes, the number written. */
#define JSON_QUOTED_MAX(len) ((len) * 6 + 2)
size_t json_quote(char *out, const char *s, size_t len);

/* "YYYY-MM-DDTHH:MM:SS.mmmZ" */
#define UTC_TEXT_LEN 24
void format_utc(char out[UTC_TEXT_LEN + 1], int64_t seconds, int64_t nanoseconds);

/* ─── A box's log (ROADMAP M.3, lightbox_log.c) ─────────────────────────── */

/* The stamp before each line: its time and a space. */
#define LOG_STAMP_LEN       (UTC_TEXT_LEN + 1)
/* What a box keeps of its log unless lightbox.conf or --log-size says
 * otherwise: console.log and console.log.1 together. */
#define LOG_SIZE_DEFAULT    "16M"
/* The least a cap may be: half of it holds a buffer of the writer's whole. */
#define LOG_SIZE_MIN        (1u << 20)
#define LOG_SIZE_MIN_TEXT   "1M"
/* What the writer passes to the file at once, at most. */
#define LOG_BUFFER          16384
/* The pipe a box writes its output into: how much it holds before a writer
 * waits for the monitor. */
#define LOG_PIPE_SIZE       (1 << 20)

/* <number>[K|M|G|T] of LOG_SIZE_MIN or more, or max, which is UINT64_MAX. */
[[nodiscard]] bool parse_log_size(const char *text, uint64_t *bytes);

/*
 * The one writer of a box's console.log: it stamps each line with the time
 * it began to arrive, and keeps the file under half of the cap by copying it
 * to console.log.1 and emptying it, in place, so that a descriptor of the
 * file stays one of the file the log is in. half is 0 for no cap.
 */
struct log_writer {
    int32_t fd;                     /* console.log, read-write and appending */
    uint64_t size;                  /* what is in it */
    uint64_t half;                  /* the most it holds; 0: no cap */
    bool at_line_start;             /* the next byte begins a line */
    const char *path;               /* console.log's, for console.log.1 beside it; NULL: no rotation */
    const char *stamp;              /* the stamp to use, for the unit cases; NULL: the clock's */
    bool said_rotation_failed;
};

void log_writer_open(struct log_writer *w, int32_t fd, const char *path, uint64_t half);
/* Bytes a box wrote, stamped and passed to the file. */
void log_write_stamped(struct log_writer *w, const char *data, size_t len);
/* A line lightbox says itself, "lightbox: " and the text, stamped as the box's are. */
void log_say(struct log_writer *w, const char *text);
/* Read what is in a descriptor now and write it: a megabyte at most, and
 * then LOG_RELAY_MORE where there is more; LOG_RELAY_WAIT where there is no
 * more now, and LOG_RELAY_END at its end. The descriptor does not wait
 * (O_NONBLOCK). */
enum log_relay_result { LOG_RELAY_WAIT, LOG_RELAY_MORE, LOG_RELAY_END };
enum log_relay_result log_relay(struct log_writer *w, int32_t fd);

/* How long a command waits for a monitor to have written all that a box
 * that ended wrote: stop, and logs of a box that does not run. */
#define LOG_WRITTEN_WAIT_MS 2000

/* Wait, at most ms, until the monitor has written what the box wrote: it
 * holds console.log locked until the box's last writer is gone. True when it
 * has, or when no monitor writes the file. */
bool log_wait_written(const char *path, int64_t ms);

/* "YYYY-MM-DDTHH:MM:SS.mmmZ " at the start of a line: the writer's stamp. */
[[nodiscard]] bool log_has_stamp(const char *line, size_t len);
/* --since: a time in RFC 3339, in UTC, such as 2026-12-04T22:00:00Z or with a
 * fraction, a date alone, or a duration back from now_ms (the realtime
 * clock, in ms), such as 10m: the stamp the lines shown begin at. */
[[nodiscard]] bool log_since_parse(const char *text, int64_t now_ms, char since[UTC_TEXT_LEN + 1]);

/* What logs shows of a log, read in pieces: the lines from since on (empty:
 * all), with or without their stamps. A line without a stamp, as a log of
 * 0.11 or an init that writes it alone has, is as old as the line before. */
struct log_filter {
    const char *since;
    bool timestamps;
    bool at_line_start;
    bool show;                      /* the line read now */
    char head[LOG_STAMP_LEN];       /* the start of the line, until it is known whether it is a stamp */
    size_t head_len;
    char last[UTC_TEXT_LEN + 1];    /* the stamp of the last line that had one */
};
void log_filter_start(struct log_filter *f, const char *since, bool timestamps);
/* out holds len + LOG_STAMP_LEN bytes; what to print, its length. */
size_t log_filter_feed(struct log_filter *f, const char *in, size_t len, char *out);
/* what is left at the end of the log, a line cut short in its head; out holds LOG_STAMP_LEN */
size_t log_filter_end(struct log_filter *f, char *out);

/* What the line of an exec's start records: what was asked of the box */
struct audit_start {
    const char *box, *box_id;           /* box_id empty or NULL: a box made before boxes had one */
    const char *exec_id;                /* <pid>-<start time> of the exec, as its cgroup is named */
    const char *via;                    /* "exec", "run" or "cp"; "fleet" for a change of fleet apply's */
    int64_t     uid, loginuid;          /* loginuid -1: none */
    const char *user, *workdir, *timeout;   /* as given, or NULL */
    const char *const *env;             /* --env KEY=VALUE, of which the keys are recorded */
    int         nenv;
    const char *const *argv;            /* the command, NULL at its end */
};

/* and of its end */
struct audit_end {
    const char *box, *box_id, *exec_id;
    int         status;                 /* what exec exits with */
    int64_t     duration_ms;
    bool        timed_out;
};

/* The line, with its newline; out NULL: counted only. Its length. */
size_t audit_start_line(char *out, const struct audit_start *a, const char *time);
size_t audit_end_line(char *out, const struct audit_end *e, const char *time);
/* Append the line, stamped with the time now: 0 or a negative errno. */
[[nodiscard]] int audit_record_start(const struct audit_start *a);
[[nodiscard]] int audit_record_end(const struct audit_end *e);
int64_t audit_loginuid(void);

/* The lines of one box, from the log as it is read in pieces */
enum audit_line_state { AUDIT_LINE_START, AUDIT_LINE_KEPT, AUDIT_LINE_SKIPPED };
struct audit_filter {
    char   prefix[NAME_MAX_LEN + 16];   /* {"box":"<name>", */
    size_t len, matched;
    enum audit_line_state state;
};
void audit_filter_start(struct audit_filter *f, const char *box);
/* in[0..n) into out, which has room for n + sizeof(f->prefix): the length kept */
size_t audit_filter(struct audit_filter *f, const char *in, size_t n, char *out);

#endif
