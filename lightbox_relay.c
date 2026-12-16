#include <lightc/syscall.h>
#include <lightc/types.h>
#include <lightc/memory.h>
#include <lightc/socket.h>
#include <lightc/io.h>
#include <lightc/time.h>

#include "lightbox.h"
#include "lightbox_sys.h"
#include "lightbox_seccomp.h"

/*
 * The relay of a box's published ports (ROADMAP N.1, by the maintainer's
 * word of 2026-11-25).
 *
 * start makes a TCP socket of the host's that listens for each port -p gave
 * the box, as root, so that a port below 1024 can be had and one that is in
 * use is found before the box runs anything. It forks the relay into a cgroup
 * below the box's, so that the box's limits hold for it, and the box's end,
 * by whatever end, ends it with the rest of the cgroup. The relay then:
 *
 *   - goes into the box's network namespace, so that every socket it makes
 *     after that is the box's: it connects to the box's port on the box's
 *     loopback, and a relay that something made do otherwise reaches what
 *     the box reaches and no more, under the box's own rules;
 *   - becomes nobody, with no capability and none to be had, and not
 *     dumpable;
 *   - takes its buffers, and then a seccomp filter of the calls it makes and
 *     no other: socket of AF_INET and its one type alone, and no open, mmap,
 *     kill, setns or execve;
 *   - says to start that it is ready, and copies bytes both ways for each
 *     connection, and reads none of them.
 *
 * A UDP port (ROADMAP N.10) has no connections: the relay keeps a flow for
 * each client, by its address and port and the host's address it sent to,
 * with a UDP socket of its own in the box, connected to the box's port on
 * the box's loopback. Each datagram the client sends goes to the box on it,
 * and what the box sends on it goes back to that client alone, from the
 * host's address the client sent to: the kernel says which, by IP_PKTINFO,
 * as on a host of more than one address the routes may choose another, and
 * a client drops an answer from an address it did not ask. A flow ends 30
 * seconds after its last datagram where the box never answered, and 120
 * where it has, as the kernel's own tracking of UDP has them; with
 * RELAY_FLOWS at once, a new client ends the flow that would end soonest, so
 * that a flood of addresses never keeps a new client out. The relay's UDP
 * socket of the host's is bound without SO_REUSEADDR, which on a datagram
 * socket would let another that sets it bind the same port and take its
 * datagrams.
 *
 * The kernel is not asked to send loopback's connections to the box, which it
 * does only with route_localnet, which let a LAN's machines reach a host's
 * loopback services in Kubernetes (CVE-2020-8558). A box sees each connection
 * come from its own loopback.
 */

#define RELAY_CONNS   64            /* connections at once; more wait to be taken */
#define RELAY_BUF     16384         /* bytes of one direction of one connection */
#define RELAY_BACKLOG 128
#define RELAY_DATAGRAM 65536        /* room for the longest datagram */
#define RELAY_BURST   64            /* datagrams read of one socket before the others are looked at */

/* how long a flow lasts after its last datagram, one the box has not
 * answered and one it has: nf_conntrack_udp_timeout and
 * nf_conntrack_udp_timeout_stream, by their defaults */
static const int64_t RELAY_FLOW_MS[2] = { 30000, 120000 };

/* An address as lightc's sockets take it, from parse_ipv4's order */
static lc_socket_address relay_address(uint32_t addr, uint16_t port) {
    return (lc_socket_address){ .family = LC_AF_INET, .port = lc_host_to_network_16(port),
                                .addr = lc_host_to_network_32(addr) };
}

lc_sysret relay_listen(uint32_t addr, uint16_t port, bool udp) {
    lc_result made = lc_socket_open(LC_AF_INET, (udp ? LC_SOCK_DGRAM : LC_SOCK_STREAM) | LC_SOCK_NONBLOCK, 0);
    if (made.error)
        return -made.error;
    int32_t fd = (int32_t)made.value;
    lc_socket_address at = relay_address(addr, port);
    int32_t on = 1;
    /* UDP's without SO_REUSEADDR, and with the address each datagram came to */
    lc_result done = udp ? lc_socket_set_option(fd, LB_IPPROTO_IP, LB_IP_PKTINFO, &on, sizeof(on))
                         : lc_socket_set_reuse_address(fd);
    if (!done.error)
        done = lc_socket_bind(fd, &at);
    if (!done.error && !udp)
        done = lc_socket_listen(fd, RELAY_BACKLOG);
    if (done.error) {
        lc_socket_close(fd);
        return -done.error;
    }
    return fd;
}

int relay_port_of(int32_t fd) {
    lc_socket_address at = { 0 };
    uint32_t len = sizeof(at);
    if (lc_kernel_getsockname(fd, &at, &len) < 0)
        return -1;
    return lc_network_to_host_16(at.port);
}

/* One direction's bytes: what this side sent that the other has not had
 * yet, buf[off..len). */
struct relay_side {
    int32_t  fd;
    uint32_t len, off;
    bool     eof;           /* it sends no more */
    bool     shut;          /* it was told that no more comes */
    uint8_t *buf;
};

/* side 0 is the one that connected to the host's port, side 1 the box's */
struct relay_conn {
    bool used;
    bool connecting;        /* side 1's connect is under way */
    struct relay_side side[2];
};

/* A UDP flow: one client's datagrams to a port, and the box's answers */
struct relay_flow {
    bool     used;
    bool     answered;          /* the box has sent it something */
    uint8_t  port;              /* the index of its listener */
    int32_t  fd;                /* its socket in the box, connected to the box's port */
    lc_socket_address peer;     /* the client */
    uint32_t to;                /* the host's address the client sent to, in network order */
    int64_t  ends;              /* when it ends unless another datagram comes, by the monotonic clock in ms */
};

static struct relay_conn conns[RELAY_CONNS];
static struct relay_flow flows[RELAY_FLOWS];
static int64_t flow_ms[2];
static uint8_t *datagram;                           /* RELAY_DATAGRAM bytes */
static lc_pollfd fds[MAX_PORTS + 2 * RELAY_CONNS + RELAY_FLOWS];
/* -1 - listener, 2 * connection + side, or 2 * RELAY_CONNS + flow */
static int whose[MAX_PORTS + 2 * RELAY_CONNS + RELAY_FLOWS];

static void relay_close(struct relay_conn *c) {
    for (int k = 0; k < 2; k++)
        lc_kernel_close_file(c->side[k].fd);
    c->used = false;
}

/* A connection on a listener of the box's port box_port, where one is free. */
static void relay_take(int32_t listener, uint16_t box_port) {
    lc_result accepted = lc_socket_accept_flags(listener, NULL, NULL, LC_SOCK_NONBLOCK);
    if (accepted.error)
        return;
    int32_t a = (int32_t)accepted.value;
    struct relay_conn *c = NULL;
    for (int i = 0; i < RELAY_CONNS && !c; i++)
        if (!conns[i].used)
            c = &conns[i];
    lc_result made = c ? lc_socket_open(LC_AF_INET, (int32_t)LB_SECCOMP_RELAY_SOCKET_TYPE, 0) : (lc_result){ .error = LC_ERR_AGAIN };
    if (made.error) {
        lc_kernel_close_file(a);
        return;
    }
    int32_t b = (int32_t)made.value;
    lc_socket_address to = relay_address(LC_INADDR_LOOPBACK, box_port);
    lc_result connected = lc_socket_connect(b, &to);
    if (connected.error && connected.error != LC_ERR_INPROGRESS) {
        lc_kernel_close_file(a);
        lc_kernel_close_file(b);
        return;
    }
    uint8_t *bufs[2] = { c->side[0].buf, c->side[1].buf };
    *c = (struct relay_conn){ .used = true, .connecting = connected.error != 0 };
    for (int k = 0; k < 2; k++)
        c->side[k] = (struct relay_side){ .fd = k ? b : a, .buf = bufs[k] };
}

/* What a side's descriptor said: read what it sent, and write to it what the
 * other sent. False once the connection is closed. */
static bool relay_side_ready(struct relay_conn *c, int k, int16_t said) {
    struct relay_side *me = &c->side[k], *other = &c->side[1 - k];
    if (c->connecting) {
        if (k == 1 && (said & (POLLOUT | POLLERR | POLLHUP))) {
            int32_t err = 0;
            uint32_t len = sizeof(err);
            if (lc_socket_get_option(me->fd, LC_SOL_SOCKET, LC_SO_ERROR, &err, &len).error || err != 0) {
                relay_close(c);
                return false;
            }
            c->connecting = false;
        } else if (k == 0 && (said & POLLERR)) {
            relay_close(c);
            return false;
        }
        return true;
    }
    if (said & POLLERR) {
        relay_close(c);
        return false;
    }
    if ((said & (POLLIN | POLLHUP)) && !me->eof && me->len == 0) {
        lc_sysret n = lc_kernel_read_bytes(me->fd, me->buf, RELAY_BUF);
        if (n > 0) {
            me->len = (uint32_t)n;
            me->off = 0;
        } else if (n == 0) {
            me->eof = true;
        } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
            relay_close(c);
            return false;
        }
    }
    if ((said & POLLOUT) && other->len > other->off) {
        lc_sysret n = lc_kernel_write_bytes(me->fd, other->buf + other->off, other->len - other->off);
        if (n > 0) {
            other->off += (uint32_t)n;
            if (other->off == other->len)
                other->len = other->off = 0;
        } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
            relay_close(c);
            return false;
        }
    }
    return true;
}

/* A side that sends no more, and whose last bytes the other has, is said to
 * the other as the end of what it gets; once both have ended, it is closed. */
static void relay_settle(struct relay_conn *c) {
    if (!c->used || c->connecting)
        return;
    for (int k = 0; k < 2; k++) {
        struct relay_side *me = &c->side[k], *other = &c->side[1 - k];
        if (me->eof && me->len == 0 && !other->shut) {
            (void)lc_socket_shutdown(other->fd, LC_SHUT_WRITE);
            other->shut = true;
        }
    }
    if (c->side[0].eof && c->side[1].eof && c->side[0].len == 0 && c->side[1].len == 0)
        relay_close(c);
}

static void relay_flow_close(struct relay_flow *f) {
    lc_kernel_close_file(f->fd);
    f->used = false;
}

/* The control message of a datagram's IP_PKTINFO: the room for it */
union relay_control {
    struct lb_cmsghdr head;
    uint8_t room[LB_CMSG_SPACE(sizeof(struct lb_in_pktinfo))];
};

/* The host's address a datagram came to, from what recvmsg gave of its
 * IP_PKTINFO: false where it gave none. */
static bool relay_came_to(const struct lb_msghdr *msg, uint32_t *to) {
    const uint8_t *at = msg->msg_control, *end = at + msg->msg_controllen;
    while ((size_t)(end - at) >= sizeof(struct lb_cmsghdr)) {
        struct lb_cmsghdr head;
        lc_bytes_copy(&head, at, sizeof(head));
        if (head.cmsg_len < sizeof(head) || head.cmsg_len > (size_t)(end - at))
            return false;
        if (head.cmsg_level == LB_IPPROTO_IP && head.cmsg_type == LB_IP_PKTINFO &&
            head.cmsg_len >= LB_CMSG_DATA_AT + sizeof(struct lb_in_pktinfo)) {
            struct lb_in_pktinfo info;
            lc_bytes_copy(&info, at + LB_CMSG_DATA_AT, sizeof(info));
            *to = info.ipi_spec_dst;
            return true;
        }
        if (LB_CMSG_ALIGN(head.cmsg_len) >= (size_t)(end - at))
            return false;
        at += LB_CMSG_ALIGN(head.cmsg_len);
    }
    return false;
}

/* The flow of a client of listener l, made for its first datagram: in a
 * free place, or in that of the flow that would end soonest. NULL where its
 * socket in the box could not be made. */
static struct relay_flow *relay_flow_of(int l, const lc_socket_address *from, uint32_t to, uint16_t box_port) {
    struct relay_flow *empty = NULL, *soonest = NULL;
    for (int i = 0; i < RELAY_FLOWS; i++) {
        struct relay_flow *f = &flows[i];
        if (!f->used) {
            if (!empty)
                empty = f;
            continue;
        }
        if (f->port == l && f->peer.addr == from->addr && f->peer.port == from->port && f->to == to)
            return f;
        if (!soonest || f->ends < soonest->ends)
            soonest = f;
    }
    struct relay_flow *f = empty ? empty : soonest;
    if (f->used)
        relay_flow_close(f);
    lc_result made = lc_socket_open(LC_AF_INET, (int32_t)LB_SECCOMP_RELAY_DATAGRAM_TYPE, 0);
    if (made.error)
        return NULL;
    int32_t fd = (int32_t)made.value;
    lc_socket_address box = relay_address(LC_INADDR_LOOPBACK, box_port);
    if (lc_socket_connect(fd, &box).error) {
        lc_kernel_close_file(fd);
        return NULL;
    }
    *f = (struct relay_flow){ .used = true, .port = (uint8_t)l, .fd = fd, .peer = *from, .to = to };
    return f;
}

/* What clients sent to the UDP port of listener l: each datagram to the box
 * by its client's flow. One that cannot be sent is lost, as UDP's are. */
static void relay_datagrams_in(int32_t listener, int l, uint16_t box_port, int64_t now) {
    for (int k = 0; k < RELAY_BURST; k++) {
        lc_socket_address from = { 0 };
        struct lb_iovec iov = { .iov_base = datagram, .iov_len = RELAY_DATAGRAM };
        union relay_control control;
        struct lb_msghdr msg = { .msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1,
                                 .msg_control = &control, .msg_controllen = sizeof(control) };
        lc_sysret n = lb_sys_recvmsg(listener, &msg, 0);
        if (n < 0)
            return;
        uint32_t to;
        if (from.family != LC_AF_INET || msg.msg_namelen != (int32_t)sizeof(from) || !relay_came_to(&msg, &to))
            continue;
        struct relay_flow *f = relay_flow_of(l, &from, to, box_port);
        if (!f)
            continue;
        f->ends = now + flow_ms[f->answered];
        lc_sysret sent = lc_kernel_write_bytes(f->fd, datagram, (size_t)n);
        /* a refusal is of an earlier datagram, which found nothing on the
         * box's port: this one may */
        if (sent == -LC_ERR_CONNREFUSED)
            sent = lc_kernel_write_bytes(f->fd, datagram, (size_t)n);
        if (sent < 0 && sent != -LC_ERR_AGAIN && sent != -LC_ERR_NOBUFS && sent != -LC_ERR_CONNREFUSED)
            relay_flow_close(f);
    }
}

/* What the box sent on a flow: each datagram to its client, from the host's
 * address the client sent to. A refusal, as nothing is on the box's port,
 * ends the flow; a datagram that cannot be sent is lost. */
static void relay_datagrams_out(struct relay_flow *f, int32_t listener, int64_t now) {
    for (int k = 0; k < RELAY_BURST; k++) {
        lc_sysret n = lc_kernel_read_bytes(f->fd, datagram, RELAY_DATAGRAM);
        if (n == -LC_ERR_AGAIN || n == -LC_ERR_INTR)
            return;
        if (n < 0) {
            relay_flow_close(f);
            return;
        }
        f->answered = true;
        f->ends = now + flow_ms[1];
        struct lb_iovec iov = { .iov_base = datagram, .iov_len = (size_t)n };
        union relay_control control = { 0 };
        control.head = (struct lb_cmsghdr){ .cmsg_len = LB_CMSG_DATA_AT + sizeof(struct lb_in_pktinfo),
                                            .cmsg_level = LB_IPPROTO_IP, .cmsg_type = LB_IP_PKTINFO };
        struct lb_in_pktinfo info = { .ipi_spec_dst = f->to };
        lc_bytes_copy(control.room + LB_CMSG_DATA_AT, &info, sizeof(info));
        struct lb_msghdr msg = { .msg_name = &f->peer, .msg_namelen = sizeof(f->peer), .msg_iov = &iov,
                                 .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof(control) };
        (void)lb_sys_sendmsg(listener, &msg, 0);
    }
}

/* nobody, with no capability and none to be had; as an ordinary user, as
 * the unit cases run it, the ids it has */
static bool relay_drop(void) {
    if (lc_kernel_geteuid() != 0)
        return true;
    for (int cap = 0; cap < 64; cap++) {
        lc_sysret held = lc_kernel_prctl(PR_CAPBSET_READ, (uint64_t)cap, 0, 0, 0);
        if (held < 0)
            break;
        if (held == 1 && lc_kernel_prctl(PR_CAPBSET_DROP, (uint64_t)cap, 0, 0, 0) < 0)
            return false;
    }
    if (lc_kernel_setgroups(0, NULL) < 0 || lc_kernel_setgid(NOBODY_ID) < 0 || lc_kernel_setuid(NOBODY_ID) < 0)
        return false;
    lc_cap_header hdr = { LC_CAPABILITY_VERSION_3, 0 };
    lc_cap_data sets[LC_CAPABILITY_U32S_3] = { 0 };
    return lc_kernel_capset(&hdr, sets) == 0 &&
           lc_kernel_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0;
}

/* The filter of the relays' calls, with UDP's sockets where datagrams, and
 * no new privileges: false when either could not be had. */
static bool relay_seal(bool datagrams) {
    static struct lb_sock_filter filter[LB_SECCOMP_RELAY_PROG_LEN];
    struct lb_sock_fprog prog = { .len = (uint16_t)lb_seccomp_build_relay(filter, datagrams), .filter = filter };
    return prog.len == LB_SECCOMP_RELAY_PROG_LEN && lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
           lc_kernel_prctl(PR_SET_SECCOMP, LB_SECCOMP_MODE_FILTER, (uint64_t)&prog, 0, 0) == 0;
}

[[noreturn]] void relay_run(const int32_t *listeners, const port_spec *ports, int n, int32_t netns, int32_t ready,
                            const int64_t flow_wait[2]) {
    /* a peer that went away is an error of the write, and not the relay's end */
    uint64_t pipe_only = (uint64_t)1 << (LC_SIGPIPE - 1);
    lc_kernel_set_signal_mask(LC_SIG_SETMASK, &pipe_only, NULL);
    if (n < 1 || n > MAX_PORTS)
        lc_kernel_exit(1);
    bool datagrams = false;
    for (int i = 0; i < n; i++)
        datagrams = datagrams || ports[i].udp;
    for (int k = 0; k < 2; k++)
        flow_ms[k] = flow_wait ? flow_wait[k] : RELAY_FLOW_MS[k];

    /* the box's network, for every socket made from here on */
    if (netns >= 0) {
        if (lc_kernel_setns(netns, CLONE_NEWNET) < 0)
            lc_kernel_exit(1);
        lc_kernel_close_file(netns);
    }
    if (!relay_drop() || lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        lc_kernel_exit(1);
    lc_result_ptr pages = lc_allocate_pages(((size_t)RELAY_CONNS * 2 * RELAY_BUF + RELAY_DATAGRAM) / LC_PAGE_SIZE);
    if (lc_ptr_is_err(pages))
        lc_kernel_exit(1);
    for (int i = 0; i < RELAY_CONNS; i++)
        for (int k = 0; k < 2; k++)
            conns[i].side[k].buf = (uint8_t *)pages.value + ((size_t)i * 2 + (size_t)k) * RELAY_BUF;
    datagram = (uint8_t *)pages.value + (size_t)RELAY_CONNS * 2 * RELAY_BUF;
    if (!relay_seal(datagrams))
        lc_kernel_exit(1);
    if (lc_kernel_write_bytes(ready, "R", 1) != 1)
        lc_kernel_exit(1);
    lc_kernel_close_file(ready);

    for (;;) {
        size_t count = 0;
        bool room = false;
        for (int i = 0; i < RELAY_CONNS && !room; i++)
            room = !conns[i].used;
        for (int i = 0; i < n; i++) {
            /* with no room, a connection waits in the listener's queue; a
             * datagram always has a flow */
            fds[count] = (lc_pollfd){ .fd = room || ports[i].udp ? listeners[i] : -1, .events = POLLIN };
            whose[count++] = -1 - i;
        }
        for (int i = 0; i < RELAY_CONNS; i++) {
            struct relay_conn *c = &conns[i];
            if (!c->used)
                continue;
            for (int k = 0; k < 2; k++) {
                const struct relay_side *me = &c->side[k], *other = &c->side[1 - k];
                int16_t want = 0;
                if (c->connecting) {
                    want = k == 1 ? POLLOUT : 0;
                } else {
                    if (!me->eof && me->len == 0)
                        want |= POLLIN;
                    if (other->len > other->off)
                        want |= POLLOUT;
                }
                /* a side that is asked for nothing is not looked at, so that
                 * a hang-up the kernel says of it does not come back at once */
                fds[count] = (lc_pollfd){ .fd = want ? me->fd : -1, .events = want };
                whose[count++] = 2 * i + k;
            }
        }
        /* the flows, and the time until the first of them ends */
        int64_t soonest = -1;
        for (int i = 0; i < RELAY_FLOWS; i++) {
            if (!flows[i].used)
                continue;
            fds[count] = (lc_pollfd){ .fd = flows[i].fd, .events = POLLIN };
            whose[count++] = 2 * RELAY_CONNS + i;
            if (soonest < 0 || flows[i].ends < soonest)
                soonest = flows[i].ends;
        }
        lc_timespec wait = { 0 };
        if (soonest >= 0) {
            int64_t left = soonest - lc_time_monotonic_ms();
            left = left < 0 ? 0 : left;
            wait = (lc_timespec){ .seconds = left / 1000, .nanoseconds = left % 1000 * 1000000 };
        }
        lc_sysret ready_count = lc_kernel_ppoll(fds, count, soonest >= 0 ? &wait : NULL, NULL, 0);
        if (ready_count == -LC_ERR_INTR)
            continue;
        if (ready_count < 0)
            lc_kernel_exit(1);
        int64_t now = lc_time_monotonic_ms();
        for (size_t f = 0; f < count; f++) {
            if (fds[f].fd < 0 || !fds[f].revents)
                continue;
            if (whose[f] < 0) {
                int l = -1 - whose[f];
                if (ports[l].udp)
                    relay_datagrams_in(listeners[l], l, ports[l].box_port, now);
                else
                    relay_take(listeners[l], ports[l].box_port);
                continue;
            }
            if (whose[f] >= 2 * RELAY_CONNS) {
                struct relay_flow *flow = &flows[whose[f] - 2 * RELAY_CONNS];
                /* ended, or given to another client, before its turn */
                if (flow->used && flow->fd == fds[f].fd)
                    relay_datagrams_out(flow, listeners[flow->port], now);
                continue;
            }
            struct relay_conn *c = &conns[whose[f] / 2];
            int k = whose[f] % 2;
            /* closed by its other side's events, before this one's */
            if (!c->used || c->side[k].fd != fds[f].fd)
                continue;
            (void)relay_side_ready(c, k, fds[f].revents);
        }
        for (int i = 0; i < RELAY_CONNS; i++)
            relay_settle(&conns[i]);
        /* a flow that was quiet past its time */
        for (int i = 0; i < RELAY_FLOWS; i++)
            if (flows[i].used && flows[i].ends <= now)
                relay_flow_close(&flows[i]);
    }
}

/* ─── The relay of a box's login at its proxy (ROADMAP N.8) ─────────────── */

/*
 * A box of --net proxy and --proxy-login reaches its proxy through a relay of
 * its own, which puts the box's login on what it sends there, in the place
 * of any the box sent: the box never holds the login, and has no other but
 * its own to use. start forks it into the cgroup of the relay of the ports,
 * once the box's init is there and before anything of the box's has run; in
 * the box's network namespace it listens on the box's loopback, on the
 * proxy's port, and then:
 *
 *   - becomes nobody, with no capability, not dumpable, under the filter of
 *     the relay of the ports, as that relay does;
 *   - reads the head of each request the box sends, and sends the proxy one
 *     in its place (proxy_head_read). A CONNECT, after which it reads none
 *     of the bytes, and holds what the box sends after it until the proxy
 *     said 2xx: a proxy that refused it might read them as a request of its
 *     own. Or one request, whose body is the bytes its Content-Length says
 *     and not one more, with Connection: close: a second request on one
 *     connection is where where a request ends is mistaken (request
 *     smuggling), and the relay sends none.
 *
 * What it parses is read by a process that holds the login: a flaw in it
 * reaches what the box reaches, and the box's own login.
 */

#define PROXY_CONNS    64
#define PROXY_UP_BUF   32768        /* toward the proxy: a head's rewrite, and the bytes after it */
#define PROXY_DOWN_BUF 16384        /* toward the box */
#define PROXY_METHOD_MAX 32

/* Write over a secret, in a way no compiler leaves out. */
void secret_wipe(void *p, size_t n) {
    volatile uint8_t *b = p;
    for (size_t i = 0; i < n; i++)
        b[i] = 0;
}

static const char b64_letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64_encode(char *out, const uint8_t *in, size_t len) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len)
            v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len)
            v |= in[i + 2];
        out[o++] = b64_letters[(v >> 18) & 63];
        out[o++] = b64_letters[(v >> 12) & 63];
        out[o++] = i + 1 < len ? b64_letters[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < len ? b64_letters[v & 63] : '=';
    }
    out[o] = '\0';
}

bool proxy_login_b64_ok(const char *text) {
    size_t n = lc_string_length(text);
    if (n == 0 || n > PROXY_LOGIN_B64 || n % 4 != 0)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = text[i];
        bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
        bool pad = c == '=' && (i == n - 1 || (i == n - 2 && text[n - 1] == '='));
        if (!letter && !pad)
            return false;
    }
    return true;
}

/*
 * The file of --proxy-login: one line, <user>:<password>, as Basic takes it
 * (RFC 7617): a user that is not empty and has no colon, a password that
 * may, no control character, at most PROXY_LOGIN_MAX bytes, and an end of
 * line after it or not. The file is no one's to read or write but its
 * owner's, as ssh holds a key to; a link to one is followed, as for any path
 * root is given. Its text is said in no message, and is written over here.
 */
const char *proxy_login_read(const char *path, char out[PROXY_LOGIN_B64 + 1]) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK, 0);
    if (fd < 0)
        return "cannot open the file";
    static uint8_t text[PROXY_LOGIN_MAX + 3];
    const char *why = NULL;
    size_t len = 0;
    lc_file_info info;
    if (lc_file_stat_fd((int32_t)fd, &info).error)
        why = "cannot look at the file";
    else if (info.type != LC_DT_REG)
        why = "is not a file";
    else if (info.mode & 077)
        why = "may be read or written by others than its owner: chmod 600 it";
    while (!why && len < sizeof(text)) {
        lc_sysret n = lc_kernel_read_bytes((int32_t)fd, text + len, sizeof(text) - len);
        if (n == -LC_ERR_INTR)
            continue;
        if (n < 0)
            why = "cannot read the file";
        else if (n == 0)
            break;
        else
            len += (size_t)n;
    }
    lc_kernel_close_file((int32_t)fd);
    if (!why && len == sizeof(text))
        why = "a login is at most " STRINGIFY(PROXY_LOGIN_MAX) " bytes";
    if (!why) {
        if (len > 0 && text[len - 1] == '\n')
            len--;
        if (len > 0 && text[len - 1] == '\r')
            len--;
        size_t colon = 0;
        while (colon < len && text[colon] != ':')
            colon++;
        for (size_t i = 0; i < len && !why; i++) {
            if (text[i] < 0x20 || text[i] == 0x7f)
                why = "a login is one line, with no control character";
        }
        if (!why && len == 0)
            why = "the file is empty: a login is <user>:<password>";
        else if (!why && (colon == 0 || colon == len))
            why = "a login is <user>:<password>, the user not empty";
        else if (!why && len > PROXY_LOGIN_MAX)
            why = "a login is at most " STRINGIFY(PROXY_LOGIN_MAX) " bytes";
    }
    if (!why)
        b64_encode(out, text, len);
    secret_wipe(text, sizeof(text));
    return why;
}

/* A byte of a token (RFC 9110, 5.6.2), as a method and a header's name are */
static bool token_byte(uint8_t c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
        case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

/* Whether in[0..len) is name, the case of its letters aside */
static bool same_name(const uint8_t *in, size_t len, const char *name) {
    if (len != lc_string_length(name))
        return false;
    for (size_t i = 0; i < len; i++) {
        uint8_t a = in[i], b = (uint8_t)name[i];
        if (a >= 'A' && a <= 'Z')
            a = (uint8_t)(a + 32);
        if (b >= 'A' && b <= 'Z')
            b = (uint8_t)(b + 32);
        if (a != b)
            return false;
    }
    return true;
}

static proxy_head head_refused(int status, const char *why) {
    return (proxy_head){ .kind = PROXY_REFUSED, .status = status, .why = why };
}

#define REQUEST_LINE_WRONG "the request line is not <method> <target> HTTP/1.1, or HTTP/1.0"

/*
 * What is refused, and why:
 *   - an LF without a CR before it, or a CR without an LF after it: where a
 *     line ends would be another's to see (RFC 9112, 2.2);
 *   - a head longer than PROXY_HEAD_MAX bytes;
 *   - a request line that is not a token, a target of visible ASCII and
 *     HTTP/1.1 or HTTP/1.0, a space between each;
 *   - TRACE and TRACK, which a proxy may answer with what it was sent, the
 *     login among it, in any case of their letters, as a proxy may take;
 *   - a line that begins with a space or a tab, which folds it onto the one
 *     before (RFC 9112, 5.2), and a name with a space before its colon;
 *   - a value with a control character other than a tab;
 *   - Transfer-Encoding, as a body goes by Content-Length alone; a second
 *     Content-Length, one that is not digits, and one on a CONNECT.
 * The box's Proxy-Authorization is left out, and its Connection,
 * Proxy-Connection, Keep-Alive, TE and Upgrade, which are for this hop and
 * would say another thing than the relay does; the rest go as they came.
 */
proxy_head proxy_head_read(const uint8_t *in, uint32_t len, const char *login, uint8_t out[PROXY_OUT_MAX]) {
    uint32_t end = 0;
    for (uint32_t i = 0; i < len && !end; i++) {
        if (in[i] == '\n' && (i == 0 || in[i - 1] != '\r'))
            return head_refused(400, "a line ends with an LF that has no CR before it");
        if (in[i] == '\r' && i + 1 < len && in[i + 1] != '\n')
            return head_refused(400, "a CR has no LF after it");
        /* every LF has its CR, so this is the end of an empty line */
        if (in[i] == '\n' && i >= 3 && in[i - 2] == '\n')
            end = i + 1;
    }
    if (!end)
        return len >= PROXY_HEAD_MAX ? head_refused(431, "the head is longer than " STRINGIFY(PROXY_HEAD_MAX) " bytes")
                                     : (proxy_head){ .kind = PROXY_MORE };
    size_t login_len = lc_string_length(login);
    if (login_len > PROXY_LOGIN_B64)
        return head_refused(400, "the relay has no login it can send");

    /* <method> <target> <version> */
    uint32_t eol = 0, sp1 = 0, sp2;
    while (in[eol] != '\r')
        eol++;
    while (sp1 < eol && in[sp1] != ' ')
        sp1++;
    for (sp2 = sp1 + 1; sp2 < eol && in[sp2] != ' '; sp2++) {}
    if (sp1 == 0 || sp1 > PROXY_METHOD_MAX || sp2 >= eol || sp2 == sp1 + 1)
        return head_refused(400, REQUEST_LINE_WRONG);
    for (uint32_t i = 0; i < sp1; i++) {
        if (!token_byte(in[i]))
            return head_refused(400, REQUEST_LINE_WRONG);
    }
    for (uint32_t i = sp1 + 1; i < sp2; i++) {
        if (in[i] < 0x21 || in[i] > 0x7e)
            return head_refused(400, REQUEST_LINE_WRONG);
    }
    if (eol - sp2 - 1 != 8 || (lc_bytes_compare(in + sp2 + 1, "HTTP/1.1", 8) != 0 &&
                               lc_bytes_compare(in + sp2 + 1, "HTTP/1.0", 8) != 0))
        return head_refused(400, REQUEST_LINE_WRONG);
    if (same_name(in, sp1, "TRACE") || same_name(in, sp1, "TRACK"))
        return head_refused(405, "TRACE and TRACK are not relayed: a proxy may answer with the login");
    bool tunnel = same_name(in, sp1, "CONNECT");

    size_t o = eol + 2;
    lc_bytes_copy(out, in, o);
    bool length_seen = false;
    uint64_t body = 0;
    for (uint32_t at = eol + 2; at < end - 2; ) {
        uint32_t e = at;
        while (in[e] != '\r')
            e++;
        const uint8_t *line = in + at;
        uint32_t n = e - at, colon = 0;
        if (line[0] == ' ' || line[0] == '\t')
            return head_refused(400, "a header's line is folded onto the one before it");
        while (colon < n && line[colon] != ':')
            colon++;
        if (colon == 0 || colon == n)
            return head_refused(400, "a header's line is not <name>: <value>");
        for (uint32_t i = 0; i < colon; i++) {
            if (!token_byte(line[i]))
                return head_refused(400, "a header's name is not a token, or has a space before its colon");
        }
        for (uint32_t i = colon + 1; i < n; i++) {
            if ((line[i] < 0x20 && line[i] != '\t') || line[i] == 0x7f)
                return head_refused(400, "a header's value has a control character");
        }
        uint32_t v = colon + 1, w = n;
        while (v < w && (line[v] == ' ' || line[v] == '\t'))
            v++;
        while (w > v && (line[w - 1] == ' ' || line[w - 1] == '\t'))
            w--;
        bool keep = true;
        if (same_name(line, colon, "Transfer-Encoding")) {
            return head_refused(501, "Transfer-Encoding is not relayed: a body goes with Content-Length");
        } else if (same_name(line, colon, "Content-Length")) {
            if (tunnel)
                return head_refused(400, "a CONNECT has no body");
            if (length_seen)
                return head_refused(400, "Content-Length is given twice");
            if (w == v || w - v > 18)
                return head_refused(400, "Content-Length is not a number");
            for (uint32_t i = v; i < w; i++) {
                if (line[i] < '0' || line[i] > '9')
                    return head_refused(400, "Content-Length is not a number");
                body = body * 10 + (uint64_t)(line[i] - '0');
            }
            length_seen = true;
        } else if (same_name(line, colon, "Proxy-Authorization") || same_name(line, colon, "Proxy-Connection") ||
                   same_name(line, colon, "Connection") || same_name(line, colon, "Keep-Alive") ||
                   same_name(line, colon, "TE") || same_name(line, colon, "Upgrade")) {
            keep = false;
        }
        if (keep) {
            lc_bytes_copy(out + o, line, (size_t)n + 2);
            o += (size_t)n + 2;
        }
        at = e + 2;
    }
    lc_bytes_copy(out + o, PROXY_AUTH_HEADER, sizeof(PROXY_AUTH_HEADER) - 1);
    o += sizeof(PROXY_AUTH_HEADER) - 1;
    lc_bytes_copy(out + o, login, login_len);
    o += login_len;
    lc_bytes_copy(out + o, "\r\n", 2);
    o += 2;
    if (!tunnel) {
        lc_bytes_copy(out + o, "Connection: close\r\n", 19);
        o += 19;
    }
    lc_bytes_copy(out + o, "\r\n", 2);
    o += 2;
    return (proxy_head){ .kind = tunnel ? PROXY_TUNNEL : PROXY_REQUEST, .head = end, .out = (uint32_t)o,
                         .body = tunnel ? 0 : body };
}

enum proxy_state {
    PS_HEAD,            /* the box's head is read */
    PS_REFUSING,        /* the relay's own answer goes to the box, and then the connection is closed */
    PS_CONNECTING,      /* to the proxy */
    PS_REQUEST,         /* a request's head and body go to the proxy, and its answer to the box */
    PS_ASKING,          /* a CONNECT's head goes to the proxy, and what the box sent after it waits */
    PS_TUNNEL,          /* the proxy said 2xx to it: bytes both ways, and none read */
    PS_ANSWERED,        /* it said another thing: that goes to the box, and nothing more of the box's to it */
};

struct proxy_conn {
    bool     used;
    enum proxy_state state;
    bool     tunnel;            /* the head was a CONNECT */
    bool     box_eof, proxy_eof;
    bool     box_shut, proxy_shut;
    int32_t  box, proxy;
    uint8_t *up;                /* toward the proxy: up[up_off..up_len) */
    uint32_t up_len, up_off;
    uint32_t up_hold;           /* PS_ASKING: what is past it waits */
    uint64_t body_left;         /* PS_REQUEST: the bytes of its body still to come */
    uint8_t *down;              /* toward the box: down[down_off..down_len) */
    uint32_t down_len, down_off;
    uint8_t  first[10];         /* PS_ASKING: the first bytes of the proxy's answer */
    uint32_t nfirst;
};

static struct proxy_conn pconns[PROXY_CONNS];
static lc_pollfd pfds[1 + 2 * PROXY_CONNS];
static int pwhose[1 + 2 * PROXY_CONNS];         /* -1: the listener, or 2 * connection + (1: the proxy's) */
static uint32_t proxy_to_addr;
static uint16_t proxy_to_port;
static char proxy_login_text[PROXY_LOGIN_B64 + 1];
static uint8_t proxy_out[PROXY_OUT_MAX];
static uint8_t proxy_drain[4096];

static void pconn_close(struct proxy_conn *c) {
    lc_kernel_close_file(c->box);
    if (c->proxy >= 0)
        lc_kernel_close_file(c->proxy);
    c->used = false;
}

/* The relay's own answer, which ends the connection once the box has it */
static void pconn_refuse(struct proxy_conn *c, int status, const char *why) {
    const char *reason = status == 405 ? "Method Not Allowed" : status == 431 ? "Request Header Fields Too Large"
                       : status == 501 ? "Not Implemented" : status == 502 ? "Bad Gateway" : "Bad Request";
    char code[8], length[24];
    fmt_int(code, status);
    static const char said[] = "lightbox's relay of the box's login: ";
    fmt_int(length, (int)(sizeof(said) - 1 + lc_string_length(why) + 1));
    const char *parts[] = { "HTTP/1.1 ", code, " ", reason, "\r\nContent-Type: text/plain\r\nContent-Length: ", length,
                            "\r\nConnection: close\r\n\r\n", said, why, "\n" };
    bool cut = false;
    size_t at = 0;
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++)
        at = str_append((char *)c->down, at, parts[i], PROXY_DOWN_BUF, &cut);
    c->down_len = (uint32_t)at;
    c->down_off = 0;
    c->state = PS_REFUSING;
    if (c->proxy >= 0) {
        lc_kernel_close_file(c->proxy);
        c->proxy = -1;
    }
}

static void pconn_take(int32_t listener) {
    lc_result accepted = lc_socket_accept_flags(listener, NULL, NULL, LC_SOCK_NONBLOCK);
    if (accepted.error)
        return;
    struct proxy_conn *c = NULL;
    for (int i = 0; i < PROXY_CONNS && !c; i++)
        if (!pconns[i].used)
            c = &pconns[i];
    if (!c) {
        lc_kernel_close_file((int32_t)accepted.value);
        return;
    }
    uint8_t *up = c->up, *down = c->down;
    *c = (struct proxy_conn){ .used = true, .state = PS_HEAD, .box = (int32_t)accepted.value, .proxy = -1,
                              .up = up, .down = down };
}

/* The box's head is all there: to the proxy, its rewrite and the bytes after it. */
static void pconn_head(struct proxy_conn *c) {
    proxy_head h = proxy_head_read(c->up, c->up_len, proxy_login_text, proxy_out);
    if (h.kind == PROXY_MORE)
        return;
    if (h.kind == PROXY_REFUSED) {
        pconn_refuse(c, h.status, h.why);
        return;
    }
    uint32_t extra = c->up_len - h.head;
    c->tunnel = h.kind == PROXY_TUNNEL;
    if (!c->tunnel && extra > h.body)
        extra = (uint32_t)h.body;       /* what comes after its body is not sent */
    lc_bytes_move(c->up + h.out, c->up + h.head, extra);
    lc_bytes_copy(c->up, proxy_out, h.out);
    c->up_len = h.out + extra;
    c->up_off = 0;
    c->up_hold = h.out;
    c->body_left = c->tunnel ? 0 : h.body - extra;
    lc_result made = lc_socket_open(LC_AF_INET, (int32_t)LB_SECCOMP_RELAY_SOCKET_TYPE, 0);
    if (made.error) {
        pconn_refuse(c, 502, "it cannot make a socket");
        return;
    }
    c->proxy = (int32_t)made.value;
    lc_socket_address to = relay_address(proxy_to_addr, proxy_to_port);
    lc_result connected = lc_socket_connect(c->proxy, &to);
    if (connected.error && connected.error != LC_ERR_INPROGRESS) {
        pconn_refuse(c, 502, "it cannot reach the proxy");
        return;
    }
    c->state = connected.error ? PS_CONNECTING : c->tunnel ? PS_ASKING : PS_REQUEST;
}

/* The proxy's first bytes to a CONNECT: HTTP/1.x 2xx opens the tunnel */
static void pconn_decide(struct proxy_conn *c) {
    bool taken = c->nfirst == sizeof(c->first) && lc_bytes_compare(c->first, "HTTP/1.", 7) == 0 &&
                 (c->first[7] == '0' || c->first[7] == '1') && c->first[8] == ' ' && c->first[9] == '2';
    c->state = taken ? PS_TUNNEL : PS_ANSWERED;
    if (!taken)
        c->up_len = c->up_off = 0;      /* the box's bytes after it never go */
}

/* What the box's side said: false once the connection is closed */
static bool pconn_box(struct proxy_conn *c, int16_t said, int16_t wanted) {
    if (said & POLLERR) {
        pconn_close(c);
        return false;
    }
    if ((said & (POLLIN | POLLHUP)) && (wanted & POLLIN)) {
        if (c->state == PS_HEAD || c->state == PS_TUNNEL || (c->state == PS_REQUEST && c->body_left > 0)) {
            uint32_t room = c->state == PS_HEAD ? PROXY_HEAD_MAX - c->up_len : PROXY_UP_BUF - c->up_len;
            if (c->state == PS_REQUEST && room > c->body_left)
                room = (uint32_t)c->body_left;
            lc_sysret n = lc_kernel_read_bytes(c->box, c->up + c->up_len, room);
            if (n > 0) {
                c->up_len += (uint32_t)n;
                if (c->state == PS_REQUEST)
                    c->body_left -= (uint64_t)n;
                if (c->state == PS_HEAD)
                    pconn_head(c);
            } else if (n == 0 && c->state == PS_TUNNEL) {
                c->box_eof = true;
            } else if (n == 0 || (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR)) {
                /* a head or a body that ends before it is all there */
                pconn_close(c);
                return false;
            }
        } else {
            /* what is past a request's body, or follows a refused CONNECT:
             * read, so that its end is seen, and never sent */
            lc_sysret n = lc_kernel_read_bytes(c->box, proxy_drain, sizeof(proxy_drain));
            if (n == 0 && c->state == PS_ANSWERED) {
                pconn_close(c);
                return false;
            }
            if (n == 0)
                c->box_eof = true;
            else if (n < 0 && n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
                pconn_close(c);
                return false;
            }
        }
    } else if ((said & POLLHUP) && !(wanted & POLLIN)) {
        pconn_close(c);
        return false;
    }
    if ((said & POLLOUT) && c->used && c->down_len > c->down_off) {
        lc_sysret n = lc_kernel_write_bytes(c->box, c->down + c->down_off, c->down_len - c->down_off);
        if (n > 0) {
            c->down_off += (uint32_t)n;
            if (c->down_off == c->down_len)
                c->down_len = c->down_off = 0;
        } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
            pconn_close(c);
            return false;
        }
    }
    return true;
}

/* What the proxy's side said: false once the connection is closed */
static bool pconn_proxy(struct proxy_conn *c, int16_t said, int16_t wanted) {
    if (c->state == PS_CONNECTING) {
        if (said & (POLLOUT | POLLERR | POLLHUP)) {
            int32_t err = 0;
            uint32_t len = sizeof(err);
            if (lc_socket_get_option(c->proxy, LC_SOL_SOCKET, LC_SO_ERROR, &err, &len).error || err != 0)
                pconn_refuse(c, 502, "it cannot reach the proxy");
            else
                c->state = c->tunnel ? PS_ASKING : PS_REQUEST;
        }
        return true;
    }
    if (said & POLLERR) {
        pconn_close(c);
        return false;
    }
    if ((said & (POLLIN | POLLHUP)) && (wanted & POLLIN)) {
        lc_sysret n = lc_kernel_read_bytes(c->proxy, c->down, PROXY_DOWN_BUF);
        if (n > 0) {
            c->down_len = (uint32_t)n;
            c->down_off = 0;
            for (lc_sysret i = 0; c->state == PS_ASKING && i < n && c->nfirst < sizeof(c->first); i++)
                c->first[c->nfirst++] = c->down[i];
            if (c->state == PS_ASKING && c->nfirst == sizeof(c->first))
                pconn_decide(c);
        } else if (n == 0) {
            c->proxy_eof = true;
            if (c->state == PS_ASKING)
                pconn_decide(c);
        } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
            pconn_close(c);
            return false;
        }
    } else if ((said & POLLHUP) && !(wanted & POLLIN)) {
        pconn_close(c);
        return false;
    }
    uint32_t sendable = c->state == PS_ASKING && c->up_len > c->up_hold ? c->up_hold : c->up_len;
    if ((said & POLLOUT) && sendable > c->up_off) {
        lc_sysret n = lc_kernel_write_bytes(c->proxy, c->up + c->up_off, sendable - c->up_off);
        if (n > 0) {
            c->up_off += (uint32_t)n;
            if (c->up_off == c->up_len) {
                c->up_len = c->up_off = 0;
                if (c->state == PS_ASKING)
                    c->up_hold = 0;
            }
        } else if (n != -LC_ERR_AGAIN && n != -LC_ERR_INTR) {
            pconn_close(c);
            return false;
        }
    }
    return true;
}

/* An end that both sides have had: the connection is closed. */
static void pconn_settle(struct proxy_conn *c) {
    if (!c->used)
        return;
    bool down_empty = c->down_len == c->down_off, up_empty = c->up_len == c->up_off;
    switch (c->state) {
        case PS_REFUSING:
            if (down_empty) {
                (void)lc_socket_shutdown(c->box, LC_SHUT_WRITE);
                pconn_close(c);
            }
            return;
        case PS_REQUEST:
        case PS_ANSWERED:
            if (c->proxy_eof && down_empty) {
                (void)lc_socket_shutdown(c->box, LC_SHUT_WRITE);
                pconn_close(c);
            }
            return;
        case PS_TUNNEL:
            if (c->box_eof && up_empty && !c->proxy_shut) {
                (void)lc_socket_shutdown(c->proxy, LC_SHUT_WRITE);
                c->proxy_shut = true;
            }
            if (c->proxy_eof && down_empty && !c->box_shut) {
                (void)lc_socket_shutdown(c->box, LC_SHUT_WRITE);
                c->box_shut = true;
            }
            if (c->box_shut && c->proxy_shut)
                pconn_close(c);
            return;
        default:
            return;
    }
}

/* What a connection's two sides are asked for, in its state */
static int16_t pconn_wants(const struct proxy_conn *c, bool proxy) {
    bool down_full = c->down_len > c->down_off, up_full = c->up_len > c->up_off;
    int16_t want = 0;
    if (!proxy) {
        switch (c->state) {
            case PS_HEAD:
                want = c->up_len < PROXY_HEAD_MAX ? POLLIN : 0;
                break;
            case PS_REQUEST:
                if (c->body_left > 0 ? !up_full : !c->box_eof)
                    want |= POLLIN;
                break;
            case PS_TUNNEL:
                if (!c->box_eof && !up_full)
                    want |= POLLIN;
                break;
            case PS_ANSWERED:
                want |= POLLIN;
                break;
            default:
                break;
        }
        if (down_full)
            want |= POLLOUT;
        return want;
    }
    switch (c->state) {
        case PS_CONNECTING:
            return POLLOUT;
        case PS_REQUEST:
        case PS_ASKING:
        case PS_TUNNEL:
        case PS_ANSWERED: {
            uint32_t sendable = c->state == PS_ANSWERED ? 0
                              : c->state == PS_ASKING && c->up_len > c->up_hold ? c->up_hold : c->up_len;
            if (sendable > c->up_off)
                want |= POLLOUT;
            if (!c->proxy_eof && !down_full)
                want |= POLLIN;
            return want;
        }
        default:
            return 0;
    }
}

[[noreturn]] void proxy_relay_run(int32_t listener, uint32_t to_addr, uint16_t to_port, char *login, int32_t ready) {
    uint64_t pipe_only = (uint64_t)1 << (LC_SIGPIPE - 1);
    lc_kernel_set_signal_mask(LC_SIG_SETMASK, &pipe_only, NULL);
    bool taken = proxy_login_b64_ok(login) && str_copy(proxy_login_text, login, sizeof(proxy_login_text));
    secret_wipe(login, lc_string_length(login));        /* the copy that start had */
    if (!taken)
        lc_kernel_exit(1);
    proxy_to_addr = to_addr;
    proxy_to_port = to_port;
    if (!relay_drop() || lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        lc_kernel_exit(1);
    lc_result_ptr pages = lc_allocate_pages((size_t)PROXY_CONNS * (PROXY_UP_BUF + PROXY_DOWN_BUF) / LC_PAGE_SIZE);
    if (lc_ptr_is_err(pages))
        lc_kernel_exit(1);
    for (int i = 0; i < PROXY_CONNS; i++) {
        pconns[i].up = (uint8_t *)pages.value + (size_t)i * (PROXY_UP_BUF + PROXY_DOWN_BUF);
        pconns[i].down = pconns[i].up + PROXY_UP_BUF;
    }
    if (!relay_seal(false))
        lc_kernel_exit(1);
    if (lc_kernel_write_bytes(ready, "R", 1) != 1)
        lc_kernel_exit(1);
    lc_kernel_close_file(ready);

    for (;;) {
        size_t count = 0;
        bool room = false;
        for (int i = 0; i < PROXY_CONNS && !room; i++)
            room = !pconns[i].used;
        pfds[count] = (lc_pollfd){ .fd = room ? listener : -1, .events = POLLIN };
        pwhose[count++] = -1;
        for (int i = 0; i < PROXY_CONNS; i++) {
            const struct proxy_conn *c = &pconns[i];
            if (!c->used)
                continue;
            for (int k = 0; k < 2; k++) {
                int32_t fd = k ? c->proxy : c->box;
                int16_t want = fd >= 0 ? pconn_wants(c, k == 1) : 0;
                /* a side that is asked for nothing is not looked at */
                pfds[count] = (lc_pollfd){ .fd = want ? fd : -1, .events = want };
                pwhose[count++] = 2 * i + k;
            }
        }
        lc_sysret ready_count = lc_kernel_ppoll(pfds, count, NULL, NULL, 0);
        if (ready_count == -LC_ERR_INTR)
            continue;
        if (ready_count < 0)
            lc_kernel_exit(1);
        for (size_t f = 0; f < count; f++) {
            if (pfds[f].fd < 0 || !pfds[f].revents)
                continue;
            if (pwhose[f] < 0) {
                pconn_take(listener);
                continue;
            }
            struct proxy_conn *c = &pconns[pwhose[f] / 2];
            bool proxy = pwhose[f] % 2 == 1;
            /* closed, or another socket now, by the other side's events */
            if (!c->used || (proxy ? c->proxy : c->box) != pfds[f].fd)
                continue;
            if (proxy)
                (void)pconn_proxy(c, pfds[f].revents, pfds[f].events);
            else
                (void)pconn_box(c, pfds[f].revents, pfds[f].events);
        }
        for (int i = 0; i < PROXY_CONNS; i++)
            pconn_settle(&pconns[i]);
    }
}
