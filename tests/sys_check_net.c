/*
 * The part of the check of lightbox_seccomp.h and lightbox_sys.h that needs
 * the C library's headers: the families and types of sockets, and what
 * recvmsg and sendmsg take, which the kernel's headers for programs leave to
 * sys/socket.h and netinet/in.h. tests/sys_check.c takes the kernel's own
 * definitions of things the C library also defines, so the two cannot share
 * a file.
 *
 *   make check-sys
 *
 * compiles both. Nothing is linked or run.
 */

#define LIGHTBOX_SYS_CHECK 1
#define _GNU_SOURCE 1               /* struct in_pktinfo */

#include <stddef.h>
#include <stdint.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include "../lightbox_seccomp.h"
#include "../lightbox_sys.h"

#define SAME_VALUE(ours, theirs) \
    _Static_assert((ours) == (theirs), #ours " differs from " #theirs)

/* the socket a published port's relay opens to the box (ROADMAP N.1), which
 * its filter allows alone */
SAME_VALUE(LB_SECCOMP_RELAY_SOCKET_TYPE, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC);
/* and the one of its UDP ports (ROADMAP N.10) */
SAME_VALUE(LB_SECCOMP_RELAY_DATAGRAM_TYPE, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC);

/* What the relay of a box's UDP ports gives recvmsg and sendmsg (ROADMAP
 * N.10): each structure the size of the C library's, and each member where
 * the C library has it. Sizes of members are not compared: musl has a 32-bit
 * msg_iovlen, msg_controllen and cmsg_len beside padding, where the kernel
 * and glibc have 64 bits, and the kernel reads the same bytes of both. */
#define SAME_SIZE(ours, theirs) \
    _Static_assert(sizeof(struct ours) == sizeof(struct theirs), \
                   "struct " #ours " is not the size of struct " #theirs)
#define SAME_PLACE(ours, theirs, field) \
    _Static_assert(offsetof(struct ours, field) == offsetof(struct theirs, field), \
                   "struct " #ours "." #field " is not where struct " #theirs " has it")
SAME_VALUE(LB_IPPROTO_IP, IPPROTO_IP);
SAME_VALUE(LB_IP_PKTINFO, IP_PKTINFO);
SAME_SIZE(lb_iovec, iovec);
SAME_PLACE(lb_iovec, iovec, iov_base);
SAME_PLACE(lb_iovec, iovec, iov_len);
SAME_SIZE(lb_msghdr, msghdr);
SAME_PLACE(lb_msghdr, msghdr, msg_name);
SAME_PLACE(lb_msghdr, msghdr, msg_namelen);
SAME_PLACE(lb_msghdr, msghdr, msg_iov);
SAME_PLACE(lb_msghdr, msghdr, msg_iovlen);
SAME_PLACE(lb_msghdr, msghdr, msg_control);
SAME_PLACE(lb_msghdr, msghdr, msg_controllen);
SAME_PLACE(lb_msghdr, msghdr, msg_flags);
SAME_SIZE(lb_cmsghdr, cmsghdr);
SAME_PLACE(lb_cmsghdr, cmsghdr, cmsg_len);
SAME_PLACE(lb_cmsghdr, cmsghdr, cmsg_level);
SAME_PLACE(lb_cmsghdr, cmsghdr, cmsg_type);
SAME_SIZE(lb_in_pktinfo, in_pktinfo);
SAME_PLACE(lb_in_pktinfo, in_pktinfo, ipi_ifindex);
SAME_PLACE(lb_in_pktinfo, in_pktinfo, ipi_spec_dst);
SAME_PLACE(lb_in_pktinfo, in_pktinfo, ipi_addr);
SAME_VALUE(LB_CMSG_DATA_AT, (size_t)CMSG_LEN(0));
SAME_VALUE(LB_CMSG_SPACE(sizeof(struct lb_in_pktinfo)), CMSG_SPACE(sizeof(struct in_pktinfo)));

/* the families the allow-list's socket and socketpair take */
SAME_VALUE(LB_SECCOMP_AF_UNIX, AF_UNIX);
SAME_VALUE(LB_SECCOMP_AF_INET, AF_INET);
SAME_VALUE(LB_SECCOMP_AF_INET6, AF_INET6);
SAME_VALUE(LB_SECCOMP_AF_NETLINK, AF_NETLINK);
