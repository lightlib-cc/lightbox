# lightbox

A minimal, secure Linux container runtime: one static binary of about 580 KB, with no libc, built on [lightc](https://github.com/lightlib-cc/lightc). It makes the Linux system calls it needs itself, a container's network among them, and runs a few host tools for the rest: `iptables` or `nft` for the firewall, and `cp` and `rm` for a container's files (see [How it works](#how-it-works)). `lightbox fleet` gives other machines the containers that a file names, over your `ssh`.

**Documentation:** [lightlib-cc.github.io/lightbox](https://lightlib-cc.github.io/lightbox/), eleven pages on getting started, every command, the configuration, storage, the network, the sandbox, agent boxes, other machines, how lightbox works and what to do when something is wrong. They are the `docs/` directory of this repository; this file has the same in short.

## Prerequisites

- **Kernel:** Linux 5.10 or later, the floor lightc sets, with namespaces and cgroup v2 offering the `cpu`, `memory` and `pids` controllers, and `io` for `--io-max`. For the network: bridge and veth; with iptables, `iptables` with connection tracking, the `addrtype` match and the `REJECT` and `MASQUERADE` targets, and for containers created with `--link` the `physdev` match and `br_netfilter` with `net.bridge.bridge-nf-call-iptables=1`; with nftables, nf_tables with NAT, masquerading, conntrack, rejection (`nft_reject_ipv4`) and the bridge family (`CONFIG_NF_TABLES_BRIDGE`, `nft_meta_bridge`), and no `br_netfilter`. Linux 5.18 locks a container's port at the bridge to its MAC address; an older kernel leaves the port unlocked. For `--ipv6`: IPv6, IPv6 forwarding on, and with iptables `ip6tables` and `br_netfilter` with `net.bridge.bridge-nf-call-ip6tables=1`
- **Building:** GCC 13 or later, which CI builds with, make and ninja, which builds lightc
- **Host tools:** `iptables` and `iptables-restore`, and with `ipv6 = true` `ip6tables` and `ip6tables-restore`, or with `firewall_backend = nftables` `nft`; and `cp` and `rm`. Since 0.7 lightbox runs neither `ip` nor `nsenter`, and since 0.12 no `gzip`: it unpacks a compressed layer itself
- **Root:** `setup`, `reload`, `boot`, `start`, `stop`, `restart`, `reset`, `update`, `exec`, `run`, `cp` and `import` run as root, and so does `create` with `--userns` or `--profile agent`. A container's root is the host's root, unless it was created with `--userns` (see [User namespaces](#user-namespaces) and [Threat model](#threat-model))

`lightbox doctor` checks all of this on the host it runs on: root, the kernel and the system calls lightbox makes, cgroup v2 and its controllers, that the kernel loads the cgroup device program a container starts with (`CONFIG_CGROUP_BPF`), what the firewall's rules need of the kernel, asked without a rule put in (with iptables, each target and match they use; with nftables, `nft --check` of the rules `setup` puts in), the tools, the base root filesystem, and with nftables that forwarding is on. Each check that fails is followed by what fixes it, and `doctor` then exits 1; `doctor --json` gives the same to scripts. `doctor --profile agent` checks what a box of the agent profile needs as well (see [Running an agent in a box](#running-an-agent-in-a-box)).

## Building

Depends on [lightc](https://github.com/lightlib-cc/lightc), a freestanding C runtime.

```sh
git clone --recursive https://github.com/lightlib-cc/lightbox
cd lightbox
make

# in a clone made without --recursive
git submodule update --init

# or build against another lightc tree that is already built
make LIGHTC=/path/to/lightc
```

lightc is pinned as a git submodule in `lightc/`. `make` configures and builds it there, then produces a single `lightbox` binary, a static PIE built with the stack protector.

The Makefile looks for lightc in `LIGHTC=`, then in the `lightc/` submodule, then in a sibling `../lightc/`. The submodule is the only copy it configures and builds itself. A sibling or `LIGHTC=` tree is someone else's working copy: lightbox links its `build/liblightc.a` and stops with a hint if that file is missing.

`make CC=aarch64-linux-gnu-gcc` cross-builds; lightc must be built for the same architecture. `CFLAGS` and `LDFLAGS`, on make's command line or in the environment, are added to what lightbox is built with; what it needs comes after them and holds whatever they say.

`sudo make install` installs the binary in `/usr/local/bin`, the manual page, `lightbox(8)`, the example configuration in `/etc/lightbox` and lightbox's directories in `/var/lib/lightbox`; `PREFIX` and `DESTDIR` say where.

### Packages

From 0.9.0 on a [release](https://github.com/lightlib-cc/lightbox/releases) holds lightbox as a `.deb`, for Debian and Ubuntu, and as an `.xbps`, for Void Linux with glibc and with musl, each for x86_64 and aarch64, with the source archive and `SHA256SUMS`, the SHA-256 of every file. In the directory the download is in:

```sh
sha256sum --check --ignore-missing SHA256SUMS

# Debian, Ubuntu
sudo apt install ./lightbox_0.14.1-1_amd64.deb

# Void Linux
xbps-rindex -a lightbox-0.14.1_1.*.xbps
sudo xbps-install --repository="$PWD" lightbox
```

A package holds what `make install` installs, under `/usr`, and starts nothing: `lightbox doctor` says what the host lacks, and `sudo lightbox setup` makes the network. The `.deb` holds a systemd unit, `lightbox.service`, and the `.xbps` a runit service, `/etc/sv/lightbox`, that run `lightbox boot`, which starts the containers of `--restart always` after a reboot; neither is enabled, as a container that starts at boot is yours to ask for: `sudo systemctl enable lightbox.service`, or `sudo ln -s /etc/sv/lightbox /var/service/`. Since 0.12 the release has the binary's debugging symbols beside each `.deb`, `lightbox-dbgsym_0.14.1-1_amd64.ddeb`, filed under its build ID, for a debugger. The packages are lightbox's own and in no distribution's repository, so a newer release is downloaded and installed the same way. GitHub keeps a signed record of the run that built each file, which `gh attestation verify <file> --repo lightlib-cc/lightbox` checks a download against. The record names the repository as it was when the file was built: a file of 0.9.0 to 0.12.0, built before lightbox moved to the organization lightlib-cc, takes `--repo OzkrAC/lightbox`.

`packaging/build-deb.sh` builds the `.deb` on Debian or Ubuntu, and `packaging/build-xbps.sh` the `.xbps` on Void Linux, for the machine's architecture. CI builds both on every run, for x86_64 and aarch64, installs each, and keeps them as the run's artifacts. [packaging/README.md](packaging/README.md) has the details.

`make dist` makes `lightbox-<version>.tar.gz`: the sources with lightc's inside, which build with `make` and no network.

### Checks

```sh
make check
```

runs everything that needs no root:

| Target | What it does |
| --- | --- |
| `make check-sys` | Compiles `tests/sys_check.c` and `tests/sys_check_net.c`, which compare the syscall numbers of `lightbox_sys.h`, every number in the seccomp tables of `lightbox_seccomp.h`, and every constant and layout of the device program of `lightbox_devices.h`, with the kernel's headers, for x86_64 and aarch64; and runs `tests/sys_lightc.sh`, which fails where `lightbox_sys.h` holds a call, a number, a constant or a structure that lightc has |
| `make analyze` | Compiles every file with `-fanalyzer` and a strict warning set; any diagnostic is an error |
| `make test-unit` | Runs lightbox's own helpers from the command line. The one that starts programs: exit statuses, signals, missing programs, quiet and captured output. The ones that mount, make directories and bring up loopback: in a user namespace of their own. The cgroup device program, interpreted: the verifier's rules and its verdict for every kind of device, access and a range of numbers. SHA-256, lightc's, against the standard's messages and `sha256sum`. The inflater: what `gzip -dc` gives of one member, of two and of one with zeros after it, the refusals with their offsets, and an inflater seen in `/proc` in seccomp's strict mode with its blob and two pipes alone. The tar writer: GNU tar, and bsdtar where the host has it, read its archive of a tree with every kind of entry, and the tree GNU tar unpacks gives the same archive again. The tar reader, as the root of a user namespace: that archive, GNU tar's in four formats and bsdtar's where the host has it are unpacked to the trees they are of; a layer's marks become an overlay's own or take out what they name; and archives that are no archive of a tree, among them names that lead out of the directory, are refused with nothing made outside it. The JSON reader: the values of Alpine's index, manifest and configuration as a registry served them, each held to the digest the one before names it by; texts that are no JSON, say a name twice, or are deeper or longer than is read, each refused with its line and column; and 3000 texts, valid, damaged and random, on which it and Python's reader, held as strictly, agree in what they take and in every value. What `import` makes of an image's layers, as the root of a user namespace: a snapshot, once, which a second import finds by the layers it was unpacked from, and none of a layer that is no archive of a tree. The log: stamps of lines that come in pieces, the rotation at half the cap, `--since`, and the relay under a real monitor and init, with the monitor and once it is gone. Restart policies and their back-off. rtnetlink's pinning of a port, in a user namespace's network namespaces |
| `make test-validation` | Runs the built binary as an ordinary user against a temporary directory tree |
| `make test-binary` | Reads the built binary with `readelf`: a static PIE with no interpreter and no shared library, no segment both writable and executable, a build ID, and every object built with the stack protector |
| `make test-seccomp` | Installs each of lightbox's real seccomp profiles and probes every syscall in its deny table, every call that sets a file's mode with the setuid or setgid bit and without, and `socket` of families it takes and does not, and for the allow-list a call it does not name; runs git, Python, Node.js and a C compiler under each, where the host has them; and interprets the x86_64 and the aarch64 program of each profile for every syscall number, every bit of a mode and every family of a socket |

In the test suites an open finding from `ROADMAP.md` is an expected failure that names its ledger id. When a fix makes one pass, the suite fails until the case is changed from `xfail` to `check`.

One more suite starts real containers, so it needs root:

```sh
sudo make test-lifecycle
```

It covers `setup`, `create`, `start`, `exec`, `cp`, `stop` and `rm`, restarts and `boot`, the log, volumes, limits, the init hook, the sandbox and the network between containers, over IPv4 and IPv6, with each port pinned. It needs a kernel with bridge, veth and cgroup v2, a statically linked busybox to build the containers' root filesystem from (`busybox-static` on Debian, Ubuntu and Void), and iproute2's `ip` and `bridge` and util-linux's `nsenter`, which the suite looks with; for lightbox's own commands it masks both. `LIGHTBOX_TEST_ROOTFS=/path` uses a copy of a root filesystem of yours instead; `sudo tests/fetch_image.sh alpine <dir>`, or `debian <dir>`, fetches one of the two images the allow-list is fitted to, pinned by its SHA-256, and unpacks it there, as CI does. `LIGHTBOX_TEST_IMAGE=/path` names an image of a registry's as an OCI image layout, which `tests/fetch_image.sh --oci alpine <dir>`, or `debian <dir>`, fetches with `skopeo` by a pinned digest: one case makes it a base with `base import`, starts a container of it and runs the image's own tools, and is skipped without it. The busybox goes into every image at `/lbt/busybox` too, and the cases that look at the network from inside a container run its `nc`, `ip` and `hostname`, which images do not all have; everything else they run is the image's own. `LIGHTBOX_TEST_USERNS=overlay` makes every container of the suite with `--userns`, and `LIGHTBOX_TEST_USERNS=copy` with `--userns --copy`, but in the cases about overlays; the suite puts an `/etc/subuid` and an `/etc/subgid` of its own over the host's, in its mount namespace only. `LIGHTBOX_TEST_SECCOMP=deny` makes every container with `--seccomp deny`, but where a case chooses the profile, alone or with either of the two.

The suite works in private network, mount and PID namespaces with a configuration of its own, so your bridge, firewall rules and containers are not touched. Its cgroups live under `/sys/fs/cgroup/lightbox-test-<pid>` and are removed at the end, and the run fails if the host's virtual interfaces, firewall rules or cgroups differ afterwards. A network card that the machine itself gains or loses during the run, as a cloud VM can, is reported and does not count. Kernel modules that get loaded on the way stay loaded.

sudo drops the environment, so options go on make's command line: `sudo make test-lifecycle V=1 KEEP=1`. Build first, as yourself; the target builds nothing.

`sudo make bench` works in the same namespaces and measures the wall time of `create`, `start`, `exec`, `stop` and `rm`, the number of processes one start makes, and `create` from a base of 1 GB. CI runs it on every push and puts its numbers on the run's page: on GitHub's runners a start takes a median of 11.7 ms on x86_64 and 16.2 ms on aarch64 at 0.8.0, where it took 535 to 542 before Phase 1 of the roadmap. The changelog has the numbers of each release.

`.github/workflows/ci.yml` runs `make check`, the lifecycle suite in six ways (as it is, with `--userns` on an overlay and on a copy, with `--seccomp deny`, and with Alpine's and Debian's images) and the timing on every push to `main` and every pull request, on x86_64 and on aarch64. A run's page lists each suite's totals, the cases it skipped and why each expected failure fails, without opening a log.

## Quick start

The commands below run as root, from the directory `make` built `./lightbox` in.

### 1. Get a rootfs

lightbox needs a Linux root filesystem to make containers from: their base. Any distro works — Alpine's minirootfs is a good starting point (about 3 MB). `tests/fetch_image.sh` fetches it, or Debian's slim image, for this machine's architecture, checks it against a SHA-256 pinned in the script, and unpacks it into a directory that is empty or not there yet:

```sh
tests/fetch_image.sh alpine /opt/rootfs/alpine
```

Or fetch one yourself, and check it before you unpack it. Alpine publishes a `.sha256` beside each file; on aarch64 take the `aarch64` files:

```sh
mkdir -p /opt/rootfs/alpine
wget https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz
wget https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz.sha256
sha256sum -c alpine-minirootfs-3.24.4-x86_64.tar.gz.sha256
tar -xzf alpine-minirootfs-3.24.4-x86_64.tar.gz -C /opt/rootfs/alpine --numeric-owner
```

Tell lightbox where to find it — either export the environment variable or pass `--rootfs` on each create:

```sh
export LIGHTBOX_ROOTFS=/opt/rootfs/alpine
```

What an image has to contain:

- Nothing, for a container to run: lightbox makes `/dev`, `/proc`, `/sys`, `/tmp` and `/run` and the container's network itself, and `create` writes `/etc/resolv.conf`, `/etc/hostname` and a line of `/etc/hosts`, making `/etc` where there is none. A single static binary is an image too.
- `/bin/sh`, for an `/init.sh` hook and for `exec` without a command.
- The programs that `exec` runs, found on `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, with their libraries where they are linked dynamically: nothing of the host is in a container.
- `/etc/passwd` and `/etc/group`, for `exec --user <name>` and for the groups of the user a command runs as.

An empty image is refused. A container does not copy its image: see [Storage](#storage).

An image of a registry's is a base too, once a tool has copied it into a directory. lightbox speaks to no registry; `skopeo` does:

```sh
skopeo copy docker://docker.io/library/alpine:3.24 oci:/tmp/alpine
sudo lightbox base import /tmp/alpine      # prints the id of the snapshot it made
lightbox create web --base <id>
```

`base import` holds every blob of the image to the SHA-256 it is named by before it unpacks anything, and a name that pins the image is skopeo's to check: `docker://docker.io/library/alpine@sha256:<digest>`. An image's command and its environment are not read: a container starts its `/init.sh`, so that an image made for Docker gets a hook that runs what its `CMD` runs, as in [step 5](#5-start-services-with-an-init-hook). See [Storage](#storage).

### 2. Set up host networking

Run once to create the bridge and the firewall rules and to turn on forwarding. Safe to re-run (idempotent).

```sh
./lightbox setup
```

This creates:
- A `br0` bridge with the address `gw` and the prefix of `subnet`, `10.0.0.1/24` unless `lightbox.conf` sets them
- lightbox's firewall chains, reached from the top of `FORWARD`, `INPUT` and `POSTROUTING` (see [Firewall](#firewall))
- IPv4 forwarding, if it was off, with the `FORWARD` policy set to DROP as Docker does
- cgroup v2 mounted at `cgroup_root`, if it is an empty directory

The bridge, the firewall rules and forwarding live in the kernel only, and a reboot takes them. The `start` of a container with a network looks for them, for the rules with two runs of `iptables` or one of `nft`, and makes them again as `setup` does when they are not all there, saying so: after a reboot, or after a firewall service loaded its own rules over lightbox's.

A firewall's reload or flush (`firewall-cmd --reload`, `iptables -F`, a service that loads its own rules, `nft flush ruleset`) takes lightbox's rules while containers run, and with them the rules of their links and of their `--net`. Until they are back, a container reaches nothing beyond this host, the host answers a container of `--net outside` or `proxy` as it answers one of `nat`, with its own services in reach, and what keeps containers apart is the bridge and the FORWARD policy only. Two containers without links still do not reach each other: their ports on the bridge are isolated, and an isolated port does not reach another. It does reach a port that is not isolated, which a linked container's is: with the policy at DROP, as `setup` leaves it when it turned forwarding on, nothing passes between them, links included; with ACCEPT, as a host that forwarded before keeps it, a linked container reaches and is reached by every container on the bridge. As with Podman, two things put them back:

- `lightbox reload` puts in again what `setup` makes and the links and `--net` rules of every running container, at once. Run it after the firewall's reload; it changes nothing that is there already. It leaves a container that another lightbox command is working on to that command, and says so.
- The next `start` finds setup's rules gone, makes them again and puts back the links and `--net` rules of the containers that run.

lightbox has no daemon to hear of a reload by itself, as Docker's does of firewalld's; a hook of the firewall's own that runs `lightbox reload` after it does the same.

To take lightbox off the host's network again, once no container runs:

```sh
./lightbox setup --teardown
```

It refuses while a container runs, and names it. Otherwise it removes lightbox's firewall rules, in iptables and in nftables, the bridge and `cgroup_base`, and clears away what containers that ended without a stop left. `LIGHTBOX-USER` goes too, unless it holds rules of the host's. Containers and their files stay, and a `setup` or a `start` makes the network again. IPv4 forwarding and the `FORWARD` policy stay as they are, as something else on the host may forward by then: when `setup` was the one that changed them, `--teardown` says so and gives the commands that put them back.

### 3. Create, start, and use containers

```sh
# Create a container; it gets the lowest free address of the subnet, 10.0.0.2 on a new host
./lightbox create mybox
# or give it one: ./lightbox create mybox 10.0.0.20

# Start it; after the teardown above this makes the host network again
./lightbox start mybox

# Get a shell inside
./lightbox exec mybox /bin/sh

# Run a single command
./lightbox exec mybox cat /etc/os-release

# See what the container's services have printed; -f keeps following
./lightbox logs mybox
# and what exec and run asked of it
./lightbox logs --audit mybox

# List all containers, and look at one
./lightbox ls
./lightbox inspect mybox

# Stop and remove
./lightbox stop mybox
./lightbox rm mybox
```

### 4. Customize containers

```sh
# Custom resource limits
./lightbox create app --mem 512M --cpu 2 --pids 256

# Half a CPU, and no limit on memory, at an address of your choosing
./lightbox create small 10.0.0.8 --cpu 0.5 --mem max

# Read-only rootfs with a data volume
mkdir -p /srv/www
./lightbox create web --read-only --vol /srv/www:/var/www:ro

# Mount a host file into the container
mkdir -p /srv/config && echo 'debug = 1' > /srv/config/app.conf
./lightbox create conf --vol /srv/config/app.conf:/etc/app.conf:ro

# Another base than LIGHTBOX_ROOTFS for this container, and a full copy of it
./lightbox create other --rootfs /opt/rootfs/alpine --copy

# Choose the name servers the container asks
./lightbox create resolver --dns 9.9.9.9 --dns 149.112.112.112

# Disable the security sandbox
./lightbox create dev --privileged

# Allow two containers to talk to each other; the one linked to comes first
./lightbox create db
./lightbox create api --link db

# Run a command as one of the container's users, with a variable set, in a directory
./lightbox start web
./lightbox exec web --user nobody --env MODE=debug --workdir /var/www -- ls -la

# Change the limits of a container, at once if it runs
./lightbox update web --mem 128M --cpu 0.5

# Add a volume to an existing container configuration, and take it out again;
# a container that runs has the change from its next start
./lightbox add-vol app /srv/config/app.conf:/etc/app.conf:ro
./lightbox rm-vol app /etc/app.conf

# Stop and start, and remove a container that runs
./lightbox restart web
./lightbox rm -f web
```

### 5. Start services with an init hook

If the image has an `/init.sh`, the container's init runs it once the container is built, and `start` returns when the script has ended:

```sh
# /init.sh in the image: start the service in the background and return
/usr/sbin/nginx &
```

What the hook gets:

- It runs as `/bin/sh /init.sh`, as root, in `/`, with `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `HOME=/root` and `TERM=xterm` and nothing else of the environment `start` was given. The container is complete by then: its mounts, its `/dev`, its address and default route, its cgroup and limits, and the container is on record, so `stop` and `ls` find it.
- It has the container's sandbox: 11 capabilities, the seccomp filter and no_new_privs, the masked and read-only parts of `/proc`. A hook that mounts filesystems or configures the network needs `--privileged`. Its root is the host's root (see [Threat model](#threat-model)).
- The hook and everything it starts read from `/dev/null` and write to the container's log, not to the terminal `start` was typed on. `lightbox logs <name>` shows the log, and `logs -f` follows it until the container stops.
- A hook that exits with a status other than 0 fails the start: `start` says which status it was, and the container is stopped and cleaned up. A hook that fails after `start` has returned stops the container as well.
- `start` waits 30 seconds for the hook. If the hook is still running then, for instance because it runs its service in the foreground, `start` says so and returns; the container stays up. `start <name> -t <seconds>` or `start_timeout` in `lightbox.conf` sets the wait, and 0 does not wait at all.
- What the hook starts stays when the hook ends, as children of init, which reaps them. `lightbox stop` sends SIGTERM to every process in the container and waits until they have ended, for 10 seconds; what is left then is killed. A service that should shut down cleanly has to handle SIGTERM. `stop <name> -t <seconds>` or `stop_timeout` in `lightbox.conf` sets the time, and `-t 0` kills at once.
- Ctrl-C, or a `kill`, while `start` is working undoes the start: nothing of the container is left running, and the exit status is 128 plus the signal's number.

## Configuration

lightbox reads its settings at startup from the file that `--config <path>` names, else from the one that the variable `LIGHTBOX_CONFIG` names, else from `/etc/lightbox/lightbox.conf`, in that order; `make install` puts the example there. All values have built-in defaults — the config file is optional. A file that `--config` or `LIGHTBOX_CONFIG` names has to be there. `~/.config/lightbox/lightbox.conf`, where lightbox looked before 0.6, is not read. A file that is there, with nothing named and none in `/etc`, ends the command with an error that says to move it to `/etc/lightbox/lightbox.conf` or to name it, so that lightbox does not go on with the built-in values in its place; beside a file in `/etc`, lightbox says that the file in `~` is not read.

A line is `<key> = <value>`, blank, or a comment that begins with `#`. A `#` after a space or a tab begins a comment too, and a carriage return at the end of a line is no part of it, as files written on Windows have one. A key lightbox does not know and a line that is no setting are reported as warnings, with the file and the line, and change nothing.

```ini
# /etc/lightbox/lightbox.conf

# Base directory for lightbox data: the default base, the snapshots of bases
# that containers are made from, the containers, and the audit log
lightbox_dir = /var/lib/lightbox

# The base new containers are made from: a directory that holds a root
# filesystem. A container is an overlay of a snapshot of it, or with
# create --copy a copy of its own
# Also overridable with LIGHTBOX_ROOTFS env var or --rootfs flag
rootfs = /var/lib/lightbox/rootfs

# Where containers are stored (each gets a subdirectory)
container_dir = /var/lib/lightbox/containers

# Records of the containers that run: one directory for each, with the PID of
# its init and its state. It belongs on a tmpfs, as /run is: a reboot ends
# every container and has to take these along
run_dir = /run/lightbox

# cgroup v2 mount point
cgroup_root = /sys/fs/cgroup

# The cgroup that holds the containers': each container's is <cgroup_base>/<name>,
# and their monitors are in <cgroup_base>/lightbox.monitors
cgroup_base = /sys/fs/cgroup/lightbox

# Bridge interface and network: subnet is <address>/<bits>, with 8 to 30
# bits, and gw is the bridge's address in it
bridge = br0
subnet = 10.0.0.0/24
gw = 10.0.0.1

# IPv6, for a container created with --ipv6 and no other: subnet6 is a /64 of
# fd00::/8 that this host draws at random for itself, and has no default. With
# ipv6 = false the bridge has no IPv6 at all. lightbox does not turn IPv6
# forwarding on: setup, create and start ask that it be on
ipv6 = false
# subnet6 = fd3a:91c2:7e05::/64

# Default container resource limits: what --mem, --pids, --cpu and
# --oom-score take
default_mem = 256M
default_pids = 128
default_cpu = 1
default_oom = 500

# What create --profile agent and run --profile agent give a box that no
# option gives a limit or a lifetime: what --mem, --pids, --cpu and --ttl
# take, and agent_ttl none for no lifetime
agent_mem = 2G
agent_pids = 512
agent_cpu = 2
agent_ttl = 8h

# How much of a container's log is kept, console.log and console.log.1
# together, unless create --log-size gave it its own: 1M or more, or max
log_size = 16M

# Seconds that start waits for a container's /init.sh; 0 does not wait
start_timeout = 30

# Seconds that a container's processes get to end when it is stopped
stop_timeout = 10

# Name servers for new containers, up to three. Without this they are the ones
# this host asks, or 1.1.1.1 and 8.8.8.8 if those are of no use to a container
dns = 9.9.9.9, 149.112.112.112

# The firewall, as Docker's daemon.json has it (see Firewall below): whether
# lightbox makes its rules ("iptables"), whether setup turns IPv4 forwarding on
# where it makes them ("ip-forward"), whether it then leaves the FORWARD policy
# instead of setting it to DROP ("ip-forward-no-drop"), and whether containers
# are masqueraded ("ip-masq")
firewall = true
ip_forward = true
ip_forward_no_drop = false
ip_masq = true

# iptables or nftables ("firewall-backend"), and with nftables the mark, or
# mark/mask, of packets that lightbox's rules accept before they drop anything
# ("bridge-accept-fwmark")
firewall_backend = iptables
# bridge_accept_fwmark = 0x10/0xf0
```

If `lightbox_dir` is set, `rootfs` and `container_dir` are automatically derived from it (e.g., `rootfs = <lightbox_dir>/rootfs`) unless explicitly overridden. `cgroup_base` is derived from `cgroup_root` in the same way, as `<cgroup_root>/lightbox`.

No setting is cut to fit. A directory may be up to 448 characters long, and one that is longer, like a bridge name or an address that is too long, ends every command with the setting named: the first part of such a value would be the name of something else. The file itself may be up to 16 KB.

`subnet` and `gw` are read as one network by `setup`, `create`, `start` and `doctor`: a `gw` that is not in `subnet`, or that is its first or its last address, ends the command with the setting named. The bridge and every container have the prefix of `subnet`. A container's address is one of `subnet` and not its first or its last address, `gw` or another container's; `create` refuses any other, and without one takes the lowest that is free. An address is written as four numbers without a zero in front of any, since programs read `10.0.0.05` differently. `start` refuses a container whose address is not in `subnet` as it is now, after a change of `subnet`. `setup` leaves a bridge that is there as it is: after changing `subnet` or `gw`, delete the bridge while no container runs, with `ip link delete br0`, and run `setup` again.

A `default_*` setting has to be a value its option would take, and `log_size` a size `--log-size` would. One that is not is reported as a warning by every command, and only stops the command that would have needed it: `create` for a container that is not given that limit as an option, and `start` for one without a `--log-size` of its own. No container gets a limit that nobody chose. No number in the file has a zero in front of a digit: `default_cpu = 02` is such a setting, as programs read such a number as octal.

With `ipv6 = true`, `subnet6` has to be a /64 of `fd00::/8`: without one, every command that needs the network ends, and offers one drawn at random for this host, as RFC 4193 asks. `setup` then makes the bridge the gateway of `subnet6` and the rules of IPv6, and refuses while IPv6 forwarding is off: turn it on with rules of the host's own, and set `accept_ra` to 2 on the interface whose IPv6 route comes from router advertisements. Under iptables, what the bridge switches over IPv6 has to pass through ip6tables: `modprobe br_netfilter && sysctl -w net.bridge.bridge-nf-call-ip6tables=1`.

### Firewall

lightbox keeps its iptables rules in chains of its own, as Docker does with its iptables backend, and `setup` jumps to them from the top of the host's chains. They come before the host firewall's own rules and its policy, so a host whose firewall drops forwarded traffic, as Docker, ufw and firewalld set up, still forwards what the bridge needs:

| Chain | Reached from | What is in it |
|-------|--------------|---------------|
| `LIGHTBOX-USER` | the top of `FORWARD` | This host's rules that are to decide before lightbox's, like Docker's `DOCKER-USER`. lightbox makes it and never changes it |
| `LIGHTBOX-FORWARD` | `FORWARD`, after `LIGHTBOX-USER` | Between two ports of the bridge, what a link allows and nothing else; out of the bridge by any interface, once `LIGHTBOX-EGRESS` has let it go on, and back what belongs to such a connection |
| `LIGHTBOX-LINKS` | `LIGHTBOX-FORWARD` | A jump for each running container with links to a chain of its own, `LB-` and twelve hex digits of a hash of its name, whose rules name the two ports of each link; and at the top two drops for each running container of `--net proxy`, of what the bridge would switch from it and to it |
| `LIGHTBOX-INPUT` | the top of `INPUT` | What comes in from the bridge goes on to `LIGHTBOX-EGRESS` |
| `LIGHTBOX-EGRESS` | `LIGHTBOX-FORWARD` and `LIGHTBOX-INPUT` | A jump by its address for each running container of `--net outside` or `proxy` to a chain of its own, `LO-` and the same twelve digits. That chain lets go on the answers to what the container asked, and for `outside` a question to one of its name servers on port 53, with the rest going to `LIGHTBOX-OUTSIDE`; for `proxy`, what goes to its port of the gateway, with the rest refused |
| `LIGHTBOX-OUTSIDE` | the `LO-` chains of `--net outside` | What `outside` refuses: what is the host's own, broadcast and multicast, and the private and reserved ranges (see [Security](#security)) |
| `LIGHTBOX-POSTROUTING` | the top of `POSTROUTING` (nat) | Masquerading of `subnet` for what leaves by any interface but the bridge |

The settings are Docker's:

- `firewall = false` (Docker's `iptables`): lightbox makes no firewall rules at all. A container with links is not started, since nothing would keep it to its links, and neither is one of `--net outside`, the default, or `proxy`, which are rules of lightbox's: `create` refuses both, and takes `--net nat` or `--net none`. With no rule of its own that says what the host forwards, lightbox leaves IPv4 forwarding as it is too, at `setup` and at a start, whatever `ip_forward` says, and `setup` says so when it is off. Until the host's own rules turn it on, and masquerade or route the subnet, containers reach this host and nothing beyond it.
- `ip_forward = false` (`ip-forward`): `setup` leaves IPv4 forwarding as it is, and says so when it is off.
- `ip_forward_no_drop = true` (`ip-forward-no-drop`): when `setup` turns forwarding on, it leaves the `FORWARD` policy as it is. Without it the policy becomes DROP, so that the host forwards what a rule accepts and nothing else. A host that had forwarding on already keeps its policy in any case.
- `ip_masq = false` (`ip-masq`): nothing is masqueraded.

A setting that is not `true` or `false` is said, and its built-in value is kept. `setup` flushes and fills `LIGHTBOX-FORWARD`, `LIGHTBOX-INPUT`, `LIGHTBOX-OUTSIDE` and `LIGHTBOX-POSTROUTING` for the bridge of its `lightbox.conf`, so one host has one lightbox network; `LIGHTBOX-LINKS` and `LIGHTBOX-EGRESS` hold what running containers put there. On a host where lightbox 0.4 or earlier ran `setup`, the next `setup` takes out the rules that it put straight into `FORWARD` and `POSTROUTING`; a running container with links gets its link rules back when it is started again.

#### With nftables

`firewall_backend = nftables` (Docker's `firewall-backend`) puts lightbox's rules in two nftables tables of its own instead, as Docker's nftables backend does:

| Table | Chain or set | What is in it |
|-------|--------------|---------------|
| `ip lightbox` | `forward` | What comes back to the bridge for a connection from it; anything else new that would go into the bridge is dropped. Out of the bridge: a jump to `egress` for the addresses in `outside`, and to `egress_proxy` for those in `proxied` |
| `ip lightbox` | `input` | From the bridge to the host: a jump to `egress_host` for the addresses in `outside`, and to `egress_proxy` for those in `proxied` |
| `ip lightbox` | `egress`, `egress_host` | `--net outside`, beyond the host and to the host: answers and questions to the container's name servers go on; what goes to a range in `refused`, and everything else that goes to the host, is refused |
| `ip lightbox` | `egress_proxy` | `--net proxy`: answers, and what goes to the container's port of the gateway, go on, and everything else is refused |
| `ip lightbox` | `postrouting` | Masquerading of `subnet` for what leaves by any interface but the bridge, when `ip_masq` is true |
| `ip lightbox` | sets `outside`, `outside_dns`, `proxied`, `proxy_to`, `refused` | The address of each running container of `--net outside`, and each with each of its name servers; the address of each of `--net proxy`, and each with its gateway and port; the ranges that `outside` refuses |
| `bridge lightbox` | `forward` | Between two ports of the bridge, nothing from or to a port in `sealed`, then the pairs in `links` and nothing else |
| `bridge lightbox` | sets `links`, `sealed` | A pair of ports for each way of each link of a running container; the port of each running container of `--net proxy` |

The bridge-family chain sees what the bridge switches without `br_netfilter`, so a container with links starts without it. `setup` makes both tables in one transaction, and a start of a container with links, or of `--net outside` or `proxy`, runs one `nft`. `setup` with nftables takes out the chains lightbox made in iptables, but for `LIGHTBOX-USER` and the jump to it, which are this host's; with iptables it takes the two tables away.

What changes with the backend, as it does for Docker:

- `setup` does not turn IPv4 forwarding on. When it is off and `ip_forward` is true, `setup` stops before it changes anything and says so: turn it on yourself, with rules of this host's against forwarding between its other interfaces, or set `ip_forward = false`. With `firewall = false` it does not stop, as forwarding is then the host's own with either backend. `ip_forward_no_drop` has no use, as no policy is set.
- There is no `LIGHTBOX-USER`. An nftables `accept` does not get a packet past another table, so the host's rules go in tables of its own: one that drops decides whatever lightbox's accept. To accept what lightbox's rules drop, mark it in a chain of the host's on the same hook with a lower priority (`filter - 1` or below), and set `bridge_accept_fwmark` to that mark, or mark and mask: `0x10`, or `0x10/0xf0`. Mark 0 is every unmarked packet's and is refused.
- A chain of another table whose policy drops forwarded packets drops the containers' traffic too: iptables' `FORWARD` with policy DROP, which Docker, ufw, firewalld and lightbox's own `setup` with iptables leave, among them. `setup` names every such chain it finds, and so does `doctor`, as `forward_drops`. Change their policy, with `iptables -P FORWARD ACCEPT` for iptables', or accept the bridge's traffic in them.
- A host firewall that flushes the whole ruleset when it loads, as `/etc/nftables.conf` files that begin with `flush ruleset` do, takes lightbox's tables with it. The next `start` makes them again; to have them back at once, with the rules of the containers that run, which `setup` does not put back, run `lightbox reload`.

### Rootfs resolution order

1. `--rootfs <path>` flag on create (highest priority)
2. `LIGHTBOX_ROOTFS` environment variable
3. `rootfs` in `lightbox.conf`
4. `<lightbox_dir>/rootfs`, which is `/var/lib/lightbox/rootfs` unless `lightbox_dir` is set (built-in default)

## Command reference

`lightbox --help` prints this.

```
Usage: lightbox [--config <path>] <command> [args]

Commands:
  create <name> [<ip>] [options]
                                Create a new container; without <ip>, the lowest free address
         --mem  <limit>         Memory limit: <number>[K|M|G|T] or max (default: 256M)
         --swap <limit>         Swap it may use: 0, <number>[K|M|G|T] or max (default: 0)
         --pids <limit>         Max processes, or max (default: 128)
         --cpu  <num>           CPUs, such as 2 or 0.5 (default: 1)
         --io-max <limit>       I/O limit for one disk: "8:0 wbps=10485760", with rbps, wbps,
                                riops or wiops (default: none)
         --vol  <src:dst[:ro]>  Bind mount (repeatable)
         --gpu                  The host's GPUs for compute, found at each start: its render
                                nodes, NVIDIA's and /dev/kfd, each as --device gives one
         --device <host>[:<path>][:ro]
                                A character device of the host's at <path> under /dev, or at its
                                own path, read alone with :ro (repeatable); never a block device
                                or one that gives the host away, and to --profile agent a GPU's
                                compute nodes alone
         --rootfs <path>        The base it is made from (default: $LIGHTBOX_ROOTFS or lightbox.conf)
         --base <id>            The snapshot it is made from, as base ls shows it, in the place
                                of a base: the one base import unpacked an image into
         --userns               A user namespace of its own: its root is an unprivileged uid
                                on the host, from the range of /etc/subuid; as root
         --read-only            Read-only root filesystem
         --copy                 A copy of the base, and not an overlay of its snapshot
         --privileged           Disable security sandbox
         --seccomp allow|deny   The seccomp profile: the allow-list, or the deny-list
                                (default: allow)
         --net <mode>           What it may reach: outside, the internet and its name servers
                                only (the default); nat, the network as before 0.8; none,
                                nothing; proxy:<port>, that port of the gateway, where a
                                proxy listens, and nothing else; proxy:<address>:<port>, of a
                                proxy on another machine, reached as the host
         --ipv6                 IPv6 too, with --net outside or nat: an address of subnet6 of
                                lightbox.conf, under the same rules; needs ipv6 = true there
         --oom-score <n>        OOM score adjustment (default: 500)
         --ttl <duration>       How long it may run from each start, such as 30m or 8h; then
                                it stops as stop stops it, and is expired
         --restart <policy>     When its monitor starts it again after it ended by itself:
                                no (default); on-failure[:<n>], after a failure, n times in a
                                row (default: 5); always, after any end, and at boot unless
                                stop stopped it. Never after its --ttl
         --log-size <size>      How much of its log is kept, 1M or more, or max (default: 16M)
         --link <name>          Allow network to another container
         --dns <address>        A name server for the container (up to 3; default: the host's)
         -p, --publish [<address>:]<host port>:<box port>[/udp]
                                A TCP port of the host's, or a UDP one, that reaches the box's
                                port, relayed to its loopback; on 127.0.0.1 unless an address
                                is given, and 0.0.0.0 for every address (repeatable)
         --profile <name>       agent: a user namespace, the allow-list, an overlay, and the
                                network of --net none unless --net outside or proxy:<port> is
                                given, with the limits and lifetime of the agent_* settings. As
                                root; it refuses --privileged, --link, --net nat, --seccomp deny,
                                -p, --ipv6 and --copy
         --workspace <dir>      The directory at /workspace, where every exec runs
         --env <KEY=VALUE>      A variable for its hook and every exec, whose own --env wins
                                (repeatable, up to 32; run's --env is its command's)
         --proxy-login <file>   With --net proxy: a relay of its own puts the login of the file,
                                <user>:<password>, on what it sends its proxy, and the box
                                never has it; the file is its owner's alone, and read once
  start  <name>... [-t <seconds>]  Start stopped containers, one after the other
         -t <seconds>            How long to wait for /init.sh (default: 30, 0: do not wait)
  stop   <name>... [-t <seconds>]  Stop running containers, one after the other
         -t <seconds>            How long their processes get to end (default: 10)
  add-vol <name> <src:dst[:ro]> Add a volume to an existing container
  rm-vol <name> <dst>           Remove the volume at a destination
  restart <name>... [-t <seconds>]  Stop containers that run, as stop does, and start them
  reset  <name>... [-t <seconds>]  Make the root filesystem of containers their base's again,
                                without a copy; one that runs is stopped first. Volumes are kept
  update <name> [--mem <limit>] [--pids <limit>] [--cpu <num>]
                                Change a container's limits, live if it runs and from its next
                                start in any case
  rm     [-f] <name>...         Remove containers; -f kills one that runs first
  exec   <name> [options] [--] [cmd [args...]]  Run a command in a running container
         --user <name|uid[:gid]> Who to run it as (default: root)
         --env <KEY=VALUE>       Set a variable in its environment (repeatable)
         --workdir <dir>         The directory to run it in (default: /)
         --timeout <duration>    End it, and all it started, after this long, such as 30s,
                                 5m or 1.5h; exec then exits with 124
         exec exits with the command's status, or 128 plus the signal that ended it; with
         125 when lightbox failed, 126 when the command could not be run, 127 when not found
  cp     [-a] <host path> <box>:<path>  Copy a file, a link or a directory into a box, or out
  cp     [-a] <box>:<path> <host path>  of one: into <path> where it is a directory, and else
                                as <path>; <dir>/. copies what is in <dir>. What goes in is
                                the box's root's, with -a its owners'; what comes out is the
                                owner's of the directory it goes into. No setuid or setgid bit
                                and no device either way. A box that does not run has its
                                root mounted for the copy, without its volumes, /tmp, /run,
                                /dev, /proc or /sys
  run    [create options] [exec options] [--] [cmd [args...]]
                                Create a box, start it, run a command in it as exec runs it,
                                and remove it; run exits as exec does. A box whose run was
                                killed is removed by the next run
  logs   <name> [-f] [--since <time>] [--timestamps] [--audit]
                                Show what the container has printed; -f follows it. --audit
                                shows what exec and run asked of it, kept after it is removed
         --since <time>         The lines from a time on: 2026-12-04T22:00:00Z, a date, or a
                                duration back from now, such as 10m
         --timestamps           Each line with the time it was printed, in UTC
  inspect <name> [--json]       Show a container's configuration and state; --json as JSON
  doctor [--json] [--profile agent]
                                Check what lightbox needs of this host, and say how to fix what
                                is missing; --json as JSON. --profile agent checks what a box of
                                that profile needs too
  ls [--json]                   List all containers
  export <name> <dir>           Write a container that is not running as an image in <dir>,
                                which is made, or holds the image of its export before: an OCI
                                image layout, as skopeo and oras carry one to a registry
  import <dir> <name> --replace [--force]
                                Put the image in the place of a container that is there and not
                                running, which keeps its address and settings: where the image
                                continues the generation the container was exported or imported
                                as, and it was not started since. --force: whatever they are
  import <dir> <name> [<ip>] [options]
                                Make a container of the image in <dir>, an OCI image layout, with
                                the options of create but --rootfs and --base. Every blob is held to the
                                digest it is named by first. The limits no option gives are the
                                image's, where they are no more than lightbox.conf's; as root
  base ls [--json]              List the snapshots of bases that containers overlay
  base add <dir>                Take a new snapshot of a base, for the containers made after it
  base import <dir>             Unpack the image in <dir>, an OCI image layout as skopeo copies
                                one from a registry, into a snapshot, for create --base; as root
  base import -                 The same of a tar archive of such a directory on standard input
         --digest sha256:<hex>  Refuse an image whose manifest has another digest
         --from <name>          The name it has in its registry, for base ls to show:
                                docker://<registry>/<name>@sha256:<digest>
  base rm <id>...               Remove snapshots that no container uses
  setup                         Setup host networking
  setup --teardown              Take lightbox's host network away, when no container runs
  reload                        Put lightbox's firewall rules and bridge in again, and the links
                                of running containers, after a firewall's reload took them
  boot                          Start the containers of --restart always that ran and that no
                                stop stopped, as a host's init system asks at boot
  fleet plan <file>             Say what would make the hosts in <file> have the boxes it names,
                                each asked over ssh as you reach it, and change nothing
  fleet apply <file>            Say it and do it, a box at a time, up to the first failure
  fleet ls <file> [--json]      List the boxes of each host in <file>: whether each runs, its
                                address, what it is of, and what the file says of it
  fleet exec <file> <box> [--host <name>] [exec options] [--] <cmd> [args...]
                                Run the command in the box on each host <file> puts it on, one
                                after the other, each line of its output after the host's name;
                                no terminal, and its standard input empty
  fleet logs <file> <box> [--host <name>] [--since <time>] [--timestamps] [-f]
                                Print the box's log from each of those hosts; -f with --host
         --remake               Make a box again where the plan says so, without the files written
                                in it; nothing is changed on any host without this
         --prune                Remove the boxes of those hosts that <file> does not name
         --prune-images         Remove the images that fleet apply brought to those hosts and
                                that no box there is of any more

  --config <path>                              The lightbox.conf to read (default:
                                               $LIGHTBOX_CONFIG, else /etc/lightbox/lightbox.conf)
  --check                                      Before create: say whether this host can make
                                               the container, and make nothing
  --via fleet                                  What fleet apply runs a host's lightbox with:
                                               a change is then in the audit log
  --help, help [<command>], <command> --help   This text, or a command's part of it
  --version                                    The version of lightbox, and of lightc
```

Help that is asked for goes to standard output, and the command exits 0. A word that a command will not use is an error that names it, and the command does nothing. `start`, `stop`, `restart`, `reset` and `rm` take several names, as Docker's do, and do one container after the other: one that cannot be done ends nothing for the others, the command names those it did not do at the end, and its exit status is the first that was not 0.

### Create options

A container's name is 1 to 30 characters of `a-z`, `A-Z`, `0-9`, `_` and `-`.

| Flag | Default | Description |
|------|---------|-------------|
| `--rootfs <path>` | `$LIGHTBOX_ROOTFS` | The base the container is made from: a directory that holds a root filesystem (see [Rootfs resolution order](#rootfs-resolution-order) and [Storage](#storage)) |
| `--base <id>` | none | The snapshot the container is made from, by the id `base ls` and `base import` show, in the place of a base directory: an overlay of it, or with `--copy` a copy. Not with `--rootfs` |
| `--mem <limit>` | `256M` | Memory limit: a number of bytes, optionally with `K`, `M`, `G` or `T`, in either case, or `max` for none |
| `--swap <limit>` | `0` | Swap the container may use beyond its memory: `0`, a size as for `--mem`, or `max` |
| `--pids <limit>` | `128` | Max processes, 1 to 4194304, or `max` for no limit, with no zero in front |
| `--cpu <num>` | `1` | CPUs, 0.01 to 512, with up to two decimals: `2`, `0.5`, `1.25`, and no zero in front of a digit: `02` is refused |
| `--io-max "<major>:<minor> <key>=<value>..."` | none | I/O limit for one whole disk of the host, as `io.max` takes it: `"8:0 wbps=10485760 riops=1000"`, with `rbps`, `wbps`, `riops` and `wiops`, each a number or `max` |
| `--vol <src>:<dst>[:ro]` | — | Bind mount (repeatable, up to 16, one at a destination) |
| `--gpu` | off | The host's GPUs for compute, found at each start and never kept: the render nodes of `/dev/dri`, NVIDIA's GPUs, `nvidiactl` and `nvidia-uvm`, and `/dev/kfd`, each given as `--device` gives one; not a card node or `nvidia-modeset`. A start that finds none ends and says so. To a box of `--profile agent` too. Where NVIDIA's kernel module is loaded, also NVIDIA's libraries of its version that a CUDA program and `nvidia-smi` load, read-only at `/run/lightbox/gpu/lib`, and `nvidia-smi` at `/run/lightbox/gpu/bin`, which `LD_LIBRARY_PATH` and `PATH` name for the hook and `exec`; not to a box of musl, as Alpine's is |
| `--device <host>[:<path>][:ro]` | — | A character device of the host's in the container, at `<path>` under `/dev` or at its own path, read alone with `:ro` (repeatable, up to 16). Its numbers are read at each start. Never a block device, nor the host's memory, ports, kernel log, consoles, input devices, `uinput`, watchdog, MSRs or cpuid; to a box of `--profile agent` a GPU's compute nodes alone: render nodes, NVIDIA's and AMD's `/dev/kfd`. With `--userns`, a node that only its group may open, such as a render node of mode 0660, gives the container that group alone, mapped at gid 65536; one that only its owner may open, or of group 0, is refused |
| `--userns` | off | A user namespace of its own: its root is an unprivileged uid on the host (see [User namespaces](#user-namespaces)); `create` runs as root |
| `--read-only` | off | Read-only root filesystem |
| `--copy` | off | A full copy of the base, as before 0.7, and not an overlay of its snapshot |
| `--privileged` | off | Disable security sandbox |
| `--seccomp allow\|deny` | `allow` | The seccomp profile: `allow` for the allow-list, which answers every syscall it does not name with ENOSYS, or `deny` for the deny-list (see [Security](#security)) |
| `--oom-score <n>` | `500` | OOM score adjustment, -1000 to 1000 |
| `--ttl <duration>` | none | How long the container may run from each start: a duration as `exec --timeout` takes one, from 1 ms to 365 days, such as `30m` or `8h`, counted on the clock of the time since boot, which goes on while the host is suspended. At the end init shuts the container down as `stop` does, with all it runs, the commands of `exec` among them, and writes why in its log; `ls` and `inspect` show it as `expired`, and its monitor clears away what it left at once, and does not start it again, whatever its `--restart`. Init keeps the time, in the container: no process there can send it a signal it does not handle, trace it or set its clock, but a kernel flaw past the sandbox could. Its monitor keeps it from the host as well, where nothing of the container reaches: where init has not ended the container its grace and 3 s past the deadline, as one that something stopped would not, the monitor ends it, writes why in its log and has it `expired` |
| `--net nat\|outside\|none\|proxy:<port>` | `outside` | What it may reach: `outside` the internet and its name servers only, `nat` the network every container had before 0.8, with the host and its networks, `none` loopback alone, with no address, or `proxy:<port>` that TCP port of the gateway and nothing else, where a proxy of the host's listens, with no name server and no `--link` (see [Security](#security) and [contrib/proxy](contrib/proxy/README.md)) |
| `--link <name>` | — | Allow network to another container (repeatable) |
| `--dns <address>` | the host's | A name server for the container (IPv4, up to 3) |
| `--ipv6` | off | IPv6 too, with `--net outside` or `nat`: an address of `subnet6` that ends as its IPv4 address does, and the default route through the bridge, under the same rules as IPv4's. It needs `ipv6 = true` and a `subnet6` in `lightbox.conf`, and IPv6 forwarding on; the box takes no router advertisement and no redirect. `--net none`, `--net proxy` and `--profile agent` refuse it |
| `--restart <policy>` | `no` | When its monitor starts it again after it ended by itself: `no`; `on-failure[:<n>]`, after an end with a status other than 0 or by a signal, at most n times in a row, 5 without n; `always`, after any end but a `stop`'s, and at boot unless `stop` stopped it. Never after its `--ttl`. The monitor waits 1 s before the first restart in a row, twice as long before each next, 60 s at most, and runs the start from a sealed copy of the binary in memory, about 450 KB as long as the box runs. `ls` shows `restarting` while it waits. `run` refuses it |
| `--log-size <size>` | `log_size`, `16M` | How much of its log is kept, `console.log` and `console.log.1` together: `1M` or more, as `--mem` takes a size, or `max` for all of it. At half of it `console.log` becomes `console.log.1` |
| `-p`, `--publish [<address>:]<host port>:<box port>[/udp]` | none | A TCP port of the host's that reaches the box's port, or a UDP port with `/udp` since 0.14.1, up to 16: on `127.0.0.1` unless an address is given, which this host alone reaches, and `0.0.0.0` for every address it has. A relay of the box's takes each connection and makes one to the box's port on the box's own loopback, so what it serves on loopback alone is reached too, and the box sees each connection come from there. For a UDP port it keeps a flow for each client, which ends 30 s after its last datagram, or 120 s where the box answered, and answers from the host's address the client sent to. The relay is nobody, with no capability, under a seccomp filter of the calls it makes, in the box's network and cgroup, whose limits hold for it, and it ends with the box. No firewall rule is made: the host's own firewall says who reaches the port, and `route_localnet` stays off. A box of `--net none` publishes too, as the relay reaches it on its loopback. A port in use refuses the start. `--profile agent` refuses it |
| `--profile agent` | none | Everything Phase 8 built for a box that holds an AI agent's session, with one switch: `--userns`, the allow-list seccomp filter, an overlay root, and `--net none` unless `--net outside` or `--net proxy:<port>` is given; the limits and the lifetime that no option gives come from the `agent_mem`, `agent_pids`, `agent_cpu` and `agent_ttl` settings, 2G, 512, 2 CPUs and 8h unless `lightbox.conf` says otherwise. It refuses `--privileged`, `--link`, `--net nat`, `--seccomp deny`, `--copy`, `-p` and `--ipv6`, and names the one it refused. A `--mem`, `--pids`, `--cpu` or `--ttl` that is given is the box's, a larger one than the setting's too, and what tightens a box further, such as `--read-only`, is taken. The box's `.conf` has each setting under its own key and `profile=agent` beside them, so a later change to what the profile means, or to the settings, does not change a box that is there. As root, for the user namespace |
| `--workspace <dir>` | none | A directory of the host's at `/workspace`, as a volume that with `--userns` is its owner's, so that what the box writes there is the owner's on the host; and the directory every `exec` runs in that is given no `--workdir`. The `.conf` keeps it as the volume and `workdir=/workspace`. The directory has to be there, and its path has to be absolute and have no `:` |

A value that is not what its option takes ends `create` with the option named, and nothing is made: no value is shortened or stored to be found wrong at the next start. An option that is given without its value says so.

A container's memory limit is a limit: past it, a process is killed and does not go on in swap, unless `--swap` gives the container some. The kernel then ends the whole container, not only the one process, and the next `start`, `stop` or `rm` clears it away. Processes that `exec` starts have the container's `--oom-score`, as its init does.

`start` enables the `memory`, `pids`, `cpu` and `io` cgroup controllers one by one. One that the host does not give the container's cgroup stops the start only when the container has a limit that needs it: `cpu` always, `memory` for `--mem` or `--swap`, `pids` for `--pids` and `io` for `--io-max`. Otherwise `start` says it once and the container runs without it.

### Exec options

Options come before the command. A command that begins with a dash goes after `--`; without a command, `exec` runs `/bin/sh`.

| Flag | Default | Description |
|------|---------|-------------|
| `--user <name\|uid[:gid]>`, `-u` | root | Who the command runs as. A name is looked up in the container's `/etc/passwd`. A value that begins with a digit must be a uid, or a uid and a gid, and nothing else |
| `--env <KEY=VALUE>`, `-e` | — | Set a variable in the command's environment (repeatable; the later of two for one variable wins) |
| `--workdir <dir>`, `-w` | `/`, or `/workspace` in a box with a workspace | The directory the command runs in, as an absolute path in the container |
| `--timeout <duration>` | none | How long the command may run: digits with no zero in front of a digit, up to three more after a point, and `ms`, `s`, `m`, `h` or `d`, or no unit for seconds, from 1 ms to 365 days, such as `500ms`, `30s`, `5m` or `1.5h`; a number of milliseconds is whole. At the deadline the command and everything it started are ended, in the background and in sessions of their own too, and `exec` exits with 124. A command that ends before it takes along what it left running. Two processes keep the time, the `exec` process and its worker, which the container cannot reach: when the `exec` process ends while the command runs, killed for one, the worker ends everything at once, and when it is held up, stopped for one, the worker does so a second past the deadline. Only root on the host, killing both, can let a command outlive its limit |

What the command gets as its standard streams depends on what `exec` itself was given, and is never a terminal of yours:

- **Typed at a terminal** (stdin and stdout are both a terminal): the command gets a terminal of its own, a pseudo-terminal of the container, as its controlling terminal. Your terminal is raw for as long as the command runs, so every key goes to the command: Ctrl-C interrupts what runs in the container, not `exec`. The window's size is passed on, also when it changes.
- **With a terminal on one side only**, as in `lightbox exec x cat file | less` or `lightbox exec x cat > notes`: the command gets a pipe in the place of the terminal, which `exec` reads or fills. Bytes arrive as they were sent.
- **Without a terminal**, as in a script or a pipeline: the three streams as they are.

In every case the command leads a session of its own and is given nothing else that was open where `exec` was run. SIGINT, SIGTERM, SIGHUP and SIGQUIT sent to `exec` are passed on to the command.

The command is found as a shell finds it: a name without a slash is looked for in the directories of `PATH`. Its environment is `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `HOME`, `USER` and `LOGNAME` for its user, and the `TERM` of the terminal `exec` was typed on; nothing else of your environment goes into the container. Its groups are the ones the container's `/etc/group` lists for its user, and none for a uid the container has no account for.

`exec` exits with the command's status, or 128 plus the number of the signal that ended it. Its own statuses are those of `env` and `timeout`, so that a program that drives a container can tell what the command did from what lightbox did: 124 when `--timeout` ended the command, 125 when lightbox failed before the command ran, such as for an option it does not take or a container that is not running, 126 when the command could not be run, as a file that is not executable or a `--workdir` that is not there, and 127 when it is not there. A command can return those numbers too; every other command of lightbox's fails with 1.

Every `exec` runs in a cgroup of its own, `exec-<pid>-<start time>` of the `exec` that made it, below the container's, whose limits hold for it. Nothing in the container can reach cgroupfs to leave it, so what a command starts is in it until it ends. Without `--timeout`, what a command left running in the background goes on in that cgroup after `exec` returns, and the cgroup is removed once it is empty, by the next `exec` or by `stop`. `--timeout` ends what is in it with `cgroup.kill`, or, on a kernel before 5.14, by killing what it lists until nothing is left.

### run

`lightbox run [create options] [exec options] [--] [cmd [args...]]` is a box for one command: it creates a container under a name of its own, `run-` and 12 hex digits, starts it, runs the command in it as `exec` runs it, and removes it, whatever the command did. Every option of `create` and of `exec` goes before the command, `--timeout` among them, which ends the command with 124 as it does for `exec`; without a command, `run` runs `/bin/sh`.

```sh
sudo ./lightbox run --net none --timeout 10m -- /bin/sh -c 'make test'
# the same in a box of the agent profile, in this directory
sudo ./lightbox run --profile agent --workspace "$PWD" --timeout 10m -- make test
```

What `run` prints is the command's: `create`, `start` and `rm` say nothing but their errors. It exits as `exec` does, with the command's status, 124, 126 or 127, and with 125 when the box could not be made or started. SIGINT, SIGTERM and SIGHUP sent to `run` go on to the command; one that comes while the box is made stops `run` there. The box is removed once the command has ended, or when it has not within `stop_timeout`, and the removal is in a session of its own, which a terminal's keys do not reach. A `run` killed outright cannot remove its box, which runs on: the box's `.runner` names that `run`, its PID and start time, and the next `run` removes every box whose `run` is gone, and says so. A box that must not outlive a killed `run` for long gets a `--ttl`, as `--timeout` keeps its command to its time in any case.

### Audit log

Every `exec`, and so the command of every `run`, every `cp` and every change of `fleet apply` appends two lines to `<lightbox_dir>/audit.log`: one as the command is about to start, and one when it has ended. Each is one JSON object, written with one `write` on a descriptor opened to append, so that the lines of commands that run at once do not mix. `lightbox logs --audit <name>` prints the lines of a box, and still does after the box is removed; with `-f` it follows them while the box runs.

```json
{"box":"web","box_id":"8c1f0e7a5d3b2a19","time":"2026-11-21T16:39:23.123Z","event":"start","exec_id":"4242-981234","via":"exec","uid":0,"loginuid":1000,"user":null,"workdir":"/srv","timeout":"10m","env":["CI"],"argv":["make","test"]}
{"box":"web","box_id":"8c1f0e7a5d3b2a19","time":"2026-11-21T16:41:02.456Z","event":"end","exec_id":"4242-981234","status":0,"duration_ms":99333,"timed_out":false}
```

- `box_id` is the id that `create` draws for a box, kept in its `.conf` as `id=` and shown by `inspect`: it tells a box from a later one of the same name. A box created before 0.8 has none, and its lines have `null`.
- `exec_id` is the PID and start time of the `exec`, as its cgroup is named, and pairs a start with its end. `via` is `exec`, `run`, `cp` or `fleet`.
- `uid` is the caller's, which is 0 under `sudo`, and `loginuid` that of the user who logged in, from `/proc/self/loginuid`, which `sudo` and `su` keep; `null` when no login set one.
- `user`, `workdir` and `timeout` are as given, and `null` when not given: a command that runs in a box's workspace because it was given no `--workdir` has `null`. `env` has the keys of `--env` and not their values, which are often credentials. `argv` is the command as given, or `/bin/sh`.
- `status` is what `exec` exits with, 124 to 127 among them, `duration_ms` how long it took from the moment `exec` began, and `timed_out` whether `--timeout` ended the command.
- Every string is ASCII: a character outside it as `\uXXXX`, and a byte that is not part of UTF-8 as `\udcXX`, Python's `surrogateescape`, so `json.loads(line)["argv"][0].encode("utf-8", "surrogateescape")` gives back the bytes that were given. No control sequence or reordering mark in an argument reaches a terminal that shows the log.

An `exec` whose start cannot be written in the log does not run, and exits with 125; one whose end cannot be written says so and exits as it would have. A start with no end is an `exec` whose process was killed.

The log is mode 0600 in `lightbox_dir`, mode 0700, which no box has mounted: what runs in a box can neither read it nor change it. It records what was asked of a box, not what the command then did; what left a box through a proxy is in the proxy's log. The arguments are recorded as given, so the log is as sensitive as the commands are. Root on the host can change it, and it is not rotated yet.

## Running an agent in a box

An AI agent runs commands, and text it reads, a web page or a file in a repository, can steer which ones. A box for an agent's working session therefore treats every command as possibly hostile. `--profile agent` on `create` and `run` turns on what lightbox has against such a command with one switch (see [Create options](#create-options)), and `doctor --profile agent` checks that the host has what the profile needs.

What it defends against, the likeliest first:

- **Sending files or credentials out.** A box of the profile has `--net none` unless it is given `--net proxy:<port>` or `--net outside`: loopback and nothing else. With `--net proxy:<port>` it reaches one TCP port of the gateway and no name server, so what leaves it is what a proxy on the host lets through, to the names on the proxy's list, and a lookup cannot carry data out. Credentials stay outside the box, with a harness outside it or with a proxy that adds them to requests, and are never mounted in the box or given to it in its environment: a key the box can read is a key it can send wherever it can reach, or leave in its workspace.
- **Damaging what it can write.** Its root is an overlay of its base, which `reset` makes the base's again without copying anything. On the host it writes in its workspace alone, as the workspace's owner and not as root.
- **Running away with resources.** 2 GB of memory, 512 processes, 2 CPUs and a lifetime of 8 hours unless `agent_mem`, `agent_pids`, `agent_cpu` and `agent_ttl` in `lightbox.conf`, or an option, say otherwise; `exec --timeout` ends a command and everything it started.
- **Reaching the host.** Its uid 0 is an unprivileged uid of the host's, the allow-list seccomp filter answers every system call it does not name with ENOSYS, and the device program keeps it to its own `/dev`. The profile refuses `--privileged`, `--link`, `--net nat`, `--seccomp deny` and `--copy`.
- **Doing it unseen.** Every `exec` and `run` is in the [audit log](#audit-log), which no box can read.

Where it stops:

- **The kernel is the host's.** A box is a container, and a flaw in the kernel that a system call on the allow-list reaches is a way out of it, which no profile rules out. Code from third parties you do not trust, such as a repository you have not read, a package nobody has reviewed or an agent that browses the web, belongs in a virtual machine with lightbox inside it, so that a way out of a box ends in the machine. That is also how lightbox runs on macOS, in a Linux virtual machine, and on Windows, in WSL2.
- **The workspace comes back untrusted.** What the box wrote in it runs when its owner runs it: git runs the hooks in `.git/hooks` and commands that `.git/config` names, `make` its Makefile, `npm` and `pip` the scripts of a package, an editor the tasks of a folder. Read what changed before anything on the host builds, opens or runs it, and give a box a workspace whose history it does not need without its `.git`.
- **What a proxy lets through.** A name on the proxy's list is a way out for anything sent to it, and an API that the box may use with a key is one it may use for its own ends. Keep the list short, and the keys that reach the box's requests ones you can revoke.

The harness, the program that talks to the model, can run in one of two places.

**The harness outside the box** drives it through `exec`, with the model's credentials on the host. The box needs no network, which is the profile's default. The workspace is a directory of yours, not root's, which the box writes in as you:

```sh
sudo ./lightbox doctor --profile agent
mkdir -p ~/agent-work
sudo ./lightbox create agent --profile agent --workspace ~/agent-work
sudo ./lightbox start agent
sudo ./lightbox exec agent --timeout 10m -- /bin/sh -c 'id -u; pwd; echo done > result.txt'
cat ~/agent-work/result.txt
sudo ./lightbox logs --audit agent
sudo ./lightbox reset agent
sudo ./lightbox rm agent
```

Each command of the harness is an `exec`, which exits with the command's status, and with 124 to 127 for what lightbox did (see [Exec options](#exec-options)). `reset` throws away all the box did outside its workspace, between tasks. A box for one command is `run`, which leaves nothing:

```sh
sudo ./lightbox run --profile agent --workspace ~/agent-work --timeout 10m -- /bin/sh -c 'cat result.txt'
```

**The harness inside the box** runs as one long `exec`, and reaches the model through a proxy on the host with `--net proxy:<port>`. [contrib/proxy](contrib/proxy/README.md) has one for Squid, which listens on the gateway's port 3128 and lets through the names on its list; add the model's API and the package registries the agent needs. `exec` gives the harness the proxy in `HTTP_PROXY` and `HTTPS_PROXY`. A key that the harness needs is in the box once the harness has it; it stays out only where something outside adds it to the requests, such as a proxy that ends their TLS connection itself, which contrib/proxy's does not:

```sh
sudo ./lightbox create agent --profile agent --net proxy:3128 --workspace ~/agent-work
sudo ./lightbox start agent
sudo ./lightbox exec agent -- /bin/sh -c 'echo "$HTTPS_PROXY"'
sudo ./lightbox stop agent
sudo ./lightbox rm agent
```

The harness then runs as `sudo ./lightbox exec agent --timeout 8h -- <harness>`, and ends with the box at the latest, when its lifetime is over.

## Other machines

`lightbox fleet` gives other machines the boxes that a file names, over SSH. It runs as you, on your machine, with your `ssh`, your keys and your `known_hosts`, and runs the lightbox of each host there; nothing else listens on a host and nothing is installed there.

```ini
# fleet.conf
[host web1]
ssh = deploy@web1.lan       # or an alias of ~/.ssh/config; without it, the host's name

[host web2]
ssh = deploy@web2.lan
port = 2222

[box app]
host = web1 web2            # the box is on each of them
image = images/app          # a directory here, from this file's on, or docker://<registry>/<name>@sha256:<digest>
ip = 10.0.0.20
mem = 512M                  # every option of create, without its dashes
publish = 0.0.0.0:80:8080
vol = /srv/app:/data
```

```sh
lightbox fleet plan fleet.conf        # what would change on each host; changes nothing
lightbox fleet apply fleet.conf       # the same, and does it
lightbox fleet ls fleet.conf          # each host's boxes, whether they run, and what the file says of each
lightbox fleet exec fleet.conf app -- cat /etc/hostname   # in the box on each of its hosts, a line each with the host
lightbox fleet logs fleet.conf app --host web1 -f         # its log, followed, from one host
```

- **What a host needs:** lightbox 0.13.0 or later (0.12.0 for `plan` alone), and an account with a line of sudoers, `deploy ALL=(root) NOPASSWD: /usr/bin/lightbox`. That account is root on the host, as a container can have any directory of the host as a volume: give it a key of its own, and keep that as you would root's. `ssh` is run so that it asks nothing and refuses a host whose key is not in your `known_hosts`, so connect once by hand first.
- **The plan** has a word and a reason for each box: `create`, `start`, `update` for limits that change while the box runs, `remake` for anything else, `same`, and `other` for a box that the file does not name; and `copy` for an image that a host does not have. The file is read whole, and held to what `create` takes, before a host is asked.
- **`apply` changes nothing anywhere unless every host answered.** It goes host by host and stops at the first failure, with what is left to do; the same command goes on from there. Each change is in the host's [audit log](#audit-log).
- **What cannot be brought back waits for an option.** `--remake` makes boxes again, without the files written in them outside their volumes: where the plan has one and the option is not given, `apply` changes nothing on any host. `--prune` removes the boxes that the file does not name, and `--prune-images` the images that `fleet apply` brought and that no box is of any more.
- **Images.** One in a directory here is sent through `ssh`; one in a registry is copied by the host's own `skopeo`, as that account, and only by its digest; `fleet plan` runs that `skopeo` first, so that a host without it fails the plan and not `apply` halfway. Either is held to its digests on the host before anything of it is unpacked. Put what a box has to keep in a volume, and a new image takes nothing from it.

[The page on other machines](https://lightlib-cc.github.io/lightbox/fleet.html) has every key of the file, every word of the plan, and what to do about each error.

## Security

All security features are on by default. Pass `--privileged` to disable.

The sandbox covers everything in a container: init, the `/init.sh` hook and all it starts, and every `exec`. A hook that mounts filesystems or configures the network therefore needs `--privileged`.

| Feature | Implementation |
|---------|---------------|
| Capability dropping | The bounding, effective and permitted sets are reduced to 11 capabilities: Docker's default 14 without `NET_RAW`, `MKNOD` and `SETFCAP`. The inheritable and ambient sets are emptied |
| Seccomp | One of two BPF filters, chosen with `create --seccomp` and shown by `inspect`. Both deny 60 syscalls on x86_64 (51 on aarch64), the x32 range, `clone` with namespace flags, and a mode with the setuid or setgid bit in `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `mknod`, `mknodat`, `creat`, and `open` and `openat` that make a file; `openat2`, whose mode they cannot read, answers ENOSYS so that callers use `openat`. Both refuse `setsockopt` of `IP_FREEBIND` and `IPV6_FREEBIND`, with which a socket would send from an address that is not the container's. Both keep `socket` to `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK`, and `socketpair` to `AF_UNIX`; another family answers EAFNOSUPPORT, as one the kernel lacks would: `AF_PACKET`, `AF_ALG`, `AF_VSOCK`, which no network namespace confines, and the families of old and rare protocols. The allow-list, the default, allows 247 other syscalls on both architectures and 34 more on x86_64 alone, Docker's list fitted to what agents run: a shell, git, Python, Node.js, a C compiler and a package manager. It answers every syscall it does not name with ENOSYS, as an older kernel would, so a program falls back: among them `mount`, `pivot_root`, `sethostname` and `syslog`, which need a capability a container does not have, `modify_ldt`, and every call newer than Linux 6.8 or than the list. The deny-list allows every other syscall; a container created before 0.8 has it |
| no_new_privs | Prevents SUID escalation |
| /proc and /sys masking | The paths Docker masks by default are covered, and those that the host's uid 0 reads or writes with no capability: files with an empty file of mode 0 that takes no write, and directories with an empty read-only tmpfs. A mask that cannot be made fails the start |
| /proc read-only | Remounts /proc/sys, /proc/bus, /proc/fs, /proc/irq read-only |
| Root filesystem | Mounted `nodev`, and `nosuid` unless privileged. Devices come from the `/dev` that lightbox builds |
| Devices | A cgroup device program, attached to a container's cgroup before init is in it, lets its processes open the devices of its `/dev` and no other: `null`, `zero`, `full`, `tty`, its devpts' `ptmx` and terminals, and `random` and `urandom` for reading only. A node of any other device does not open, wherever it is: in `/dev` the program refuses it with EPERM, and on the root and in a volume the mount's `nodev` refuses it first, with EACCES. No device can be made; a privileged container has no program. `start` fails when the kernel does not load it, and `doctor` says whether it does |
| Network | `create --net` chooses what a container may reach, as rules in lightbox's chains or tables, and `inspect` shows it. `outside`, the default, reaches the internet and the name servers it was created with, on port 53, and is refused at once, TCP with a reset, which a client says as a refused connection, and the rest with an ICMP "administratively prohibited", which it says as no route to the host: the host on every address of its, which `nat` leaves to the host's own firewall; and beyond the host `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, the metadata address of the clouds among it, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15` and multicast and above. `nat` reaches the host and the outside, as before 0.8, and so does a container created before. `none` has loopback and no interface, address or rule. `proxy:<port>` reaches that TCP port of the gateway and is refused everything else at once, name servers included; its `resolv.conf` names none, so names are its proxy's to look up, and `exec` and the init hook have `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` in both spellings. lightbox ships no proxy: what a container may reach through one is the proxy's configuration, and [contrib/proxy](contrib/proxy/README.md) has one for Squid that allows a list of names and looks up no other. The bridge drops what it would switch to or from a container of `proxy`, so a `--link` to it reaches nothing. The rules hold a container by its address, which one that is not privileged cannot change; a privileged container can. A container of `--ipv6` has the same rules over IPv6: `outside` reaches no address of the host's, nor the IPv6 ranges through which IPv4's private ones, the host's networks or the link would be reached, and what leaves it from another address than its own is dropped at the bridge |
| Container isolation | A container without `--link` has an isolated port on the bridge: it reaches the host and the outside, and no other container, as far as its `--net` lets it reach either. Every container's port is pinned at each start: its MAC address and the bridge's are lightbox's, `02:6c` and the IPv4 address, its MAC address a static and sticky entry on its port, which learns no other, has no unknown address flooded to it, and from Linux 5.18 is locked; the host's neighbour entries of its addresses and its own of the gateway and its links are permanent, and it takes no redirect. A container that sends frames of its own making, as one of `--privileged --userns` can, takes nothing sent to another or to the host. IPv6 is off inside a container not created with `--ipv6`, and with `ipv6 = false` on the bridge too. A container with `--link` shares the bridge, and is kept to its links by firewall rules that name the two ports of each link: with iptables it does not start unless `br_netfilter` lets iptables see bridged traffic, and with nftables a table of the bridge family sees it without. A link holds whichever of the two starts first, and a container's link rules go with it when it stops, is removed or is found dead |
| The terminal of whoever runs `exec` | A command never holds it. Typed at a terminal, `exec` gives the command a pseudo-terminal of the container and carries the bytes; where only one of its streams is a terminal, a pipe stands in for it |
| The binary `exec` enters with | `exec` executes itself again from a sealed copy in memory before it enters a container, so the processes it puts there are never the installed binary. Where the kernel refuses executable memfds (`vm.memfd_noexec=2`) it takes the binary through a read-only mount of its own instead. Its worker is not dumpable. `lightbox doctor` says which of the two is in use |
| User namespaces | With `--userns`: a container's root is an unprivileged uid of the host's, from a range of `lightbox`'s in `/etc/subuid` and `/etc/subgid`, and its root filesystem and its volumes idmapped mounts, a volume to its source's owner and never to host root (see [User namespaces](#user-namespaces)). Without it, a container's root is the host's root |
| OOM priority | Containers scored higher for OOM killer |

### Threat model

lightbox keeps what runs in a container away from the host and from the other containers, as far as the kernel's namespaces, the sandbox and the firewall can:

- **The host from a container's processes:** their own PID, mount, UTS, IPC, network and cgroup namespaces, and with `--userns` a user namespace in which root is an unprivileged uid of the host's; 11 capabilities and a seccomp filter of Docker's kind, with no_new_privs; the paths of `/proc` and `/sys` that Docker masks, masked, and the rest of `/proc`'s system trees read-only; a root filesystem that is `nodev` and `nosuid`, and a device program that lets them open the devices of the container's `/dev` and no other; and limits on memory, swap, processes, CPU and, with `--io-max`, I/O.
- **The host from what a container leaves in a volume:** nothing in a container that is not privileged gives a file the setuid or the setgid bit or a file capability, so no program it leaves in a volume, or in its own files, runs on the host with the rights of their owner, the volume's owner or root. Inside the container they would mean nothing, as its root is `nosuid` and no_new_privs is set. A package that installs such a program, such as `passwd`, `mount` or `sudo`, or that runs `setcap`, such as `iputils-ping`, fails to install in a container: update it in the base on the host, or give the container `--privileged`.
- **Containers from each other:** each on an isolated port of the bridge, pinned to its MAC address, and with `--link` kept to its links by firewall rules that lightbox owns and takes away with the container.
- **The host, its networks and the clouds' metadata from a container's traffic:** with `--net outside`, the default, a container reaches the internet and its name servers and nothing of the host's, of a private network or of the metadata services; with `--net proxy:<port>`, its proxy's port and nothing else; with `--net none`, nothing.
- **The host's terminal and the installed binary from a container:** `exec` gives a command a terminal of the container's, not yours, and enters from a sealed copy of itself.

What it does not keep out, and what to do about it:

- **Without `--userns`, a container's root is the host's root.** What keeps it in is the namespaces and the sandbox; a flaw in the kernel past them would be a flaw on the host. Create a container with `--userns` (see [User namespaces](#user-namespaces)), or run as root in it only what you would run as root on the host, and the rest with `exec --user`.
- **`--privileged` turns the sandbox off.** Such a container has all capabilities, no seccomp filter and no device program; give it only to what needs that, such as a hook that mounts filesystems.
- **With `--net nat` the host itself is in reach,** as it was for every container before 0.8: services of the host that listen on the bridge's address, or on all addresses, answer such a container, and so do the host's networks. Give it `--net outside`, the default, unless it needs them, or keep the services to the addresses they are for.
- **Disk is not limited.** A container's own files, or its copy of its base, take what the disk has, and so do the audit log and what an image unpacks to. A container's log is kept to its `--log-size`, 16M unless set, but with `max`.
- **Whoever runs lightbox is root.** lightbox does not decide who may use it: giving someone `sudo lightbox` is giving them root, the account that `lightbox fleet` reaches a host with among them.
- **Images are trusted as files.** `create` takes a base as it is; what it contains runs in the sandbox, with the container's root.

A security problem is reported in private, and not in the public issues: [SECURITY.md](SECURITY.md) says where, and what lightbox counts as one.

## How it works

- **Namespaces**: `clone()` with PID, mount, UTS, IPC and network namespace flags, and with `--userns` a user namespace, whose maps `start` writes before init does anything. Init gives itself a cgroup namespace once `start` has put it in the container's cgroup, so that the container sees that cgroup as `/`, and mounts it read-only at `/sys/fs/cgroup`. `start` makes the idmapped root in a mount namespace of its own, which init's is copied from, and init binds it onto itself, mounts `/proc` and `/sys` while the host's are still there, and becomes the container's root before it builds the rest
- **Filesystem**: each container lives under `<container_dir>/<name>/` with `rootfs/` for its own files, `.conf` and `.ip` for what it is configured with and `console.log` for its output. Init mounts an overlay of the base's snapshot and `rootfs/` in the container's mount namespace, or takes `rootfs/` as it is for a copy, and `pivot_root`s into it (see [Storage](#storage))
- **Runtime records**: what is known about a container while it runs is in `<run_dir>/<name>/`: `pid` and `pid_start` for its init, `state`, and `exit`, where init writes its exit status as the last thing it does; and while its monitor waits to start it again, `monitor` and `restarts`. These are written without waiting for a disk, and a reboot takes them away with everything else in `/run`; a container without them is stopped. `start` makes the directory again when it is missing, for root alone
- **States**: `ls` and `inspect` show `stopped`, `running`, `starting` while a `start` sets a container up and its init is not on record yet, `stopping` for a moment at most at the end of a `stop`, as a container whose init is there shows as `running` whatever a command is doing with it, `exited` for a container that ended by itself, `expired` for one whose `--ttl` ran out, `failed` for one that was killed or whose start or hook failed, `restarting` for one whose monitor waits to start it again, and `creating` for one that `create` did not finish. A half-made container is not started: remove it and create it again
- **A container that ended without a stop**: when init is killed, or is told to stop by a signal from somewhere other than `lightbox stop`, from inside the container too, its monitor clears away what it left within a second, with no command run. The monitor is a process of the host's that `start` forks and that clones init, so that init is its child and the kernel tells it how init ended. It goes into a cgroup of lightbox's own before it clones init, `lightbox.monitors` in `cgroup_base`, beside the containers' and outside their limits, so that it outlives the login session or the service that ran `start`; it holds nothing but the container's log, and the sealed copy of the binary for a container with a `--restart`, writes there when a signal ended init, and ends once it has cleared up, or once it has started the container again where its `--restart` says so, from that copy. Where the monitor itself was killed, nobody is there to clear up: `ls` shows such a container as `exited` and changes nothing, and the next `start`, `stop` or `rm` clears away what it left, its cgroup, its interface and the firewall rules of its links, says that it did, and records `exited` if init had ended with status 0, `expired` if its `--ttl` ended it, and `failed` otherwise
- **A container's configuration**: `.conf` is lines of `key=value` that begin with `version=1`. One piece of code reads it and one writes it; a command reads it once, and `start` hands it to init. A file with the version line is read strictly: an unknown key, a key given twice or a value that is not one is an error that names the file and the line, and a file written by a newer lightbox is refused, not guessed at. A file from before the version line is still read as it was, and is written in the new form at the next `update`, `add-vol` or `rm-vol`. `rm` does not need the file, so a container whose configuration is damaged can always be removed
- **Devices**: bind-mounted from host (`/dev/null`, `/dev/zero`, `/dev/random`, etc.)
- **Networking**: veth pair per container connected to a host bridge with NAT. The container's end is `eth0`, made in the container's namespace, and each has a MAC address of lightbox's, `02:6c` and its IPv4 address, as the bridge has the gateway's. The port is pinned to the container's MAC address, and the host's neighbour entries of the container's addresses are permanent, as the container's of the gateway and its links are, which init makes before `eth0` is up. A container of `--ipv6` has an address of `subnet6` that ends as its IPv4 one does, and takes no router advertisement; one without it has IPv6 off. lightbox makes the bridge, the pair and the port, and takes them away, with rtnetlink requests of its own, and init gives `eth0` its address and the default route from inside the container: nothing enters the container's namespace from the host, and no tool is run for any of it. The host's end is `vb-` and twelve hex digits of a hash of the container's name, the same for a name every time, with the alias `lightbox:<name>`; `inspect` shows it as `host_interface`. lightbox removes only interfaces that carry its alias, and `start` refuses a container whose name on the host is taken by an interface it did not make, which it leaves alone. The alias is given as the interface joins the bridge, a moment after it is made: one that a `start` killed in that moment left has none, is left alone the same way, and goes with `ip link delete <interface>`. `create` writes the container's `/etc/resolv.conf`, `/etc/hostname` and a line for its own name in `/etc/hosts` among the container's own files, through its overlay or into its copy, where a link in the image cannot send them anywhere else
- **Resource limits**: cgroups v2 (memory, PIDs, CPU, I/O)
- **Init**: lightbox remains PID 1 inside the container. It reaps children and handles shutdown from the moment the container is built, and runs `/init.sh`, if the rootfs has one, as one of its children: after `/tmp` and `/run` are mounted, with the sandbox on, and only once the container is on record, so `stop` and `ls` always find a container whose hook runs
- **Stopping**: `stop` sends init a SIGTERM that carries the number of seconds the container may take. Init passes SIGTERM on to every process in the container, the ones `exec` put there included, reaps them, and exits when none is left or the time is over; the kernel kills whatever remains with it. `stop` waits for init through a pidfd, so it returns as soon as the container has ended. It then kills anything still in the cgroup and in the cgroups of its execs below it, waits until the kernel reports the cgroup empty, and removes those and then it. A SIGTERM sent to init by other means has the same effect, with the `stop_timeout` that was set when the container started
- **Output**: init leads a session of its own and keeps nothing that was open in the command that started it. Its standard output and error, and those of the hook and every service, are a pipe to the container's monitor, which writes them into `<container_dir>/<name>/console.log`, which only root can read, with a stamp before each line, RFC 3339 in UTC to the millisecond. No process of the container holds a file of the host's. At half of the container's `--log-size`, or of `log_size`, 16M unless set, `console.log` becomes `console.log.1`. Where the monitor is killed, init takes the log over, without its cap
- **Audit**: `exec` and `run` append what they ask of a box to `<lightbox_dir>/audit.log`, one for the host, which only root can read and no box has mounted, so that a box's record outlives the box (see [Audit log](#audit-log))
- **Starting**: `start` and init talk over two pipes. Init builds the container when `start` has set up its cgroup and network, and reports back when it is built and again when the hook has ended. If either side goes away the other notices: an init whose `start` was killed exits before it runs anything
- **External tools**: on the host, `iptables` and `iptables-restore`, with `ipv6 = true` `ip6tables` and `ip6tables-restore` too, or `nft`, make the firewall (the start of a container with links, or of `--net outside`, the default, or `proxy`, runs one of them once for its rules, and every start of a container with a network looks at the firewall with two runs of `iptables` or one of `nft`), and `cp` and `rm` take a snapshot or a copy of a base and remove a container. Everything else lightbox does with system calls of its own, rtnetlink for the network among them, and nothing from the image is run before `/init.sh`. A compressed layer of an image is unpacked by lightc's decoder, in a process of its own in seccomp's strict mode, and not by the host's `gzip`
- **One command at a time**: `start`, `stop`, `restart`, `reset`, `update`, `rm`, `add-vol`, `rm-vol` and `export` take a lock on the container they change or read, `import --replace` that and the store's, and `create`, `import`, `setup`, `setup --teardown`, `reload`, `base add`, `base import` and `base rm` one on the whole store, as does a `start` for as long as it makes the host's network again, so two commands on one container do their work one after the other. A command that has to wait says so. `ls` and `inspect` never wait. `setup`, `reload`, `boot`, `start`, `stop`, `restart`, `reset`, `update`, `exec`, `run`, `cp`, `import` and `base import` need root, as does `create` with `--userns` or `--profile agent`, and say so before they touch anything
- **Configuration**: optional `/etc/lightbox/lightbox.conf`, or the file `--config` or `LIGHTBOX_CONFIG` names, for all paths and defaults

## Storage

A container's root is an overlay: a snapshot of its base, which containers of that base share and nothing writes to, and the container's own files on top. As Docker keeps its images, lightbox keeps the snapshots itself, in `<lightbox_dir>/bases/<id>/`:

- The first `create` from a base takes a snapshot of it, a reflink where the filesystem has them and a copy where it has not; every `create` from that base after it uses the snapshot, and takes no time and no room of the base's size. Changing or removing the base directory afterwards changes no container.
- `<container_dir>/<name>/rootfs/` holds the container's own files: what `create` wrote in `/etc`, and what the container writes. What it takes out of the base is marked there, the way overlayfs marks it. The overlay is mounted in the container's mount namespace only; on the host, `rootfs/` shows the container's own files and nothing of the base. It is mounted with `redirect_dir=off,metacopy=off`, whatever the host's own settings for overlays say, so that `rootfs/` is all of the container's own files: a directory of the base that the container moves is copied, and a file whose owner or mode it changes is copied whole. A container made by an earlier lightbox, on a host where either was on, is looked through at its first start for what they leave, a directory that stands for one in the snapshot and a file whose bytes are there; one that has such an entry is not started, with the entry named, as it would be empty or holes as lightbox mounts it now. One that has none is put on record as whole, in `.overlay-whole` in its directory, as every container is that `create`, `import` or `reset` gives its own files.
- A file of the base that you change from the host has to be in `rootfs/` first: appending to `rootfs/etc/passwd` while the container has the base's makes a file of only what you appended. Change it inside the container, with `exec`, or copy it into `rootfs/` and change the copy.
- `lightbox base ls` lists the snapshots, with their base and the containers on them. `lightbox base add <dir>` takes a new snapshot of a base, for the containers made after it, as after an update of the base; the containers made before keep theirs. `lightbox base rm <id>` removes a snapshot that no container uses, and none while the configuration of a container cannot be read. `base ls --json` is for a program.
- `lightbox base import <dir>` makes a snapshot of an image that somebody else built: an OCI image layout, as `skopeo copy docker://<registry>/<name> oci:<dir>` writes one. It reads the image as `import` does, whole and before it asks for root, and unpacks all its layers, one over the other, into one snapshot, as root. A snapshot that is those layers already is found, and nothing is unpacked. `lightbox create <name> --base <id>` makes a container of a snapshot by its id: an overlay of it, or with `--copy`, and where no overlay mounts, a copy. `create` picks the newest snapshot of a base directory by itself; one of an image is taken only when it is named. A directory that holds an image is refused as `--rootfs` and by `base add`, with what takes it. What an image says beside its files, its command, environment, user and ports, is not read; that it names a command is said. `base import -` reads the directory as a tar archive on standard input, so that `tar -C <dir> -c . | ssh <host> sudo lightbox base import -` brings an image to another machine with no file left there; `--digest sha256:<digest>` refuses an image whose manifest has another digest, and `--from` keeps the name it has in its registry.
- `lightbox reset <name>` makes a container's root filesystem its base's again, as it was after `create`: what the container wrote, changed and took out is gone, and nothing is copied. Its `rootfs/` and the overlay's work directory are replaced by empty ones, and the files that `create` wrote in `/etc` are written again, the same ones, as `create` keeps what it wrote in `resolv.conf` in `.resolv` beside `.conf`. A container made before that gets the `resolv.conf` that `create` would write now, and is told so. A container that runs is stopped first, as `stop` stops it, and `-t` is `stop`'s. Its volumes, configuration, address and `console.log` are not touched. A container that is a copy of its base is refused. A reset cut short leaves the container half made, as `create` marks it: `start` refuses it, and `reset` again makes it whole.
- `--copy` makes the container a full copy of its base in `rootfs/`, as every container was before 0.7. So does every `create` where an overlay cannot be mounted, without overlayfs in the kernel or without the right to mount, and it says so; `doctor` says whether the kernel has overlayfs. Containers made before 0.7 are copies, and stay as they are.
- `lightbox export <name> <dir>` writes a container that is not running as an image in `<dir>`, which it makes, or takes when it is there, empty, the caller's own and no link, and then makes its owner's alone: an OCI image layout, the directory with `oci-layout`, `index.json` and `blobs/sha256/` that `skopeo` and `oras` copy to a registry and back. A container that overlays a snapshot is two layers, the snapshot and then its own files, with what it took out of its base marked as an image marks it; a copy is one. A layer is a tar archive that is not compressed, and one tree gives one archive, so that every container of a snapshot has the same first layer, which a registry is sent once; the snapshot keeps that layer's digest in `bases/<id>/layer`. The manifest carries the container's limits, memory, swap, processes, CPUs and `--ttl`, as annotations under `ac.ozkr.lightbox.`, and nothing that says what a container may do on a host: not `--privileged`, a volume, `--net`, a link, `--userns` or the seccomp profile. No time is written, so that the same container gives the same image, byte for byte. The image holds every file of the container, so the directory and its files are for their owner alone, as lightbox's own are. A container that runs is refused, and `export` holds the container's lock, so that no `start` comes between; a file it cannot write ends it with the file named, and nothing of an image is left. A directory that holds the image of an export of the container before, and nothing else, is taken too, so that a container kept for a project is exported into one directory again and again: the image there is read as `import` reads one, every blob held to its digest; the layer that is the snapshot, named by the digest the snapshot keeps, stays where it is and the snapshot is not read; the container's own layer, the configuration and the manifest are written, `index.json` is put in place in one step, and the blobs that only the image before named are taken away. What is written is the image a new directory would get. A directory with any other file in it, the image of another container, an image that `export` did not write, or wrote and a tool compressed, and an image of the container's line that the container does not continue, a newer one from another machine, are refused and left as they were; an export that fails leaves the image that was there. A socket is left out, and so is an extended attribute other than `security.capability` and `user.*`; both are counted and said. An overlay whose upper directory has what `redirect_dir` or `metacopy` leave there, which only a container from before 0.10 can have, is refused, as its files are then not all in `rootfs/`.
- `lightbox import <dir> <name> [<ip>] [options]` makes a container of such an image, as `create` makes one of a base, with `create`'s options but `--rootfs`. The image is read first, all of it, and before the command asks for root: the index, the manifest, the configuration and every layer, each blob held to the size and the SHA-256 it is named by, and the image to this machine's architecture. What is wrong ends the command with the blob named, and nothing was made. An image of two layers that `export` wrote, which its annotations say, is a container: the first becomes a snapshot, unless one is here that is that layer, which a snapshot knows by what `export` or an earlier `import` kept beside it, and the second the container's own files, its marks made the overlay's own. Any other image becomes one snapshot, its layers unpacked one over the other, so that a `reset` of its container gives back all of it. Where no overlay mounts, and with `--copy`, the layers become one tree in `rootfs/`. A layer is unpacked by a process whose root is the directory it fills, so that no name and no link in it leads anywhere else; a device is not made, and is counted. Before it reads a byte that process closes every descriptor but the layer's, its root's and the pipe it answers on, and installs a seccomp filter of the twenty-odd calls the reader makes, with no `execve`, `mount`, `chroot`, `ptrace`, socket or signal among them and no page of code to map: a call that is not there ends it, and the command says so as a failure of the unpacking. That holds against a fault in the reader's own code that bytes of an archive could reach. What is unpacked is held once more to the digest the configuration names for the layer. A layer that is a snapshot here already is not unpacked again; a compressed one is still unpacked through `gzip` and held to the digest the configuration names, and nothing is written, so that an image whose compressed layer is another tree than it says is refused on every machine and not only on those without the snapshot. A layer compressed with gzip, as `skopeo copy` compresses one unless it is given `--dest-oci-accept-uncompressed-layers`, is unpacked through the host's `gzip`, which runs as nobody, with no capability, no network and a seccomp filter of its own: the calls a program needs to start and to read and write its standard streams, `execve` of that `gzip` alone, so that it starts no second program, and `ioctl` only to ask whether a descriptor is a terminal; every other call is answered ENOSYS. A layer in zstd is refused. The limits that no option gives are the image's, and are said, where they give the container no more than `lightbox.conf` gives a new one: its `default_mem`, `default_pids` and `default_cpu`, and no swap. An image that has more, `max` among it, is told so and gets what a new container gets; `--mem`, `--swap`, `--pids` and `--cpu` give it more, as they do with `create`. A lifetime only takes away, and is the image's. Anything else an image says of its container under `ac.ozkr.lightbox.` is said and not taken. The address, the id and with `--userns` the range are drawn here, as `create` draws them, and `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf` are the new container's. An image of another architecture is refused, as nothing in it would run.
- A container that goes back and forth between two machines is two copies, and lightbox keeps an image of the one from taking away what the other did. A container that is exported is of a line, named by 16 hex digits drawn at its first export, and at a generation of it: the first export is generation 1, and an export of a container that was started, or reset, since the one before is one more; one that was not is the same generation and the same image. The image carries the line, the number and a token for each of the last 32 generations it comes from, as the annotations `lineage`, `generation` and `history`, and `import` keeps them with the new container, in `.generation` in its directory. `lightbox import <dir> <name> --replace` puts an image in the place of a container that is there and not running: where the image continues the generation the container is, and the container was not started since that was written, which a `start` leaves on record. The container then has the image's files and its generation, and its own name, address, id, limits and settings, whatever the image says of limits; the files are unpacked beside the container's own first and put in their place when they are whole, so that an image that cannot be unpacked leaves the container as it was. Otherwise both are left and what they are to each other is said, with both generations: the container is the newer, or was started since, or the two went on apart, or the image is of another container's line, or one of the two names no generation. `--force` replaces all the same, and `lightbox export` keeps the container first. The same generation again replaces nothing, and says so. No other option goes with `--replace`.
- To take a container to another machine that has lightbox: `lightbox stop web`, `lightbox export web /tmp/web`, carry the directory, and `lightbox import /tmp/web web` there. lightbox writes and reads the directory and speaks to no registry; a tool that has TLS and the registry's accounts carries it. With `skopeo`: `skopeo copy oci:/tmp/web docker://registry.example.com/me/web:latest`, and on the other machine `skopeo copy docker://registry.example.com/me/web:latest oci:/tmp/web`, into a directory that is not there yet. skopeo compresses the layers on the way, which `import` reads; the image that comes back has another manifest and so another digest than `export` named, and the same files. A second container on the same snapshot sends its own files alone, as the registry has the snapshot's layer already. Without a registry, the directory is copied as it is, with `rsync -a` or `scp -r`, by a user who may read it: it is its owner's alone. The image holds every file of the container, its secrets among them, so a registry it is sent to has to be one that may have them.

## User namespaces

A container created with `--userns` has a user namespace of its own, and its root is not the host's: uid 0 in it is an unprivileged uid on the host, and so are its other users. Its ids are a range of 65536 uids and 65536 gids that nothing else on the host has, taken, as rootful Podman's `--userns=auto` takes its own from the name `containers`, from the ranges that `/etc/subuid` and `/etc/subgid` give the name `lightbox`. Add one to both before the first such container, as large as you like:

```bash
echo lightbox:2147483647:2147483648 >> /etc/subuid
echo lightbox:2147483647:2147483648 >> /etc/subgid
```

- `create --userns` runs as root, and gives the container the first range of 65536 of each file that no container has. Its `.conf` records it as `userns=1`, `uid_start` and `gid_start`, the host's uid and gid of its root, and `inspect` shows them. `doctor` says how many ranges the two files hold. Without a range for `lightbox`, `create --userns` says what to add, and makes nothing.
- The container's root is an idmapped mount of its base, so that the base's files, owned by host root, are its root's and keep their other ids, and nothing is chowned. That needs Linux 5.12 and a filesystem with idmapped mounts, such as ext4, xfs, btrfs or tmpfs from 6.3 on; an overlay on an idmapped snapshot needs Linux 5.19. Where the kernel or the filesystem cannot, `create --userns` says so and makes nothing: there is no fallback that chowns.
- An overlay container's own files, `rootfs/`, belong on the host to its range: what its root makes there is the first uid of the range's, and the snapshot stays host root's. A `--copy` container's files keep the base's ids on disk, root's included, as the copy is idmapped as it is; its directory is root's alone, as every container's is.
- `exec` joins the user namespace first, and its command runs as the container's user, which is a uid of the range on the host.
- A volume is an idmapped mount of its source, for the source's owner: the container's root stands for the owner and group of the source on the host, and no other id is mapped. A file the container's root makes in it belongs on the host to that owner and group, and theirs are root's in the container. Files of other ids show as owned by nobody, the container's other users make nothing in it, and its root cannot give a file another id, nor the setuid or setgid bit (see [Security](#security)).
- A volume whose source is host root's, by its uid or by its gid, is bound as it is: no container stands for root. Its files show as nobody's, and the container writes in it only where anyone on the host may.
- `start` takes the volumes itself, as host root, and init attaches them. An idmapped volume needs a filesystem with idmapped mounts, as the root does: where the source's has none, `start` says so and the container does not start.

## Volume Notes

- A volume is written `src:dst[:ro]`. Both paths are absolute and may not contain `..`, a colon or a control character such as a newline; they are stored in one spelling, without doubled slashes. The destination may not be `/` or under `/proc`, `/sys` or `/dev`.
- A container has at most 16 volumes, and one at any destination: a second one there would be mounted over the first, which would never be seen. A destination inside another volume is another destination.
- The source is a path on the host, taken when the container starts. The destination is a path in the container, looked up inside it: where the image has a link on the way, the volume lands where the link leads in the container. A destination that the image lacks is made; one that leads nowhere in the container fails the start.
- Volumes are mounted on top of everything else, so one below `/tmp` or `/run` is visible there.
- `--vol` now supports both directory and single-file bind mounts.
- `lightbox add-vol <name> <src>:<dst>[:ro]` appends a volume to an existing container's config. Adding the very same volume again does nothing.
- `lightbox rm-vol <name> <dst>` takes the volume at that destination out of the config. What is in the volume's source is not touched.
- If the container is already running, added and removed volumes take effect after a restart.

## License

MIT, as lightc is. See [LICENSE](LICENSE).
