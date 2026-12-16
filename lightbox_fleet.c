/*
 * Boxes on other machines over SSH (ROADMAP Track H).
 *
 * A fleet's file names hosts and the boxes that are to run on them, and
 * lightbox fleet plan says what would make each host have them, and lightbox
 * fleet apply says it and does it. Both run as whoever calls them, on a
 * machine that need not have a box or a lightbox.conf of its own: ssh carries
 * every command to lightbox on the host, the caller's keys and known_hosts
 * are all the authentication there is, and nothing listens on a host that
 * did not before.
 *
 *   [host web1]
 *   ssh = deploy@web1.lan       # without it, the host's name: an alias of ssh_config's too
 *   port = 22
 *   sudo = true                 # false, or ssh as root: lightbox is run as it is
 *   lightbox = /usr/local/bin/lightbox
 *
 *   [box nginx]
 *   host = web1 web2            # the box is on each of them
 *   ip = 10.0.0.20
 *   rootfs = /srv/alpine        # and every option of create, without its dashes
 *   mem = 512M
 *   publish = 0.0.0.0:80:80
 *   read-only = true
 *
 *   [box app]
 *   host = web1
 *   image = images/app          # in the place of rootfs: an image here, in a directory, which
 *                               # apply sends to the host, or docker://<registry>/<name>@sha256:
 *                               # <digest>, which the host's skopeo copies
 *
 * What goes to a host is the one thing here that could do more than was
 * meant, as ssh hands it to a shell there. It is made of lightbox's own
 * words and of the file's, each in single quotes where it has a character a
 * shell could read as its own; and a value of the file's with a quote, a
 * backslash, an exclamation mark, a control character or a byte that is not
 * ASCII is refused, as those are what shells differ about in quotes.
 *
 * What comes back is read as bytes somebody else wrote: a host that was
 * taken over answers what it likes. It is held to a length, read by the
 * strict reader of JSON, and each value by the parser of the option it is
 * the value of; and nothing of it goes to the caller's terminal with a
 * control character in it.
 */

#include "lightbox.h"
#include <lightc/memory.h>
#include <lightc/signal.h>

#define FLEET_FILE_MAX   ((size_t)256 * 1024)
#define FLEET_HOSTS_MAX  64                     /* a bit each of a box's hosts */
#define FLEET_BOXES_MAX  512
#define FLEET_LINES_MAX  8192
/* the longest command a host is given: below what one argument may be, 128 KB */
#define FLEET_COMMAND_MAX ((size_t)120 * 1024)
#define FLEET_ANSWER_MAX  ((size_t)4 << 20)
#define FLEET_SAID_MAX    4096                  /* of what ssh and the host say on stderr */
#define FLEET_IMAGES_MAX  64                    /* a bit each of a host's base */

/* ─── The file ──────────────────────────────────────────────────────────── */

struct fleet_host {
    const char *name;
    const char *target;         /* what ssh is given: [user@]host */
    const char *port;           /* NULL: ssh's own */
    const char *lightbox;       /* the command there */
    bool        sudo;
    int         line;
};

struct fleet_line {
    const char *key;
    const char *value;
    int         line;
};

struct fleet_box {
    const char *name;
    const char *address;        /* NULL: any */
    uint64_t    hosts;
    int         line;
    size_t      first, count;   /* its lines of fleet_lines */
    int         image;          /* of fleet_images; -1: none */
};

/* What image = names, once for all the boxes that name it */
struct fleet_image {
    const char *given;
    const char *digest;         /* of a name in a registry; NULL: a directory here */
    image       here;           /* and then what is in it, and its layers as a base keeps them */
    char        layers[BASE_IMAGE_TEXT_MAX];
};

static char fleet_text[FLEET_FILE_MAX + 1];     /* cut into the texts the rest points to */
static const char *fleet_path;
static struct fleet_host fleet_hosts[FLEET_HOSTS_MAX];
static int fleet_nhosts;
static struct fleet_box fleet_boxes[FLEET_BOXES_MAX];
static int fleet_nboxes;
static struct fleet_line fleet_lines[FLEET_LINES_MAX];
static size_t fleet_nlines;
static struct fleet_image fleet_images[FLEET_IMAGES_MAX];
static int fleet_nimages;
/* The base each image is on each host, empty where the host has none of it,
 * and the host that box_option says an image's base of; -1: none yet. */
static char image_bases[FLEET_HOSTS_MAX][FLEET_IMAGES_MAX][BASE_ID_TEXT];
static int at_host = -1;

/* Where in the file a failure is: said after what it is, as the parsers of
 * create's options end the command themselves. */
static int at_line;
static const char *at_kind, *at_name;

static void say_where(void) {
    (void)LC_PRINT_LINE(STDERR, "  in ", fleet_path, ", line ", at_line);
    if (at_name)
        (void)LC_PRINT_LINE(STDERR, "  of [", at_kind, " ", at_name, "]");
}

static bool is_blank(char c) {
    return c == ' ' || c == '\t';
}

static bool alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/* Can this be given to a shell, whichever the host's user has, and be one
 * word of these bytes? In single quotes sh keeps all of it but a quote; a
 * backslash is something else to fish, and an exclamation mark to csh. */
static bool word_is_plain(const char *text) {
    for (; *text; text++)
        if (*text < 0x20 || *text > 0x7e || *text == '\'' || *text == '\\' || *text == '!')
            return false;
    return true;
}

/* A host as ssh takes one, an alias of ssh_config's too: never one that
 * begins with a dash, which ssh would read as an option. */
static bool host_text_ok(const char *text) {
    size_t len = lc_string_length(text);
    if (len == 0 || len > 253 || !(alnum(text[0]) || text[0] == ':'))
        return false;
    for (size_t i = 0; i < len; i++)
        if (!alnum(text[i]) && text[i] != '.' && text[i] != '-' && text[i] != '_' && text[i] != ':')
            return false;
    return true;
}

/* [user@]host */
static bool target_ok(const char *text) {
    size_t at = 0;
    while (text[at] && text[at] != '@')
        at++;
    if (!text[at])
        return host_text_ok(text);
    if (at == 0 || at > 64 || !(alnum(text[0]) || text[0] == '_'))
        return false;
    for (size_t i = 0; i < at; i++)
        if (!alnum(text[i]) && text[i] != '_' && text[i] != '.' && text[i] != '-')
            return false;
    return host_text_ok(text + at + 1);
}

static bool flag_value(const char *key, const char *value) {
    if (!streq(value, "true") && !streq(value, "false"))
        (void)LC_PRINT_LINE(STDERR, "Error: ", key, " is true or false, not: ", value), fail_now();
    return value[0] == 't';
}

/* The file as it is, whole: more than one read where it is a pipe, as a
 * file that was cut would be a fleet with boxes missing. */
static void file_read(const char *path) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        die2("Error: cannot read the fleet's file: ", path);
    size_t have = 0;
    for (;;) {
        lc_sysret n = lc_kernel_read_retry((int32_t)fd, fleet_text + have, sizeof(fleet_text) - have);
        if (n < 0)
            die2("Error: cannot read the fleet's file: ", path);
        if (n == 0)
            break;
        have += (size_t)n;
        if (have >= sizeof(fleet_text))
            die2("Error: the fleet's file is larger than the 256 KB lightbox reads: ", path);
    }
    lc_kernel_close_file((int32_t)fd);
    fleet_text[have] = '\0';
    if (lc_string_length(fleet_text) != have)
        die2("Error: the fleet's file has a NUL byte in it, and is no text: ", path);
}

/* "[host <name>]" or "[box <name>]", the brackets taken off */
static void section_begin(char *inside) {
    while (is_blank(*inside)) inside++;
    char *name = inside;
    while (*name && !is_blank(*name)) name++;
    while (is_blank(*name)) *name++ = '\0';
    size_t len = lc_string_length(name);
    while (len && is_blank(name[len - 1])) name[--len] = '\0';

    bool host = streq(inside, "host");
    if ((!host && !streq(inside, "box")) || !name[0])
        die("Error: a section is [host <name>] or [box <name>]");
    at_kind = host ? "host" : "box";
    at_name = word_is_plain(name) ? name : NULL;
    if (host) {
        if (!host_text_ok(name))
            die("Error: a host's name is of letters, digits, dots, colons, - and _, and begins with a letter or a digit");
        for (int i = 0; i < fleet_nhosts; i++)
            if (streq(fleet_hosts[i].name, name))
                die2("Error: there are two hosts of this name: ", name);
        if (fleet_nhosts == FLEET_HOSTS_MAX)
            die("Error: a fleet has at most " STRINGIFY(FLEET_HOSTS_MAX) " hosts");
        fleet_hosts[fleet_nhosts++] = (struct fleet_host){ .name = name, .target = name, .lightbox = "lightbox",
                                                           .sudo = true, .line = at_line };
        return;
    }
    if (!name_is_valid(name) || name[0] == '-')
        die("Error: a box's name is 1 to " STRINGIFY(NAME_MAX_LEN) " of [a-zA-Z0-9_-], and does not begin with a dash");
    if (fleet_nboxes == FLEET_BOXES_MAX)
        die("Error: a fleet has at most " STRINGIFY(FLEET_BOXES_MAX) " boxes");
    fleet_boxes[fleet_nboxes++] = (struct fleet_box){ .name = name, .line = at_line, .first = fleet_nlines, .image = -1 };
}

/* The value of a key of the section the last lines are of, or NULL */
static const char *given_before(size_t first, const char *key) {
    for (size_t i = first; i < fleet_nlines; i++)
        if (streq(fleet_lines[i].key, key))
            return fleet_lines[i].value;
    return NULL;
}

static void host_setting(struct fleet_host *host, const char *key, const char *value) {
    int port;
    if (streq(key, "ssh")) {
        if (!target_ok(value))
            die2("Error: ssh is [<user>@]<host>, as ssh takes it, with port for its port, not: ", value);
        host->target = value;
        /* root there needs no sudo, which the host may not have */
        if (lc_string_starts_with(value, lc_string_length(value), "root@", 5))
            host->sudo = false;
    } else if (streq(key, "port")) {
        if (!parse_int_in(value, 1, 65535, &port))
            die2("Error: port is a number from 1 to 65535, not: ", value);
        host->port = value;
    } else if (streq(key, "lightbox")) {
        if (value[0] != '/' || lc_string_length(value) >= 256)
            die2("Error: lightbox is the absolute path of lightbox on the host, not: ", value);
        host->lightbox = value;
    } else if (!streq(key, "sudo")) {
        die2("Error: a host has ssh, port, sudo and lightbox, and not: ", key);
    }
}

/* Several of these go in one section, one a line */
static bool key_repeats(const char *key) {
    return streq(key, "vol") || streq(key, "device") || streq(key, "link") || streq(key, "dns") || streq(key, "publish") ||
           streq(key, "env");
}

/* What the file gives a box for a key, or NULL */
static const char *box_given(const struct fleet_box *box, const char *key) {
    for (size_t l = box->first; l < box->first + box->count; l++)
        if (streq(fleet_lines[l].key, key))
            return fleet_lines[l].value;
    return NULL;
}

/*
 * The options of create a box has, one a call from *l = 0 on, in the order
 * of the file, and --restart always at their end where the file has none: a
 * box of a fleet runs on when nobody looks after it, started again after any
 * end, and at boot. An image is the base it is on the host in hand, or where
 * that is not known an id that is none, for create's parser to see one.
 * *value is NULL for an option that takes none. False when there is no more.
 */
static bool box_option(const struct fleet_box *box, size_t *l, const char **option, const char **value) {
    while (*l < box->count) {
        const struct fleet_line *line = &fleet_lines[box->first + (*l)++];
        if (streq(line->key, "host") || streq(line->key, "ip"))
            continue;
        at_line = line->line;
        if (streq(line->key, "image")) {
            const char *base = at_host >= 0 && box->image >= 0 ? image_bases[at_host][box->image] : "";
            *option = "--base";
            *value = base[0] ? base : "000000000000";
            return true;
        }
        bool takes_value;
        *option = create_option_of(line->key, &takes_value);
        if (!*option)
            die2("Error: a box has host, ip, image and the options of create, and not: ", line->key);
        *value = takes_value ? line->value : NULL;
        if (!takes_value && !flag_value(line->key, line->value))
            continue;
        return true;
    }
    at_line = box->line;
    if ((*l)++ > box->count || box_given(box, "restart"))
        return false;
    *option = "--restart";
    *value = "always";
    return true;
}

/* What create would be asked for a box, by create's own parser, with the
 * line named of an option it does not take. */
static void box_request(const struct fleet_box *box, create_request *request) {
    create_request_init(request);
    request->address = box->address;
    const char *option, *value;
    size_t length = 0;
    for (size_t l = 0; box_option(box, &l, &option, &value); ) {
        char *argv[2] = { (char *)(uintptr_t)option, (char *)(uintptr_t)value };
        int i = 0;
        create_request_take(request, value ? 2 : 1, argv, &i);
        length += lc_string_length(option) + (value ? lc_string_length(value) : 0) + 4;     /* blanks and quotes */
    }
    /* with room for sudo, lightbox's path, the name and the address */
    if (length > FLEET_COMMAND_MAX - 1024)
        die("Error: the options of the box are longer than the command a host can be given");
    at_line = box->line;
    create_request_settle(request);
}

/* The hosts a box names, each one that the file has */
static void box_hosts(struct fleet_box *box) {
    const char *names = NULL;
    at_line = box->line;
    for (size_t l = box->first; l < box->first + box->count; l++)
        if (streq(fleet_lines[l].key, "host")) {
            names = fleet_lines[l].value;
            at_line = fleet_lines[l].line;
        }
    if (!names)
        die("Error: the box has no host = <name>..., the hosts it is to run on");
    while (*names) {
        while (is_blank(*names)) names++;
        size_t len = 0;
        while (names[len] && !is_blank(names[len])) len++;
        if (!len)
            break;
        char name[254];
        if (len >= sizeof(name))
            die2("Error: there is no host of this name in the file: ", names);
        lc_bytes_copy(name, names, len);
        name[len] = '\0';
        int h = 0;
        while (h < fleet_nhosts && !streq(fleet_hosts[h].name, name)) h++;
        if (h == fleet_nhosts)
            die2("Error: there is no host of this name in the file: ", name);
        if (box->hosts & ((uint64_t)1 << h))
            die2("Error: the box names this host twice: ", name);
        box->hosts |= (uint64_t)1 << h;
        names += len;
    }
}

/*
 * The image a box names. One in a directory here, from the file's own
 * directory on where its path is not absolute, is looked at now: what is no
 * image is refused with its line, and its layers are what a host is asked
 * for. Its blobs are not read for that; the host holds them to their digests.
 */
static void box_image(struct fleet_box *box) {
    const char *given = NULL;
    for (size_t l = box->first; l < box->first + box->count; l++)
        if (streq(fleet_lines[l].key, "image")) {
            given = fleet_lines[l].value;
            at_line = fleet_lines[l].line;
        }
    if (!given)
        return;
    if (box_given(box, "base") || box_given(box, "rootfs"))
        die("Error: a box is made of one of image, rootfs and base");
    for (int i = 0; i < fleet_nimages; i++)
        if (streq(fleet_images[i].given, given)) {
            box->image = i;
            return;
        }
    if (fleet_nimages == FLEET_IMAGES_MAX)
        die("Error: a fleet has at most " STRINGIFY(FLEET_IMAGES_MAX) " images");
    struct fleet_image *img = &fleet_images[fleet_nimages];
    img->given = given;
    const char *scheme = given;
    while (*scheme && !lc_string_starts_with(scheme, lc_string_length(scheme), "://", 3)) scheme++;
    if (*scheme) {
        const char *why = image_reference(given, &img->digest);
        if (why) {
            (void)LC_PRINT_LINE(STDERR, "Error: image is a directory here, or a name in a registry with its digest, and not ",
                                given, ": ", why);
            fail_now();
        }
    } else {
        char dir[MAX_PATH], path[MAX_PATH];
        size_t len = 0;
        for (size_t i = 0; fleet_path[i]; i++)
            if (fleet_path[i] == '/')
                len = i + 1;
        if (given[0] == '/' || !len) {
            str_copy_or_die(path, given, sizeof(path), "the image's directory");
        } else {
            if (len >= sizeof(dir))
                die2("Error: the path is too long: ", fleet_path);
            lc_bytes_copy(dir, fleet_path, len);
            dir[len] = '\0';
            if (lc_path_join(path, sizeof(path), dir, given).error)
                die2("Error: the path is too long: ", given);
        }
        image_look(path, &img->here);
        image_layers_text(&img->here, img->here.nlayers, img->layers);
    }
    box->image = fleet_nimages++;
}

/*
 * The whole file, and everything of it that can be known here, before any
 * host is asked anything: every box's options are create's, and go together.
 */
static void fleet_read(const char *path) {
    fleet_path = path;
    file_read(path);
    on_failure(say_where);

    int line = 0;
    for (char *p = fleet_text; *p; ) {
        at_line = ++line;
        char *end = p;
        while (*end && *end != '\n') end++;
        char *next = *end ? end + 1 : end;
        while (end > p && (end[-1] == '\r' || is_blank(end[-1]))) end--;
        *end = '\0';
        while (is_blank(*p)) p++;
        char *text = p;
        p = next;
        if (!*text || *text == '#')
            continue;
        /* as in lightbox.conf, a # after a blank begins a comment */
        for (char *c = text + 1; *c; c++)
            if (*c == '#' && is_blank(c[-1])) {
                *c = '\0';
                while (c > text && is_blank(c[-1])) *--c = '\0';
                break;
            }
        if (*text == '[') {
            size_t len = lc_string_length(text);
            if (text[len - 1] != ']')
                die("Error: a section is [host <name>] or [box <name>]");
            text[len - 1] = '\0';
            section_begin(text + 1);
            continue;
        }
        char *value = text;
        while (*value && *value != '=') value++;
        if (!*value)
            die("Error: a line is a section, or <key> = <value>");
        char *key_end = value;
        while (key_end > text && is_blank(key_end[-1])) key_end--;
        *value++ = '\0';
        *key_end = '\0';
        while (is_blank(*value)) value++;
        if (!word_is_plain(text) || !word_is_plain(value))
            die("Error: a line has a quote, a backslash, an exclamation mark or a character that is not ASCII, which no\n"
                "value of a fleet's file may have: shells read them differently, and a host's reads the value");
        if (!at_name)
            die("Error: a setting is of a host or of a box, below its [host <name>] or [box <name>]");
        if (!value[0])
            die2("Error: there is no value for ", text);

        bool host = streq(at_kind, "host");
        size_t first = host ? 0 : fleet_boxes[fleet_nboxes - 1].first;
        if (fleet_nlines == FLEET_LINES_MAX)
            die("Error: the fleet's file has more than " STRINGIFY(FLEET_LINES_MAX) " settings");
        if (host) {
            /* a host's are kept as lines too, to find the second of one */
            while (first < fleet_nlines && fleet_lines[first].line < fleet_hosts[fleet_nhosts - 1].line) first++;
        }
        if (!key_repeats(text) && given_before(first, text))
            die2("Error: this is given twice: ", text);
        fleet_lines[fleet_nlines++] = (struct fleet_line){ .key = text, .value = value, .line = line };
        if (host) {
            struct fleet_host *h = &fleet_hosts[fleet_nhosts - 1];
            host_setting(h, text, value);
            /* what sudo says holds whichever of it and ssh comes first */
            const char *sudo = given_before(first, "sudo");
            if (sudo)
                h->sudo = flag_value("sudo", sudo);
        } else {
            fleet_boxes[fleet_nboxes - 1].count++;
        }
    }

    static create_request request;
    at_kind = "box";
    for (int b = 0; b < fleet_nboxes; b++) {
        struct fleet_box *box = &fleet_boxes[b];
        at_name = box->name;
        box_hosts(box);
        for (size_t l = box->first; l < box->first + box->count; l++)
            if (streq(fleet_lines[l].key, "ip")) {
                uint32_t address;
                at_line = fleet_lines[l].line;
                if (!parse_ipv4(fleet_lines[l].value, &address))
                    die2("Error: ip is an IPv4 address, not: ", fleet_lines[l].value);
                box->address = fleet_lines[l].value;
            }
        box_image(box);
        box_request(box, &request);
        at_line = box->line;
        for (int o = 0; o < b; o++)
            if (streq(fleet_boxes[o].name, box->name) && (fleet_boxes[o].hosts & box->hosts))
                die2("Error: a host has two boxes of this name: ", box->name);
    }
    on_failure(NULL);
    if (!fleet_nhosts)
        die2("Error: the fleet's file has no [host <name>]: ", path);
}

/* ─── A host, over ssh ──────────────────────────────────────────────────── */

static char **fleet_env;        /* the caller's: its agent, its PATH for a ProxyCommand */
static char fleet_ssh[MAX_PATH];

/* The caller's ssh, by the caller's PATH: this runs as the caller. An entry
 * that is no absolute path, the directory it is run in among them, is
 * passed over. */
static void ssh_find(void) {
    const char *path = env_get(fleet_env, "PATH");
    for (const char *p = path ? path : "/usr/bin:/bin"; *p; ) {
        size_t len = 0;
        while (p[len] && p[len] != ':') len++;
        char dir[MAX_PATH];
        if (p[0] == '/' && len < sizeof(dir)) {
            lc_bytes_copy(dir, p, len);
            dir[len] = '\0';
            if (!lc_path_join(fleet_ssh, sizeof(fleet_ssh), dir, "ssh").error && path_executable(fleet_ssh) &&
                !lc_file_is_directory(fleet_ssh).value)
                return;
        }
        p += len + (p[len] == ':');
    }
    die("Error: there is no ssh in PATH, which lightbox fleet reaches its hosts with");
}

/* A text of a host's, or of ssh's about one, for a terminal: what could be
 * more than a character there is a question mark. */
static void print_safe(int32_t fd, const char *text, size_t len) {
    char out[256];
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        out[n++] = text[i] >= 0x20 && text[i] <= 0x7e ? text[i] : '?';
        if (n == sizeof(out) || i + 1 == len) {
            lc_print_string(fd, out, n);
            n = 0;
        }
    }
}

struct answer {
    char  *out;
    size_t out_max, out_len;
    char   said[FLEET_SAID_MAX];
    size_t said_len;
    int    status;              /* ssh's: the command's there, or 255 for its own failure */
};

/* What a host and ssh said on stderr, a line each with the host's name */
static void print_said(const struct fleet_host *host, const struct answer *a) {
    for (size_t i = 0; i < a->said_len; ) {
        size_t len = 0;
        while (i + len < a->said_len && a->said[i + len] != '\n') len++;
        size_t shown = len && a->said[i + len - 1] == '\r' ? len - 1 : len;
        if (shown) {
            print_str(STDERR, "  ");
            print_str(STDERR, host->name);
            print_str(STDERR, ": ");
            print_safe(STDERR, a->said + i, shown);
            lc_print_char(STDERR, '\n');
        }
        i += len + 1;
    }
}

/* Under sudo, ssh is root's, with root's keys and known_hosts and not those
 * of whoever ran sudo, which a host is likely to refuse: a host that is not
 * reached says so, once, for root alone, as sudo -u <user> is chosen. */
static void say_sudo(void) {
    static bool said;
    const char *user = env_get(fleet_env, "SUDO_USER");
    if (said || lc_kernel_geteuid() != 0 || !user || !user[0] || streq(user, "root"))
        return;
    said = true;
    print_str(STDERR, "  Under sudo, ssh ran as root, with root's keys and known_hosts and not those of ");
    print_safe(STDERR, user, lc_string_length(user));
    print_str(STDERR, ": run lightbox fleet without sudo, as it needs no root on this machine\n");
}

/*
 * One command on a host. ssh asks nothing and takes nothing on trust,
 * whatever ssh_config says: no password or passphrase is asked for, a host
 * whose key known_hosts does not have is refused and known_hosts is not
 * written, and nothing of the caller's, its agent, its display or a port, is
 * forwarded. A connection the caller's ssh shares is used where there is
 * one, and none is made to be shared: what is left of one would hold the
 * pipes below. The command's standard input is empty, or with sends the
 * archive of that image, which a process of its own writes. False when there
 * is no answer, once said.
 */
#define SSH_WORDS_MAX 40
static void ssh_words(const struct fleet_host *host, const char *command, bool input, const char *argv[SSH_WORDS_MAX]) {
    int n = 0;
    static const char *const fixed[] = {
        "-T", "-a", "-x",
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
        "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none",
        "-o", "ControlMaster=no", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
    };
    argv[n++] = "ssh";
    if (!input)
        argv[n++] = "-n";
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++)
        argv[n++] = fixed[i];
    if (host->port) {
        argv[n++] = "-p";
        argv[n++] = host->port;
    }
    argv[n++] = "--";
    argv[n++] = host->target;
    argv[n++] = command;
    argv[n] = NULL;
}

/* A host that ssh did not reach, as ssh's status of its own says: said */
static void say_not_reached(const struct fleet_host *host) {
    (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, " was not reached over ssh, as ", host->target, ":");
}

static bool host_ask(const struct fleet_host *host, const char *command, const image *sends, struct answer *a) {
    const char *argv[SSH_WORDS_MAX];
    ssh_words(host, command, sends != NULL, argv);

    a->out_len = a->said_len = 0;
    a->status = -1;
    /* before the pipes of the answer are made, so that it holds none of them;
     * it ends with ssh, by the signal of a pipe that nobody reads */
    int32_t sent[2] = { -1, -1 };
    lc_sysret sender = -1;
    if (sends) {
        if (lc_kernel_create_pipe(sent, O_CLOEXEC) < 0)
            die("Error: cannot make a pipe for ssh");
        sender = lc_kernel_fork();
        if (sender < 0)
            die("Error: no process can be made to send an image");
        if (sender == 0) {
            lc_kernel_close_file(sent[0]);
            lc_kernel_exit(image_send(sends, sent[1]) == 0 ? 0 : 1);
        }
        lc_kernel_close_file(sent[1]);
    }
    int32_t out[2], said[2];
    if (lc_kernel_create_pipe(out, O_CLOEXEC) < 0)
        die("Error: cannot make a pipe for ssh");
    if (lc_kernel_create_pipe(said, O_CLOEXEC) < 0)
        die("Error: cannot make a pipe for ssh");
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0)
        die("Error: cannot start ssh: no process can be made");
    if (pid == 0) {
        uint64_t no_signals = 0;
        lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);
        lc_sysret in = sends ? sent[0] : lc_kernel_open_file("/dev/null", O_RDONLY | O_CLOEXEC, 0);
        if (in < 0 || lc_kernel_duplicate_fd((int32_t)in, STDIN, 0) < 0 ||
            lc_kernel_duplicate_fd(out[1], STDOUT, 0) < 0 || lc_kernel_duplicate_fd(said[1], STDERR, 0) < 0)
            lc_kernel_exit(255);
        (void)exec_program(fleet_ssh, argv, (const char *const *)(uintptr_t)fleet_env);
        print_str(STDERR, "ssh cannot be executed\n");
        lc_kernel_exit(255);
    }
    lc_kernel_close_file(out[1]);
    lc_kernel_close_file(said[1]);
    if (sends)
        lc_kernel_close_file(sent[0]);

    bool long_answer = false;
    int32_t from[2] = { out[0], said[0] };
    while (from[0] >= 0 || from[1] >= 0) {
        lc_pollfd fds[2] = { { .fd = from[0], .events = POLLIN, .revents = 0 },
                             { .fd = from[1], .events = POLLIN, .revents = 0 } };
        lc_sysret ready = lc_kernel_ppoll(fds, 2, NULL, NULL, 0);
        if (ready == -LC_ERR_INTR)
            continue;
        if (ready < 0)
            die("Error: cannot wait for ssh");
        for (int i = 0; i < 2; i++) {
            if (!fds[i].revents)
                continue;
            char chunk[4096];
            lc_sysret got = lc_kernel_read_retry(from[i], chunk, sizeof(chunk));
            if (got <= 0) {
                lc_kernel_close_file(from[i]);
                from[i] = -1;
                continue;
            }
            size_t len = (size_t)got;
            if (i == 0) {
                if (len > a->out_max - a->out_len) {
                    /* a host does not get to fill this one's memory, nor to
                     * keep it reading: its answer ends here */
                    if (!long_answer)
                        (void)lc_kernel_send_signal((int32_t)pid, LC_SIGKILL);
                    long_answer = true;
                    continue;
                }
                lc_bytes_copy(a->out + a->out_len, chunk, len);
                a->out_len += len;
            } else {
                size_t room = sizeof(a->said) - a->said_len;
                lc_bytes_copy(a->said + a->said_len, chunk, len < room ? len : room);
                a->said_len += len < room ? len : room;
            }
        }
    }
    lc_wait_status status;
    if (wait_child((int32_t)pid, &status) < 0)
        die("Error: lost track of ssh");
    a->status = lc_wait_status_exit_code(&status);
    if (sends)
        (void)wait_child((int32_t)sender, &(lc_wait_status){ 0 });
    if (long_answer) {
        (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, " answers with more than lightbox reads");
        return false;
    }
    if (a->status == 255) {
        say_not_reached(host);
        print_said(host, a);
        say_sudo();
        return false;
    }
    return true;
}

struct command {
    char  *text;
    size_t at;
    bool   cut;
};

/* A word of the command, with a blank before it but for the first: as it is
 * where it has nothing a shell could read, and otherwise in single quotes,
 * in which word_is_plain's are themselves to every shell. */
static void command_word(struct command *c, const char *word) {
    bool bare = word[0] != '\0';
    for (const char *p = word; *p && bare; p++)
        bare = alnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '/' || *p == ':' || *p == ',' || *p == '@';
    if (!word_is_plain(word))
        die2("Error: a host's shell cannot be given this word: ", word);
    if (c->at)
        c->at = str_append(c->text, c->at, " ", FLEET_COMMAND_MAX, &c->cut);
    if (!bare)
        c->at = str_append(c->text, c->at, "'", FLEET_COMMAND_MAX, &c->cut);
    c->at = str_append(c->text, c->at, word, FLEET_COMMAND_MAX, &c->cut);
    if (!bare)
        c->at = str_append(c->text, c->at, "'", FLEET_COMMAND_MAX, &c->cut);
}

/* Is this fleet apply? Every lightbox it runs on a host, ls and inspect too,
 * is then run with --via fleet, which puts a change in the host's audit log
 * before it is made: a lightbox that does not know it, one before 0.13.0,
 * refuses the first of them, with nothing changed there. */
static bool fleet_applies;

/* The words that run lightbox there: by sudo, which asks for no password, as
 * there is nobody to ask. */
static void lightbox_words(struct command *c, const struct fleet_host *host) {
    if (host->sudo) {
        command_word(c, "sudo");
        command_word(c, "-n");
    }
    command_word(c, host->lightbox);
    if (fleet_applies) {
        command_word(c, "--via");
        command_word(c, "fleet");
    }
}

/* lightbox there, as a command after those put in before it */
static void command_lightbox(struct command *c, const struct fleet_host *host) {
    if (c->at)
        c->at = str_append(c->text, c->at, ";", FLEET_COMMAND_MAX, &c->cut);
    lightbox_words(c, host);
}

/* ─── A box as its host says it is ──────────────────────────────────────── */

struct box_there {
    container_config config;
    char state[16];
    char ip[IPV4_TEXT_MAX];     /* empty: none */
    char storage[8];            /* overlay or copy */
    char source[MAX_PATH];      /* the base its snapshot was taken of; empty: not said */
    bool dns_said;
};

/* The text at a member: 1; 0 for null; -1 when it is not there, or is no
 * text that fits, or has what a terminal would obey. */
static int member_text(json_value box, const char *path, char *out, size_t max) {
    json_value v;
    out[0] = '\0';
    if (json_at(box, path, &v) != 1)
        return -1;
    if (json_kind_of(v) == JSON_NULL)
        return 0;
    int64_t len = json_text(v, out, max);
    return len < 0 || lc_string_has_control(out, (size_t)len) ? -1 : 1;
}

/* A box's state, which is one of lightbox's words: lowercase letters alone */
static bool member_state(json_value box, const char *path, char *out, size_t max) {
    if (member_text(box, path, out, max) != 1 || !out[0])
        return false;
    for (const char *p = out; *p; p++)
        if (*p < 'a' || *p > 'z')
            return false;
    return true;
}

static bool member_flag(json_value box, const char *path, bool *out) {
    json_value v;
    if (json_at(box, path, &v) != 1 || (json_kind_of(v) != JSON_TRUE && json_kind_of(v) != JSON_FALSE))
        return false;
    *out = json_kind_of(v) == JSON_TRUE;
    return true;
}

/* "<first>:<second>[:ro]" of two members of an object, as an option has it */
static bool pair_text(json_value item, const char *first, const char *second, char *out, size_t max) {
    char a[MAX_PATH], b[MAX_PATH];
    bool ro = false, cut = false;
    if (member_text(item, first, a, sizeof(a)) != 1 || member_text(item, second, b, sizeof(b)) != 1 ||
        !member_flag(item, "/ro", &ro))
        return false;
    size_t at = str_append(out, 0, a, max, &cut);
    at = str_append(out, at, ":", max, &cut);
    at = str_append(out, at, b, max, &cut);
    (void)str_append(out, at, ro ? ":ro" : "", max, &cut);
    return !cut;
}

static bool number_member(json_value v, const char *path, uint64_t max, uint64_t *out) {
    json_value number;
    return json_at(v, path, &number) == 1 && json_whole(number, out) && *out <= max;
}

/*
 * What inspect --json says of a box, as the configuration create would have
 * made it with: each value by the parser of its option, so that two ways to
 * write one are one. NULL, or the member that is not there or says what no
 * box has: a lightbox before 0.12 does not say all of them.
 */
static const char *box_read(json_value v, struct box_there *b) {
    container_config *c = &b->config;
    container_config_init(c);
    *b->state = *b->ip = *b->source = '\0';
    b->dns_said = false;
    json_value list;
    json_item item;
    char text[2 * MAX_PATH + 8];
    uint32_t address;

    if (!member_state(v, "/state", b->state, sizeof(b->state))) return "state";
    int ip = member_text(v, "/ip", b->ip, sizeof(b->ip));
    if (ip < 0 || (ip && !parse_ipv4(b->ip, &address))) return "ip";
    if (member_text(v, "/mem", c->mem, sizeof(c->mem)) != 1 || !mem_limit_ok(c->mem)) return "mem";
    if (member_text(v, "/swap", c->swap, sizeof(c->swap)) != 1 || !swap_limit_ok(c->swap)) return "swap";
    if (member_text(v, "/pids", c->pids, sizeof(c->pids)) != 1 || !pids_limit_ok(c->pids)) return "pids";
    int quota;
    if (member_text(v, "/cpu", c->cpu, sizeof(c->cpu)) != 1 || !parse_cpu_limit(c->cpu, &quota)) return "cpu";
    int io = member_text(v, "/io", c->io, sizeof(c->io));
    if (io < 0 || (io && !io_limit_ok(c->io))) return "io";
    if (member_text(v, "/storage", b->storage, sizeof(b->storage)) != 1) return "storage";
    int base = member_text(v, "/base", c->base, sizeof(c->base));
    if (base < 0 || (base && !base_id_ok(c->base))) return "base";
    if (!member_flag(v, "/userns", &c->userns)) return "userns";
    if (!member_flag(v, "/privileged", &c->privileged)) return "privileged";
    if (!member_flag(v, "/readonly", &c->read_only)) return "readonly";
    if (!member_flag(v, "/gpu", &c->gpu)) return "gpu";
    if (!member_flag(v, "/ipv6", &c->ipv6)) return "ipv6";
    /* since 0.14, whether it has a login at its proxy (ROADMAP N.8): the
     * login itself is never said, so a new one in the file on the host is
     * no difference here, and --remake makes the box again with it */
    json_value login;
    if (json_at(v, "/proxy_login", &login) == 1 && !member_flag(v, "/proxy_login", &c->proxy_login))
        return "proxy_login";
    json_value number;
    if (json_at(v, "/oom_score", &number) != 1 || json_kind_of(number) != JSON_NUMBER || number.len >= sizeof(text))
        return "oom_score";
    lc_bytes_copy(text, number.text, number.len);
    text[number.len] = '\0';
    if (!parse_oom_score(text, &c->oom_score)) return "oom_score";
    int seccomp = member_text(v, "/seccomp", text, sizeof(text));
    if (seccomp < 0 || (seccomp && !parse_seccomp_profile(text, &c->seccomp_allow))) return "seccomp";
    if (member_text(v, "/net", text, sizeof(text)) != 1 || config_set_net(c, text)) return "net";
    int ttl = member_text(v, "/ttl", c->ttl, sizeof(c->ttl));
    if (ttl < 0 || (ttl && !parse_duration_ms(c->ttl, &c->ttl_ms))) return "ttl";
    if (member_text(v, "/restart", text, sizeof(text)) != 1 ||
        !parse_restart_policy(text, &c->restart, &c->restart_tries)) return "restart";
    uint64_t bytes;
    int log_size = member_text(v, "/log_size", c->log_size, sizeof(c->log_size));
    if (log_size < 0 || (log_size && !parse_log_size(c->log_size, &bytes))) return "log_size";
    int profile = member_text(v, "/profile", text, sizeof(text));
    if (profile < 0 || (profile && !streq(text, "agent"))) return "profile";
    c->profile = profile ? PROFILE_AGENT : PROFILE_NONE;
    if (member_text(v, "/workdir", c->workdir, sizeof(c->workdir)) < 0) return "workdir";

    if (json_at(v, "/volumes", &list) != 1 || json_kind_of(list) != JSON_ARRAY) return "volumes";
    for (bool more = json_first(list, &item); more; more = json_next(&item)) {
        volume_spec vol = {0};
        if (!pair_text(item.value, "/src", "/dst", text, sizeof(text)) || parse_volume_spec(text, &vol) ||
            config_add_volume(c, &vol)) return "volumes";
    }
    if (json_at(v, "/devices", &list) != 1 || json_kind_of(list) != JSON_ARRAY) return "devices";
    for (bool more = json_first(list, &item); more; more = json_next(&item)) {
        device_spec dev;
        if (!pair_text(item.value, "/host", "/path", text, sizeof(text)) || parse_device_spec(text, &dev) ||
            config_add_device(c, &dev)) return "devices";
    }
    if (json_at(v, "/ports", &list) != 1 || json_kind_of(list) != JSON_ARRAY) return "ports";
    for (bool more = json_first(list, &item); more; more = json_next(&item)) {
        uint64_t host_port, box_port;
        port_spec port = { 0 };
        if (member_text(item.value, "/address", text, sizeof(text)) != 1 || !parse_ipv4(text, &port.addr) ||
            !number_member(item.value, "/host_port", 65535, &host_port) ||
            !number_member(item.value, "/box_port", 65535, &box_port)) return "ports";
        port.host_port = (uint16_t)host_port;
        port.box_port = (uint16_t)box_port;
        /* the protocol, since 0.14.1; a host before it has TCP's alone */
        json_value protocol;
        if (json_at(item.value, "/protocol", &protocol) == 1) {
            if (member_text(item.value, "/protocol", text, sizeof(text)) != 1 ||
                (!streq(text, "tcp") && !streq(text, "udp"))) return "ports";
            port.udp = streq(text, "udp");
        }
        if (config_add_port(c, &port)) return "ports";
    }
    if (json_at(v, "/links", &list) != 1 || json_kind_of(list) != JSON_ARRAY) return "links";
    for (bool more = json_first(list, &item); more; more = json_next(&item)) {
        if (c->nlinks == MAX_LINKS || json_text(item.value, c->links[c->nlinks], sizeof(c->links[0])) < 0 ||
            !name_is_valid(c->links[c->nlinks])) return "links";
        c->nlinks++;
    }
    /* these three since 0.13 */
    if (json_at(v, "/base_copied", &list) == 1) {
        int copied = member_text(v, "/base_copied", c->copied, sizeof(c->copied));
        if (copied < 0 || (copied && !base_id_ok(c->copied))) return "base_copied";
    }
    if (json_at(v, "/base_source", &list) == 1 && member_text(v, "/base_source", b->source, sizeof(b->source)) < 0)
        return "base_source";
    if (json_at(v, "/dns", &list) == 1) {
        if (json_kind_of(list) != JSON_ARRAY) return "dns";
        b->dns_said = true;
        for (bool more = json_first(list, &item); more; more = json_next(&item)) {
            if (c->ndns == MAX_DNS || json_text(item.value, c->dns[c->ndns], sizeof(c->dns[0])) < 0 ||
                !parse_ipv4(c->dns[c->ndns], &address)) return "dns";
            c->ndns++;
        }
    }
    /* since 0.14: each variable of its create --env by its name and the
     * SHA-256 of its KEY=VALUE, kept here as KEY=<hex> (ROADMAP N.6) */
    if (json_at(v, "/env", &list) == 1) {
        if (json_kind_of(list) != JSON_ARRAY) return "env";
        for (bool more = json_first(list, &item); more; more = json_next(&item)) {
            char key[BOX_ENV_MAX], hex[LC_SHA256_HEX + 2];
            if (member_text(item.value, "/key", key, sizeof(key)) != 1 ||
                member_text(item.value, "/sha256", hex, sizeof(hex)) != 1 ||
                !lc_sha256_hex_valid(hex, lc_string_length(hex))) return "env";
            bool cut = false;
            size_t at = str_append(text, 0, key, sizeof(text), &cut);
            at = str_append(text, at, "=", sizeof(text), &cut);
            (void)str_append(text, at, hex, sizeof(text), &cut);
            if (cut || config_add_env(c, text)) return "env";
        }
    }
    return NULL;
}

/* ─── What would change ─────────────────────────────────────────────────── */

struct difference {
    bool   remake;              /* something that only a new box can have */
    bool   update;              /* a limit that update changes */
    char   why[2048];
    size_t at;
    bool   cut;
};

static void why_add(struct difference *d, const char *text) {
    d->at = str_append(d->why, d->at, text, sizeof(d->why) - 4, &d->cut);
}

/* The base a box is of, an overlay or a copy; empty: not on record */
static const char *base_of(const container_config *c) {
    return c->base[0] ? c->base : c->copied;
}

/* "<what> <had> -> <wanted>", after a semicolon where it is not the first */
static void differs(struct difference *d, const char *what, const char *had, const char *wanted, bool live) {
    if (live)
        d->update = true;
    else
        d->remake = true;
    if (d->at)
        why_add(d, "; ");
    why_add(d, what);
    why_add(d, " ");
    why_add(d, had[0] ? had : "none");
    why_add(d, " -> ");
    why_add(d, wanted[0] ? wanted : "none");
}

static void flag_differs(struct difference *d, const char *what, bool had, bool wanted) {
    if (had != wanted)
        differs(d, what, had ? "true" : "false", wanted ? "true" : "false", false);
}

/* A size is another only where it is another number of bytes: 1G is 1024M */
static void size_differs(struct difference *d, const char *what, const char *had, const char *wanted, bool live) {
    uint64_t a, b;
    if (!limit_bytes(had[0] ? had : "0", &a) || !limit_bytes(wanted[0] ? wanted : "0", &b) || a != b)
        differs(d, what, had, wanted, live);
}

/* A list whose items are texts, "+" for one the file has and the box has not
 * and "-" for the other way round. ordered: the same items in another order
 * are another list, as volumes are mounted in theirs. */
typedef void (*item_text)(char *out, size_t max, const container_config *c, int i);

/* The length of a variable's name, up to its = */
static size_t env_key_length(const char *text) {
    size_t key = 0;
    while (text[key] && text[key] != '=') key++;
    return key;
}

/*
 * The variables of create --env (ROADMAP N.6): the host says each as KEY=<the
 * SHA-256 of KEY=VALUE in hex>, and never its value, so the file's are held
 * to it by that. A variable is "+" where the file has it and the box has not,
 * "-" the other way round, and "~" where its value is another; by its name
 * alone, in any order, as their order means nothing.
 */
static void env_differs(struct difference *d, const container_config *had, const container_config *wanted) {
    bool said = false;
    for (int side = 0; side < 2; side++) {
        const container_config *these = side ? had : wanted, *those = side ? wanted : had;
        for (int i = 0; i < these->nenv; i++) {
            const char *a = these->env[i];
            size_t key = env_key_length(a);
            int j = 0;
            for (; j < those->nenv; j++) {
                if (env_key_length(those->env[j]) == key && lc_bytes_compare(those->env[j], a, key) == 0)
                    break;
            }
            char sign = j < those->nenv ? '~' : side ? '-' : '+';
            if (sign == '~') {
                if (side)
                    continue;       /* said from the file's side */
                lc_sha256_context context;
                uint8_t digest[LC_SHA256_BYTES];
                char hex[LC_SHA256_HEX + 1];
                lc_sha256_start(&context);
                lc_sha256_add(&context, a, lc_string_length(a));
                lc_sha256_finish(&context, digest);
                lc_sha256_hex(digest, hex);
                if (streq(those->env[j] + key + 1, hex))
                    continue;
            }
            d->remake = true;
            if (d->at)
                why_add(d, said ? ", " : "; ");
            if (!said)
                why_add(d, "env ");
            said = true;
            char name[BOX_ENV_MAX + 1];
            name[0] = sign;
            lc_bytes_copy(name + 1, a, key);
            name[key + 1] = '\0';
            why_add(d, name);
        }
    }
}

static void list_differs(struct difference *d, const char *what, const container_config *had, int nhad,
                         const container_config *wanted, int nwanted, item_text text_of, bool ordered) {
    char a[2 * MAX_PATH + 8], b[2 * MAX_PATH + 8];
    bool said = false, order = false;
    for (int side = 0; side < 2; side++) {
        const container_config *these = side ? had : wanted, *those = side ? wanted : had;
        int nthese = side ? nhad : nwanted, nthose = side ? nwanted : nhad;
        for (int i = 0; i < nthese; i++) {
            int j = 0;
            text_of(a, sizeof(a), these, i);
            for (; j < nthose; j++) {
                text_of(b, sizeof(b), those, j);
                if (streq(a, b))
                    break;
            }
            if (j < nthose) {
                order = order || i != j;
                continue;
            }
            d->remake = true;
            if (d->at)
                why_add(d, said ? ", " : "; ");
            if (!said) {
                why_add(d, what);
                why_add(d, " ");
            }
            said = true;
            why_add(d, side ? "-" : "+");
            why_add(d, a);
        }
    }
    if (ordered && order && !said) {
        d->remake = true;
        why_add(d, d->at ? "; " : "");
        why_add(d, what);
        why_add(d, " in another order");
    }
}

static void pair_spec(char *out, size_t max, const char *a, const char *b, bool ro) {
    bool cut = false;
    size_t at = str_append(out, 0, a, max, &cut);
    at = str_append(out, at, ":", max, &cut);
    at = str_append(out, at, b, max, &cut);
    (void)str_append(out, at, ro ? ":ro" : "", max, &cut);
}

static void volume_text(char *out, size_t max, const container_config *c, int i) {
    pair_spec(out, max, c->vols[i].src, c->vols[i].dst, c->vols[i].ro);
}
static void device_text(char *out, size_t max, const container_config *c, int i) {
    pair_spec(out, max, c->devs[i].host, c->devs[i].path, c->devs[i].ro);
}
static void port_text(char *out, size_t max, const container_config *c, int i) {
    (void)max;
    port_spec_text(out, &c->ports[i]);
}
static void link_text(char *out, size_t max, const container_config *c, int i) {
    (void)str_copy(out, c->links[i], max);
}
static void dns_text(char *out, size_t max, const container_config *c, int i) {
    (void)str_copy(out, c->dns[i], max);
}

/* A directory's path without the slashes it may end in */
static bool same_directory(const char *a, const char *b) {
    size_t la = lc_string_length(a), lb = lc_string_length(b);
    while (la > 1 && a[la - 1] == '/') la--;
    while (lb > 1 && b[lb - 1] == '/') lb--;
    return la == lb && lc_string_equal(a, la, b, lb);
}

/*
 * A box on its host against the same box in the file. What a setting of the
 * host's lightbox.conf gives where no option does, the limits, the OOM score,
 * the size of the log, the base and the name servers, and the agent_*
 * settings of a box of --profile agent, is compared only where the file says
 * it: this machine does not know the host's. Everything else is compared
 * whether the file says it or not, so that a box that is privileged there
 * and not in the file is another box.
 */
static void box_compare(const struct box_there *there, create_request *wanted, struct difference *d) {
    const container_config *h = &there->config, *w = &wanted->cfg;
    d->remake = d->update = d->cut = false;
    d->at = 0;
    d->why[0] = '\0';

    if (w->mem[0])
        size_differs(d, "mem", h->mem, w->mem, true);
    if (w->pids[0] && !streq(h->pids, w->pids))
        differs(d, "pids", h->pids, w->pids, true);
    int a = 0, b = 0;
    if (w->cpu[0] && (!parse_cpu_limit(h->cpu, &a) || !parse_cpu_limit(w->cpu, &b) || a != b))
        differs(d, "cpu", h->cpu, w->cpu, true);

    size_differs(d, "swap", h->swap, w->swap, false);
    if (!streq(h->io, w->io))
        differs(d, "io-max", h->io, w->io, false);
    if (w->oom_score != OOM_SCORE_UNSET && h->oom_score != w->oom_score) {
        char had[16], asked[16];
        fmt_int(had, h->oom_score);
        fmt_int(asked, w->oom_score);
        differs(d, "oom-score", had, asked, false);
    }
    if (w->log_size[0])
        size_differs(d, "log-size", h->log_size, w->log_size, false);
    if ((w->ttl[0] || w->profile != PROFILE_AGENT) && h->ttl_ms != w->ttl_ms)
        differs(d, "ttl", h->ttl, w->ttl, false);
    if (h->restart != w->restart || (h->restart == RESTART_ON_FAILURE && h->restart_tries != w->restart_tries)) {
        char had[RESTART_TEXT_MAX], asked[RESTART_TEXT_MAX];
        restart_policy_text(had, h->restart, h->restart_tries);
        restart_policy_text(asked, w->restart, w->restart_tries);
        differs(d, "restart", had, asked, false);
    }
    if (h->profile != w->profile)
        differs(d, "profile", h->profile ? "agent" : "", w->profile ? "agent" : "", false);
    flag_differs(d, "privileged", h->privileged, w->privileged);
    flag_differs(d, "userns", h->userns, w->userns);
    flag_differs(d, "read-only", h->read_only, w->read_only);
    flag_differs(d, "gpu", h->gpu, w->gpu);
    flag_differs(d, "ipv6", h->ipv6, w->ipv6);
    flag_differs(d, "proxy-login", h->proxy_login, w->proxy_login);
    if (!h->privileged && !w->privileged && h->seccomp_allow != w->seccomp_allow)
        differs(d, "seccomp", h->seccomp_allow ? "allow" : "deny", w->seccomp_allow ? "allow" : "deny", false);
    if (h->net != w->net ||
        (h->net == NET_PROXY && (h->proxy_port != w->proxy_port || !streq(h->proxy_addr, w->proxy_addr)))) {
        char had[NET_MODE_TEXT_MAX], asked[NET_MODE_TEXT_MAX];
        config_net_text(had, h);
        config_net_text(asked, w);
        differs(d, "net", had, asked, false);
    }
    if (wanted->address && !streq(there->ip, wanted->address))
        differs(d, "ip", there->ip, wanted->address, false);
    if (!streq(h->workdir, w->workdir))
        differs(d, "workdir", h->workdir, w->workdir, false);
    list_differs(d, "vol", h, h->nvols, w, w->nvols, volume_text, true);
    list_differs(d, "device", h, h->ndevs, w, w->ndevs, device_text, false);
    list_differs(d, "publish", h, h->nports, w, w->nports, port_text, false);
    list_differs(d, "link", h, h->nlinks, w, w->nlinks, link_text, false);

    /* Its root. A host that cannot mount an overlay makes a copy of what was
     * to be one, so a copy is no difference; what it is a copy of is. */
    if (wanted->full_copy && streq(there->storage, "overlay"))
        differs(d, "storage", "overlay", "copy", false);
    const char *of = base_of(h);
    if (wanted->base_id && of[0] && !streq(of, wanted->base_id))
        differs(d, "base", of, wanted->base_id, false);
    if (wanted->rootfs && there->source[0] && !same_directory(there->source, wanted->rootfs))
        differs(d, "rootfs", there->source, wanted->rootfs, false);
    if (wanted->ndns && there->dns_said) {
        static container_config asked;
        asked.ndns = wanted->ndns;
        lc_bytes_copy(asked.dns, wanted->dns, sizeof(asked.dns));
        list_differs(d, "dns", h, h->ndns, &asked, asked.ndns, dns_text, true);
    }
    env_differs(d, h, w);
    if (d->cut)
        (void)str_append(d->why, d->at, "...", sizeof(d->why), &(bool){ false });
}

/* ─── fleet plan ────────────────────────────────────────────────────────── */

/* What ls says of a host: every box on it */
struct listed {
    char        name[NAME_MAX_LEN + 1];
    char        state[16];
    char        ip[IPV4_TEXT_MAX];  /* as ls says it: an address, or "-" for none */
    bool        of_fleet;
    bool        leaves;         /* the plan removes it, or makes it again */
    int         base;           /* of bases_there, the one it is of; -1: none, or not said */
    const char *inspected;      /* what inspect says of it, where the file has it */
    size_t      inspected_len;
};
static struct listed listed[MAX_LISTED];
static int nlisted;

enum { PLAN_COPY, PLAN_CREATE, PLAN_START, PLAN_UPDATE, PLAN_REMAKE, PLAN_REMOVE, PLAN_PRUNE, PLAN_SAME, PLAN_OTHER, PLAN_UNUSED, PLAN_UNKNOWN,
       PLAN_KINDS };
static const char *const plan_words[PLAN_KINDS] = {
    [PLAN_COPY] = "copy",
    [PLAN_CREATE] = "create", [PLAN_START] = "start", [PLAN_UPDATE] = "update", [PLAN_REMAKE] = "remake",
    [PLAN_REMOVE] = "remove", [PLAN_PRUNE] = "prune", [PLAN_SAME] = "same", [PLAN_OTHER] = "other", [PLAN_UNUSED] = "unused",
    [PLAN_UNKNOWN] = "unknown",
};
static int plan_counts[PLAN_KINDS];
static bool fleet_prunes;       /* --prune: a box the file does not name is removed */
static bool fleet_prunes_images;    /* --prune-images: an image fleet apply brought and no box is of is removed */
static bool fleet_remakes;      /* --remake: a box may be made again, without the files it has */

/*
 * fleet ls (ROADMAP H.6): what the plan would say of a box, kept for the
 * box's line and not printed, nor counted; what it is of, as far as the
 * host says it; and nothing of an image to copy, which is no box.
 */
static bool fleet_lists;
static struct {
    int  kind;
    char why[sizeof(((struct difference *)0)->why) + 64];
    char of[1024];
} verdict;
static void verdict_of(const char *of) {
    if (fleet_lists && !str_copy(verdict.of, of && of[0] ? of : "-", sizeof(verdict.of)))
        (void)str_copy(verdict.of, "-", sizeof(verdict.of));
}

/*
 * What apply has to do, in the order it does it on a host: the images it has
 * not, as a line that breaks then takes nothing down; what goes, with its
 * address and its ports; then every new box is made, with nothing
 * taken down yet and so that a box and those of its links are all there when
 * one starts; then the limits; then each box to make again, from its check
 * to its start; then the new boxes and those that did not run start; and
 * last go the images that no box is of by then.
 */
enum { DO_REMOVE = 1, DO_CREATE = 2, DO_UPDATE = 4, DO_REMAKE = 8, DO_START = 16, DO_COPY = 32, DO_PRUNE = 64 };
static const struct { int what; const char *word; } step_words[] = {
    { DO_COPY, "copy" }, { DO_REMOVE, "remove" }, { DO_CREATE, "create" }, { DO_UPDATE, "update" }, { DO_REMAKE, "remake" }, { DO_START, "start" },
    { DO_PRUNE, "prune" },
};
#define STEP_WORDS (sizeof(step_words) / sizeof(step_words[0]))

struct step {
    int  host;
    int  todo;                  /* of DO_: what is left of it */
    bool up;                    /* it runs, and is stopped before it is removed */
    bool loses;                 /* to make it again takes what was written in it: for --remake alone */
    const struct fleet_box *box;    /* NULL: not in the file, or an image to prune, whose id is the name */
    const struct fleet_image *image;    /* to copy, and then no box */
    char name[NAME_MAX_LEN + 1];
    char ip[IPV4_TEXT_MAX];     /* what a box to make again has now; empty: none */
    char base[BASE_ID_TEXT];    /* its base, where another image is all that it is made again for */
};
#define FLEET_STEPS_MAX 32768
static struct step steps[FLEET_STEPS_MAX];
static int nsteps;

static struct step *step_add(int host, int todo, const struct fleet_box *box, const char *name, bool up, const char *ip) {
    if (nsteps == FLEET_STEPS_MAX)
        die("Error: the hosts need more than " STRINGIFY(FLEET_STEPS_MAX) " changes, and none was made");
    struct step *s = &steps[nsteps++];
    *s = (struct step){ .host = host, .todo = todo, .box = box, .up = up };
    (void)str_copy(s->name, name, sizeof(s->name));
    (void)str_copy(s->ip, ip, sizeof(s->ip));
    return s;
}

static void plan_line(int kind, const char *name, const char *why, const char *more) {
    if (fleet_lists) {
        if (kind != PLAN_COPY) {
            bool cut = false;
            verdict.kind = kind;
            (void)str_append(verdict.why, str_append(verdict.why, 0, why, sizeof(verdict.why), &cut), more,
                             sizeof(verdict.why), &cut);
        }
        return;
    }
    plan_counts[kind]++;
    print_str(STDOUT, "  ");
    print_str(STDOUT, plan_words[kind]);
    for (size_t i = lc_string_length(plan_words[kind]); i < 9; i++)
        lc_print_char(STDOUT, ' ');
    print_str(STDOUT, name);
    if (why[0] || more[0]) {
        for (size_t i = lc_string_length(name); i < 20; i++)
            lc_print_char(STDOUT, ' ');
        print_str(STDOUT, "  ");
        print_safe(STDOUT, why, lc_string_length(why));
        print_str(STDOUT, more);
    }
    lc_print_char(STDOUT, '\n');
}

/* A host's answer that is no JSON of lightbox's */
static bool answer_refused(const struct fleet_host *host, const char *command, const char *what, const struct answer *a) {
    (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, ": lightbox ", command, " there ", what);
    print_said(host, a);
    return false;
}

/* ls --json of a host, into listed. False when there is none, once said. */
static bool host_list(const struct fleet_host *host, struct command *c, struct answer *a) {
    c->at = 0;
    c->cut = false;
    command_lightbox(c, host);
    command_word(c, "ls");
    command_word(c, "--json");
    nlisted = 0;
    if (!host_ask(host, c->text, NULL, a))
        return false;
    if (a->status != 0) {
        static const char unknown[] = "Error: unknown command: --via";
        if (fleet_applies && lc_string_starts_with(a->said, a->said_len, unknown, sizeof(unknown) - 1)) {
            (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, ": the lightbox there is older than 0.13.0, and does not"
                                " put a fleet's changes in its audit log: fleet apply changes nothing there");
            return false;
        }
        return answer_refused(host, "ls", "failed:", a);
    }
    json_value root;
    json_refusal why;
    if (json_check(a->out, a->out_len, &root, &why) != 0 || json_kind_of(root) != JSON_ARRAY)
        return answer_refused(host, "ls --json", "does not answer with its list of boxes", a);
    json_item item;
    for (bool more = json_first(root, &item); more; more = json_next(&item)) {
        struct listed *l = &listed[nlisted];
        if (nlisted == MAX_LISTED || member_text(item.value, "/name", l->name, sizeof(l->name)) != 1 ||
            !name_is_valid(l->name) || !member_state(item.value, "/status", l->state, sizeof(l->state)))
            return answer_refused(host, "ls --json", "does not answer with its list of boxes", a);
        l->of_fleet = l->leaves = false;
        l->base = -1;
        l->inspected = NULL;
        l->ip[0] = '\0';
        uint32_t address;
        if (fleet_lists && (member_text(item.value, "/ip", l->ip, sizeof(l->ip)) != 1 ||
                            (!streq(l->ip, "-") && !parse_ipv4(l->ip, &address))))
            return answer_refused(host, "ls --json", "does not answer with its list of boxes", a);
        nlisted++;
    }
    /* as many as ls lists: there may be more, and one of the file's among
     * them would be taken for one that is not there */
    if (nlisted == MAX_LISTED)
        return answer_refused(host, "ls", "lists " STRINGIFY(MAX_LISTED) " boxes, the most it does, and there may be more", a);
    return true;
}

static struct listed *listed_of(const char *name) {
    for (int i = 0; i < nlisted; i++)
        if (streq(listed[i].name, name))
            return &listed[i];
    return NULL;
}

/* The one box of what inspect --json prints: an array of one object */
static bool inspected_box(const char *text, size_t len, json_value *box) {
    json_value root;
    json_refusal why;
    json_item item;
    if (json_check(text, len, &root, &why) != 0 || json_kind_of(root) != JSON_ARRAY || !json_first(root, &item))
        return false;
    *box = item.value;
    return !json_next(&item);
}

/*
 * inspect --json of each box of the file's that is there, in one command: a
 * line of JSON each, which names its box, and none for a box that cannot be
 * read, one that create never finished among them. False when the host does
 * not answer, once said.
 */
static bool bases_read(int h, const char *text, size_t len, bool plans, struct answer *a);
static bool bases_refused(int h, struct answer *a);

/* What inspect says of each box of the file's that is there, a line each,
 * and base ls of the host's bases, in one connection */
static bool host_inspect(int h, struct command *c, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[h];
    c->at = 0;
    c->cut = false;
    for (int i = 0; i < nlisted; i++) {
        if (!listed[i].of_fleet)
            continue;
        command_lightbox(c, host);
        command_word(c, "inspect");
        command_word(c, "--json");
        command_word(c, listed[i].name);
    }
    command_lightbox(c, host);
    command_word(c, "base");
    command_word(c, "ls");
    command_word(c, "--json");
    if (c->cut)
        die2("Error: the boxes of this host do not fit in one command: ", host->name);
    if (!host_ask(host, c->text, NULL, a))
        return false;
    for (size_t at = 0; at < a->out_len; ) {
        size_t len = 0;
        while (at + len < a->out_len && a->out[at + len] != '\n') len++;
        json_value v;
        char text[NAME_MAX_LEN + 1];
        struct listed *l;
        bool last = at + len + 1 >= a->out_len;
        if (last && (!inspected_box(a->out + at, len, &v) || json_at(v, "/name", &(json_value){ 0 }) != 1))
            return bases_read(h, a->out + at, len, true, a);
        if (!inspected_box(a->out + at, len, &v) || member_text(v, "/name", text, sizeof(text)) != 1 || !(l = listed_of(text)) || !l->of_fleet || l->inspected)
            return answer_refused(host, "inspect --json", "does not answer with the boxes it was asked for", a);
        l->inspected = a->out + at;
        l->inspected_len = len;
        at += len + 1;
    }
    return bases_refused(h, a);
}

/* ─── The images of a host ──────────────────────────────────────────────── */

/* What base ls says of a host: every base on it, and which of the file's
 * images it is, a bit each */
static struct {
    char       id[BASE_ID_TEXT];
    uint64_t   images;
    bool       fleet;           /* fleet apply brought it, and may remove it */
    bool       used;            /* by a box that ls did not list */
    json_value from;            /* its newest name in a registry, as the answer has it; no text: none */
} bases_there[MAX_LISTED];
static int nbases_there;

/* An item of a list of texts of a host's: false where it is none that fits */
static bool item_text_at(json_value v, char *out, size_t max) {
    int64_t len = json_text(v, out, max);
    return len >= 0 && !lc_string_has_control(out, (size_t)len);
}

/* Which of the images a base is: one of a directory here by its layers, as
 * the host's own import knows it, and one of a registry by the digest it was
 * copied by. False where the host does not say it as base ls does. */
static bool base_images(json_value base, uint64_t *images, json_value *from) {
    static char layers[BASE_IMAGE_TEXT_MAX], text[1024];
    json_value list;
    json_item item;
    size_t at = 0;
    bool cut = false;
    *images = 0;
    layers[0] = '\0';
    if (json_at(base, "/layers", &list) != 1 || json_kind_of(list) != JSON_ARRAY)
        return false;
    for (bool more = json_first(list, &item); more; more = json_next(&item)) {
        if (!item_text_at(item.value, text, sizeof(text)))
            return false;
        at = str_append(layers, at, text, sizeof(layers), &cut);
        at = str_append(layers, at, "\n", sizeof(layers), &cut);
    }
    int exported = member_text(base, "/layer", text, sizeof(text) - 1);
    if (cut || exported < 0)
        return false;
    if (exported)
        text[lc_string_length(text) + 1] = '\0', text[lc_string_length(text)] = '\n';
    for (int i = 0; i < fleet_nimages; i++)
        if (!fleet_images[i].digest && (streq(layers, fleet_images[i].layers) || (exported && streq(text, fleet_images[i].layers))))
            *images |= (uint64_t)1 << i;
    if (json_at(base, "/from", &list) != 1 || json_kind_of(list) != JSON_ARRAY)
        return false;
    for (bool more = json_first(list, &item); more; more = json_next(&item)) {
        const char *digest;
        if (!item_text_at(item.value, text, sizeof(text)) || image_reference(text, &digest))
            return false;
        *from = item.value;
        for (int i = 0; i < fleet_nimages; i++)
            if (fleet_images[i].digest && streq(digest, fleet_images[i].digest))
                *images |= (uint64_t)1 << i;
    }
    return true;
}

/* The boxes that are of a base that fleet apply brought, each to that base:
 * those that overlay it, and the copies, which would not be known for what
 * they are without it. False where the host does not say it as base ls does. */
static bool base_boxes(json_value base, int at) {
    json_value list;
    json_item item;
    char name[NAME_MAX_LEN + 1];
    if (json_at(base, "/fleet", &list) != 1)
        return true;            /* a lightbox that marks none */
    if (!member_flag(base, "/fleet", &bases_there[at].fleet))
        return false;
    static const char *const of[] = { "/containers", "/copies" };
    for (size_t i = 0; bases_there[at].fleet && i < sizeof(of) / sizeof(of[0]); i++) {
        if (json_at(base, of[i], &list) != 1 || json_kind_of(list) != JSON_ARRAY)
            return false;
        for (bool more = json_first(list, &item); more; more = json_next(&item)) {
            if (!item_text_at(item.value, name, sizeof(name)) || !name_is_valid(name))
                return false;
            struct listed *l = listed_of(name);
            if (l)
                l->base = at;
            else
                bases_there[at].used = true;
        }
    }
    return true;
}

/* Has the file a box of an image on this host? */
static bool host_has_images(int h) {
    for (int b = 0; b < fleet_nboxes; b++)
        if (fleet_boxes[b].image >= 0 && (fleet_boxes[b].hosts & ((uint64_t)1 << h)))
            return true;
    return false;
}

/* A host that did not answer with its bases: one whose lightbox is too old to
 * say them has none of fleet apply's, and is no less planned for where the
 * file has no image for it. Otherwise false, once said. */
static bool bases_refused(int h, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[h];
    static const char unknown[] = "Error: unknown option: --json";
    bool old = false;
    for (size_t i = 0; i < a->said_len && !old; i++)
        old = (i == 0 || a->said[i - 1] == '\n') && lc_string_starts_with(a->said + i, a->said_len - i, unknown, sizeof(unknown) - 1);
    if (!old)
        return answer_refused(host, "base ls", a->status ? "failed:" : "does not answer with its list of bases", a);
    if (!host_has_images(h))
        return true;
    (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, ": the lightbox there is older than 0.13.0, and does not"
                        " say which images it has: a box there has rootfs or base, and no image");
    return false;
}

/* What base ls --json says, into bases_there and image_bases; and where a
 * host is planned for, whose boxes are in listed, which boxes are of which.
 * False when it is no such list, once said. */
static bool bases_read(int h, const char *text, size_t len, bool plans, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[h];
    json_value root;
    json_refusal why;
    nbases_there = 0;
    if (json_check(text, len, &root, &why) != 0 || json_kind_of(root) != JSON_ARRAY)
        return answer_refused(host, "base ls --json", "does not answer with its list of bases", a);
    json_item item;
    for (bool more = json_first(root, &item); more; more = json_next(&item)) {
        if (nbases_there == MAX_LISTED)
            return answer_refused(host, "base ls --json", "lists more bases than lightbox reads", a);
        int at = nbases_there;
        char *id = bases_there[at].id;
        uint64_t *images = &bases_there[at].images;
        bases_there[at].fleet = bases_there[at].used = false;
        bases_there[at].from = (json_value){ 0 };
        if (member_text(item.value, "/id", id, BASE_ID_TEXT) != 1 || !base_id_ok(id) ||
            !base_images(item.value, images, &bases_there[at].from) || (plans && !base_boxes(item.value, at)))
            return answer_refused(host, "base ls --json", "does not answer with its list of bases", a);
        for (int i = 0; i < fleet_nimages; i++)
            if ((*images & ((uint64_t)1 << i)) && !image_bases[h][i][0])
                (void)str_copy(image_bases[h][i], id, BASE_ID_TEXT);
        nbases_there++;
    }
    return true;
}

/* The same asked again, once an image was copied */
static bool host_bases(int h, struct command *c, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[h];
    c->at = 0;
    c->cut = false;
    command_lightbox(c, host);
    command_word(c, "base");
    command_word(c, "ls");
    command_word(c, "--json");
    if (!host_ask(host, c->text, NULL, a))
        return false;
    return a->status == 0 ? bases_read(h, a->out, a->out_len, false, a) : bases_refused(h, a) && false;
}

/* Is a base of the host's this image? -1: the host has no such base, as base
 * rm takes one that boxes are copies of. */
static int base_is(const char *id, int img) {
    for (int i = 0; i < nbases_there; i++)
        if (streq(bases_there[i].id, id))
            return (bases_there[i].images & ((uint64_t)1 << img)) != 0;
    return -1;
}

/* The image of a box to be made, which its host has not: said before the box
 * is, and once for all the boxes that name it. */
static void plan_image(int h, const struct fleet_box *box) {
    static uint64_t planned[FLEET_HOSTS_MAX];
    if (box->image < 0 || image_bases[h][box->image][0] || (planned[h] & ((uint64_t)1 << box->image)))
        return;
    planned[h] |= (uint64_t)1 << box->image;
    const struct fleet_image *img = &fleet_images[box->image];
    char why[96];
    if (img->digest) {
        (void)str_copy(why, "not there: its skopeo copies it", sizeof(why));
    } else {
        uint64_t size = 0;
        for (int i = 0; i < img->here.nlayers; i++)
            size += img->here.layers[i].size;
        bool large = size >= 10000000;
        size = large ? (size + 999999) / 1000000 : (size + 999) / 1000;
        (void)LC_FORMAT(why, sizeof(why), "not there: ", size, large ? " MB" : " KB", " are sent");
    }
    plan_line(PLAN_COPY, img->given, why, "");
    step_add(h, DO_COPY, NULL, "", false, "")->image = img;
}

/* Is the box up, or about to be by its own monitor? */
static bool state_is_up(const char *state) {
    return streq(state, "running") || streq(state, "restarting");
}

static void plan_box(int h, const struct fleet_box *box, struct listed *l) {
    const struct fleet_host *host = &fleet_hosts[h];
    if (!l) {
        const char *rootfs = box_given(box, "rootfs");
        verdict_of(box->image >= 0 ? fleet_images[box->image].given : rootfs ? rootfs : box_given(box, "base"));
        plan_image(h, box);
        plan_line(PLAN_CREATE, box->name, "", "");
        step_add(h, DO_CREATE | DO_START, box, box->name, false, "");
        return;
    }
    if (streq(l->state, "creating")) {
        plan_image(h, box);
        l->leaves = true;
        plan_line(PLAN_REMAKE, box->name, "", "its create never finished");
        step_add(h, DO_REMAKE, box, box->name, false, "");
        return;
    }
    static struct box_there there;
    static create_request wanted;
    static struct difference d;
    json_value v;
    if (!l->inspected || !inspected_box(l->inspected, l->inspected_len, &v)) {
        plan_line(PLAN_UNKNOWN, box->name, "", "its configuration cannot be read there");
        return;
    }
    const char *missing = box_read(v, &there);
    if (missing) {
        char text[128];
        (void)LC_FORMAT(text, sizeof(text), "inspect there does not say its ", missing,
                        " as 0.12.0 and later do");
        plan_line(PLAN_UNKNOWN, box->name, text, "");
        return;
    }
    box_request(box, &wanted);
    if (box->image >= 0)
        wanted.base_id = NULL;      /* held to the image below, which more than one base may be */
    box_compare(&there, &wanted, &d);
    const char *of = base_of(&there.config);
    int is = box->image < 0 ? 1 : of[0] ? base_is(of, box->image) : -1;
    verdict_of(box->image >= 0 && is == 1 ? fleet_images[box->image].given : there.source[0] == '/' ? there.source : of);
    bool image_alone = false;
    if (is == 0) {
        image_alone = !d.remake && !d.update;
        differs(&d, "image", of, fleet_images[box->image].given, false);
    }
    bool up = state_is_up(there.state);
    char start[48] = "";
    if (!up)
        (void)LC_FORMAT(start, sizeof(start), d.update ? "; start, as it is " : "it is ", there.state);
    if (d.remake)
        plan_image(h, box);
    if (d.remake)
        plan_line(PLAN_REMAKE, box->name, d.why, "");
    else if (d.update)
        plan_line(PLAN_UPDATE, box->name, d.why, start);
    else
        plan_line(up ? PLAN_SAME : PLAN_START, box->name, "", start);
    /* one made again keeps the address it has where the file gives none:
     * the rules of the boxes linked to it name that */
    if (d.remake) {
        struct step *s = step_add(h, DO_REMAKE, box, box->name, up, wanted.cfg.net == NET_NONE ? "" : there.ip);
        s->loses = l->leaves = true;
        if (image_alone)
            (void)str_copy(s->base, of, sizeof(s->base));
    } else if (d.update || !up)
        step_add(h, (d.update ? DO_UPDATE : 0) | (up ? 0 : DO_START), box, box->name, up, "");
    if (wanted.rootfs && !there.source[0] && streq(there.storage, "overlay"))
        (void)LC_PRINT_LINE(STDERR, "Note: ", host->name, ": inspect there does not say the base of ", box->name,
                            ", which 0.13.0 and later do: its rootfs is not compared");
    /* A copy of a rootfs, one that was made before 0.13.0, or one of a base
     * that was removed since: said, as a change of it would go unseen. */
    const char *unknown = is < 0 ? "image" : wanted.base_id && !of[0] ? "base" :
                          wanted.rootfs && streq(there.storage, "copy") ? "rootfs" : NULL;
    if (unknown && !d.remake)
        (void)LC_PRINT_LINE(STDERR, "Note: ", host->name, ": ", box->name, " is a copy, and what it was made of is not"
                            " on record there: its ", unknown, " is not compared");
}

/* A box of the host's that the file does not name. With --prune it goes, but
 * for one of a run, which goes with that; one that is being created, by
 * somebody or by a create that was killed; and one whose name a command
 * would take for an option. */
static void plan_other(int h, struct listed *l) {
    const char *left = !fleet_prunes ? "not in the file, and left as it is" :
                       run_box_name(l->name) ? "the box of a run, which removes it" :
                       streq(l->state, "creating") ? "not in the file, and left: its create has not finished" :
                       l->name[0] == '-' ? "not in the file, and left: its name begins with a dash" : NULL;
    plan_line(left ? PLAN_OTHER : PLAN_REMOVE, l->name, "", left ? left : "not in the file");
    if (!left) {
        l->leaves = true;
        step_add(h, DO_REMOVE, NULL, l->name, state_is_up(l->state), "");
    }
}

/* Is a base one that the file has a box of on this host, as far as is known
 * before its images are copied, or after? */
static bool base_in_file(int h, const char *id) {
    for (int b = 0; b < fleet_nboxes; b++) {
        const struct fleet_box *box = &fleet_boxes[b];
        if (!(box->hosts & ((uint64_t)1 << h)))
            continue;
        const char *of = box->image >= 0 ? image_bases[h][box->image] : box_given(box, "base");
        if (of && streq(of, id))
            return true;
    }
    return false;
}

/*
 * The images that fleet apply brought here, and that no box is of once the
 * plan is done: each new image of a box leaves the one before it, and a host
 * fills with them. They are always said, and removed with --prune-images
 * alone. An image that somebody imported by hand is not one of them, and one
 * that a box is a copy of is kept: without it the box is not known for what
 * it is of, and a new image of it would go unseen.
 */
static void plan_unused(int h) {
    for (int i = 0; i < nbases_there; i++) {
        bool used = !bases_there[i].fleet || bases_there[i].used || base_in_file(h, bases_there[i].id);
        for (int l = 0; l < nlisted && !used; l++)
            used = listed[l].base == i && !listed[l].leaves;
        if (used)
            continue;
        char from[1024] = "";
        if (bases_there[i].from.text && json_text(bases_there[i].from, from, sizeof(from)) < 0)
            from[0] = '\0';
        plan_line(fleet_prunes_images ? PLAN_PRUNE : PLAN_UNUSED, bases_there[i].id, from[0] ? from : "an image that was sent",
                  ", which no box is of");
        if (fleet_prunes_images)
            step_add(h, DO_PRUNE, NULL, bases_there[i].id, false, "");
    }
}

/*
 * A host that an image of a registry's is to be copied to copies it with its
 * own skopeo (ROADMAP H.8): asked whether that runs, once and before
 * anything is changed on any host, as the copy is asked for, so that a host
 * without it fails the plan and not the middle of an apply. A host that is
 * sent its images through ssh, or copies none, is not asked.
 */
static bool host_runs_skopeo(int h, int from, struct command *c, struct answer *a) {
    const struct fleet_image *first = NULL;
    for (int i = from; i < nsteps && !first; i++)
        if (steps[i].host == h && (steps[i].todo & DO_COPY) && steps[i].image->digest)
            first = steps[i].image;
    if (!first)
        return true;
    const struct fleet_host *host = &fleet_hosts[h];
    c->at = 0;
    c->cut = false;
    command_word(c, "skopeo");
    command_word(c, "--version");
    if (!host_ask(host, c->text, NULL, a))
        return false;
    if (a->status == 0)
        return true;
    (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, ": skopeo does not run there, which copies ", first->given,
                        " there:");
    print_said(host, a);
    (void)LC_PRINT_LINE(STDERR, "  Install skopeo on ", host->name, " for the account ssh is for, or give the image as a"
                        " directory here, which fleet apply sends through ssh");
    return false;
}

static bool plan_host(int h, struct command *c, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[h];
    at_host = h;
    int first_step = nsteps;
    if (!host_list(host, c, a))
        return false;
    nbases_there = 0;
    for (int b = 0; b < fleet_nboxes; b++) {
        struct listed *l = fleet_boxes[b].hosts & ((uint64_t)1 << h) ? listed_of(fleet_boxes[b].name) : NULL;
        if (l)
            l->of_fleet = true;
    }
    if (!host_inspect(h, c, a))
        return false;
    print_str(STDOUT, host->name);
    if (!streq(host->name, host->target)) {
        print_str(STDOUT, " (");
        print_str(STDOUT, host->target);
        print_str(STDOUT, ")");
    }
    lc_print_char(STDOUT, '\n');
    int unknown = plan_counts[PLAN_UNKNOWN];
    for (int b = 0; b < fleet_nboxes; b++)
        if (fleet_boxes[b].hosts & ((uint64_t)1 << h))
            plan_box(h, &fleet_boxes[b], listed_of(fleet_boxes[b].name));
    for (int i = 0; i < nlisted; i++)
        if (!listed[i].of_fleet)
            plan_other(h, &listed[i]);
    plan_unused(h);
    if (unknown != plan_counts[PLAN_UNKNOWN]) {
        print_said(host, a);
        return false;
    }
    return host_runs_skopeo(h, first_step, c, a);
}

/* ─── fleet ls ──────────────────────────────────────────────────────────── */

/* A column of a line of ls, padded to its width, and a space at least */
static void ls_column(const char *text, size_t width) {
    size_t len = lc_string_length(text);
    print_safe(STDOUT, text, len);
    do lc_print_char(STDOUT, ' '); while (++len < width);
}

/* What the file says of a box, as a word */
static const char *ls_word(int kind) {
    return kind == PLAN_CREATE ? "missing" : plan_words[kind];
}

/* A box's line, or its object in the JSON; "-" is none */
static void ls_box(bool json, const char *name, const char *state, const char *ip, int kind) {
    if (!json) {
        print_str(STDOUT, "  ");
        ls_column(name, 22);
        ls_column(state, 12);
        ls_column(ip, 17);
        ls_column(verdict.of, 24);
        print_str(STDOUT, ls_word(kind));
        if (verdict.why[0] && kind != PLAN_OTHER) {
            print_str(STDOUT, ": ");
            print_safe(STDOUT, verdict.why, lc_string_length(verdict.why));
        }
        lc_print_char(STDOUT, '\n');
        return;
    }
    const char *const keys[] = { "name", "status", "ip", "of" };
    const char *const values[] = { name, state, ip, verdict.of };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        json_key(keys[i], i == 0);
        if (streq(values[i], "-"))
            print_str(STDOUT, "null");
        else
            json_string(values[i]);
    }
    json_key("file", false);
    json_string(ls_word(kind));
    json_key("why", false);
    json_string(kind == PLAN_OTHER ? "" : verdict.why);
}

/*
 * Each box of a host, the file's and the others, with what the file says of
 * it, as plan says it: the same questions, and nothing changed or written in
 * the host's audit log. False when the host does not answer, once said.
 */
static bool list_host(int h, bool json, struct command *c, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[h];
    at_host = h;
    if (json) {
        print_str(STDOUT, h ? ",{" : "{");
        json_key("host", true);
        json_string(host->name);
        json_key("target", false);
        json_string(host->target);
    } else {
        print_str(STDOUT, host->name);
        if (!streq(host->name, host->target)) {
            print_str(STDOUT, " (");
            print_str(STDOUT, host->target);
            print_str(STDOUT, ")");
        }
        lc_print_char(STDOUT, '\n');
    }
    bool listed_whole = host_list(host, c, a);
    nbases_there = 0;
    for (int b = 0; listed_whole && b < fleet_nboxes; b++) {
        struct listed *l = fleet_boxes[b].hosts & ((uint64_t)1 << h) ? listed_of(fleet_boxes[b].name) : NULL;
        if (l)
            l->of_fleet = true;
    }
    listed_whole = listed_whole && host_inspect(h, c, a);
    if (json) {
        json_key("listed", false);
        print_str(STDOUT, listed_whole ? "true" : "false");
        json_key("boxes", false);
        print_str(STDOUT, "[");
    } else if (!listed_whole) {
        print_str(STDOUT, "  not listed, as said above\n");
    } else {
        print_str(STDOUT, "  ");
        static const struct { const char *head; size_t width; } heads[] = {
            { "NAME", 22 }, { "STATUS", 12 }, { "IP", 17 }, { "OF", 24 },
        };
        for (size_t i = 0; i < sizeof(heads) / sizeof(heads[0]); i++)
            ls_column(heads[i].head, heads[i].width);
        print_str(STDOUT, "FILE\n");
    }
    int n = 0;
    for (int b = 0; listed_whole && b < fleet_nboxes; b++) {
        const struct fleet_box *box = &fleet_boxes[b];
        if (!(box->hosts & ((uint64_t)1 << h)))
            continue;
        struct listed *l = listed_of(box->name);
        verdict.kind = PLAN_UNKNOWN;
        verdict.why[0] = '\0';
        (void)str_copy(verdict.of, "-", sizeof(verdict.of));
        plan_box(h, box, l);
        if (json)
            print_str(STDOUT, n++ ? ",{" : "{");
        ls_box(json, box->name, l ? l->state : "-", l ? l->ip : "-", verdict.kind);
        if (json)
            print_str(STDOUT, "}");
    }
    for (int i = 0; listed_whole && i < nlisted; i++) {
        if (listed[i].of_fleet)
            continue;
        static char from[1024];
        int at = listed[i].base;
        verdict.why[0] = '\0';
        if (at < 0 || !bases_there[at].from.text || json_text(bases_there[at].from, from, sizeof(from)) < 0)
            (void)str_copy(from, at < 0 ? "-" : bases_there[at].id, sizeof(from));
        (void)str_copy(verdict.of, from, sizeof(verdict.of));
        if (json)
            print_str(STDOUT, n++ ? ",{" : "{");
        ls_box(json, listed[i].name, listed[i].state, listed[i].ip, PLAN_OTHER);
        if (json)
            print_str(STDOUT, "}");
    }
    if (json)
        print_str(STDOUT, "]}");
    return listed_whole;
}

static void fleet_ls(bool json, struct command *c, struct answer *a) {
    fleet_lists = true;
    int failed = 0;
    if (json)
        print_str(STDOUT, "[");
    for (int h = 0; h < fleet_nhosts; h++)
        if (!list_host(h, json, c, a))
            failed++;
    if (json)
        print_str(STDOUT, "]\n");
    if (failed) {
        (void)LC_PRINT_LINE(STDERR, "Error: ", failed, " of ", fleet_nhosts, fleet_nhosts == 1 ? " host" : " hosts",
                            " could not be listed");
        lc_kernel_exit(failure_status);
    }
}

/* ─── fleet apply ───────────────────────────────────────────────────────── */

enum change { CHANGE_CHECK, CHANGE_CREATE, CHANGE_START, CHANGE_STOP, CHANGE_REMOVE, CHANGE_UPDATE };
static const struct { const char *command, *done; } change_words[] = {
    [CHANGE_CHECK] = { "create", NULL }, [CHANGE_CREATE] = { "create", "created" }, [CHANGE_START] = { "start", "started" },
    [CHANGE_STOP] = { "stop", "stopped" }, [CHANGE_REMOVE] = { "rm", "removed" }, [CHANGE_UPDATE] = { "update", "updated" },
};

/* create's words for a box after its name: its address, the one it has where
 * the file gives none, and its options */
static void command_create(struct command *c, const struct step *s) {
    if (s->box->address)
        command_word(c, s->box->address);
    else if (s->ip[0])
        command_word(c, s->ip);
    const char *option, *value;
    for (size_t l = 0; box_option(s->box, &l, &option, &value); ) {
        command_word(c, option);
        if (value)
            command_word(c, value);
    }
}

/* One command of lightbox's on a box of a host, said when it is done; false
 * when it is not, once that is said. */
static bool change(enum change what, const struct step *s, struct command *c, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[s->host];
    at_host = s->host;
    c->at = 0;
    c->cut = false;
    command_lightbox(c, host);
    if (what == CHANGE_CHECK)
        command_word(c, "--check");
    command_word(c, change_words[what].command);
    command_word(c, s->name);
    if (what == CHANGE_CHECK || what == CHANGE_CREATE)
        command_create(c, s);
    if (what == CHANGE_REMOVE)
        command_word(c, "-f");
    static const char *const limits[][2] = { { "mem", "--mem" }, { "pids", "--pids" }, { "cpu", "--cpu" } };
    for (size_t i = 0; what == CHANGE_UPDATE && i < sizeof(limits) / sizeof(limits[0]); i++) {
        const char *value = box_given(s->box, limits[i][0]);
        if (value) {
            command_word(c, limits[i][1]);
            command_word(c, value);
        }
    }
    if (c->cut)
        die2("Error: the options of this box do not fit in one command: ", s->name);
    if (!host_ask(host, c->text, NULL, a)) {
        if (what != CHANGE_CHECK)
            (void)LC_PRINT_LINE(STDERR, "Error: whether ", s->name, " was ", change_words[what].done, " on ", host->name,
                                " is not known here; fleet plan asks it again");
        return false;
    }
    if (a->status != 0) {
        /* a box that ended by itself meanwhile is no longer there to stop,
         * and the rm -f that comes next ends one that did not stop */
        if (what == CHANGE_STOP)
            return true;
        char command[NAME_MAX_LEN + 32];
        (void)LC_FORMAT(command, sizeof(command), what == CHANGE_CHECK ? "--check " : "", change_words[what].command, " ", s->name);
        return answer_refused(host, command, "failed:", a);
    }
    print_said(host, a);        /* a warning of one that was done */
    if (change_words[what].done)
        (void)LC_PRINT_LINE(STDOUT, host->name, ": ", s->name, " ", change_words[what].done);
    return true;
}

/* A box and the files of its own, gone from its host: asked to stop first,
 * where it runs, as rm -f kills it */
static bool remove_box(const struct step *s, struct command *c, struct answer *a) {
    return (!s->up || change(CHANGE_STOP, s, c, a)) && change(CHANGE_REMOVE, s, c, a);
}

/*
 * An image onto a host, as a base of it. One in a directory here is sent
 * through ssh, and read by the base import there, held to the digest it has
 * here. One in a registry is copied by the skopeo of the host, as the account
 * ssh is for and with the passwords that has for registries, into a directory
 * that goes again, and then imported: skopeo holds what the registry answers
 * to the digest, which may name an index of several architectures, and takes
 * the host's. The shell that does it is given the words of it as arguments,
 * and reads none of them. It ends with COPY_NO_DIRECTORY where it has no
 * directory, and with COPY_SKOPEO_FAILED where skopeo did not copy, so that
 * what failed is said as what it is (ROADMAP H.8): sudo and lightbox end with
 * 1 when they fail, and ssh with 255.
 */
#define COPY_SKOPEO_FAILED 3
#define COPY_NO_DIRECTORY  4
static bool copy_image(const struct step *s, struct command *c, struct answer *a) {
    static const char script[] =
        "d=$(mktemp -d /var/tmp/lightbox.XXXXXX) || exit " STRINGIFY(COPY_NO_DIRECTORY) "; r=$1; shift; "
        "if skopeo copy --quiet \"$r\" \"oci:$d/image\"; then \"$@\" \"$d/image\" --from \"$r\"; s=$?; "
        "else s=" STRINGIFY(COPY_SKOPEO_FAILED) "; fi; rm -rf \"$d\"; exit $s";
    const struct fleet_host *host = &fleet_hosts[s->host];
    const struct fleet_image *img = s->image;
    const char *base = image_bases[s->host][img - fleet_images];
    (void)LC_PRINT_LINE(STDOUT, host->name, ": copying ", img->given);
    c->at = 0;
    c->cut = false;
    if (img->digest) {
        command_word(c, "sh");
        command_word(c, "-c");
        command_word(c, script);
        command_word(c, "sh");
        command_word(c, img->given);
    }
    lightbox_words(c, host);
    command_word(c, "base");
    command_word(c, "import");
    if (!img->digest) {
        char digest[8 + LC_SHA256_HEX];
        (void)LC_FORMAT(digest, sizeof(digest), "sha256:", img->here.manifest);
        command_word(c, "-");
        command_word(c, "--digest");
        command_word(c, digest);
    }
    if (c->cut)
        die2("Error: the copy of this image does not fit in one command: ", img->given);
    if (!host_ask(host, c->text, img->digest ? NULL : &img->here, a)) {
        (void)LC_PRINT_LINE(STDERR, "Error: whether ", img->given, " was copied to ", host->name,
                            " is not known here; fleet plan asks it again");
        return false;
    }
    if (img->digest && (a->status == COPY_SKOPEO_FAILED || a->status == COPY_NO_DIRECTORY)) {
        if (a->status == COPY_SKOPEO_FAILED)
            (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, ": skopeo there did not copy ", img->given, ":");
        else
            (void)LC_PRINT_LINE(STDERR, "Error: ", host->name, ": no directory to copy ", img->given,
                                " into could be made in /var/tmp there:");
        print_said(host, a);
        return false;
    }
    if (a->status != 0)
        return answer_refused(host, "base import", "failed:", a);
    print_said(host, a);
    if (!host_bases(s->host, c, a))
        return false;
    if (!base[0])
        return answer_refused(host, "base ls", "does not list the image that was copied", a);
    (void)LC_PRINT_LINE(STDOUT, host->name, ": ", img->given, " copied, as the base ", base);
    return true;
}

/* An image off a host. base rm there leaves one that a box overlays, and one
 * that somebody imported by hand since the plan was made. */
static bool prune_image(const struct step *s, struct command *c, struct answer *a) {
    const struct fleet_host *host = &fleet_hosts[s->host];
    if (base_in_file(s->host, s->name)) {       /* as an image that was copied turned out to be it */
        (void)LC_PRINT_LINE(STDOUT, host->name, ": the base ", s->name, " is of an image of the file, and stays");
        return true;
    }
    c->at = 0;
    c->cut = false;
    command_lightbox(c, host);
    command_word(c, "base");
    command_word(c, "rm");
    command_word(c, s->name);
    if (!host_ask(host, c->text, NULL, a)) {
        (void)LC_PRINT_LINE(STDERR, "Error: whether the base ", s->name, " was removed on ", host->name,
                            " is not known here; fleet plan asks it again");
        return false;
    }
    if (a->status != 0)
        return answer_refused(host, "base rm", "failed:", a);
    print_said(host, a);
    (void)LC_PRINT_LINE(STDOUT, host->name, ": the base ", s->name, " removed");
    return true;
}

static bool step_do(struct step *s, int what, struct command *c, struct answer *a) {
    bool done = false;
    switch (what) {
        case DO_PRUNE:  done = prune_image(s, c, a); break;
        case DO_COPY:   done = copy_image(s, c, a); break;
        case DO_REMOVE: done = remove_box(s, c, a); break;
        case DO_CREATE: done = change(CHANGE_CREATE, s, c, a); break;
        case DO_UPDATE: done = change(CHANGE_UPDATE, s, c, a); break;
        case DO_START:  done = change(CHANGE_START, s, c, a); break;
        case DO_REMAKE:
            /* the image that was copied may be the base it has, by another
             * name: its files then stay */
            if (s->base[0] && streq(s->base, image_bases[s->host][s->box->image])) {
                (void)LC_PRINT_LINE(STDOUT, fleet_hosts[s->host].name, ": ", s->name, " is of that image already, and stays");
                s->todo = s->up ? 0 : DO_START;
                return true;
            }
            /* the host says that it can make the new one while the old one
             * still runs: what the file has wrong takes no box down */
            if (!change(CHANGE_CHECK, s, c, a) || !remove_box(s, c, a))
                return false;
            s->todo = DO_CREATE | DO_START;
            if (!change(CHANGE_CREATE, s, c, a))
                return false;
            s->todo = what = DO_START;
            done = change(CHANGE_START, s, c, a);
            break;
    }
    if (done)
        s->todo &= ~what;
    return done;
}

/* How many boxes the plan makes again that have files to lose. One whose
 * create never finished has none, and is made again with no flag. */
static int boxes_that_lose(void) {
    int count = 0;
    for (int i = 0; i < nsteps; i++)
        count += steps[i].loses;
    return count;
}

/* Host by host, in the file's order, and a box at a time: what the plan
 * says, up to the first that fails. A change of a line in the file may be all
 * that takes the files a box has written, which nothing brings back: without
 * --remake that is refused, before anything is changed on any host, and not
 * passed over, which would leave the hosts with half of what the file says. */
static void fleet_apply(struct command *c, struct answer *a) {
    if (boxes_that_lose() && !fleet_remakes) {
        print_str(STDERR, "Error: these boxes would be made again, and what was written in them lost, but for their volumes:\n");
        for (int i = 0; i < nsteps; i++)
            if (steps[i].loses)
                (void)LC_PRINT_LINE(STDERR, "  ", fleet_hosts[steps[i].host].name, ": ", steps[i].name);
        die("Nothing was changed on any host. With --remake, fleet apply makes them again");
    }
    bool whole = true;
    for (int h = 0; h < fleet_nhosts && whole; h++)
        for (size_t w = 0; w < STEP_WORDS && whole; w++)
            for (int i = 0; i < nsteps && whole; i++)
                if (steps[i].host == h && (steps[i].todo & step_words[w].what))
                    whole = step_do(&steps[i], step_words[w].what, c, a);
    if (whole) {
        print_str(STDOUT, nsteps ? "Applied: the hosts have the boxes of the file\n"
                                 : "Nothing to change: the hosts have the boxes of the file\n");
        return;
    }
    print_str(STDERR, "Error: fleet apply stops at the first failure. What is left to do:\n");
    for (int i = 0; i < nsteps; i++)
        for (size_t w = 0; w < STEP_WORDS; w++)
            if (steps[i].todo & step_words[w].what)
                (void)LC_PRINT_LINE(STDERR, "  ", fleet_hosts[steps[i].host].name, ": ", step_words[w].word, " ",
                                    steps[i].image ? steps[i].image->given : steps[i].name);
    lc_kernel_exit(failure_status);
}

/* ─── fleet exec and fleet logs ─────────────────────────────────────────── */

/*
 * What a box writes, on a line with its host's name in front (ROADMAP H.7).
 * A container wrote it, so nothing of it reaches the caller's terminal as a
 * control: printable ASCII, a tab and UTF-8 of a character from U+00A0 on
 * are as they are, and every other byte is \xNN, C1's controls among them,
 * which some terminals obey as ESC's. A line is held to STREAM_LINE_MAX
 * bytes; one longer is cut there, and said to be.
 */
#define STREAM_LINE_MAX 8192

struct stream {
    const char *host;
    int32_t     fd;             /* where its lines go */
    char        line[STREAM_LINE_MAX];
    size_t      len;
    bool        cut;            /* the rest of the line is passed over */
};

/* How many bytes of UTF-8 a character of U+00A0 and later is, at text: 0
 * for anything else, an overlong form and a surrogate among it */
static size_t text_character(const unsigned char *t, size_t left) {
    unsigned char c = t[0];
    size_t n = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
    if (n == 0 || n > left)
        return 0;
    for (size_t i = 1; i < n; i++)
        if (t[i] < 0x80 || t[i] > 0xbf)
            return 0;
    if ((c == 0xc2 && t[1] < 0xa0) || (c == 0xe0 && t[1] < 0xa0) || (c == 0xed && t[1] > 0x9f) ||
        (c == 0xf0 && t[1] < 0x90) || (c == 0xf4 && t[1] > 0x8f))
        return 0;
    return n;
}

static void stream_print(const struct stream *s, const char *more) {
    static const char hex[] = "0123456789abcdef";
    char out[512];
    size_t n = 0;
    print_str(s->fd, s->host);
    print_str(s->fd, ": ");
    const unsigned char *t = (const unsigned char *)s->line;
    for (size_t i = 0; i < s->len; ) {
        size_t k = t[i] == '\t' || (t[i] >= 0x20 && t[i] <= 0x7e) ? 1 : text_character(t + i, s->len - i);
        if (n + 4 > sizeof(out)) {
            lc_print_string(s->fd, out, n);
            n = 0;
        }
        if (k) {
            lc_bytes_copy(out + n, t + i, k);
            n += k;
            i += k;
        } else {
            out[n++] = '\\';
            out[n++] = 'x';
            out[n++] = hex[t[i] >> 4];
            out[n++] = hex[t[i] & 0xf];
            i++;
        }
    }
    lc_print_string(s->fd, out, n);
    print_str(s->fd, more);
    lc_print_char(s->fd, '\n');
}

static void stream_add(struct stream *s, const char *chunk, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (chunk[i] == '\n') {
            if (!s->cut)
                stream_print(s, "");
            s->len = 0;
            s->cut = false;
        } else if (s->cut) {
            continue;
        } else if (s->len == sizeof(s->line)) {
            stream_print(s, " [cut: the line is longer than " STRINGIFY(STREAM_LINE_MAX) " bytes]");
            s->cut = true;
        } else {
            s->line[s->len++] = chunk[i];
        }
    }
}

/*
 * A command on a host, whose standard output and error come here a line at
 * a time, as they come, each with the host's name, and are not held whole as
 * an answer of host_ask's is. Its standard input is empty and it has no
 * terminal, as every command of fleet's. ssh's status: the command's there,
 * or 255 for ssh's own failure, which is said.
 */
static int host_stream(const struct fleet_host *host, const char *command) {
    const char *argv[SSH_WORDS_MAX];
    ssh_words(host, command, false, argv);
    int32_t out[2], said[2];
    if (lc_kernel_create_pipe(out, O_CLOEXEC) < 0 || lc_kernel_create_pipe(said, O_CLOEXEC) < 0)
        die("Error: cannot make a pipe for ssh");
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0)
        die("Error: cannot start ssh: no process can be made");
    if (pid == 0) {
        uint64_t no_signals = 0;
        lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);
        lc_sysret in = lc_kernel_open_file("/dev/null", O_RDONLY | O_CLOEXEC, 0);
        if (in < 0 || lc_kernel_duplicate_fd((int32_t)in, STDIN, 0) < 0 ||
            lc_kernel_duplicate_fd(out[1], STDOUT, 0) < 0 || lc_kernel_duplicate_fd(said[1], STDERR, 0) < 0)
            lc_kernel_exit(255);
        (void)exec_program(fleet_ssh, argv, (const char *const *)(uintptr_t)fleet_env);
        print_str(STDERR, "ssh cannot be executed\n");
        lc_kernel_exit(255);
    }
    lc_kernel_close_file(out[1]);
    lc_kernel_close_file(said[1]);
    static struct stream streams[2];
    streams[0] = (struct stream){ .host = host->name, .fd = STDOUT };
    streams[1] = (struct stream){ .host = host->name, .fd = STDERR };
    int32_t from[2] = { out[0], said[0] };
    while (from[0] >= 0 || from[1] >= 0) {
        lc_pollfd fds[2] = { { .fd = from[0], .events = POLLIN, .revents = 0 },
                             { .fd = from[1], .events = POLLIN, .revents = 0 } };
        lc_sysret ready = lc_kernel_ppoll(fds, 2, NULL, NULL, 0);
        if (ready == -LC_ERR_INTR)
            continue;
        if (ready < 0)
            die("Error: cannot wait for ssh");
        for (int i = 0; i < 2; i++) {
            if (!fds[i].revents)
                continue;
            char chunk[4096];
            lc_sysret got = lc_kernel_read_retry(from[i], chunk, sizeof(chunk));
            if (got <= 0) {
                lc_kernel_close_file(from[i]);
                from[i] = -1;
                if (streams[i].len && !streams[i].cut)
                    stream_print(&streams[i], "");
                continue;
            }
            stream_add(&streams[i], chunk, (size_t)got);
        }
    }
    lc_wait_status status;
    if (wait_child((int32_t)pid, &status) < 0)
        die("Error: lost track of ssh");
    int code = lc_wait_status_exit_code(&status);
    if (code == 255) {
        say_not_reached(host);
        say_sudo();
    }
    return code;
}

/* The box of the file of that name: its index, or the end */
static int box_named(const char *name) {
    for (int b = 0; b < fleet_nboxes; b++)
        if (streq(fleet_boxes[b].name, name))
            return b;
    die2("Error: the file has no box of this name: ", name);
}

/*
 * fleet exec <file> <box> [--host <name>] [exec's options] [--] <cmd> [args...]
 * fleet logs <file> <box> [--host <name>] [--since <time>] [--timestamps] [-f]
 * On each host that the file puts the box on, one after the other, or on the
 * one of --host. exec is put in the host's audit log with fleet as its via.
 * The status: on one host, that of the command, or of logs, there; on more,
 * 0 where it was 0 on each, and the first that was not otherwise, said with
 * the hosts it was not 0 on. A host not reached is said and the others go on.
 */
static void fleet_run(bool execs, int argc, char **argv) {
    const char *usage = execs
        ? "Usage: lightbox fleet exec <file> <box> [--host <name>] [--user <name|uid[:gid]>] [--env KEY=VALUE]... "
          "[--workdir <dir>] [--timeout <duration>] [--] <cmd> [args...]"
        : "Usage: lightbox fleet logs <file> <box> [--host <name>] [--since <time>] [--timestamps] [-f]";
    if (argc < 3 || argv[1][0] == '-' || argv[2][0] == '-')
        die(usage);
    const char *file = argv[1], *box_name = argv[2], *only = NULL;
    const char *words[64];
    int nwords = 0, at = 3;
    bool follow = false;
    for (; at < argc; at++) {
        const char *opt = argv[at];
        bool value = execs ? streq(opt, "--user") || streq(opt, "-u") || streq(opt, "--env") || streq(opt, "-e") ||
                             streq(opt, "--workdir") || streq(opt, "-w") || streq(opt, "--timeout")
                           : streq(opt, "--since");
        if (streq(opt, "--host") && !only && at + 1 < argc) {
            only = argv[++at];
        } else if (value && at + 1 < argc && nwords + 2 < (int)(sizeof(words) / sizeof(words[0]))) {
            words[nwords++] = opt;
            words[nwords++] = argv[++at];
        } else if (!execs && (streq(opt, "--timestamps") || ((streq(opt, "-f") || streq(opt, "--follow")) && !follow))) {
            follow = follow || opt[1] == 'f' || streq(opt, "--follow");
            if (streq(opt, "--timestamps"))
                words[nwords++] = opt;
        } else if (execs && streq(opt, "--")) {
            at++;
            break;
        } else if (opt[0] == '-' || !execs) {
            die(usage);
        } else {
            break;
        }
    }
    if (execs && at >= argc)
        die(usage);
    if (follow && !only)
        die("Error: fleet logs -f follows the log of one host, which --host names");
    fleet_read(file);
    const struct fleet_box *box = &fleet_boxes[box_named(box_name)];
    int only_host = -1;
    if (only) {
        for (int h = 0; h < fleet_nhosts; h++)
            if (streq(fleet_hosts[h].name, only))
                only_host = h;
        if (only_host < 0 || !(box->hosts & ((uint64_t)1 << only_host)))
            die2("Error: the file puts the box on no host of this name: ", only);
    }
    ssh_find();

    static char command_text[FLEET_COMMAND_MAX];
    struct command c = { .text = command_text };
    int first_failed = 0, nhosts = 0;
    static char failed_on[1024];
    size_t failed_at = 0;
    bool cut = false;
    for (int h = 0; h < fleet_nhosts; h++) {
        if (!(box->hosts & ((uint64_t)1 << h)) || (only_host >= 0 && h != only_host))
            continue;
        const struct fleet_host *host = &fleet_hosts[h];
        c.at = 0;
        c.cut = false;
        lightbox_words(&c, host);
        if (execs) {
            command_word(&c, "--via");
            command_word(&c, "fleet");
        }
        command_word(&c, execs ? "exec" : "logs");
        command_word(&c, box->name);
        for (int i = 0; i < nwords; i++)
            command_word(&c, words[i]);
        if (follow)
            command_word(&c, "-f");
        if (execs) {
            command_word(&c, "--");
            for (int i = at; i < argc; i++)
                command_word(&c, argv[i]);
        }
        if (c.cut)
            die("Error: the command does not fit in what lightbox sends a host");
        nhosts++;
        int code = host_stream(host, c.text);
        if (code == 0)
            continue;
        if (!first_failed)
            first_failed = code;
        char status[16];
        fmt_int(status, code);
        failed_at = str_append(failed_on, failed_at, failed_at ? ", " : "", sizeof(failed_on), &cut);
        failed_at = str_append(failed_on, failed_at, host->name, sizeof(failed_on), &cut);
        failed_at = str_append(failed_on, failed_at, code == 255 ? " (not reached)" : " (", sizeof(failed_on), &cut);
        if (code != 255) {
            failed_at = str_append(failed_on, failed_at, status, sizeof(failed_on), &cut);
            failed_at = str_append(failed_on, failed_at, ")", sizeof(failed_on), &cut);
        }
    }
    if (first_failed && nhosts > 1)
        (void)LC_PRINT_LINE(STDERR, "Error: ", execs ? "the command" : "logs", " did not end with 0 on ", failed_on,
                            cut ? "..." : "");
    lc_kernel_exit(first_failed);
}

void cmd_fleet(int argc, char **argv, char **envp) {
    const char *file = NULL;
    if (argc >= 1 && (streq(argv[0], "exec") || streq(argv[0], "logs"))) {
        fleet_env = envp;
        fleet_run(streq(argv[0], "exec"), argc, argv);
    }
    bool lists = argc >= 1 && streq(argv[0], "ls"), json = false;
    bool known = argc >= 1 && (streq(argv[0], "plan") || streq(argv[0], "apply") || lists);
    for (int i = 1; i < argc && known; i++) {
        if (lists && streq(argv[i], "--json"))
            json = true;
        else if (lists && argv[i][0] == '-')
            known = false;
        else if (streq(argv[i], "--prune"))
            fleet_prunes = true;
        else if (streq(argv[i], "--prune-images"))
            fleet_prunes_images = true;
        else if (streq(argv[i], "--remake") && streq(argv[0], "apply"))
            fleet_remakes = true;
        else if (argv[i][0] == '-' || file)
            known = false;
        else
            file = argv[i];
    }
    if (!known || !file)
        die("Usage: lightbox fleet plan <file> [--prune] [--prune-images] | fleet apply <file> [--prune] [--prune-images] [--remake]"
            " | fleet ls <file> [--json]"
            " | fleet exec <file> <box> ... | fleet logs <file> <box> ...");
    fleet_applies = streq(argv[0], "apply");
    fleet_read(file);
    fleet_env = envp;
    ssh_find();

    static char command_text[FLEET_COMMAND_MAX];
    static char answer_text[FLEET_ANSWER_MAX];
    static struct answer answer = { .out = answer_text, .out_max = sizeof(answer_text) };
    struct command command = { .text = command_text };
    if (lists) {
        fleet_ls(json, &command, &answer);
        return;
    }
    int failed = 0;
    for (int h = 0; h < fleet_nhosts; h++)
        if (!plan_host(h, &command, &answer))
            failed++;

    const char *comma = "";
    for (int k = 0; k < PLAN_KINDS; k++) {
        if (!plan_counts[k])
            continue;
        print_str(STDOUT, comma[0] ? comma : "Plan: ");
        lc_print_unsigned(STDOUT, (uint64_t)plan_counts[k]);
        lc_print_char(STDOUT, ' ');
        print_str(STDOUT, plan_words[k]);
        comma = ", ";
    }
    if (comma[0])
        lc_print_char(STDOUT, '\n');
    else if (!failed)
        print_str(STDOUT, "Plan: no box in the file, and none on its hosts\n");
    if (plan_counts[PLAN_REMAKE])
        print_str(STDOUT, "A box to remake is removed with the files of its own, and created again as the file has it\n");
    if (!fleet_applies && boxes_that_lose())
        print_str(STDOUT, "fleet apply does that only with --remake\n");
    if (plan_counts[PLAN_REMOVE])
        print_str(STDOUT, "A box to remove goes with the files of its own\n");
    if (plan_counts[PLAN_UNUSED])
        print_str(STDOUT, "fleet apply removes an unused image only with --prune-images\n");
    if (failed) {
        (void)LC_PRINT_LINE(STDERR, "Error: ", failed, " of ", fleet_nhosts, fleet_nhosts == 1 ? " host" : " hosts",
                            " could not be planned for whole", fleet_applies ? ", and nothing was changed on any" : "");
        lc_kernel_exit(failure_status);
    }
    if (fleet_applies)
        fleet_apply(&command, &answer);
}
