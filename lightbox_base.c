#include "lightbox.h"

/*
 * Base snapshots: what lightbox keeps of a base root filesystem, as Docker
 * keeps its images, so that a container is an overlay of a snapshot and not
 * a copy of the base, and so that changing or removing the base afterwards
 * changes no container.
 *
 *   <lightbox_dir>/bases/<id>/rootfs   the copy, the overlay's lower layer
 *                             source   the base it was taken of, a line
 *                             taken    when: seconds and nanoseconds since 1970
 *                             layer    what it is as a layer of an image, once an
 *                                      export wrote it: its digest and its size
 *                             image    the layers of an image it was unpacked
 *                                      from, a line each, where import made it
 *                             from     the names in a registry the image was
 *                                      copied by, a line each, where base
 *                                      import was told with --from
 *                             fleet    there where fleet apply brought it,
 *                                      and nobody imported it by hand since:
 *                                      the mark of what it may remove again
 *
 * A snapshot is made in .<id>.new and renamed into place when it is whole,
 * so one that a killed command left is never taken for one, and the next
 * snapshot clears it away. The id is 12 hex digits of a hash of the source
 * and the time. An image that base import - is sent is in .image-<pid> until
 * it is unpacked, under a lock of its own.
 */

bool base_id_ok(const char *id) {
    size_t len = lc_string_length(id);
    if (len != BASE_ID_LEN)
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = id[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

void bases_dir_path(char out[MAX_PATH]) {
    path_join_or_die(out, MAX_PATH, cfg_global.lightbox_dir, "bases");
}

/* <bases>/<id>, or a file in it */
static bool base_file_path(char out[MAX_PATH], const char *id, const char *file) {
    char dir[MAX_PATH], base[MAX_PATH];
    bases_dir_path(dir);
    if (lc_path_join(base, sizeof(base), dir, id).error)
        return false;
    return file ? !lc_path_join(out, MAX_PATH, base, file).error : str_copy(out, base, MAX_PATH);
}

bool base_rootfs_path(char out[MAX_PATH], const char *id) {
    return base_id_ok(id) && base_file_path(out, id, "rootfs");
}

/* what a snapshot says of itself: its source, and when it was taken */
static bool base_read(const char *id, char source[MAX_PATH], int64_t *seconds, int64_t *nanos) {
    char path[MAX_PATH], text[64];
    if (!base_file_path(path, id, "source") || read_file(path, source, MAX_PATH) <= 0)
        return false;
    size_t len = lc_string_length(source);
    if (len && source[len - 1] == '\n')
        source[len - 1] = '\0';
    *seconds = *nanos = 0;
    if (!base_file_path(path, id, "taken") || read_file(path, text, sizeof(text)) <= 0)
        return true;
    int64_t *field = seconds;
    for (const char *p = text; *p; p++) {
        if (*p >= '0' && *p <= '9')
            *field = *field * 10 + (*p - '0');
        else if (*p == ' ' && field == seconds)
            field = nanos;
        else
            break;
    }
    return true;
}

bool base_source_read(const char *id, char source[MAX_PATH]) {
    int64_t seconds, nanos;
    return base_id_ok(id) && base_read(id, source, &seconds, &nanos);
}

/* ".<id>.new": the name of a snapshot while it is made */
static bool base_unfinished_ok(const char *name) {
    static const char suffix[] = ".new";
    char id[BASE_ID_TEXT];
    if (lc_string_length(name) != 1 + BASE_ID_LEN + sizeof(suffix) - 1 || name[0] != '.' ||
        !streq(name + 1 + BASE_ID_LEN, suffix))
        return false;
    lc_bytes_copy(id, name + 1, BASE_ID_LEN);
    id[BASE_ID_LEN] = '\0';
    return base_id_ok(id);
}

/* ".image-<pid>": an image that the base import - of that process is sent */
#define RECEIVED_PREFIX ".image-"

static bool received_ok(const char *name) {
    size_t len = lc_string_length(name), prefix = sizeof(RECEIVED_PREFIX) - 1;
    if (!lc_string_starts_with(name, len, RECEIVED_PREFIX, prefix) || len == prefix || len > prefix + 10)
        return false;
    for (size_t i = prefix; i < len; i++)
        if (name[i] < '0' || name[i] > '9')
            return false;
    return true;
}

/* The lock a base import - holds on the directory it receives an image into,
 * or a negative number where another process has it. */
static lc_sysret received_lock(const char *path) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0)
        return fd;
    lc_sysret rc = lc_kernel_flock((int32_t)fd, LOCK_EX | LOCK_NB);
    if (rc < 0) {
        lc_kernel_close_file((int32_t)fd);
        return rc;
    }
    return fd;
}

/* Those of commands that were killed: nobody holds the lock of one. An image
 * is received without the store's lock, as that takes as long as a line
 * takes; its directory is made and locked under it. */
static void received_clear(const char *dir, char names[][NAME_MAX_LEN + 1]) {
    int count = list_entries(dir, received_ok, names, MAX_LISTED, NULL);
    for (int i = 0; i < count; i++) {
        char path[MAX_PATH];
        if (lc_path_join(path, sizeof(path), dir, names[i]).error)
            continue;
        lc_sysret fd = received_lock(path);
        if (fd < 0)
            continue;
        require_rm_rf(path);
        lc_kernel_close_file((int32_t)fd);
        (void)LC_PRINT_LINE(STDOUT, "Removed an image that was not received whole, which a command that was killed left: ", path);
    }
}

/*
 * What a command that was killed while it made a snapshot left in the
 * directory of the bases: a .<id>.new with up to a base's size in it
 * (ROADMAP F.7). No later snapshot has its name, as an id is made from the
 * time, so nothing else takes it away. Every command that makes a snapshot
 * holds the store's lock until it ends, so that under the lock none is being
 * made but this process's own; without it nothing is cleared, which is where
 * there is no store yet, before setup.
 */
void bases_clear_unfinished(void) {
    if (!store_lock_held())
        return;
    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    char dir[MAX_PATH];
    bases_dir_path(dir);
    received_clear(dir, names);
    int count = list_entries(dir, base_unfinished_ok, names, MAX_LISTED, NULL);
    for (int i = 0; i < count; i++) {
        char path[MAX_PATH];
        if (lc_path_join(path, sizeof(path), dir, names[i]).error)
            continue;
        require_rm_rf(path);
        print_str(STDOUT, "Removed an unfinished base snapshot, which a command that was killed left: ");
        print_str(STDOUT, path);
        lc_print_char(STDOUT, '\n');
    }
}

static uint64_t fnv1a64(const char *text, uint64_t hash) {
    for (; *text; text++) {
        hash ^= (uint8_t)*text;
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

int base_begin(const char *source, char id[BASE_ID_TEXT], char fresh[MAX_PATH]) {
    lc_timespec now = { 0, 0 };
    lc_kernel_get_clock(LC_CLOCK_REALTIME, &now);
    /* "<seconds> <nanoseconds>\n", by hand: fmt_int is for an int */
    char taken[48];
    bool cut = false;
    size_t pos = 0;
    {
        char rev[24];
        int n = 0;
        int64_t v = now.seconds;
        do { rev[n++] = (char)('0' + v % 10); v /= 10; } while (v > 0 && n < 23);
        while (n) taken[pos++] = rev[--n];
        taken[pos++] = ' ';
        v = now.nanoseconds;
        n = 0;
        do { rev[n++] = (char)('0' + v % 10); v /= 10; } while (v > 0 && n < 23);
        while (n) taken[pos++] = rev[--n];
        taken[pos++] = '\n';
        taken[pos] = '\0';
    }
    uint64_t hash = fnv1a64(taken, fnv1a64(source, 0xcbf29ce484222325ULL));
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < BASE_ID_LEN; i++)
        id[i] = hex[(hash >> (60 - 4 * i)) & 0xf];
    id[BASE_ID_LEN] = '\0';

    char dir[MAX_PATH], name[BASE_ID_TEXT + 8], path[MAX_PATH], line[MAX_PATH + 2];
    bases_dir_path(dir);
    (void)lc_kernel_mkdirat(AT_FDCWD, dir, MODE_PRIVATE_DIR);   /* it may be there */
    bases_clear_unfinished();
    str_append(name, str_append(name, str_append(name, 0, ".", sizeof(name), &cut), id, sizeof(name), &cut),
               ".new", sizeof(name), &cut);
    if (cut || lc_path_join(fresh, MAX_PATH, dir, name).error) {
        print_str(STDERR, "Error: the path of a base snapshot is too long\n");
        return -1;
    }
    if (lc_file_exists(fresh).value)
        require_rm_rf(fresh);
    if (lc_kernel_mkdirat(AT_FDCWD, fresh, MODE_PRIVATE_DIR) < 0) {
        print_str(STDERR, "Error: cannot make a base snapshot in ");
        print_str(STDERR, dir);
        lc_print_char(STDERR, '\n');
        return -1;
    }
    str_append(line, str_append(line, 0, source, sizeof(line), &cut), "\n", sizeof(line), &cut);
    if (cut || lc_path_join(path, sizeof(path), fresh, "source").error ||
        write_text(path, line, MODE_PRIVATE_FILE, WRITE_RECORD).error ||
        lc_path_join(path, sizeof(path), fresh, "taken").error ||
        write_text(path, taken, MODE_PRIVATE_FILE, WRITE_RECORD).error) {
        print_str(STDERR, "Error: cannot record the base snapshot\n");
        require_rm_rf(fresh);
        return -1;
    }
    return 0;
}

int base_commit(const char *id, const char *fresh) {
    char dir[MAX_PATH], final[MAX_PATH];
    bases_dir_path(dir);
    if (lc_path_join(final, sizeof(final), dir, id).error || lc_kernel_renameat2(AT_FDCWD, fresh, AT_FDCWD, final, 0) < 0) {
        print_str(STDERR, "Error: cannot put the base snapshot in place\n");
        require_rm_rf(fresh);
        return -1;
    }
    return 0;
}

int base_take(const char *source, char id[BASE_ID_TEXT]) {
    char fresh[MAX_PATH];
    if (base_begin(source, id, fresh) != 0)
        return -1;

    /* what is in the base ("<base>/."), not the path: given a link to the
     * base, the snapshot would be that link. A reflink where the filesystem
     * has them, and a copy of every byte where it has not. */
    char contents[MAX_PATH + 4], rootfs[MAX_PATH];
    if (lc_path_join(contents, sizeof(contents), source, ".").error ||
        lc_path_join(rootfs, sizeof(rootfs), fresh, "rootfs").error) {
        print_str(STDERR, "Error: the path of a base snapshot is too long\n");
        require_rm_rf(fresh);
        return -1;
    }
    print_str(STDOUT, "Taking a snapshot of the base ");
    print_str(STDOUT, source);
    print_str(STDOUT, "...\n");
    const char *reflink[] = { "cp", "-a", "--reflink=auto", contents, rootfs, NULL };
    if (run_cmd_quiet(tool_path_cp(), reflink) != 0) {
        if (lc_file_exists(rootfs).value)
            require_rm_rf(rootfs);
        const char *plain[] = { "cp", "-a", contents, rootfs, NULL };
        if (run_cmd(tool_path_cp(), plain) != 0) {
            print_str(STDERR, "Error: cannot copy the base into its snapshot\n");
            require_rm_rf(fresh);
            return -1;
        }
    }
    return base_commit(id, fresh);
}

void base_discard(const char *id) {
    char path[MAX_PATH];
    if (base_id_ok(id) && base_file_path(path, id, NULL) && lc_file_exists(path).value)
        require_rm_rf(path);
}

int list_bases(char ids[][NAME_MAX_LEN + 1], int max) {
    char dir[MAX_PATH];
    bases_dir_path(dir);
    return list_entries(dir, base_id_ok, ids, max, NULL);
}

/*
 * <bases>/<id>/layer: "sha256:<digest> <size>" and a newline, what the
 * snapshot is as a layer of an image. A snapshot does not change, so that
 * what an export found once holds: an import knows by it a base that is here
 * already.
 */
#define LAYER_RECORD_PREFIX "sha256:"

bool base_layer_read(const char *id, char digest[LC_SHA256_HEX + 1], uint64_t *size) {
    char path[MAX_PATH], text[sizeof(LAYER_RECORD_PREFIX) + LC_SHA256_HEX + 24];
    size_t prefix = sizeof(LAYER_RECORD_PREFIX) - 1;
    digest[0] = '\0';
    *size = 0;
    if (!base_id_ok(id) || !base_file_path(path, id, "layer") || read_file(path, text, sizeof(text)) <= 0)
        return false;
    size_t len = lc_string_length(text);
    if (len && text[len - 1] == '\n')
        text[--len] = '\0';
    if (len < prefix + LC_SHA256_HEX + 2 || lc_bytes_compare(text, LAYER_RECORD_PREFIX, prefix) != 0 ||
        text[prefix + LC_SHA256_HEX] != ' ')
        return false;
    text[prefix + LC_SHA256_HEX] = '\0';
    const char *size_text = text + prefix + LC_SHA256_HEX + 1;
    lc_result bytes = lc_parse_int64(size_text, lc_string_length(size_text), 0, INT64_MAX);
    if (!lc_sha256_hex_valid(text + prefix, LC_SHA256_HEX) || bytes.error)
        return false;
    lc_bytes_copy(digest, text + prefix, LC_SHA256_HEX + 1);
    *size = (uint64_t)bytes.value;
    return true;
}

int base_layer_keep(const char *id, const char *digest, uint64_t size) {
    char path[MAX_PATH], text[sizeof(LAYER_RECORD_PREFIX) + LC_SHA256_HEX + 24], digits[24];
    int at = (int)sizeof(digits);
    digits[--at] = '\0';
    do { digits[--at] = (char)('0' + size % 10); size /= 10; } while (size);
    bool cut = false;
    size_t pos = str_append(text, 0, LAYER_RECORD_PREFIX, sizeof(text), &cut);
    pos = str_append(text, pos, digest, sizeof(text), &cut);
    pos = str_append(text, pos, " ", sizeof(text), &cut);
    pos = str_append(text, pos, digits + at, sizeof(text), &cut);
    str_append(text, pos, "\n", sizeof(text), &cut);
    if (cut || !lc_sha256_hex_valid(digest, lc_string_length(digest)) || !base_id_ok(id) || !base_file_path(path, id, "layer"))
        return -1;
    return write_text(path, text, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error ? -1 : 0;
}

/*
 * <bases>/<id>/image: the layers an import unpacked the snapshot from, each
 * as "sha256:<digest>" on a line, the digest of the layer as it is unpacked.
 * A later import of an image with the same layers under its own finds the
 * snapshot by it, and takes no second one.
 */
int base_image_keep(const char *fresh, const char *layers) {
    char path[MAX_PATH];
    if (lc_path_join(path, sizeof(path), fresh, "image").error)
        return -1;
    return write_text(path, layers, MODE_PRIVATE_FILE, WRITE_RECORD).error ? -1 : 0;
}

static bool base_image_read(const char *id, char layers[BASE_IMAGE_TEXT_MAX]) {
    char path[MAX_PATH];
    layers[0] = '\0';
    if (!base_file_path(path, id, "image"))
        return false;
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_NOFOLLOW, 0);
    if (fd < 0)
        return false;
    lc_sysret n = lc_kernel_read_all((int32_t)fd, layers, BASE_IMAGE_TEXT_MAX);
    lc_kernel_close_file((int32_t)fd);
    if (n <= 0 || n >= BASE_IMAGE_TEXT_MAX)
        return false;
    layers[n] = '\0';
    return true;
}

/*
 * <bases>/<id>/from: the names an image of the snapshot's layers was copied
 * from a registry by, each with its digest, on a line. The digest is of what
 * the registry has, an index of the image for several architectures most
 * often, and nothing in the image says it: it is what the importer says, and
 * fleet plan knows by it whether a host has the image. The newest is last,
 * and the oldest go where the record is full.
 */
#define BASE_FROM_MAX 8192

static size_t base_from_read(const char *id, char text[BASE_FROM_MAX]) {
    char path[MAX_PATH];
    int n = base_file_path(path, id, "from") ? read_file(path, text, BASE_FROM_MAX) : -1;
    text[n > 0 ? n : 0] = '\0';
    return n > 0 ? (size_t)n : 0;
}

/* The line at *at, its newline made an end, or NULL after the last */
static const char *base_from_next(char *text, size_t *at) {
    if (!text[*at])
        return NULL;
    char *line = text + *at;
    while (text[*at] && text[*at] != '\n') (*at)++;
    if (text[*at])
        text[(*at)++] = '\0';
    return line;
}

static int base_from_add(const char *id, const char *reference) {
    static char had[BASE_FROM_MAX], text[BASE_FROM_MAX];
    size_t len = lc_string_length(reference) + 1, size = base_from_read(id, had), skip = 0;
    while (size - skip + len >= sizeof(text)) {
        while (had[skip] && had[skip] != '\n') skip++;
        skip += had[skip] != '\0';
    }
    bool cut = false;
    size_t pos = str_append(text, 0, had + skip, sizeof(text), &cut);
    size_t at = skip;
    for (const char *line; (line = base_from_next(had, &at)); )
        if (streq(line, reference))
            return 0;
    pos = str_append(text, pos, reference, sizeof(text), &cut);
    (void)str_append(text, pos, "\n", sizeof(text), &cut);
    char path[MAX_PATH];
    return cut || !base_file_path(path, id, "from") ||
           write_text(path, text, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error ? -1 : 0;
}

bool base_of_layers(const char *layers, char id[BASE_ID_TEXT]) {
    static char ids[MAX_LISTED][NAME_MAX_LEN + 1];
    static char kept[BASE_IMAGE_TEXT_MAX];
    int count = list_bases(ids, MAX_LISTED);
    /* one layer: a snapshot that an export here wrote as that very layer is it too */
    size_t prefix = sizeof(LAYER_RECORD_PREFIX) - 1, len = lc_string_length(layers);
    bool one = len == prefix + LC_SHA256_HEX + 1 && layers[len - 1] == '\n';
    id[0] = '\0';
    for (int i = 0; i < count && !id[0]; i++) {
        char digest[LC_SHA256_HEX + 1], rootfs[MAX_PATH];
        uint64_t size;
        bool is = base_image_read(ids[i], kept) && streq(kept, layers);
        if (!is && one && base_layer_read(ids[i], digest, &size))
            is = lc_bytes_compare(digest, layers + prefix, LC_SHA256_HEX) == 0;
        if (is && base_rootfs_path(rootfs, ids[i]) && lc_file_is_directory(rootfs).value)
            lc_bytes_copy(id, ids[i], BASE_ID_TEXT);
    }
    return id[0] != '\0';
}

int base_snapshot_for(const char *source, char id[BASE_ID_TEXT], bool *took) {
    static char ids[MAX_LISTED][NAME_MAX_LEN + 1];
    int count = list_bases(ids, MAX_LISTED);
    int64_t best_s = -1, best_n = -1;
    *took = false;
    id[0] = '\0';
    for (int i = 0; i < count; i++) {
        char from[MAX_PATH], record[MAX_PATH];
        int64_t s, n;
        if (!base_read(ids[i], from, &s, &n) || !streq(from, source))
            continue;
        /* what import unpacked is of an image, whatever its source line reads as */
        if (base_file_path(record, ids[i], "image") && lc_file_exists(record).value)
            continue;
        if (s > best_s || (s == best_s && n > best_n)) {
            best_s = s;
            best_n = n;
            lc_bytes_copy(id, ids[i], BASE_ID_TEXT);
        }
    }
    if (id[0])
        return 0;
    *took = true;
    return base_take(source, id);
}

/*
 * The options of an overlay of a snapshot, or false where a path has a
 * character that the options cannot carry: a comma or a colon separates
 * them, and a backslash escapes.
 */
bool overlay_options(char *out, size_t max, const char *id, const char *upper, const char *work) {
    char lower[MAX_PATH];
    if (!base_rootfs_path(lower, id))
        return false;
    const char *paths[] = { lower, upper, work };
    for (size_t i = 0; i < 3; i++) {
        for (const char *p = paths[i]; *p; p++)
            if (*p == ',' || *p == ':' || *p == '\\')
                return false;
    }
    bool cut = false;
    size_t pos = str_append(out, 0, "lowerdir=", max, &cut);
    pos = str_append(out, pos, lower, max, &cut);
    pos = str_append(out, pos, ",upperdir=", max, &cut);
    pos = str_append(out, pos, upper, max, &cut);
    pos = str_append(out, pos, ",workdir=", max, &cut);
    pos = str_append(out, pos, work, max, &cut);
    str_append(out, pos, "," OVERLAY_WHOLE_OPTIONS, max, &cut);
    return !cut;
}

/* ─── An upper directory that is all of a container's own files (ROADMAP I.14) */

/* A name an overlay keeps of an entry in its upper directory that says the
 * entry is not all there: the directory or the file is in the snapshot. */
static bool overlay_left(int32_t fd, const char *const names[], size_t count) {
    static const char *const prefixes[] = { "trusted.overlay.", "user.overlay." };
    for (size_t p = 0; p < 2; p++)
        for (size_t i = 0; i < count; i++) {
            char name[48];
            bool cut = false;
            str_append(name, str_append(name, 0, prefixes[p], sizeof(name), &cut), names[i], sizeof(name), &cut);
            if (!cut && lc_kernel_fgetxattr(fd, name, NULL, 0) >= 0)
                return true;
        }
    return false;
}

/* Below a directory that is open: 1 whole; 0 with the first entry that is
 * not, its path from the top in found; -1 for one that cannot be read. */
static int upper_walk(int32_t dirfd, char *found, size_t max, size_t at, int depth) {
    static const char *const of_dirs[] = { "redirect" }, *const of_files[] = { "metacopy" };
    if (depth > 4096)
        return -1;
    if (overlay_left(dirfd, of_dirs, 1))
        return 0;
    char buf[4096];
    for (;;) {
        lc_sysret n = lc_kernel_read_directory(dirfd, buf, sizeof(buf));
        if (n < 0)
            return -1;
        if (n == 0)
            return 1;
        for (lc_sysret pos = 0; pos < n; ) {
            /* struct linux_dirent64: d_reclen at offset 16, d_type at 18, d_name at 19 */
            uint16_t reclen;
            lc_bytes_copy(&reclen, buf + pos + 16, sizeof(reclen));
            if (reclen == 0)
                return -1;
            const char *entry = buf + pos + 19;
            pos += reclen;
            if (entry[0] == '.' && (entry[1] == '\0' || (entry[1] == '.' && entry[2] == '\0')))
                continue;
            lc_file_info st;
            if (lc_file_stat_at(dirfd, entry, AT_SYMLINK_NOFOLLOW, &st).error)
                return -1;
            uint8_t kind = st.type;
            if (kind != LC_DT_DIR && kind != LC_DT_REG)
                continue;
            bool cut = false;
            size_t here = str_append(found, str_append(found, at, at ? "/" : "", max, &cut), entry, max, &cut);
            if (cut)
                return -1;
            lc_sysret fd = lc_kernel_open_file_at(dirfd, entry, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC |
                                                  (kind == LC_DT_DIR ? O_DIRECTORY : 0), 0);
            if (fd < 0)
                return -1;
            int rc = kind == LC_DT_DIR ? upper_walk((int32_t)fd, found, max, here, depth + 1)
                                        : overlay_left((int32_t)fd, of_files, 1) ? 0 : 1;
            lc_kernel_close_file((int32_t)fd);
            if (rc != 1)
                return rc;
            found[at] = '\0';
        }
    }
}

int overlay_upper_whole(const char *upper, char *found, size_t max) {
    found[0] = '\0';
    lc_sysret fd = lc_kernel_open_file(upper, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int rc = upper_walk((int32_t)fd, found, max, 0, 0);
    lc_kernel_close_file((int32_t)fd);
    if (rc == 0 && !found[0] && max > 1) {
        found[0] = '.';
        found[1] = '\0';
    }
    return rc;
}

/* ─── lightbox base ls | rm | add ──────────────────────────────────────── */

/* Is it known of every container which snapshot it overlays? Not where the
 * configuration of one cannot be read, as with a line of a newer lightbox's or
 * of a hand's: the snapshot it runs on would look like one that nothing uses.
 * One whose create never finished, and wrote none, has nothing on it. */
static bool base_users_known(void) {
    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    static container_config config;
    bool more;
    int count = list_containers(names, MAX_LISTED, &more);
    if (more) {
        print_str(STDERR, "Error: there are more containers than lightbox lists, and what they overlay is not known: no base is removed\n");
        return false;
    }
    for (int i = 0; i < count; i++) {
        char creating[MAX_PATH];
        const char *wrong = container_config_load(names[i], &config);
        container_creating_path(creating, names[i]);
        if (!wrong || (lc_file_exists(creating).value && !container_config_exists(names[i])))
            continue;
        (void)LC_PRINT_LINE(STDERR, "Error: ", wrong, ". Which base the container '", names[i],
                            "' overlays is not known, and no base is removed");
        return false;
    }
    return true;
}

/* The containers on a snapshot, as their configurations say, with ", "
 * between them: how many. */
static int base_users(const char *id, char *out, size_t max) {
    static char names[MAX_LISTED][NAME_MAX_LEN + 1];
    int count = list_containers(names, MAX_LISTED, NULL);
    int users = 0;
    size_t pos = 0;
    bool cut = false;
    out[0] = '\0';
    for (int i = 0; i < count; i++) {
        static container_config config;
        if (container_config_load(names[i], &config) != NULL || !streq(config.base, id))
            continue;
        pos = str_append(out, pos, users++ ? ", " : "", max, &cut);
        pos = str_append(out, pos, names[i], max, &cut);
    }
    return users;
}

/*
 * <bases>/<id>/fleet: fleet apply brought the snapshot, and may take it away
 * again (ROADMAP H.4). It is put on a snapshot that its import made, and not
 * on one that was here; and an import by hand of the same image takes it off,
 * as somebody then wants the image here, whatever the fleet does.
 */
static bool base_of_fleet(const char *id) {
    char path[MAX_PATH];
    return base_file_path(path, id, "fleet") && lc_file_exists(path).value;
}

static int base_fleet_mark(const char *id, bool took) {
    char path[MAX_PATH];
    if (fleet_asks() ? !took : !base_of_fleet(id))
        return 0;
    if (!base_file_path(path, id, "fleet"))
        return -1;
    return (fleet_asks() ? write_text(path, "", MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC) : lc_file_remove_durable(path)).error ? -1 : 0;
}

/* Lines of a text as an array of them */
static void json_lines(char *text) {
    size_t at = 0;
    lc_print_char(STDOUT, '[');
    for (const char *line, *comma = ""; (line = base_from_next(text, &at)); comma = ",") {
        print_str(STDOUT, comma);
        json_string(line);
    }
    lc_print_char(STDOUT, ']');
}

/*
 * Every snapshot with all that is on record of it, for a program: the layers
 * of the image it was unpacked from, the digest an export wrote it as, and
 * the names it has in registries, by which fleet plan knows what a host has;
 * whether fleet apply brought it, the containers that overlay it, which base
 * rm leaves it for, and those that are copies of it.
 */
static void base_ls_json(void) {
    static char ids[MAX_LISTED][NAME_MAX_LEN + 1], names[MAX_LISTED][NAME_MAX_LEN + 1], of[MAX_LISTED][BASE_ID_TEXT], copied[MAX_LISTED][BASE_ID_TEXT];
    static char layers[BASE_IMAGE_TEXT_MAX], from[BASE_FROM_MAX];
    static container_config config;
    int count = list_bases(ids, MAX_LISTED), ncontainers = list_containers(names, MAX_LISTED, NULL);
    for (int c = 0; c < ncontainers; c++) {
        bool read = container_config_load(names[c], &config) == NULL;
        (void)str_copy(of[c], read ? config.base : "", sizeof(of[c]));
        (void)str_copy(copied[c], read ? config.copied : "", sizeof(copied[c]));
    }
    const char *comma = "";
    lc_print_char(STDOUT, '[');
    for (int i = 0; i < count; i++) {
        char source[MAX_PATH], when[UTC_TEXT_LEN + 1] = { 0 }, digest[LC_SHA256_HEX + 1];
        int64_t s, n;
        uint64_t size;
        if (!base_read(ids[i], source, &s, &n))
            continue;
        format_utc(when, s, n);
        print_str(STDOUT, comma);
        comma = ",";
        lc_print_char(STDOUT, '{');
        json_key("id", true);      json_string(ids[i]);
        json_key("taken", false);  json_string(when);
        json_key("source", false); json_string(source);
        if (!base_image_read(ids[i], layers))
            layers[0] = '\0';
        json_key("layers", false); json_lines(layers);
        json_key("layer", false);
        if (base_layer_read(ids[i], digest, &size))
            print_str(STDOUT, "\"" LAYER_RECORD_PREFIX), print_str(STDOUT, digest), lc_print_char(STDOUT, '"');
        else
            print_str(STDOUT, "null");
        (void)base_from_read(ids[i], from);
        json_key("from", false);   json_lines(from);
        json_key("fleet", false);  print_str(STDOUT, base_of_fleet(ids[i]) ? "true" : "false");
        for (int copies = 0; copies < 2; copies++) {
            json_key(copies ? "copies" : "containers", false);
            lc_print_char(STDOUT, '[');
            for (int c = 0, first = 1; c < ncontainers; c++) {
                if (!streq(copies ? copied[c] : of[c], ids[i]))
                    continue;
                print_str(STDOUT, first ? "" : ",");
                json_string(names[c]);
                first = 0;
            }
            lc_print_char(STDOUT, ']');
        }
        lc_print_char(STDOUT, '}');
    }
    print_str(STDOUT, "]\n");
}

static void base_ls(void) {
    static char ids[MAX_LISTED][NAME_MAX_LEN + 1], from[BASE_FROM_MAX];
    int count = list_bases(ids, MAX_LISTED);
    print_str(STDOUT, "ID            TAKEN (UTC)          SOURCE  CONTAINERS\n");
    for (int i = 0; i < count; i++) {
        char source[MAX_PATH], when[UTC_TEXT_LEN + 1] = { 0 }, users[1024];
        int64_t s, n;
        if (!base_read(ids[i], source, &s, &n))
            continue;
        /* "2026-11-17 14:10:03": the time as RFC 3339 has it, to the second */
        format_utc(when, s, 0);
        when[10] = ' ';
        when[19] = '\0';
        int used = base_users(ids[i], users, sizeof(users));
        /* the name an image has in its registry says more than its first layer's digest */
        const char *called = source;
        (void)base_from_read(ids[i], from);
        for (size_t at = 0; from[at]; )
            called = base_from_next(from, &at);
        print_str(STDOUT, ids[i]);
        print_str(STDOUT, "  ");
        print_str(STDOUT, when);
        print_str(STDOUT, "  ");
        print_str(STDOUT, called);
        print_str(STDOUT, "  ");
        print_str(STDOUT, used ? users : "-");
        lc_print_char(STDOUT, '\n');
    }
}

/* ─── base import - (ROADMAP H.3) ───────────────────────────────────────── */

static char received[MAX_PATH];     /* the directory; empty: none is made */

static void received_undo(void) {
    if (received[0])
        require_rm_rf(received);
}

static int64_t received_read(void *from, void *data, size_t len) {
    return lc_kernel_read_retry(*(const int32_t *)from, data, len);
}

/*
 * The image that standard input is, a tar archive of its directory, as
 * lightbox fleet apply sends one: unpacked by the process that unpacks a
 * layer, which is held to this directory, into one that only root enters,
 * beside the snapshots. It is read there as any image is, and goes when the
 * snapshot of it is made, or on any failure.
 */
static void image_receive(void) {
    static tar_reader r;
    static int32_t in = STDIN;
    char dir[MAX_PATH], name[sizeof(RECEIVED_PREFIX) + 12], path[MAX_PATH];
    bases_dir_path(dir);
    (void)LC_FORMAT(name, sizeof(name), RECEIVED_PREFIX, lc_kernel_get_process_id());
    if (lc_path_join(path, sizeof(path), dir, name).error)
        die2("Error: the path of a base snapshot is too long: ", dir);

    int32_t store = store_lock();
    (void)lc_kernel_mkdirat(AT_FDCWD, dir, MODE_PRIVATE_DIR);       /* it may be there */
    bases_clear_unfinished();
    if (lc_file_exists(path).value)
        require_rm_rf(path);        /* of a process that had this one's number */
    if (lc_kernel_mkdirat(AT_FDCWD, path, MODE_PRIVATE_DIR) < 0)
        die2("Error: cannot make a directory for the image in ", dir);
    lc_bytes_copy(received, path, sizeof(received));
    on_failure(received_undo);
    lc_sysret fd = received_lock(received);
    if (fd < 0)
        die2("Error: cannot lock the directory for the image: ", received);
    store_unlock(store);

    r = (tar_reader){ .source = received_read, .from = &in, .source_fd = STDIN, .into = TAR_INTO_COPY, .no_setid = true,
                      .owner_given = true };
    if (tar_read_tree(&r, (int32_t)fd) != 0) {
        (void)LC_PRINT_LINE(STDERR, "Error: what came on standard input is no archive of an image: ", r.failed_at,
                            r.failed_at[0] ? ": " : "", r.failure ? r.failure : "it could not be read");
        fail_now();
    }
}

void cmd_base(int argc, char **argv) {
    if (argc < 1)
        die("Usage: lightbox base ls [--json] | base rm <id>... | base add <dir> | base import <dir>|-");
    if (streq(argv[0], "ls")) {
        bool json = argc > 1 && streq(argv[1], "--json");
        if (argc > 1 + json)
            die2(argv[1 + json][0] == '-' ? "Error: unknown option: " : "Error: unexpected argument: ", argv[1 + json]);
        if (json)
            base_ls_json();
        else
            base_ls();
        return;
    }
    if (streq(argv[0], "add")) {
        if (argc != 2)
            die(argc < 2 ? "Usage: lightbox base add <dir>" : "Error: base add takes one directory");
        const char *source = argv[1];
        if (!lc_file_is_directory(source).value)
            die2("Error: base rootfs is not a directory: ", source);
        lc_result empty = lc_directory_is_empty(source);
        if (empty.error || empty.value)
            die2("Error: base rootfs is empty or cannot be read: ", source);
        if (image_layout_at(source))
            die2("Error: this is an image and no root filesystem, and base import <dir> makes a base of one: ", source);
        require_tool("cp", tool_path_cp());
        (void)store_lock();
        char id[BASE_ID_TEXT];
        if (base_take(source, id) != 0)
            lc_kernel_exit(failure_status);
        print_str(STDOUT, "Base ");
        print_str(STDOUT, id);
        print_str(STDOUT, " taken of ");
        print_str(STDOUT, source);
        print_str(STDOUT, "; new containers of it use this one\n");
        return;
    }
    if (streq(argv[0], "import")) {
        /*
         * base import <dir> (ROADMAP I.9): an image that somebody else
         * built, as a tool copied it from a registry into a directory, made
         * a base: all of its layers, one unpacked over the other, are a
         * snapshot, which create --base makes containers of. The image is
         * read as import reads one, whole and held to its digests before
         * root is asked for and before anything is made, and is unpacked as
         * import unpacks one. A snapshot that is those layers already is it.
         * With - the directory is an archive on standard input.
         */
        const char *from = NULL, *given = NULL, *pinned = NULL, *digest;
        for (int i = 1; i < argc; i++) {
            if (streq(argv[i], "--digest")) {
                size_t prefix = sizeof(LAYER_RECORD_PREFIX) - 1;
                if (pinned || i + 1 >= argc)
                    die(pinned ? "Error: --digest is given twice" : "Error: --digest needs the digest of the image's manifest");
                pinned = argv[++i];
                size_t len = lc_string_length(pinned);
                if (!lc_string_starts_with(pinned, len, LAYER_RECORD_PREFIX, prefix) ||
                    !lc_sha256_hex_valid(pinned + prefix, len - prefix))
                    die2("Error: --digest is sha256:<64 hex digits>, not: ", pinned);
                pinned += prefix;
            } else if (streq(argv[i], "--from")) {
                if (from || i + 1 >= argc)
                    die(from ? "Error: --from is given twice" : "Error: --from needs the name the image has in its registry");
                from = argv[++i];
                const char *why = image_reference(from, &digest);
                if (why) {
                    (void)LC_PRINT_LINE(STDERR, "Error: --from is no name of an image in a registry: ", why);
                    fail_now();
                }
            } else if (argv[i][0] == '-' && argv[i][1]) {
                die2("Error: unknown option: ", argv[i]);
            } else if (given) {
                die("Error: base import takes one directory, with an image in it");
            } else {
                given = argv[i];
            }
        }
        if (!given)
            die("Usage: lightbox base import <dir>|- [--digest sha256:<digest>] [--from docker://<registry>/<name>@sha256:<digest>]");
        static image img;
        if (streq(given, "-")) {
            require_root("base import");
            require_tool("rm", tool_path_rm());
            image_receive();
            image_open_received(received, &img);
        } else {
            image_open(given, &img);
            require_root("base import");
        }
        if (pinned && !streq(pinned, img.manifest)) {
            (void)LC_PRINT_LINE(STDERR, "Error: the image is sha256:", img.manifest, ", and not sha256:", pinned, " as --digest has it");
            fail_now();
        }
        (void)store_lock();
        char id[BASE_ID_TEXT], layers[24];
        bool took = false;
        image_unpacked unpacked = { 0 };
        if (image_base(&img, img.nlayers, id, &took, &unpacked) != 0)
            die("Error: the image was not unpacked, and no snapshot of it is kept");
        if (from && base_from_add(id, from) != 0)
            die2("Error: cannot put on record what the image was copied from, in the snapshot ", id);
        if (base_fleet_mark(id, took) != 0)
            die2("Error: cannot put on record whether fleet apply brought the image, in the snapshot ", id);
        received_undo();
        on_failure(NULL);
        int n = img.nlayers, at = (int)sizeof(layers);
        layers[--at] = '\0';
        do { layers[--at] = (char)('0' + n % 10); n /= 10; } while (n);
        print_str(STDOUT, "Base ");
        print_str(STDOUT, id);
        print_str(STDOUT, took ? " unpacked from the image sha256:" : " is the image sha256:");
        print_str(STDOUT, img.manifest);
        print_str(STDOUT, took ? ", " : " already, ");
        print_str(STDOUT, layers + at);
        print_str(STDOUT, img.nlayers == 1 ? " layer" : " layers");
        print_str(STDOUT, took ? "\n" : ": nothing was unpacked\n");
        image_notes(&img, &unpacked);
        print_str(STDOUT, "A container of it: lightbox create <name> --base ");
        print_str(STDOUT, id);
        lc_print_char(STDOUT, '\n');
        return;
    }
    if (streq(argv[0], "rm")) {
        if (argc < 2)
            die("Usage: lightbox base rm <id>...");
        for (int i = 1; i < argc; i++)
            if (!base_id_ok(argv[i]))
                die2("Error: not the id of a base snapshot: ", argv[i]);
        require_tool("rm", tool_path_rm());
        (void)store_lock();
        bases_clear_unfinished();
        if (!base_users_known())
            lc_kernel_exit(failure_status);
        int failed = 0;
        for (int i = 1; i < argc; i++) {
            char path[MAX_PATH], users[1024];
            if (!base_file_path(path, argv[i], NULL) || !lc_file_is_directory(path).value) {
                print_str(STDERR, "Error: there is no base snapshot ");
                print_str(STDERR, argv[i]);
                lc_print_char(STDERR, '\n');
                failed++;
                continue;
            }
            if (base_users(argv[i], users, sizeof(users)) > 0) {
                print_str(STDERR, "Error: base ");
                print_str(STDERR, argv[i]);
                print_str(STDERR, " is used by: ");
                print_str(STDERR, users);
                lc_print_char(STDERR, '\n');
                failed++;
                continue;
            }
            /* what was imported by hand since the fleet's plan was made stays */
            if (fleet_asks() && !base_of_fleet(argv[i])) {
                (void)LC_PRINT_LINE(STDERR, "Error: base ", argv[i], " was not brought by fleet apply, which leaves it");
                failed++;
                continue;
            }
            require_rm_rf(path);
            print_str(STDOUT, "Base ");
            print_str(STDOUT, argv[i]);
            print_str(STDOUT, " removed\n");
        }
        if (failed)
            lc_kernel_exit(failure_status);
        return;
    }
    die2("Error: unknown base command: ", argv[0]);
}
