#include "lightbox.h"
#include "lightbox_seccomp.h"

#include <lightc/deflate.h>

/*
 * Images (ROADMAP Track I): a container as an OCI image layout, the directory
 * that every registry's tools read and write, so that skopeo or oras carries
 * it to a registry and back.
 *
 *   <dir>/oci-layout               that it is one, and of which version
 *         index.json               names the manifest
 *         blobs/sha256/<digest>    the manifest, the configuration and the
 *                                  layers, each named by its own SHA-256
 *
 * A container is in it the way lightbox keeps it. One that overlays a
 * snapshot is two layers, the snapshot and then its own files, rootfs/, with
 * what the overlay marks as taken out written as an image marks it; one that
 * is a copy of its base is one layer. A layer is a tar archive that is not
 * compressed, and the same tree gives the same archive, so that a snapshot
 * has one digest wherever and whenever it is written: a registry that has it
 * is sent the container's own files alone.
 *
 * The manifest carries what a container is limited to as annotations, under
 * ac.ozkr.lightbox.: memory, swap, processes, CPUs and the lifetime. Nothing
 * that says what a container may do on a host is written: that is said by
 * the machine that imports it. No time and no host's name is written either,
 * so that one container gives one image, byte for byte.
 */

#define OCI_LAYOUT_FILE     "oci-layout"
#define OCI_LAYOUT_TEXT     "{\"imageLayoutVersion\":\"1.0.0\"}"
#define OCI_INDEX_FILE      "index.json"
#define MEDIA_INDEX         "application/vnd.oci.image.index.v1+json"
#define MEDIA_MANIFEST      "application/vnd.oci.image.manifest.v1+json"
#define MEDIA_CONFIG        "application/vnd.oci.image.config.v1+json"
#define MEDIA_LAYER         "application/vnd.oci.image.layer.v1.tar"
#define ANNOTATION          "ac.ozkr.lightbox."
/* What the annotations say, and how: a later lightbox that says more, or
 * says it another way, writes another number. */
#define ANNOTATIONS_VERSION "1"

/* The architecture as an image names it, which is as Go does */
#if defined(__x86_64__)
#define OCI_ARCHITECTURE "amd64"
#elif defined(__aarch64__)
#define OCI_ARCHITECTURE "arm64"
#else
#error "lightbox_image.c: no name of an image's for this architecture"
#endif

#define LAYERS_MAX      2
#define IMAGE_TEXT_MAX  4096    /* a manifest, a configuration or an index that export writes */

struct blob {
    char     digest[LC_SHA256_HEX + 1];
    uint64_t size;
};

/* ─── What an export made, to take away when it fails ───────────────────── */

/*
 * The directory an image is written into is new, or was empty: what is in
 * it is this export's, each file by its name. A failure takes those away
 * again, and the directories with them, so that what is left is no half of
 * an image. index.json is written last: a directory without it is none.
 */
#define MADE_MAX 8
static struct {
    char dir[MAX_PATH], blobs[MAX_PATH], sha256[MAX_PATH];
    bool made_dir, made_blobs, made_sha256;
    char files[MADE_MAX][MAX_PATH];
    int  nfiles;
} made;

static void made_file(const char *path) {
    if (made.nfiles >= MADE_MAX)
        die("Error: an export writes no more files than it can take away again");
    str_copy_or_die(made.files[made.nfiles++], path, MAX_PATH, "a file of the image");
}

/*
 * Or the directory holds the image of an export of this container before
 * (ROADMAP I.13): then its blobs are on record here by their names. One the
 * new image names too stays where it is, and is not written again where it
 * is the snapshot; a failure takes away what this export wrote and none of
 * those, so that what is left is the image that was there; and those the new
 * image does not name go when the new index is in place, and no other file.
 */
#define BEFORE_BLOBS_MAX 8
static struct {
    bool     there;
    int      nblobs;
    char     blobs[BEFORE_BLOBS_MAX][LC_SHA256_HEX + 1];
    char     base[LC_SHA256_HEX + 1];   /* its first layer of two: a snapshot */
    uint64_t base_size;
} earlier;

static bool blob_was_there(const char *path) {
    size_t len = lc_string_length(path);
    if (!earlier.there || len < LC_SHA256_HEX)
        return false;
    for (int i = 0; i < earlier.nblobs; i++)
        if (streq(path + len - LC_SHA256_HEX, earlier.blobs[i]))
            return true;
    return false;
}

static void export_undo(void) {
    for (int i = 0; i < made.nfiles; i++)
        if (!blob_was_there(made.files[i]))
            (void)lc_kernel_unlinkat(AT_FDCWD, made.files[i], 0);
    if (made.made_sha256)
        (void)lc_kernel_unlinkat(AT_FDCWD, made.sha256, AT_REMOVEDIR);
    if (made.made_blobs)
        (void)lc_kernel_unlinkat(AT_FDCWD, made.blobs, AT_REMOVEDIR);
    if (made.made_dir)
        (void)lc_kernel_unlinkat(AT_FDCWD, made.dir, AT_REMOVEDIR);
}

/* ─── Text ──────────────────────────────────────────────────────────────── */

struct text {
    char   bytes[IMAGE_TEXT_MAX];
    size_t len;
    bool   cut;
};

static void add(struct text *t, const char *s) {
    t->len = str_append(t->bytes, t->len, s, sizeof(t->bytes), &t->cut);
}

/* a JSON string, in ASCII */
static void add_string(struct text *t, const char *s) {
    size_t len = lc_string_length(s);
    if (t->cut || JSON_QUOTED_MAX(len) >= sizeof(t->bytes) - t->len) {
        t->cut = true;
        return;
    }
    t->len += json_quote(t->bytes + t->len, s, len);
    t->bytes[t->len] = '\0';
}

static void u64_text(char out[24], uint64_t number) {
    char digits[24];
    int at = (int)sizeof(digits);
    digits[--at] = '\0';
    do { digits[--at] = (char)('0' + number % 10); number /= 10; } while (number);
    lc_bytes_copy(out, digits + at, sizeof(digits) - (size_t)at);
}

static void add_digest(struct text *t, const struct blob *blob) {
    add(t, "\"sha256:");
    add(t, blob->digest);
    add(t, "\"");
}

/* "mediaType":…,"digest":…,"size":…, what names a blob, without its braces */
static void add_descriptor(struct text *t, const char *media, const struct blob *blob) {
    char size[24];
    u64_text(size, blob->size);
    add(t, "\"mediaType\":\"");
    add(t, media);
    add(t, "\",\"digest\":");
    add_digest(t, blob);
    add(t, ",\"size\":");
    add(t, size);
}

static void add_annotation(struct text *t, const char *key, const char *value) {
    add(t, ",\"" ANNOTATION);
    add(t, key);
    add(t, "\":");
    add_string(t, value);
}

/* What export wrote is read by the reader an import reads it with, before it
 * is kept: a text that one refuses is not written. */
static void text_whole(const struct text *t, const char *what) {
    json_value root;
    json_refusal why;
    if (t->cut)
        die2("Error: export has no room for what it writes as ", what);
    if (json_check(t->bytes, t->len, &root, &why) != 0) {
        print_str(STDERR, "Error: export wrote what is no JSON as ");
        print_str(STDERR, what);
        print_str(STDERR, ": ");
        print_str(STDERR, why.why ? why.why : "it is refused");
        lc_print_char(STDERR, '\n');
        fail_now();
    }
}

/* ─── Blobs ─────────────────────────────────────────────────────────────── */

static void sync_dir_or_die(const char *path) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_DIRECTORY, 0);
    lc_sysret rc = fd < 0 ? fd : lc_kernel_sync_file((int32_t)fd);
    if (fd >= 0)
        lc_kernel_close_file((int32_t)fd);
    if (rc < 0)
        die2("Error: the image is not known to be on the disk: cannot sync ", path);
}

static void blob_path(char out[MAX_PATH], const char *name) {
    if (lc_path_join(out, MAX_PATH, made.sha256, name).error)
        die2("Error: the path of the image's directory is too long: ", made.dir);
}

/* A text as a blob: its digest and its size, and the file of that name */
static void blob_of_text(const struct text *t, struct blob *blob) {
    lc_sha256_context hash;
    uint8_t digest[LC_SHA256_BYTES];
    char path[MAX_PATH];
    lc_sha256_start(&hash);
    lc_sha256_add(&hash, t->bytes, t->len);
    lc_sha256_finish(&hash, digest);
    lc_sha256_hex(digest, blob->digest);
    blob->size = t->len;
    blob_path(path, blob->digest);
    made_file(path);
    if (write_text(path, t->bytes, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error)
        die2("Error: cannot write ", path);
}

struct layer_sink {
    int32_t    fd;
    lc_sha256_context hash;
    uint64_t   bytes;
};

static int layer_write(void *to, const void *data, size_t len) {
    struct layer_sink *sink = to;
    lc_sha256_add(&sink->hash, data, len);
    sink->bytes += len;
    return lc_kernel_write_all(sink->fd, data, len) < 0 ? -1 : 0;
}

/* What the writing of the layers left out, for the command to say */
static struct {
    uint64_t entries, sockets, attributes_left;
} written;

/*
 * A tree as a layer: written to a file of a name of its own, which is given
 * its digest's when it is whole and on the disk. upper: the tree is an
 * overlay's upper directory, whose marks are written as an image's.
 */
static void blob_of_tree(const char *tree, bool upper, uint32_t uid_start, uint32_t gid_start, struct blob *blob) {
    static tar_writer w;
    struct layer_sink sink = { 0 };
    char fresh[MAX_PATH], path[MAX_PATH];
    uint8_t digest[LC_SHA256_BYTES];

    lc_sysret dirfd = lc_kernel_open_file(tree, O_RDONLY | O_DIRECTORY, 0);
    if (dirfd < 0)
        die2("Error: cannot read the container's files in ", tree);
    blob_path(fresh, ".layer.new");
    lc_sysret fd = lc_kernel_open_file(fresh, O_WRONLY | O_CREAT | O_EXCL, MODE_PRIVATE_FILE);
    if (fd < 0)
        die2("Error: cannot write ", fresh);
    made_file(fresh);

    sink.fd = (int32_t)fd;
    lc_sha256_start(&sink.hash);
    w = (tar_writer){ .sink = layer_write, .to = &sink, .uid_start = uid_start, .gid_start = gid_start,
                      .overlay = upper };
    if (tar_write_tree(&w, (int32_t)dirfd) != 0) {
        print_str(STDERR, "Error: cannot write ");
        print_str(STDERR, tree);
        print_str(STDERR, " as a layer");
        if (w.failed_at[0]) {
            print_str(STDERR, ": ");
            print_str(STDERR, w.failed_at);
        }
        print_str(STDERR, ": ");
        print_str(STDERR, w.failure ? w.failure : "it could not be written");
        lc_print_char(STDERR, '\n');
        fail_now();
    }
    lc_kernel_close_file((int32_t)dirfd);
    lc_sysret rc = lc_kernel_sync_file((int32_t)fd);
    lc_kernel_close_file((int32_t)fd);
    if (rc < 0)
        die2("Error: the layer is not known to be on the disk: ", fresh);

    lc_sha256_finish(&sink.hash, digest);
    lc_sha256_hex(digest, blob->digest);
    blob->size = sink.bytes;
    blob_path(path, blob->digest);
    /* the name it is given is the one that is taken away from here on */
    str_copy_or_die(made.files[made.nfiles - 1], path, MAX_PATH, "a layer of the image");
    if (lc_kernel_renameat2(AT_FDCWD, fresh, AT_FDCWD, path, 0) < 0) {
        (void)lc_kernel_unlinkat(AT_FDCWD, fresh, 0);
        die2("Error: cannot give the layer its name: ", path);
    }
    written.entries += w.entries;
    written.sockets += w.sockets;
    written.attributes_left += w.attributes_left;
}

/* ─── export ────────────────────────────────────────────────────────────── */

/* Whether a directory is another one or is under it, by what the two are
 * and not by how their paths are written. */
static bool dir_is_under(const char *dir, const char *above) {
    lc_file_info top, at, before = { 0 };
    if (lc_file_stat_at(AT_FDCWD, above, 0, &top).error)
        return false;
    lc_sysret fd = lc_kernel_open_file(dir, O_PATH | O_DIRECTORY, 0);
    bool under = false;
    for (int up = 0; fd >= 0 && up < TAR_PATH_MAX; up++) {
        if (lc_file_stat_fd((int32_t)fd, &at).error)
            break;
        under = at.inode == top.inode && at.dev_major == top.dev_major &&
                at.dev_minor == top.dev_minor;
        /* the root is the one directory that is its own parent */
        if (under || (up && at.inode == before.inode && at.dev_major == before.dev_major &&
                      at.dev_minor == before.dev_minor))
            break;
        before = at;
        lc_sysret parent = lc_kernel_open_file_at((int32_t)fd, "..", O_PATH | O_DIRECTORY, 0);
        lc_kernel_close_file((int32_t)fd);
        fd = parent;
    }
    if (fd >= 0)
        lc_kernel_close_file((int32_t)fd);
    return under;
}

/*
 * A directory that is there already is taken when it is the caller's own
 * and has nothing in it, and is from then on its owner's alone, as one that
 * export makes is. A link to a directory is not followed, and another
 * user's is not written into: whoever a directory belongs to can put
 * something else in the place of what is written there, and then it is no
 * longer this command that says what the image is.
 */
/* The names in a directory, of no more than 64 characters each: how many,
 * or -1 where it has more than max, a longer one, or cannot be read. */
static int dir_names(const char *path, char names[][LC_SHA256_HEX + 1], int max) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0);
    if (fd < 0)
        return -1;
    char buf[2048];
    int count = 0;
    while (count >= 0) {
        lc_sysret n = lc_kernel_read_directory((int32_t)fd, buf, sizeof(buf));
        if (n < 0)
            count = -1;
        if (n <= 0)
            break;
        for (lc_sysret pos = 0; pos < n && count >= 0; ) {
            /* struct linux_dirent64: d_reclen at offset 16, d_name at 19 */
            uint16_t reclen;
            lc_bytes_copy(&reclen, buf + pos + 16, sizeof(reclen));
            const char *entry = buf + pos + 19;
            bool dot = entry[0] == '.' && (entry[1] == '\0' || (entry[1] == '.' && entry[2] == '\0'));
            if (reclen == 0 || (!dot && (count == max || !str_copy(names[count], entry, LC_SHA256_HEX + 1))))
                count = -1;
            else if (!dot)
                count++;
            pos += reclen;
        }
    }
    lc_kernel_close_file((int32_t)fd);
    return count;
}

static bool among(const char *name, char names[][LC_SHA256_HEX + 1], int count) {
    for (int i = 0; i < count; i++)
        if (streq(names[i], name))
            return true;
    return false;
}

/*
 * A directory that is there and not empty is taken when what it holds is
 * the image of an export of this container before, and nothing else
 * (ROADMAP I.13): the three files of an image layout, with the blobs the
 * image names and no other; an image that export wrote, its layers not
 * compressed; read as import reads one, every blob held to its digest; and
 * of a generation that the one written now is, or continues, so that no
 * export writes over the image of another container, or over a newer one of
 * this container's line that came from somewhere else.
 */
static void image_dir_before(const char *dir, const generation *gen) {
    static const char not_empty[] = "Error: export writes an image into a directory of its own, and this one is not empty: ";
    static const char not_one[] = "Error: export writes over the image of an export of the container before and over nothing\n"
                                  "else, and this directory holds another image, or more than one: ";
    static char names[BEFORE_BLOBS_MAX][LC_SHA256_HEX + 1];
    static image img;
    char blobs[MAX_PATH], sha256[MAX_PATH];
    if (lc_path_join(blobs, sizeof(blobs), dir, "blobs").error || lc_path_join(sha256, sizeof(sha256), blobs, "sha256").error)
        die2("Error: the path of the image's directory is too long: ", dir);
    /* the three of an image layout, and the blobs in their one directory */
    if (dir_names(dir, names, BEFORE_BLOBS_MAX) != 3 || !among(OCI_LAYOUT_FILE, names, 3) ||
        !among(OCI_INDEX_FILE, names, 3) || !among("blobs", names, 3) ||
        dir_names(blobs, names, BEFORE_BLOBS_MAX) != 1 || !streq(names[0], "sha256"))
        die2(not_empty, dir);
    int count = dir_names(sha256, names, BEFORE_BLOBS_MAX);
    if (count < 0)
        die2(not_empty, dir);

    image_open(dir, &img);
    for (int i = 0; i < img.nlayers; i++) {
        lc_kernel_close_file(img.layers[i].fd);
        if (img.layers[i].gzip)
            die2(not_one, dir);
    }
    /* the manifest, the configuration and the layers, each a blob, and no file besides */
    bool whole = img.lightbox && img.nlayers <= 2 && count == img.nlayers + 2 && among(img.manifest, names, count);
    for (int i = 0; whole && i < img.nlayers; i++)
        whole = among(img.layers[i].digest, names, count);
    if (!whole)
        die2(not_one, dir);
    generation_relation is = img.gen.lineage[0] ? generation_compare(&img.gen, gen) : GENERATION_OF_ANOTHER_LINE;
    if (is != GENERATION_THE_SAME && is != GENERATION_CONTINUED) {
        print_str(STDERR, is == GENERATION_OF_ANOTHER_LINE
                              ? "Error: the directory holds the image of another container, which export does not write over: "
                              : "Error: the directory holds an image of this container's line that the container does not continue,\n"
                                "a newer one or one that went on apart, which export does not write over: ");
        print_str(STDERR, dir);
        print_str(STDERR, "\nA directory that is not there yet takes the export.\n");
        fail_now();
    }

    earlier.there = true;
    earlier.nblobs = count;
    for (int i = 0; i < count; i++)
        lc_bytes_copy(earlier.blobs[i], names[i], sizeof(earlier.blobs[i]));
    if (img.nlayers == 2) {
        lc_bytes_copy(earlier.base, img.layers[0].digest, sizeof(earlier.base));
        earlier.base_size = img.layers[0].size;
    }
}

static void image_dir_take(const char *dir, const generation *gen) {
    lc_file_info st;
    lc_sysret fd = lc_kernel_open_file(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0);
    if (fd < 0 && !lc_file_stat_at(AT_FDCWD, dir, AT_SYMLINK_NOFOLLOW, &st).error &&
        st.type == LC_DT_LNK)
        die2("Error: export writes an image into a directory, and this is a link: ", dir);
    if (fd < 0)
        die2("Error: export writes an image into a directory, and this is none: ", dir);
    if (lc_file_stat_fd((int32_t)fd, &st).error || st.uid != (uint32_t)lc_kernel_geteuid())
        die2("Error: export writes an image into a directory of its caller's own, and this is another user's: ", dir);
    /* empty before its mode is touched, and empty still once nobody else can
     * write in it; or with the image of an export of this container before in
     * it, and nothing else */
    lc_result empty = lc_directory_is_empty(dir);
    if (empty.error)
        die2("Error: cannot read the directory the image is to be written into: ", dir);
    if (!empty.value)
        image_dir_before(dir, gen);     /* which ends the command where it is none: the directory is as it was */
    if (lc_kernel_fchmod((int32_t)fd, MODE_PRIVATE_DIR) < 0)
        die2("Error: cannot make the image's directory its owner's alone: ", dir);
    lc_kernel_close_file((int32_t)fd);
    if (empty.value && lc_directory_is_empty(dir).value != 1)
        die2("Error: export writes an image into a directory of its own, and this one is not empty: ", dir);
}

/* The image's directory, made, or found with nothing in it, and the two
 * inside it that hold the blobs. */
static void image_dir_make(const char *dir, const generation *gen) {
    str_copy_or_die(made.dir, dir, MAX_PATH, "the image's directory");
    if (lc_path_join(made.blobs, MAX_PATH, dir, "blobs").error ||
        lc_path_join(made.sha256, MAX_PATH, made.blobs, "sha256").error)
        die2("Error: the path of the image's directory is too long: ", dir);
    on_failure(export_undo);

    /* An image inside what it is an image of would be read while it is
     * written. Looked at before the directory is made, by the one it is to
     * be in: making it among lightbox's own files and taking it away again
     * gave the directory above it the time of now, a container's rootfs/
     * among them, which is in the container's next image. And once more
     * below, when the directory is there. */
    char bases[MAX_PATH], within[MAX_PATH], above[MAX_PATH];
    bases_dir_path(bases);
    size_t len = lc_string_length(dir);
    while (len > 1 && dir[len - 1] == '/')
        len--;
    if (len < sizeof(within)) {
        lc_bytes_copy(within, dir, len);
        within[len] = '\0';
        if (!lc_path_parent(above, sizeof(above), within).error &&
            (dir_is_under(above, cfg_global.container_dir) || dir_is_under(above, bases)))
            die2("Error: export does not write an image among lightbox's own files: ", dir);
    }

    lc_sysret rc = lc_kernel_mkdirat(AT_FDCWD, dir, MODE_PRIVATE_DIR);
    if (rc == 0) {
        made.made_dir = true;
    } else if (rc != -LC_ERR_EXIST) {
        die2("Error: cannot make the image's directory, which has to be in one that is there: ", dir);
    } else {
        image_dir_take(dir, gen);
    }

    /* by what the directory is, now that it is there: one that was there may be one of lightbox's own */
    if (dir_is_under(dir, cfg_global.container_dir) || dir_is_under(dir, bases))
        die2("Error: export does not write an image among lightbox's own files: ", dir);

    if (earlier.there)
        return;         /* its two directories are there */
    if (lc_kernel_mkdirat(AT_FDCWD, made.blobs, MODE_PRIVATE_DIR) < 0)
        die2("Error: cannot make ", made.blobs);
    made.made_blobs = true;
    if (lc_kernel_mkdirat(AT_FDCWD, made.sha256, MODE_PRIVATE_DIR) < 0)
        die2("Error: cannot make ", made.sha256);
    made.made_sha256 = true;
}

static void image_file(const char *name, const char *content) {
    char path[MAX_PATH];
    if (lc_path_join(path, sizeof(path), made.dir, name).error)
        die2("Error: the path of the image's directory is too long: ", made.dir);
    made_file(path);
    if (write_text(path, content, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error)
        die2("Error: cannot write ", path);
}

static void say_count(const char *before, uint64_t count, const char *after) {
    char digits[24];
    u64_text(digits, count);
    print_str(STDOUT, before);
    print_str(STDOUT, digits);
    print_str(STDOUT, after);
}

void cmd_export(int argc, char **argv) {
    static const char usage[] = "Usage: lightbox export <name> <dir>";
    for (int i = 0; i < argc && i < 2; i++)
        if (argv[i][0] == '-')
            die2("Error: unknown option: ", argv[i]);
    if (argc < 2)
        die(usage);
    if (argc > 2)
        die2(argv[2][0] == '-' ? "Error: unknown option: " : "Error: unexpected argument: ", argv[2]);
    const char *name = argv[0], *dir = argv[1];
    validate_name(name);
    if (!dir[0])
        die(usage);

    /* Held to the end of this process: no start, and no other command that
     * changes the container, comes between its files and their image. */
    container_lock(name);
    char creating[MAX_PATH];
    container_creating_path(creating, name);
    if (lc_file_exists(creating).value)
        die2("Error: the container was not created completely, and is not exported; remove it with rm: ", name);
    if (is_running(name))
        die2("Error: container is running (stop it first): ", name);

    static container_config cfg;
    container_config_load_or_die(name, &cfg);
    char root[MAX_PATH], lower[MAX_PATH] = "";
    container_root(root, name);
    if (!lc_file_is_directory(root).value)
        die2("Error: the container has no root filesystem to export: ", name);
    if (cfg.base[0] && (!base_rootfs_path(lower, cfg.base) || !lc_file_is_directory(lower).value))
        die2("Error: the base snapshot that the container overlays is not there: ", cfg.base);

    /* The generation this export is: the one on record where the container
     * was not started since, so that one container gives one image; one more
     * where it was; the first of a line where it has none. It goes on record
     * when the image is whole. */
    static generation gen;
    bool of_a_line = generation_read(name, &gen), started_since = generation_changed(name);
    if (!of_a_line) {
        gen = (generation){ .number = 1, .count = 1 };
        if (lc_random_hex(gen.lineage, LINEAGE_HEX).error || lc_random_hex(gen.tokens[0], GENERATION_HEX).error)
            die("Error: cannot draw what names the container's line and this generation of it");
        gen.lineage[LINEAGE_HEX] = gen.tokens[0][GENERATION_HEX] = '\0';
    } else if (started_since) {
        if (gen.count == GENERATIONS_KEPT) {
            lc_bytes_move(gen.tokens[0], gen.tokens[1], sizeof(gen.tokens[0]) * (GENERATIONS_KEPT - 1));
            gen.count--;
        }
        if (gen.number == INT32_MAX || lc_random_hex(gen.tokens[gen.count], GENERATION_HEX).error)
            die("Error: cannot draw what names this generation of the container");
        gen.tokens[gen.count++][GENERATION_HEX] = '\0';
        gen.number++;
    }

    image_dir_make(dir, &gen);
    print_str(STDOUT, "Exporting container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "' to ");
    print_str(STDOUT, dir);
    print_str(STDOUT, "...\n");

    /* The layers. The files of a container with --userns that overlays a
     * snapshot are its root's on this host, uid_start and above; an image
     * has them from 0, as the snapshot and a copy have them on the disk. */
    struct blob layers[LAYERS_MAX];
    int nlayers = 0;
    bool base_there = false;
    if (cfg.base[0]) {
        struct blob *base = &layers[nlayers++];
        char kept[LC_SHA256_HEX + 1];
        uint64_t kept_size;
        /* The snapshot as a layer is in the directory from the export before,
         * named by the digest the snapshot keeps and held to it when the
         * image there was read: it is not read again, nor written. */
        base_there = earlier.there && earlier.base[0] && base_layer_read(cfg.base, kept, &kept_size) &&
                     streq(kept, earlier.base) && kept_size == earlier.base_size;
        if (base_there) {
            lc_bytes_copy(base->digest, kept, sizeof(base->digest));
            base->size = kept_size;
        } else {
            blob_of_tree(lower, false, 0, 0, base);
        }
        if (!base_there && base_layer_read(cfg.base, kept, &kept_size) && (!streq(kept, base->digest) || kept_size != base->size)) {
            print_str(STDERR, "Warning: the base snapshot ");
            print_str(STDERR, cfg.base);
            print_str(STDERR, " is another layer than it was when it was last written: its files were\n"
                              "changed after it was taken, under every container that overlays it\n");
        }
        if (!base_there && base_layer_keep(cfg.base, base->digest, base->size) != 0) {
            print_str(STDERR, "Warning: the digest of the base snapshot ");
            print_str(STDERR, cfg.base);
            print_str(STDERR, " could not be kept beside it\n");
        }
        blob_of_tree(root, true, cfg.userns ? cfg.uid_start : 0, cfg.userns ? cfg.gid_start : 0, &layers[nlayers++]);
    } else {
        blob_of_tree(root, false, 0, 0, &layers[nlayers++]);
    }
    uint64_t bytes = 0;
    for (int i = 0; i < nlayers; i++)
        bytes += layers[i].size;

    /* The configuration: what the image is for, and its layers as they are
     * before any compression, which here is as they are. */
    static struct text t;
    struct blob config, manifest;
    t = (struct text){ 0 };
    add(&t, "{\"architecture\":\"" OCI_ARCHITECTURE "\",\"os\":\"linux\",\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[");
    for (int i = 0; i < nlayers; i++) {
        add(&t, i ? "," : "");
        add_digest(&t, &layers[i]);
    }
    add(&t, "]}}");
    text_whole(&t, "the image's configuration");
    blob_of_text(&t, &config);

    /* The manifest: the configuration, the layers, and the container's limits */
    t = (struct text){ 0 };
    add(&t, "{\"schemaVersion\":2,\"mediaType\":\"" MEDIA_MANIFEST "\",\"config\":{");
    add_descriptor(&t, MEDIA_CONFIG, &config);
    add(&t, "},\"layers\":[");
    for (int i = 0; i < nlayers; i++) {
        add(&t, i ? ",{" : "{");
        add_descriptor(&t, MEDIA_LAYER, &layers[i]);
        add(&t, "}");
    }
    add(&t, "],\"annotations\":{\"" ANNOTATION "version\":\"" ANNOTATIONS_VERSION "\"");
    add_annotation(&t, "name", name);
    add_annotation(&t, "mem", cfg.mem);
    if (cfg.swap[0])
        add_annotation(&t, "swap", cfg.swap);
    add_annotation(&t, "pids", cfg.pids);
    add_annotation(&t, "cpu", cfg.cpu);
    if (cfg.ttl[0])
        add_annotation(&t, "ttl", cfg.ttl);
    char generation_number[24], history[GENERATION_HISTORY_MAX];
    u64_text(generation_number, gen.number);
    generation_history_text(&gen, history);
    add_annotation(&t, "lineage", gen.lineage);
    add_annotation(&t, "generation", generation_number);
    add_annotation(&t, "history", history);
    add(&t, "}}");
    text_whole(&t, "the image's manifest");
    blob_of_text(&t, &manifest);
    sync_dir_or_die(made.sha256);
    sync_dir_or_die(made.blobs);

    /* and last what makes the directory an image */
    if (!earlier.there)
        image_file(OCI_LAYOUT_FILE, OCI_LAYOUT_TEXT);
    t = (struct text){ 0 };
    add(&t, "{\"schemaVersion\":2,\"mediaType\":\"" MEDIA_INDEX "\",\"manifests\":[{");
    add_descriptor(&t, MEDIA_MANIFEST, &manifest);
    add(&t, ",\"platform\":{\"architecture\":\"" OCI_ARCHITECTURE "\",\"os\":\"linux\"}}]}");
    text_whole(&t, "the image's index");
    if (!earlier.there) {
        image_file(OCI_INDEX_FILE, t.bytes);
    } else {
        /* The index of the image before gives way to the new one in one
         * step: until then the directory is the image it was, and a failure
         * leaves it so. Then the blobs that only the image before named go. */
        char index[MAX_PATH], gone[MAX_PATH];
        if (lc_path_join(index, sizeof(index), made.dir, OCI_INDEX_FILE).error ||
            write_text(index, t.bytes, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error)
            die2("Error: cannot write the image's index in ", made.dir);
        on_failure(NULL);
        for (int i = 0; i < earlier.nblobs; i++) {
            bool named = streq(earlier.blobs[i], manifest.digest) || streq(earlier.blobs[i], config.digest);
            for (int l = 0; l < nlayers; l++)
                named = named || streq(earlier.blobs[i], layers[l].digest);
            if (!named && !lc_path_join(gone, sizeof(gone), made.sha256, earlier.blobs[i]).error)
                (void)lc_kernel_unlinkat(AT_FDCWD, gone, 0);
        }
        sync_dir_or_die(made.sha256);
    }
    char parent[MAX_PATH];
    if (made.made_dir && !lc_path_parent(parent, sizeof(parent), dir).error)
        sync_dir_or_die(parent);
    on_failure(NULL);

    print_str(STDOUT, "Container '");
    print_str(STDOUT, name);
    print_str(STDOUT, "' exported: ");
    say_count("", (uint64_t)nlayers, nlayers == 1 ? " layer, " : " layers, ");
    say_count("", written.entries, " entries, ");
    say_count("", bytes, " bytes\n");
    print_str(STDOUT, "Image sha256:");
    print_str(STDOUT, manifest.digest);
    lc_print_char(STDOUT, '\n');
    if (earlier.there)
        print_str(STDOUT, base_there ? "In the place of the image of the export before: the layer that is the base snapshot was there, and\n"
                                       "is not written again\n"
                                     : "In the place of the image of the export before\n");
    /* the image is whole: the container is at its generation, and not started since */
    if ((!of_a_line || started_since) && generation_keep(name, &gen) != 0)
        print_str(STDERR, "Warning: the generation of this export could not be kept beside the container: import --replace\n"
                          "will not know an image that continues it\n");
    else
        generation_unchanged(name);
    print_str(STDOUT, "Generation ");
    print_str(STDOUT, generation_number);
    print_str(STDOUT, !of_a_line ? ", the first of the container's line\n"
                                 : started_since ? ": the container was started since the one before\n"
                                                 : ", as the export before: the container was not started since\n");
    if (written.sockets)
        say_count("Note: ", written.sockets, written.sockets == 1 ? " socket was left out: it is of a process that is gone\n"
                                                                 : " sockets were left out: they are of processes that are gone\n");
    if (written.attributes_left)
        say_count("Note: ", written.attributes_left,
                  written.attributes_left == 1
                      ? " extended attribute was left out: an image has security.capability and user.* alone\n"
                      : " extended attributes were left out: an image has security.capability and user.* alone\n");
}

/* ─── Reading an image (ROADMAP I.6) ────────────────────────────────────── */

/*
 * An image is read before anything is made of it, and all of it: the index,
 * the manifest it names, the configuration and every layer, each blob held
 * to the size and the SHA-256 its descriptor names it by. What is wrong ends
 * the command with the directory and the blob named, and nothing was made.
 *
 * A layer's blob stays open from there, so that what is unpacked later is
 * the file that was looked at; and what is unpacked is held once more, to
 * the digest the configuration names for the layer as it is unpacked, which
 * is the one check that holds for a layer that was compressed and for a file
 * that was changed in between (image_unpack).
 */

#define MEDIA_LAYER_GZIP MEDIA_LAYER "+gzip"
#define MEDIA_TEXT_MAX   128
#define DIGEST_PREFIX    "sha256:"

static char image_text[JSON_TEXT_MAX + 1];      /* the index, then the manifest, then the configuration */

/* A text of an image's as it is said to whoever runs the command: not one
 * with control characters in it, which a terminal would obey. */
static const char *shown(const char *text) {
    return lc_string_has_control(text, lc_string_length(text)) ? "(a text with control characters)" : text;
}

[[noreturn]] static void image_refused(const char *dir, const char *what, const char *detail) {
    print_str(STDERR, "Error: ");
    print_str(STDERR, dir);
    print_str(STDERR, " is no image that import takes: ");
    print_str(STDERR, what);
    if (detail)
        print_str(STDERR, detail);
    lc_print_char(STDERR, '\n');
    fail_now();
}

/* A text of the image's as JSON, with the file or the blob it is and where
 * in it named when it is none. */
static json_value image_json(const char *dir, const char *what, size_t len) {
    json_value root;
    json_refusal why;
    if (json_check(image_text, len, &root, &why) != 0) {
        char line[24], column[24];
        u64_text(line, why.line);
        u64_text(column, why.column);
        print_str(STDERR, "Error: ");
        print_str(STDERR, dir);
        print_str(STDERR, " is no image that import takes: ");
        print_str(STDERR, what);
        print_str(STDERR, " is no JSON, at ");
        print_str(STDERR, line);
        print_str(STDERR, ":");
        print_str(STDERR, column);
        print_str(STDERR, ": ");
        print_str(STDERR, why.why ? why.why : "it is refused");
        lc_print_char(STDERR, '\n');
        fail_now();
    }
    return root;
}

/* The value at a path, or one of no length where there is none. A name
 * there in letters of another case is two things to two readers. */
static json_value image_at(const char *dir, json_value v, const char *path, const char *what) {
    json_value found;
    int there = json_at(v, path, &found);
    if (there < 0) {
        print_str(STDERR, "Error: ");
        print_str(STDERR, dir);
        print_str(STDERR, " is no image that import takes: ");
        print_str(STDERR, what);
        print_str(STDERR, " has a name on the way to ");
        print_str(STDERR, path);
        print_str(STDERR, " in letters of another case, which readers of JSON take two ways\n");
        fail_now();
    }
    return there == 1 ? found : (json_value){ 0 };
}

static bool text_at(const char *dir, json_value v, const char *path, const char *what, char *out, size_t size) {
    json_value found = image_at(dir, v, path, what);
    return found.len != 0 && json_text(found, out, size) >= 0;
}

static bool whole_at(const char *dir, json_value v, const char *path, const char *what, uint64_t *number) {
    json_value found = image_at(dir, v, path, what);
    return found.len != 0 && json_kind_of(found) == JSON_NUMBER && json_whole(found, number);
}

/* exactly so many digits of lower-case hex */
static bool hex_digits(const char *text, size_t count) {
    if (lc_string_length(text) != count)
        return false;
    for (size_t i = 0; i < count; i++)
        if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f')))
            return false;
    return true;
}

/* "sha256:<64 hex digits>": the digits, or false */
static bool digest_of(const char *text, char digest[LC_SHA256_HEX + 1]) {
    size_t prefix = sizeof(DIGEST_PREFIX) - 1;
    if (lc_string_length(text) != prefix + LC_SHA256_HEX || lc_bytes_compare(text, DIGEST_PREFIX, prefix) != 0 ||
        !lc_sha256_hex_valid(text + prefix, LC_SHA256_HEX))
        return false;
    lc_bytes_copy(digest, text + prefix, LC_SHA256_HEX + 1);
    return true;
}

struct descriptor {
    char     media[MEDIA_TEXT_MAX];
    char     digest[LC_SHA256_HEX + 1];
    uint64_t size;
};

/* What names a blob: its media type, its digest and its size */
static void descriptor_at(const char *dir, json_value v, const char *what, struct descriptor *d) {
    char digest[sizeof(DIGEST_PREFIX) + LC_SHA256_HEX + 1];
    if (json_kind_of(v) != JSON_OBJECT || !text_at(dir, v, "/mediaType", what, d->media, sizeof(d->media)))
        image_refused(dir, what, " is named without a media type");
    if (!text_at(dir, v, "/digest", what, digest, sizeof(digest)) || !digest_of(digest, d->digest))
        image_refused(dir, what, " is named by what is no SHA-256");
    if (!whole_at(dir, v, "/size", what, &d->size) || d->size > (uint64_t)INT64_MAX)
        image_refused(dir, what, " is named without a size");
}

/* A file of the image's own directory, which is no blob: its text, and its length */
static size_t image_file_read(const char *dir, int32_t dirfd, const char *name) {
    lc_file_info st;
    lc_sysret fd = lc_kernel_open_file_at(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    if (fd < 0)
        image_refused(dir, "it has no ", name);
    if (lc_file_stat_fd((int32_t)fd, &st).error || st.type != LC_DT_REG)
        image_refused(dir, "it has no file ", name);
    lc_sysret n = lc_kernel_read_all((int32_t)fd, image_text, sizeof(image_text));
    lc_kernel_close_file((int32_t)fd);
    if (n < 0 || (size_t)n > JSON_TEXT_MAX)
        image_refused(dir, name, " cannot be read, or is longer than is read");
    return (size_t)n;
}

/* The blob a descriptor names, open: a regular file in blobs/sha256, of that size */
static int32_t blob_open(const char *dir, int32_t blobs, const char *what, const struct descriptor *d) {
    lc_file_info st;
    lc_sysret fd = lc_kernel_open_file_at(blobs, d->digest, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    if (fd < 0)
        image_refused(dir, what, " is not among its blobs");
    if (lc_file_stat_fd((int32_t)fd, &st).error ||
        st.type != LC_DT_REG)
        image_refused(dir, what, " is no regular file");
    if (st.size != d->size)
        image_refused(dir, what, " has another size than it is named with");
    return (int32_t)fd;
}

/*
 * The same, held to the descriptor: its bytes have that SHA-256. With text, a
 * blob that is JSON, its bytes are in image_text and the descriptor is closed
 * again; a layer's stays open, and is given back.
 */
static int32_t blob_held(const char *dir, int32_t blobs, const char *what, const struct descriptor *d, bool text) {
    static uint8_t piece[65536];
    lc_sha256_context hash;
    uint8_t digest[LC_SHA256_BYTES];
    char hex[LC_SHA256_HEX + 1];

    int32_t fd = blob_open(dir, blobs, what, d);
    if (text && d->size > JSON_TEXT_MAX)
        image_refused(dir, what, " is longer than is read");

    lc_sha256_start(&hash);
    uint64_t left = d->size;
    while (left) {
        size_t want = left < sizeof(piece) ? (size_t)left : sizeof(piece);
        lc_sysret n = lc_kernel_read_retry(fd, text ? (void *)(image_text + (d->size - left)) : (void *)piece, want);
        if (n <= 0)
            image_refused(dir, what, " cannot be read to its end");
        lc_sha256_add(&hash, text ? (const void *)(image_text + (d->size - left)) : (const void *)piece, (size_t)n);
        left -= (uint64_t)n;
    }
    lc_sha256_finish(&hash, digest);
    lc_sha256_hex(digest, hex);
    if (!streq(hex, d->digest))
        image_refused(dir, what, " is not what it is named by: its bytes have another SHA-256");
    if (text) {
        lc_kernel_close_file(fd);
        return -1;
    }
    return fd;
}

static void note(const char *before, const char *subject, const char *after) {
    print_str(STDOUT, "Note: ");
    print_str(STDOUT, before);
    print_str(STDOUT, subject);
    print_str(STDOUT, after);
    lc_print_char(STDOUT, '\n');
}

/*
 * What the manifest says of the container, under ac.ozkr.lightbox.: the five
 * limits are taken, each when it is one as an option would give it; the
 * name is kept, to be said. Anything else under that name, whatever it asks
 * for, is said and not taken, and so is all of it when its version is not
 * the one this lightbox writes.
 */
static void annotations_read(const char *dir, json_value manifest, image *img) {
    json_value all = image_at(dir, manifest, "/annotations", "the manifest");
    if (all.len == 0)
        return;
    if (json_kind_of(all) != JSON_OBJECT)
        image_refused(dir, "the manifest", " has annotations that are no object");

    char version[16] = "";
    bool said_version = false;
    /* its generation: a line, a number and the tokens, or none of the three */
    static generation gen;
    char lineage[LINEAGE_HEX + 1] = "", number[16] = "", history[GENERATION_HISTORY_MAX] = "";
    int generation_number = 0;
    gen = (generation){ 0 };
    size_t prefix = sizeof(ANNOTATION) - 1;
    json_item item;
    for (bool more = json_first(all, &item); more; more = json_next(&item)) {
        char name[sizeof(ANNOTATION) + 64], value[GENERATION_HISTORY_MAX + 8];
        if (json_text(item.name, name, sizeof(name)) < 0) {
            /* too long to be one of lightbox's, unless it begins as one */
            if (item.name.len > prefix + 1 && lc_bytes_compare(item.name.text + 1, ANNOTATION, prefix) == 0)
                note("the image has an annotation under " ANNOTATION, " with a name longer than any import knows", ", which is not taken");
            continue;
        }
        if (lc_string_length(name) <= prefix || lc_bytes_compare(name, ANNOTATION, prefix) != 0)
            continue;
        const char *key = name + prefix;
        bool is_text = json_kind_of(item.value) == JSON_STRING && json_text(item.value, value, sizeof(value)) >= 0 &&
                       !lc_string_has_control(value, lc_string_length(value));
        int64_t ms;
        int quota;
        char *into = NULL;
        size_t size = 0;
        bool ok = false;
        if (streq(key, "version")) {
            into = version, size = sizeof(version), ok = is_text;
            said_version = true;
        } else if (streq(key, "name")) {
            into = img->name, size = sizeof(img->name), ok = is_text && name_is_valid(value);
        } else if (streq(key, "mem")) {
            into = img->mem, size = sizeof(img->mem), ok = is_text && mem_limit_ok(value);
        } else if (streq(key, "swap")) {
            into = img->swap, size = sizeof(img->swap), ok = is_text && swap_limit_ok(value);
        } else if (streq(key, "pids")) {
            into = img->pids, size = sizeof(img->pids), ok = is_text && pids_limit_ok(value);
        } else if (streq(key, "cpu")) {
            into = img->cpu, size = sizeof(img->cpu), ok = is_text && parse_cpu_limit(value, &quota);
        } else if (streq(key, "ttl")) {
            into = img->ttl, size = sizeof(img->ttl), ok = is_text && parse_duration_ms(value, &ms);
        } else if (streq(key, "lineage")) {
            into = lineage, size = sizeof(lineage), ok = is_text && hex_digits(value, LINEAGE_HEX);
        } else if (streq(key, "generation")) {
            into = number, size = sizeof(number), ok = is_text && parse_int_in(value, 1, INT32_MAX, &generation_number);
        } else if (streq(key, "history")) {
            into = history, size = sizeof(history), ok = is_text && generation_history_take(value, &gen);
        }
        if (!into)
            note("the image says ", shown(name), ", which import does not take: what a container may do is said here");
        else if (!ok || !str_copy(into, value, size))
            note("the image says ", shown(name), " with what is no such value, which is not taken");
    }
    if (said_version && !streq(version, ANNOTATIONS_VERSION)) {
        note("the image's annotations are of the version ", version[0] ? shown(version) : "(none that is read)",
             ", and this lightbox reads " ANNOTATIONS_VERSION ": none of them is taken");
        img->name[0] = img->mem[0] = img->swap[0] = img->pids[0] = img->cpu[0] = img->ttl[0] = '\0';
    }
    /* a container that export wrote says so, and no other image is taken for one */
    img->lightbox = said_version && streq(version, ANNOTATIONS_VERSION);
    /* a generation is all three, and a number that its tokens fit under */
    if (img->lightbox && lineage[0] && number[0] && history[0] && generation_number >= gen.count) {
        lc_bytes_copy(gen.lineage, lineage, sizeof(gen.lineage));
        gen.number = (uint32_t)generation_number;
        img->gen = gen;
    } else if (lineage[0] || number[0] || history[0]) {
        note("the image names a generation of its container", " in part, or with a number its history does not fit",
             ": it is taken to name none");
    }
}

/* ─── Generations (ROADMAP I.10) ────────────────────────────────────────── */

void generation_history_text(const generation *g, char out[GENERATION_HISTORY_MAX]) {
    bool cut = false;
    size_t pos = 0;
    out[0] = '\0';
    for (int i = 0; i < g->count && i < GENERATIONS_KEPT; i++) {
        pos = str_append(out, pos, i ? "," : "", GENERATION_HISTORY_MAX, &cut);
        pos = str_append(out, pos, g->tokens[i], GENERATION_HISTORY_MAX, &cut);
    }
}

bool generation_history_take(const char *text, generation *g) {
    g->count = 0;
    for (const char *p = text; ; p += GENERATION_HEX + 1) {
        if (g->count == GENERATIONS_KEPT)
            return false;
        for (int i = 0; i < GENERATION_HEX; i++)
            if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f')))
                return false;
        lc_bytes_copy(g->tokens[g->count], p, GENERATION_HEX);
        g->tokens[g->count++][GENERATION_HEX] = '\0';
        if (p[GENERATION_HEX] == '\0')
            return true;
        if (p[GENERATION_HEX] != ',')
            return false;
    }
}

static bool generation_path(char out[MAX_PATH], const char *name, const char *file) {
    char cdir[MAX_PATH];
    container_dir_path(cdir, name);
    return !lc_path_join(out, MAX_PATH, cdir, file).error;
}

bool generation_read(const char *name, generation *g) {
    char path[MAX_PATH], text[LINEAGE_HEX + 16 + GENERATION_HISTORY_MAX + 4];
    *g = (generation){ 0 };
    if (!generation_path(path, name, ".generation") || read_file(path, text, sizeof(text)) <= 0)
        return false;
    size_t len = lc_string_length(text);
    if (len && text[len - 1] == '\n')
        text[--len] = '\0';
    /* "<line> <number> <tokens>" */
    char *number = text + LINEAGE_HEX + 1, *tokens = number;
    if (len < LINEAGE_HEX + 4 || text[LINEAGE_HEX] != ' ')
        return false;
    text[LINEAGE_HEX] = '\0';
    while (*tokens && *tokens != ' ')
        tokens++;
    if (*tokens != ' ')
        return false;
    *tokens++ = '\0';
    lc_result n = lc_parse_int64(number, lc_string_length(number), 1, INT32_MAX);
    if (!hex_digits(text, LINEAGE_HEX) || n.error || !generation_history_take(tokens, g) || n.value < g->count) {
        *g = (generation){ 0 };
        return false;
    }
    lc_bytes_copy(g->lineage, text, LINEAGE_HEX + 1);
    g->number = (uint32_t)n.value;
    return true;
}

int generation_keep(const char *name, const generation *g) {
    char path[MAX_PATH], text[LINEAGE_HEX + 16 + GENERATION_HISTORY_MAX + 4], number[24], history[GENERATION_HISTORY_MAX];
    bool cut = false;
    u64_text(number, g->number);
    generation_history_text(g, history);
    size_t pos = str_append(text, 0, g->lineage, sizeof(text), &cut);
    pos = str_append(text, pos, " ", sizeof(text), &cut);
    pos = str_append(text, pos, number, sizeof(text), &cut);
    pos = str_append(text, pos, " ", sizeof(text), &cut);
    pos = str_append(text, pos, history, sizeof(text), &cut);
    str_append(text, pos, "\n", sizeof(text), &cut);
    if (cut || !g->lineage[0] || g->count < 1 || !generation_path(path, name, ".generation"))
        return -1;
    return write_text(path, text, MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error ? -1 : 0;
}

void generation_forget(const char *name) {
    char path[MAX_PATH];
    if (generation_path(path, name, ".generation") && lc_file_exists(path).value)
        (void)lc_file_remove_durable(path);
    generation_unchanged(name);
}

bool generation_changed(const char *name) {
    char path[MAX_PATH];
    return generation_path(path, name, ".changed") && lc_file_exists(path).value;
}

int generation_started(const char *name) {
    char record[MAX_PATH], path[MAX_PATH];
    if (!generation_path(record, name, ".generation") || !generation_path(path, name, ".changed"))
        return -1;
    /* a container of no line has nothing an image could continue */
    if (!lc_file_exists(record).value || lc_file_exists(path).value)
        return 0;
    return write_text(path, "", MODE_PRIVATE_FILE, LC_FILE_WRITE_ATOMIC).error ? -1 : 0;
}

void generation_unchanged(const char *name) {
    char path[MAX_PATH];
    if (generation_path(path, name, ".changed") && lc_file_exists(path).value)
        (void)lc_file_remove_durable(path);
}

/* where among a generation's tokens one is, the newest being 0; -1: nowhere */
static int generation_behind(const generation *g, const char *token) {
    for (int i = g->count - 1; i >= 0; i--)
        if (streq(g->tokens[i], token))
            return g->count - 1 - i;
    return -1;
}

generation_relation generation_compare(const generation *first, const generation *second) {
    if (!first->lineage[0] || first->count < 1 || second->count < 1 || !streq(first->lineage, second->lineage))
        return GENERATION_OF_ANOTHER_LINE;
    const char *newest_first = first->tokens[first->count - 1], *newest_second = second->tokens[second->count - 1];
    if (streq(newest_first, newest_second))
        return GENERATION_THE_SAME;
    if (generation_behind(second, newest_first) > 0)
        return GENERATION_CONTINUED;
    if (generation_behind(first, newest_second) > 0)
        return GENERATION_CONTINUES;
    return GENERATION_APART;
}

bool image_layout_at(const char *dir) {
    static const char *const parts[] = { OCI_LAYOUT_FILE, OCI_INDEX_FILE, "blobs" };
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        char path[MAX_PATH];
        if (lc_path_join(path, sizeof(path), dir, parts[i]).error || !lc_file_exists(path).value)
            return false;
    }
    return true;
}

/* An image at a path, which messages call dir. With looked, it is for
 * another machine: see image_look. */
static void image_read(const char *path, const char *dir, bool looked, image *img) {
    struct descriptor named, config;
    char text[MEDIA_TEXT_MAX];
    uint64_t number;

    *img = (image){ 0 };
    str_copy_or_die(img->dir, path, sizeof(img->dir), "the image's directory");
    lc_sysret dirfd = lc_kernel_open_file(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dirfd < 0)
        die2("Error: there is no directory with an image at ", dir);
    lc_sysret between = lc_kernel_open_file_at((int32_t)dirfd, "blobs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    lc_sysret blobs = between < 0 ? between
        : lc_kernel_open_file_at((int32_t)between, "sha256", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (between >= 0)
        lc_kernel_close_file((int32_t)between);

    /* that it is an image layout, and of the one version there is */
    json_value v = image_json(dir, OCI_LAYOUT_FILE, image_file_read(dir, (int32_t)dirfd, OCI_LAYOUT_FILE));
    if (!text_at(dir, v, "/imageLayoutVersion", OCI_LAYOUT_FILE, text, sizeof(text)) || !streq(text, "1.0.0"))
        image_refused(dir, OCI_LAYOUT_FILE, " does not say that it is an image layout of version 1.0.0");
    if (blobs < 0)
        image_refused(dir, "it has no directory blobs/sha256", NULL);

    /* the index: one manifest */
    v = image_json(dir, OCI_INDEX_FILE, image_file_read(dir, (int32_t)dirfd, OCI_INDEX_FILE));
    lc_kernel_close_file((int32_t)dirfd);
    json_value manifests = image_at(dir, v, "/manifests", OCI_INDEX_FILE);
    if (!whole_at(dir, v, "/schemaVersion", OCI_INDEX_FILE, &number) || number != 2 || json_kind_of(manifests) != JSON_ARRAY)
        image_refused(dir, OCI_INDEX_FILE, " is no image index of schema 2");
    if (json_count(manifests) != 1)
        image_refused(dir, OCI_INDEX_FILE, json_count(manifests) ? " names more than one image, and import takes a directory with one"
                                                                 : " names no image");
    json_item only;
    if (!json_first(manifests, &only))
        image_refused(dir, OCI_INDEX_FILE, " names no image");
    descriptor_at(dir, only.value, "the manifest", &named);
    if (streq(named.media, MEDIA_INDEX))
        image_refused(dir, OCI_INDEX_FILE, " names an index of images and no image, which is not read");
    if (!streq(named.media, MEDIA_MANIFEST))
        image_refused(dir, "the manifest is of a type that is not read: ", shown(named.media));
    lc_bytes_copy(img->manifest, named.digest, sizeof(img->manifest));

    /* the manifest: the configuration, the layers and the annotations */
    (void)blob_held(dir, (int32_t)blobs, "the manifest", &named, true);
    v = image_json(dir, "the manifest", (size_t)named.size);
    if (!whole_at(dir, v, "/schemaVersion", "the manifest", &number) || number != 2)
        image_refused(dir, "the manifest", " is no image manifest of schema 2");
    if (image_at(dir, v, "/mediaType", "the manifest").len != 0 &&
        (!text_at(dir, v, "/mediaType", "the manifest", text, sizeof(text)) || !streq(text, MEDIA_MANIFEST)))
        image_refused(dir, "the manifest", " says it is of another type than the index names it with");
    descriptor_at(dir, image_at(dir, v, "/config", "the manifest"), "the configuration", &config);
    if (!streq(config.media, MEDIA_CONFIG))
        image_refused(dir, "the configuration is of a type that is not read: ", shown(config.media));
    lc_bytes_copy(img->config, config.digest, sizeof(img->config));
    json_value layers = image_at(dir, v, "/layers", "the manifest");
    size_t count = json_kind_of(layers) == JSON_ARRAY ? json_count(layers) : 0;
    if (count == 0 || count > IMAGE_LAYERS_MAX)
        image_refused(dir, "the manifest", count ? " names more layers than are read, which is " STRINGIFY(IMAGE_LAYERS_MAX)
                                                 : " names no layers");
    static struct descriptor of_layer[IMAGE_LAYERS_MAX];
    json_item item;
    for (bool more = json_first(layers, &item); more; more = json_next(&item)) {
        struct descriptor *d = &of_layer[img->nlayers];
        image_layer *layer = &img->layers[img->nlayers++];
        descriptor_at(dir, item.value, "a layer", d);
        layer->gzip = streq(d->media, MEDIA_LAYER_GZIP);
        if (!layer->gzip && !streq(d->media, MEDIA_LAYER))
            image_refused(dir, "it has a layer of a type that is not read: ", shown(d->media));
        lc_bytes_copy(layer->digest, d->digest, sizeof(layer->digest));
        layer->size = d->size;
        layer->fd = -1;
    }
    if (!looked)
        annotations_read(dir, v, img);

    /* the configuration: what the image is for, and each layer as it is unpacked */
    (void)blob_held(dir, (int32_t)blobs, "the configuration", &config, true);
    v = image_json(dir, "the configuration", (size_t)config.size);
    char os[32], arch[32];
    if (!text_at(dir, v, "/os", "the configuration", os, sizeof(os)) ||
        !text_at(dir, v, "/architecture", "the configuration", arch, sizeof(arch)))
        image_refused(dir, "the configuration", " does not say what the image is for");
    if (!looked && (!streq(os, "linux") || !streq(arch, OCI_ARCHITECTURE))) {
        print_str(STDERR, "Error: ");
        print_str(STDERR, dir);
        print_str(STDERR, " is an image for ");
        print_str(STDERR, shown(os));
        print_str(STDERR, " on ");
        print_str(STDERR, shown(arch));
        print_str(STDERR, ", and this lightbox runs linux on " OCI_ARCHITECTURE ": nothing in it would run\n");
        fail_now();
    }
    /* A command to start is the image's word for what a container of
     * lightbox's has /init.sh for: it is not read, and that it is there is
     * said. A name in letters of another case is nothing to refuse here. */
    static const char *const commands[] = { "/config/Entrypoint", "/config/Cmd" };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        json_value found;
        if (json_at(v, commands[i], &found) == 1 && json_kind_of(found) == JSON_ARRAY && json_count(found) > 0)
            img->command = true;
    }
    json_value ids = image_at(dir, v, "/rootfs/diff_ids", "the configuration");
    if (!text_at(dir, v, "/rootfs/type", "the configuration", text, sizeof(text)) || !streq(text, "layers") ||
        json_kind_of(ids) != JSON_ARRAY || json_count(ids) != (size_t)img->nlayers)
        image_refused(dir, "the configuration", " does not name the manifest's layers as they are unpacked");
    int n = 0;
    for (bool more = json_first(ids, &item); more; more = json_next(&item), n++) {
        char digest[sizeof(DIGEST_PREFIX) + LC_SHA256_HEX + 1];
        image_layer *layer = &img->layers[n];
        if (json_text(item.value, digest, sizeof(digest)) < 0 || !digest_of(digest, layer->diff_id))
            image_refused(dir, "the configuration", " names a layer by what is no SHA-256");
        /* one that is not compressed is unpacked as it is */
        if (!layer->gzip && !streq(layer->diff_id, layer->digest))
            image_refused(dir, "the configuration", " names another layer than the manifest, for one that is not compressed");
    }

    /* and every layer, which stays open */
    for (int i = 0; i < img->nlayers; i++) {
        if (looked)
            lc_kernel_close_file(blob_open(dir, (int32_t)blobs, "a layer", &of_layer[i]));
        else
            img->layers[i].fd = blob_held(dir, (int32_t)blobs, "a layer", &of_layer[i], false);
    }
    lc_kernel_close_file((int32_t)blobs);
}

void image_open(const char *dir, image *img) {
    image_read(dir, dir, false, img);
}

void image_open_received(const char *dir, image *img) {
    image_read(dir, "what came on standard input", false, img);
}

void image_look(const char *dir, image *img) {
    image_read(dir, dir, true, img);
}

const char *image_reference(const char *text, const char **digest) {
    static const char scheme[] = "docker://", pin[] = "@" DIGEST_PREFIX;
    static const char shape[] = "it is docker://<registry>/<name>@sha256:<digest>";
    size_t len = lc_string_length(text), tail = sizeof(pin) - 1 + LC_SHA256_HEX;
    size_t from = sizeof(scheme) - 1;
    if (!lc_string_starts_with(text, len, scheme, from))
        return shape;
    if (len > 512)
        return "it is longer than a name in a registry";
    if (len <= from + tail || lc_bytes_compare(text + len - tail, pin, sizeof(pin) - 1) != 0 ||
        !hex_digits(text + len - LC_SHA256_HEX, LC_SHA256_HEX))
        return "it has no @sha256:<digest> of 64 digits: a name alone is another image on another day";
    bool slash = false, port = false;
    for (size_t i = from; i < len - tail; i++) {
        char c = text[i];
        bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!word && (i == from || (c != '.' && c != '_' && c != '-' && c != '/' && c != ':')))
            return shape;
        if (c == '/')
            slash = true;
        /* a registry's port is before the first slash, a tag after the last */
        if (c == ':' && (slash || port))
            return "it has a tag and a digest, of which skopeo takes one";
        port = port || c == ':';
    }
    if (!slash)
        return "it names no registry: Docker's is docker://docker.io/library/<name>@sha256:<digest>";
    *digest = text + len - LC_SHA256_HEX;
    return NULL;
}

struct send_sink {
    int32_t fd;
    bool    failed;
};

static int send_write(void *to, const void *data, size_t len) {
    struct send_sink *sink = to;
    sink->failed = lc_kernel_write_all(sink->fd, data, len) != (lc_sysret)len;
    return sink->failed ? -1 : 0;
}

/* A blob may be named twice, as two layers that are one, and is sent once */
int image_send(const image *img, int32_t fd) {
    static char blobs[IMAGE_LAYERS_MAX + 2][sizeof("blobs/sha256/") + LC_SHA256_HEX];
    static const char *names[IMAGE_LAYERS_MAX + 4];
    static tar_writer w;
    size_t count = 0, nblobs = 0;
    names[count++] = OCI_LAYOUT_FILE;
    names[count++] = OCI_INDEX_FILE;
    for (int i = -2; i < img->nlayers; i++) {
        const char *digest = i == -2 ? img->manifest : i == -1 ? img->config : img->layers[i].digest;
        bool cut = false, sent = false;
        size_t at = str_append(blobs[nblobs], 0, "blobs/sha256/", sizeof(blobs[0]), &cut);
        (void)str_append(blobs[nblobs], at, digest, sizeof(blobs[0]), &cut);
        for (size_t b = 0; b < nblobs && !sent; b++)
            sent = streq(blobs[b], blobs[nblobs]);
        if (!sent)
            names[count++] = blobs[nblobs++];
    }
    struct send_sink sink = { .fd = fd };
    w = (tar_writer){ .sink = send_write, .to = &sink, .plain = true, .owners_root = true, .no_setid = true };
    lc_sysret dirfd = lc_kernel_open_file(img->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dirfd < 0) {
        (void)LC_PRINT_LINE(STDERR, "Error: there is no directory with an image at ", img->dir);
        return -1;
    }
    int rc = tar_write_names(&w, (int32_t)dirfd, names, count);
    lc_kernel_close_file((int32_t)dirfd);
    if (rc != 0 && !sink.failed)
        (void)LC_PRINT_LINE(STDERR, "Error: the image in ", img->dir, " cannot be sent: ", w.failed_at, " ", w.failure);
    return rc;
}

void image_layers_text(const image *img, int count, char out[BASE_IMAGE_TEXT_MAX]) {
    bool cut = false;
    size_t pos = 0;
    out[0] = '\0';
    for (int i = 0; i < count && i < img->nlayers; i++) {
        pos = str_append(out, pos, DIGEST_PREFIX, BASE_IMAGE_TEXT_MAX, &cut);
        pos = str_append(out, pos, img->layers[i].diff_id, BASE_IMAGE_TEXT_MAX, &cut);
        pos = str_append(out, pos, "\n", BASE_IMAGE_TEXT_MAX, &cut);
    }
    if (cut)
        die("Error: an image's layers do not fit in the record of a snapshot");
}

/* ─── Unpacking ─────────────────────────────────────────────────────────── */

static int64_t layer_read(void *from, void *data, size_t len) {
    return lc_kernel_read_retry(*(const int32_t *)from, data, len);
}

/*
 * The inflater (ROADMAP L.3). A compressed layer is bytes somebody else
 * wrote, which the host's gzip read before L.3, as nobody, with no
 * capability, a network of its own and a filter of the forty-odd calls a
 * program of a C library makes. The inflater is held to less: it closes
 * every descriptor but the blob and its two pipes, and puts itself in
 * seccomp's strict mode, in which read, write, exit and rt_sigreturn are its
 * calls, and any other ends it with SIGKILL, for good. lightc's decoder makes
 * no call and allocates nothing, and its state and buffers are this file's,
 * so it needs no other.
 *
 * A fault of the decoder's that bytes of a layer could reach then has the
 * blob to read and two pipes to write into, and nothing else: no file to
 * open, no process to signal or trace, no memory to map, no network. Its
 * ids, root's, and its capabilities let it make no call that it may not
 * make, so they are left as they are. What it writes is read by the process
 * that unpacks, as a layer that is not compressed is, and held all the same
 * to the digest the configuration names.
 */
static lc_inflate_state inflate_state;
static uint8_t inflate_in[65536], inflate_out[65536];

/* The blob unpacked into data, from where the blob stands: how it went. */
static image_inflated inflate_all(int32_t blob, int32_t data) {
    lc_inflate_start(&inflate_state, LC_INFLATE_GZIP);
    size_t have = 0, at = 0;
    bool last = false;
    for (;;) {
        if (at == have && !last) {
            lc_sysret n = lc_kernel_read_retry(blob, inflate_in, sizeof(inflate_in));
            if (n < 0)
                return (image_inflated){ INFLATE_UNREAD, (int32_t)-n, inflate_state.input_total };
            have = (size_t)n;
            at = 0;
            last = n == 0;
        }
        size_t consumed = 0, produced = 0;
        lc_result step = lc_inflate_step(&inflate_state, inflate_in + at, have - at, last, inflate_out,
                                         sizeof(inflate_out), &consumed, &produced);
        at += consumed;
        if (produced > 0) {
            lc_sysret n = lc_kernel_write_all(data, inflate_out, produced);
            if (n != (lc_sysret)produced)
                return (image_inflated){ INFLATE_UNWRITTEN, n < 0 ? (int32_t)-n : 0, inflate_state.input_total };
        }
        /* a stream that the blob ends before is wrong where the blob ends */
        if (step.error)
            return (image_inflated){
                last && inflate_state.error_offset == inflate_state.input_total ? INFLATE_CUT : INFLATE_WRONG,
                step.error, inflate_state.error_offset };
        if (step.value == LC_INFLATE_DONE)
            return (image_inflated){ INFLATE_OK, 0, inflate_state.input_total };
    }
}

/* The inflater's process: confined before it reads a byte, then at work;
 * then it says how it went and ends, by exit, as strict mode has it. */
static _Noreturn void inflate_and_end(int32_t blob, int32_t data, int32_t say) {
    image_inflated how = { INFLATE_CONFINE, 0, 0 };
    if (close_all_fds_but(blob, data, say) == 0 &&
        lc_kernel_prctl(PR_SET_SECCOMP, LB_SECCOMP_MODE_STRICT, 0, 0, 0) == 0)
        how = inflate_all(blob, data);
    lb_sys_exit_thread(lc_kernel_write_all(say, &how, sizeof(how)) == (lc_sysret)sizeof(how) ? 0 : 1);
}

int image_inflate_start(int32_t blob, image_inflater *inflater) {
    int32_t data[2], said[2];
    if (lc_kernel_create_pipe(data, O_CLOEXEC) < 0)
        return -1;
    if (lc_kernel_create_pipe(said, O_CLOEXEC) < 0) {
        lc_kernel_close_file(data[0]);
        lc_kernel_close_file(data[1]);
        return -1;
    }
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        /* as the host's gzip had them: no signal blocked, and nothing of the
         * parent's to clean up */
        uint64_t no_signals = 0;
        lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);
        on_failure(NULL);
        inflate_and_end(blob, data[1], said[1]);
    }
    lc_kernel_close_file(data[1]);
    lc_kernel_close_file(said[1]);
    if (pid < 0) {
        lc_kernel_close_file(data[0]);
        lc_kernel_close_file(said[0]);
        return -1;
    }
    *inflater = (image_inflater){ (int32_t)pid, data[0], said[0] };
    return 0;
}

image_inflated image_inflate_end(image_inflater *inflater) {
    image_inflated how = { 0 };
    lc_wait_status status;
    lc_sysret got = lc_kernel_read_all(inflater->said, &how, sizeof(how));
    lc_kernel_close_file(inflater->said);
    bool waited = wait_child(inflater->pid, &status) == 0;
    int32_t signal = waited && status.state == LC_CHILD_KILLED ? status.signal : 0;
    /* the reader stopped, and closed its end, before it had all */
    if (signal == LC_SIGPIPE)
        return (image_inflated){ INFLATE_UNWRITTEN, LC_ERR_PIPE, 0 };
    /* what came back is not taken on trust */
    if (!waited || lc_wait_status_exit_code(&status) != 0 || got != (lc_sysret)sizeof(how) ||
        how.failure >= INFLATE_FAILURES ||
        how.failure == INFLATE_ENDED)
        return (image_inflated){ INFLATE_ENDED, signal, 0 };
    return how;
}

void image_inflate_say(const image_inflated *how) {
    char number[24];
    switch (how->failure) {
    case INFLATE_OK:
        print_str(STDERR, "its gzip stream was unpacked whole");
        break;
    case INFLATE_WRONG:
        u64_text(number, how->at);
        print_str(STDERR, "it is not gzip, or its gzip stream is wrong, at offset ");
        print_str(STDERR, number);
        break;
    case INFLATE_CUT:
        u64_text(number, how->at);
        print_str(STDERR, "its blob ends at offset ");
        print_str(STDERR, number);
        print_str(STDERR, ", before its gzip stream does");
        break;
    case INFLATE_UNREAD:
        print_str(STDERR, "its blob could not be read: ");
        print_str(STDERR, lc_error_name(how->error));
        break;
    case INFLATE_UNWRITTEN:
        print_str(STDERR, "what its gzip stream unpacks to was not all read");
        break;
    case INFLATE_CONFINE:
        print_str(STDERR, "the process that unpacks its gzip stream could not be held to what that needs");
        break;
    default:
        print_str(STDERR, "the process that unpacks its gzip stream ended without a result");
        if (how->error > 0) {
            u64_text(number, (uint64_t)how->error);
            print_str(STDERR, ", by signal ");
            print_str(STDERR, number);
        }
        break;
    }
}

int image_unpack(const image *img, int first, int count, const char *dir, tar_into into, uint32_t uid_start,
                 uint32_t gid_start, image_unpacked *total) {
    static tar_reader r;
    lc_sysret dirfd = lc_kernel_open_file(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (dirfd < 0) {
        print_str(STDERR, "Error: cannot open the directory an image is unpacked into\n");
        return -1;
    }
    int rc = 0;
    for (int i = first; rc == 0 && i < first + count && i < img->nlayers; i++) {
        const image_layer *layer = &img->layers[i];
        char number[24], hex[LC_SHA256_HEX + 1];
        image_inflater inflater = { -1, -1, -1 };
        u64_text(number, (uint64_t)i + 1);
        if (lc_kernel_seek_position(layer->fd, 0, 0) != 0) {
            print_str(STDERR, "Error: cannot read layer ");
            print_str(STDERR, number);
            print_str(STDERR, " from its beginning\n");
            rc = -1;
            break;
        }
        if (layer->gzip && image_inflate_start(layer->fd, &inflater) != 0) {
            print_str(STDERR, "Error: cannot start to unpack layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image, which is compressed\n");
            rc = -1;
            break;
        }

        int32_t source = layer->gzip ? inflater.data : layer->fd;
        r = (tar_reader){ .source = layer_read, .from = &source, .source_fd = source, .uid_start = uid_start, .gid_start = gid_start,
                          .into = into };
        int unpacked = tar_read_tree(&r, (int32_t)dirfd);
        image_inflated inflated = { INFLATE_OK, 0, 0 };
        if (layer->gzip) {
            /* closed first: an inflater that still writes then ends, and does not wait for a reader */
            lc_kernel_close_file(inflater.data);
            inflated = image_inflate_end(&inflater);
        }
        lc_sha256_hex(r.digest, hex);
        /* a stream that is wrong is why the reader failed, where it did, and
         * one that was not all read is because the reader failed */
        if (inflated.failure != INFLATE_OK && (unpacked == 0 || inflated.failure != INFLATE_UNWRITTEN)) {
            print_str(STDERR, "Error: layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image cannot be unpacked: ");
            image_inflate_say(&inflated);
            lc_print_char(STDERR, '\n');
            rc = -1;
        } else if (unpacked != 0) {
            print_str(STDERR, "Error: layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image cannot be unpacked");
            if (r.failed_at[0]) {
                print_str(STDERR, ": ");
                print_str(STDERR, r.failed_at);
            }
            print_str(STDERR, ": ");
            print_str(STDERR, r.failure ? r.failure : "it could not be read");
            lc_print_char(STDERR, '\n');
            rc = -1;
        } else if (!streq(hex, layer->diff_id)) {
            print_str(STDERR, "Error: layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image is, as it was unpacked, not the layer its configuration names\n");
            rc = -1;
        } else if (total) {
            total->entries += r.entries;
            total->devices += r.devices;
            total->attributes_left += r.attributes_left;
            total->bytes += r.bytes;
        }
    }
    lc_kernel_close_file((int32_t)dirfd);
    return rc;
}

void image_notes(const image *img, const image_unpacked *unpacked) {
    char count[24];
    if (unpacked->devices) {
        u64_text(count, unpacked->devices);
        note(count, unpacked->devices == 1 ? " device of the image's was not made" : " devices of the image's were not made",
             ": a container's devices are lightbox's to give");
    }
    if (unpacked->attributes_left) {
        u64_text(count, unpacked->attributes_left);
        note(count, unpacked->attributes_left == 1 ? " extended attribute of the image's was not set"
                                                   : " extended attributes of the image's were not set", "");
    }
    if (img->command)
        note("the image names a command to start, which lightbox does not read", "",
             ": a container starts its /init.sh, where it has one");
}

/*
 * A compressed layer that is not unpacked, as its snapshot is here: held all
 * the same to the digest its configuration names, through the inflater, and
 * nothing written (the maintainer's word of 2026-11-23). What a snapshot
 * has was held to that digest when it was made, so that no byte of a blob
 * that is another tree could reach a container; but an image that is not what
 * it says would be taken on a machine that has the layer and refused on one
 * that has not. 0, or -1 once said.
 */
static int layers_held(const image *img, int count) {
    static uint8_t piece[65536];
    for (int i = 0; i < count && i < img->nlayers; i++) {
        const image_layer *layer = &img->layers[i];
        if (!layer->gzip)
            continue;   /* its blob is the layer, held to that digest when it was read */
        char number[24], hex[LC_SHA256_HEX + 1];
        uint8_t digest[LC_SHA256_BYTES];
        image_inflater inflater;
        lc_sha256_context hash;
        u64_text(number, (uint64_t)i + 1);
        if (lc_kernel_seek_position(layer->fd, 0, 0) != 0 || image_inflate_start(layer->fd, &inflater) != 0) {
            print_str(STDERR, "Error: cannot start to unpack layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image, to hold it to its digest\n");
            return -1;
        }
        lc_sha256_start(&hash);
        lc_sysret n;
        while ((n = lc_kernel_read_retry(inflater.data, piece, sizeof(piece))) > 0)
            lc_sha256_add(&hash, piece, (size_t)n);
        lc_kernel_close_file(inflater.data);
        image_inflated inflated = image_inflate_end(&inflater);
        lc_sha256_finish(&hash, digest);
        lc_sha256_hex(digest, hex);
        if (n < 0) {
            print_str(STDERR, "Error: what layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image unpacks to could not be read\n");
            return -1;
        }
        if (inflated.failure != INFLATE_OK) {
            print_str(STDERR, "Error: layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image cannot be unpacked: ");
            image_inflate_say(&inflated);
            lc_print_char(STDERR, '\n');
            return -1;
        }
        if (!streq(hex, layer->diff_id)) {
            print_str(STDERR, "Error: layer ");
            print_str(STDERR, number);
            print_str(STDERR, " of the image is, as it was unpacked, not the layer its configuration names\n");
            return -1;
        }
    }
    return 0;
}

int image_base(const image *img, int count, char id[BASE_ID_TEXT], bool *took, image_unpacked *total) {
    static char layers[BASE_IMAGE_TEXT_MAX];
    *took = false;
    image_layers_text(img, count, layers);
    if (base_of_layers(layers, id))
        return layers_held(img, count);

    /* its source line is no path: what it was unpacked from */
    char source[sizeof(DIGEST_PREFIX) + LC_SHA256_HEX + 32], fresh[MAX_PATH], rootfs[MAX_PATH];
    bool cut = false;
    size_t pos = str_append(source, 0, DIGEST_PREFIX, sizeof(source), &cut);
    pos = str_append(source, pos, img->layers[0].diff_id, sizeof(source), &cut);
    if (count > 1)
        (void)str_append(source, pos, " and the layers over it", sizeof(source), &cut);
    if (cut || base_begin(source, id, fresh) != 0)
        return -1;
    if (lc_path_join(rootfs, sizeof(rootfs), fresh, "rootfs").error || lc_kernel_mkdirat(AT_FDCWD, rootfs, 0755) < 0 ||
        image_unpack(img, 0, count, rootfs, TAR_INTO_TREE, 0, 0, total) != 0 || base_image_keep(fresh, layers) != 0) {
        require_rm_rf(fresh);
        return -1;
    }
    if (base_commit(id, fresh) != 0)
        return -1;
    *took = true;
    return 0;
}
