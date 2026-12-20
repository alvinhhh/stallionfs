/* Check native producer work bounds independently of runner timing. */
#undef clock_gettime
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include "../stallionfs/_native_import.h"

static int fail_clock;
int sfs_inventory_clock(clockid_t clock, struct timespec *value) {
    if (fail_clock && clock == CLOCK_REALTIME) {
        fail_clock = 0;
        errno = ENXIO;
        return -1;
    }
    return clock_gettime(clock, value);
}

static size_t visits, inventory_reads, fault_at;
static int path_fault = -1;
static uint64_t inventory_bytes;
enum { MAP_REAL, MAP_DROP, MAP_MOVE, MAP_INNER, MAP_EXTRA };
static int map_fault;
static size_t successors, holes;
static enum sfs_status query_map(sfs_image *image, sfs_view view, uint64_t generation,
        const uint8_t digest[32], sfs_inode id, uint64_t start, const sfs_verify_budget *budget,
        uint64_t *block, int *found, sfs_result *result) {
    ++successors;
    enum sfs_status status = sfs_image_next_mapped_block(image, view, generation, digest,
                                                        id, start, budget, block, found, result);
    if (status != SFS_OK) return status;
    if (map_fault == MAP_DROP && *found && *block == 8192) *found = 0;
    if (map_fault == MAP_MOVE && *found && *block == 8192) --*block;
    if (map_fault == MAP_EXTRA && !*found) { *block = start; *found = 1; }
    return status;
}
static enum sfs_status query_region(sfs_image *image, sfs_view view, uint64_t generation,
        const uint8_t digest[32], sfs_inode id, uint64_t start, enum sfs_seek_region region,
        const sfs_verify_budget *budget, uint64_t *offset, int *found, sfs_result *result) {
    assert(region == SFS_SEEK_HOLE);
    ++holes;
    enum sfs_status status = sfs_image_seek_region(image, view, generation, digest,
                                                  id, start, region, budget, offset, found, result);
    if (status == SFS_OK && map_fault == MAP_INNER && *found && !start) *offset = 4096;
    return status;
}
static struct dirent *count_readdir(DIR *dir) {
    if (fault_at && visits == fault_at) { errno = EIO; return NULL; }
    struct dirent *d = readdir(dir);
    if (d && strcmp(d->d_name, ".") && strcmp(d->d_name, "..")) visits++;
    return d;
}
static ssize_t count_pread(int fd, void *p, size_t size, off_t offset) {
    inventory_reads++;
    inventory_bytes += size;
    ssize_t n = pread(fd, p, size, offset);
    if (fd == path_fault && n > 0) memset(p, 0, (size_t)n);
    return n;
}
static unsigned alias_calls, stop_alias;
static int (*entry_callback)(void *, sfs_inode, sfs_load_entry *);
static int fault_alias_entry(void *context, sfs_inode id, sfs_load_entry *entry) {
    int failed = entry_callback(context, id, entry);
    if (!failed && entry->alias_of && ++alias_calls == stop_alias) fail_clock = 1;
    return failed;
}
static enum sfs_status fault_alias_load(sfs_image *h, uint64_t count, const sfs_load_source *source, sfs_result *out) {
    sfs_load_source wrapped = *source;
    entry_callback = source->entry;
    wrapped.entry = fault_alias_entry;
    return sfs_image_load_sorted(h, count, &wrapped, out);
}
static size_t pool_limit = SIZE_MAX;
static void *inventory_malloc(size_t n) {
    if (n > pool_limit) { errno = ENOMEM; return NULL; }
    return malloc(n);
}
static int weaken_after_close;
static int swap_after_close, image_swap;
static enum sfs_status swap_on_close(sfs_image *image, sfs_result *result) {
    enum sfs_status status = sfs_image_close(image, result);
    if (weaken_after_close && !--weaken_after_close) assert(!chmod("input", 01700));
    if (swap_after_close && !--swap_after_close) {
        const char *target = image_swap ? "owned/image.sfs" : "input/native-ranges";
        assert(!rename(target, image_swap ? "owned/saved" : "input/saved"));
        if (image_swap == 1) return status;
        int fd = open(target, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
        assert(fd >= 0 && !close(fd));
    }
    return status;
}
/* Let the import observe the name once after the exclusive create loses,
 * then move it aside before final readback. Never alter the core's open. */
static int move_conflict;
static int observe_conflict(int fd, const char *name, struct stat *st, int flags) {
    int result = fstatat(fd, name, st, flags);
    if (!result && move_conflict && !strcmp(name, "image.sfs")) {
        assert(!renameat(fd, name, fd, "saved"));
        move_conflict = 0;
    }
    return result;
}
/* Fixed capacity and compactness fixtures exclude only host provenance.
 * Match their open source identities; retain every other name and real error. */
static const struct stat *fixture_xattr_sources;
static size_t fixture_xattr_count;
static ssize_t fixture_flistxattr(int fd, char *names, size_t size, int options) {
    if (!fixture_xattr_sources) return flistxattr(fd, names, size, options);
    struct stat st;
    if (fstat(fd, &st)) return -1;
    int source = 0;
    for (size_t i = 0; i < fixture_xattr_count; ++i)
        if (st.st_dev == fixture_xattr_sources[i].st_dev &&
            st.st_ino == fixture_xattr_sources[i].st_ino) source = 1;
    if (!source) return flistxattr(fd, names, size, options);
    ssize_t length = flistxattr(fd, NULL, 0, options);
    if (length < 0) return -1;
    if (!length) return 0;
    char *all = malloc((size_t)length);
    if (!all) { errno = ENOMEM; return -1; }
    ssize_t got = flistxattr(fd, all, (size_t)length, options);
    int error = errno;
    if (got < 0) { free(all); errno = error; return -1; }
    if (got != length) { free(all); errno = ERANGE; return -1; }
    size_t kept = 0;
    for (size_t at = 0; at < (size_t)got;) {
        size_t n = strnlen(all + at, (size_t)got - at);
        if (!n || n == (size_t)got - at) { free(all); errno = EIO; return -1; }
        if (strcmp(all + at, "com.apple.provenance")) {
            memmove(all + kept, all + at, n + 1);
            kept += n + 1;
        }
        at += n + 1;
    }
    if (names && size) {
        if (size < kept) { free(all); errno = ERANGE; return -1; }
        memcpy(names, all, kept);
    }
    free(all);
    errno = error;
    return (ssize_t)kept;
}
#define flistxattr fixture_flistxattr
#define fstatat observe_conflict
#define sfs_image_close swap_on_close
#define malloc inventory_malloc
#define readdir count_readdir
#define pread count_pread
#define sfs_image_next_mapped_block query_map
#define sfs_image_seek_region query_region
#define sfs_image_load_sorted fault_alias_load
#include "../stallionfs/_native_import.c"
#undef sfs_image_load_sorted
#undef sfs_image_seek_region
#undef sfs_image_next_mapped_block
#undef pread
#undef readdir
#undef malloc
#undef sfs_image_close
#undef fstatat
#undef flistxattr

static void file_at(int fd, const char *name) {
    int f = openat(fd, name, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
    assert(f >= 0 && !close(f));
}
static int cancel_after_scan(void *unused) {
    (void)unused;
    return visits >= NAME_PAGE + 3;
}
static void check_identities(void) {
    int fd = open("identities", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    assert(fd >= 0);
    const sfs_import_options options = {.source_identity={19,0}};
    /* Two groups collide during growth. Their aliases appear out of order
     * after every rehash. Refusing either external link must name the first
     * affected entry even though reconciliation reads backwards. */
    uint64_t second = 2;
    while ((identity_hash(19, second) & 4095) != (identity_hash(19, 1) & 4095)) second++;
    for (unsigned external = 0; external <= 1; external++) {
        sfs_import_report report = {0};
        importer c = {.inventory=fd, .options=&options, .report=&report};
        for (unsigned i = 0; i < 2052; ++i) {
            unsigned first = i < 2049 ? i : (i == 2050 ? 2 : 1);
            record r = {.first=i, .depth=i != 0};
            r.captured.st_dev = 19;
            r.captured.st_ino = first == 2 ? second : first > 2 ? second + first : first;
            r.captured.st_mode = first ? S_IFREG : S_IFDIR;
            r.captured.st_nlink = first == 1 ? 3 + external : first == 2 ? 2 + external : 1;
            r.captured.st_atimespec.tv_sec = i;
            c.current = i;
            assert(!identity_capture(&c, i, &r) && r.first == first);
            assert(r.captured.st_atimespec.tv_sec == first);
            assert(!put_record(&c, i, &r));
            c.count++;
        }
        assert(c.identity_capacity == 4096 && c.identity_used == 2049);
        if (external) {
            assert(reconcile_links(&c) && !strcmp(report.reason, "external-hardlink"));
            assert(report.failed_record == 1 && report.local_error == ENOTSUP);
        } else {
            assert(!reconcile_links(&c) && report.parent_steps == c.count - 1);
            assert(!identity_find(&c, c.identities, c.identity_capacity, 20, 1));
            assert(!strcmp(report.reason, "unsafe-path") && report.local_error == EXDEV);
        }
        free(c.identities);
    }
    assert(!close(fd));
}
static void check_runs(void) {
    assert(!mkdir("names", 0700));
    int fd = open("names", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    int scratch = open("names.tmp", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    assert(fd >= 0 && scratch >= 0);
    sfs_import_options opts = {0};
    sfs_import_report report = {0};
    importer c = {.options=&opts, .report=&report, .names=scratch};
    directory_names list;
    unsigned n = 0;
    const unsigned sizes[] = {0, 1, NAME_PAGE-1, NAME_PAGE, NAME_PAGE+1, 2*NAME_PAGE, 4*NAME_PAGE+5, POOL_NAMES, POOL_NAMES+1};
    for (size_t k = 0; k < sizeof(sizes)/sizeof(*sizes); ++k) {
        while (n < sizes[k]) {
            char name[16];
            snprintf(name, sizeof(name), "x-%04u", 9999 - n++);
            file_at(fd, name);
        }
        visits = 0;
        assert(!list_directory(&c, fd, &list) && list.count == n && visits == n);
        raw_name name = {0};
        for (unsigned i = 0; i < n; ++i) {
            char expected[16];
            snprintf(expected, sizeof(expected), "x-%04u", 10000 - n + i);
            assert(!listed_name(&c, &list, i, name) && !strcmp(name, expected));
        }
        if (n <= POOL_NAMES) assert(!c.directory_scratch);
        else assert(c.directory_scratch == 2 * n * sizeof(raw_name));
        if (n <= NAME_PAGE) assert(!c.pool_bytes);
        if (n == NAME_PAGE + 1 || n == 4*NAME_PAGE + 5) {
            assert(list.packed && c.pool_bytes == (n == NAME_PAGE + 1 ? 4096 : 8192));
            /* Fail the initial allocation, then a later growth with hundreds
             * of names already packed. Both must spill without a second scan. */
            free(c.pool); c.pool = NULL; c.pool_bytes = 0;
            pool_limit = n == NAME_PAGE + 1 ? 0 : 4096;
            visits = 0;
            assert(!list_directory(&c, fd, &list) && list.count == n && !list.packed);
            assert(c.pool_bytes == pool_limit && visits == n);
            memset(name, 0, sizeof(name));
            for (unsigned j = 0; j < n; ++j) {
                char expected[16];
                snprintf(expected, sizeof(expected), "x-%04u", 10000 - n + j);
                assert(!listed_name(&c, &list, j, name) && !strcmp(name, expected));
            }
            assert(c.directory_scratch == 2 * n * sizeof(raw_name));
            c.directory_scratch = 0; pool_limit = SIZE_MAX;
        }
    }
    visits = 0; fault_at = NAME_PAGE + 7;
    assert(list_directory(&c, fd, &list) < 0 && report.reason && !strcmp(report.reason, "io") && report.local_error == EIO);
    visits = fault_at = 0; report = (sfs_import_report){0};
    opts.cancelled = cancel_after_scan;
    assert(list_directory(&c, fd, &list) < 0 && report.reason && !strcmp(report.reason, "verification-incomplete"));
    assert(report.local_error == ECANCELED && !report.cleanup_error);
    assert(!close(fd));

    /* The byte limit is independent of the name count. Exercise the
     * exact fill and a spill with a partly filled final page. */
    assert(!mkdir("long-names", 0700));
    fd = open("long-names", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd >= 0);
    opts.cancelled = NULL;
    report = (sfs_import_report){0};
    c.directory_scratch = 0;
    unsigned limit = POOL_BYTES / sizeof(raw_name);
    for (unsigned j = 0; j <= limit; ++j) {
        raw_name name;
        assert(snprintf(name, sizeof(name), "%0255u", j) == 255);
        file_at(fd, name);
        if (j + 1 < limit) continue;
        assert(!list_directory(&c, fd, &list) && list.count == j+1);
        assert(list.packed == (j+1 == limit) && c.pool_bytes == POOL_BYTES);
        memset(name, 0, sizeof(name));
        for (unsigned k = 0; k <= j; ++k) {
            raw_name expected;
            assert(snprintf(expected, sizeof(expected), "%0255u", k) == 255);
            assert(!listed_name(&c, &list, k, name) && !strcmp(name, expected));
        }
    }
    assert(c.directory_scratch == 2 * (limit+1) * sizeof(raw_name));
    free(c.pool);
    assert(!close(scratch) && !close(fd));
}
static int before_create(void *context) {
    int *calls = context;
    (*calls)++;
    return 0;
}
static void check_deep_reopen(void) {
    assert(!mkdir("deep", 0700));
    int fd = open("deep", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    int scratch = open("path.tmp", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    int names = open("ancestors.tmp", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    assert(fd >= 0 && scratch >= 0 && names >= 0);
    sfs_import_options opts = {0};
    sfs_import_report report = {0};
    importer c = {.options=&opts, .report=&report, .root=fd, .inventory=scratch, .names=names, .count=385};
    int cur = dup(fd);
    assert(cur >= 0);
    for (uint64_t i = 0; i < c.count; ++i) {
        if (i + 1 < c.count) assert(!mkdirat(cur, "d", 0700));
        record r = {.parent=i ? i-1 : NONE, .length=1, .name="d"};
        assert(!fstat(cur, &r.captured) && !put_record(&c, i, &r));
        if (!i) c.source_root = r;
        if (i + 1 < c.count) {
            int next = openat(cur, "d", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
            assert(next >= 0 && !close(cur));
            cur = next;
        }
    }
    struct stat last;
    assert(!fstat(cur, &last) && !close(cur));
    const unsigned depths[] = {0, 1, 7, 8, 9, 10, 63, 64, 65, 127, 128, 129, 135, 256, 257, 384};
    for (size_t j = 0; j < sizeof(depths)/sizeof(*depths); ++j) {
        unsigned depth = depths[j];
        unsigned segments = depth ? (depth - 1) / 128 : 0;
        unsigned extra = depth > NEAR_RECORDS ? depth - NEAR_RECORDS - 1 : 0;
        record r;
        assert(!get_record(&c, depth, &r));
        for (int known = 0; known <= 1; ++known) {
            inventory_reads = 0;
            cur = open_record(&c, depth, known ? &r : NULL);
            assert(cur >= 0 && cur != fd && inventory_reads == depth + extra + segments - (known && depth));
            assert(c.directory_scratch == segments * 128 * sizeof(uint64_t));
            assert(!check_fd(&c, cur, &r));
            if (depth == 384) assert(stable_stat(&r.captured, &last));
            assert(!close(cur) && !check_fd(&c, fd, &c.source_root));
        }
    }
    /* A supplied record saves scratch reads, never the live checks. */
    record stale;
    assert(!get_record(&c, 1, &stale));
    ++stale.captured.st_ino;
    assert(open_record(&c, 1, &stale) < 0 && report.reason && !strcmp(report.reason, "source-changed"));
    assert(!check_fd(&c, fd, &c.source_root));
    report = (sfs_import_report){0};
    ++c.source_root.captured.st_ino;
    assert(open_record(&c, 1, NULL) < 0 && report.reason && !strcmp(report.reason, "source-changed"));
    --c.source_root.captured.st_ino;
    assert(!check_fd(&c, fd, &c.source_root));
    report = (sfs_import_report){0};
    path_fault = names;
    assert(open_record(&c, 384, NULL) < 0 && report.reason && !strcmp(report.reason, "source-changed"));
    path_fault = -1; report = (sfs_import_report){0};
    record bad;
    assert(!get_record(&c, 65, &bad));
    bad.parent = 65;
    assert(!put_record(&c, 65, &bad) && open_record(&c, 135, NULL) < 0);
    assert(report.reason && !strcmp(report.reason, "source-changed"));
    assert(!close(scratch) && !close(names) && !close(fd));
}
static void sparse_files(int fd) {
    int f = openat(fd, "islands", O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
    char zero[4096] = {0};
    assert(f >= 0);
    for (off_t i = 0; i < (1 << 20); i += (off_t)sizeof(zero))
        assert(pwrite(f, zero, sizeof(zero), i) == (ssize_t)sizeof(zero));
    assert(pwrite(f, "abc", 3, 0) == 3);
    assert(pwrite(f, zero, sizeof(zero), 32 << 20) == (ssize_t)sizeof(zero));
    assert(pwrite(f, "z", 1, 64 << 20) == 1 && !close(f));
    f = openat(fd, "blank", O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
    assert(f >= 0 && !ftruncate(f, 128 << 20) && !close(f));
}
static void check_sparse(importer *c, const char *destination) {
    record file;
    uint64_t n;
    assert(!child_named(c, 0, "islands", 7, &n, &file) && n != NONE && file.range_count == 3);
    int fd = open("input/repo/islands", O_RDWR|O_CLOEXEC);
    c->ranges = open("native-ranges", O_RDONLY|O_CLOEXEC);
    assert(fd >= 0 && c->ranges >= 0);
    sfs_result result;
    assert(sfs_image_open_readonly(destination, "image.sfs", &c->image, &result) == SFS_OK);
    sfs_metadata_entry metadata;
    assert(sfs_image_stat_metadata(c->image, 0, file.inode, &metadata, &result) == SFS_OK);
    uint64_t referenced = metadata.referenced_data_bytes;
    /* APFS can expose more than one mapped cell around a small write.
     * Measure the complete host extents independently of the inventory. */
    off_t first_end = lseek(fd, 0, SEEK_HOLE);
    off_t zero_end = lseek(fd, 32 << 20, SEEK_HOLE);
    assert(first_end >= (off_t)CELL && first_end < (16 << 20));
    assert(zero_end >= (32 << 20) + (off_t)CELL && zero_end < (64 << 20));
    assert(referenced == (uint64_t)first_end + (uint64_t)(zero_end - (32 << 20)) + CELL);
    successors = holes = 0;
    assert(!verify_file(c, fd, &file, referenced));
    assert(successors == 4 && holes >= 1 && holes <= 3);
    for (map_fault = MAP_DROP; map_fault <= MAP_EXTRA; ++map_fault) {
        c->report->reason = NULL;
        assert(verify_file(c, fd, &file, referenced) < 0);
        assert(c->report->reason && !strcmp(c->report->reason, "verification-mismatch"));
    }
    map_fault = MAP_REAL;
    c->report->reason = NULL;
    assert(pwrite(fd, "x", 1, 64 << 20) == 1);
    assert(verify_file(c, fd, &file, referenced) < 0);
    assert(c->report->reason && !strcmp(c->report->reason, "verification-mismatch"));
    c->report->reason = NULL;
    assert(pwrite(fd, "z", 1, 64 << 20) == 1 && pwrite(fd, "d", 1, 16 << 20) == 1);
    assert(verify_file(c, fd, &file, referenced) < 0);
    assert(c->report->reason && !strcmp(c->report->reason, "source-changed"));
    assert(sfs_image_close(c->image, &result) == SFS_OK && !close(c->ranges) && !close(fd));
}
static void check_alias_failure(void) {
    for (unsigned pass = 1; pass <= 2; ++pass) {
        const char *stage = pass == 1 ? "between-groups" : "final-group";
        assert(!mkdir(stage, 0700) && !chdir(stage));
        assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
        int fd = open("input/repo", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        assert(fd >= 0 && !mkdirat(fd, "d", 0700));
        file_at(fd, "a");
        assert(!linkat(fd, "a", fd, "b", 0) && !linkat(fd, "a", fd, "d/alias", 0));
        file_at(fd, "d/z");
        assert(!close(fd));
        char source[PATH_MAX], destination[PATH_MAX];
        assert(realpath("input/repo", source) && realpath("owned", destination));
        struct stat s, d;
        assert(!stat(source, &s) && !stat(destination, &d));
        int calls = 0;
        sfs_import_options opts = {
            .source=source, .destination=destination, .capacity=UINT64_C(64) << 20,
            .source_identity={(uint64_t)s.st_dev, (uint64_t)s.st_ino},
            .destination_identity={(uint64_t)d.st_dev, (uint64_t)d.st_ino},
            .before_create=before_create, .context=&calls
        };
        sfs_import_report report;
        alias_calls = 0; stop_alias = pass;
        sfs_native_import(&opts, &report);
        stop_alias = 0;
        assert(calls == 1 && !fail_clock && alias_calls == pass);
        assert(report.reason && !strcmp(report.reason, "core") && !report.cleanup_error);
        const char *path = pass == 1 ? "b" : "d/alias";
        assert(report.failed_record == (pass == 1 ? 2u : 4u) && report.failure_path_length == strlen(path));
        assert(report.failure_path && !strcmp(report.failure_path, path));
        free(report.failure_path);
        assert(report.original.status == SFS_TIME_UNAVAILABLE && report.original.system_errno == ENXIO);
        assert(!report.original.transaction_active && !report.original.poisoned && !report.abort_attempted);
        assert(!report.import_committed && !report.candidate_complete && !report.original.fence_attempted);
        assert(report.close_attempted && report.close.status == SFS_OK && !report.reopen_attempted);
        sfs_image *h = NULL; sfs_result r;
        assert(sfs_image_open_readonly(destination, "image.sfs", &h, &r) == SFS_OK && r.generation == 1);
        assert(sfs_image_close(h, &r) == SFS_OK && !chdir(".."));
    }
}
typedef struct {
    sfs_import_options *options;
    sfs_verify_budget *budget;
    char *destination;
    int *calls;
    int stop;
} import_callback_edit;
static int edit_before_create(void *opaque) {
    import_callback_edit *edit = opaque;
    ++*edit->calls;
    if (!edit->stop) {
        struct stat st;
        assert(realpath("other", edit->destination) && !stat("other", &st));
        edit->options->destination_identity[0] = (uint64_t)st.st_dev;
        edit->options->destination_identity[1] = st.st_ino;
        edit->budget->checks = 1;
    }
    return 0;
}
static int cancel_from_callback(void *opaque) {
    import_callback_edit *edit = opaque;
    return edit->stop && *edit->calls;
}
static int create_conflict(void *opaque) {
    file_at(AT_FDCWD, "owned/image.sfs");
    move_conflict = 1;
    return before_create(opaque);
}
static void check_owned_scratch(void) {
    static const char *const stages[] = {"bound", "late-swap", "retarget", "cancel-at-create",
                                         "image-missing", "image-replaced", "existing-removed",
                                         "direct-late-mode"};
    for (unsigned scenario = 0; scenario < sizeof(stages)/sizeof(stages[0]); ++scenario) {
        const char *stage = stages[scenario];
        int late = scenario == 1;
        assert(!mkdir(stage, 0700) && !chdir(stage));
        assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
        int input = open("input", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        assert(input >= 0);
        int file = openat(input, "repo/file", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
        assert(file >= 0 && write(file, "data", 4) == 4);
        assert(!fsetxattr(file, "org.test.value", "abc", 3, 0, 0) && !close(file));
        char source[PATH_MAX], destination[PATH_MAX];
        assert(realpath("input/repo", source) && realpath("owned", destination));
        struct stat s, d, p, st;
        assert(!stat(source, &s) && !stat(destination, &d) && !fstat(input, &p));
        int calls = 0;
        sfs_import_options opts = {source, destination, {(uint64_t)s.st_dev, s.st_ino},
            {(uint64_t)d.st_dev, d.st_ino}, UINT64_C(64) << 20, NULL, NULL, before_create, &calls};
        sfs_import_report report;
        if (!strcmp(stage, "direct-late-mode")) {
            /* Lose privacy after the read-only reopen has already succeeded. */
            weaken_after_close = 2;
            sfs_native_import(&opts, &report);
            assert(!weaken_after_close && calls == 1 && report.import_committed && report.verified);
            assert(report.reopen_close_attempted && report.reopen_close.status == SFS_OK);
            assert(!report.candidate_complete && !report.cleanup_error);
            assert(report.reason && !strcmp(report.reason, "unsafe-path"));
            assert(report.observed && !lstat("owned/image.sfs", &st));
            assert(report.observed_identity[0] == (uint64_t)st.st_dev && report.observed_identity[1] == st.st_ino);
            assert(report.commit.device == (uint64_t)st.st_dev && report.commit.inode == st.st_ino);
            assert(!lstat("native-inventory", &st) && st.st_size > 0);
            assert(!close(input) && !chdir(".."));
            continue;
        }
        sfs_import_scratch binding = {.parent={(uint64_t)p.st_dev, p.st_ino},
            .repository={(uint64_t)s.st_dev, s.st_ino}};
        for (unsigned i = 0; i < SFS_IMPORT_SCRATCH_FILES; ++i) {
            file_at(input, sfs_import_scratch_names[i]);
            assert(!fstatat(input, sfs_import_scratch_names[i], &st, AT_SYMLINK_NOFOLLOW));
            binding.files[i][0] = (uint64_t)st.st_dev;
            binding.files[i][1] = st.st_ino;
        }
        sfs_import_scratch bad = binding;
        bad.repository[1] = d.st_ino;
        sfs_native_import_with_scratch(&opts, &bad, &report);
        assert(report.reason && !report.creation_attempted && !calls && !report.cleanup_error);
        bad = binding;
        bad.files[3][1] = bad.files[0][1];
        sfs_native_import_with_scratch(&opts, &bad, &report);
        assert(report.reason && !report.creation_attempted && !calls && !report.cleanup_error);
        assert(!fstatat(input, "native-inventory", &st, AT_SYMLINK_NOFOLLOW) && !st.st_size);
        assert(!fchmod(input, 01700));
        sfs_native_import_with_scratch(&opts, &binding, &report);
        assert(report.reason && !strcmp(report.reason, "unsafe-path") && !report.creation_attempted);
        assert(!calls && !report.cleanup_error && !fchmod(input, 0700));
        int saturated = 0;
        sfs_verify_budget budget = sfs_import_default_budget(opts.capacity, 2, 1, &saturated);
        import_callback_edit edit = {&opts, &budget, destination, &calls, scenario == 3};
        if (scenario == 2 || scenario == 3) {
            assert(!mkdir("other", 0700));
            opts.context = &edit;
            opts.before_create = edit_before_create;
            opts.cancelled = cancel_from_callback;
            opts.verification_budget = &budget;
        }
        if (scenario == 6) opts.before_create = create_conflict;
        image_swap = scenario == 4 ? 1 : scenario == 5 ? 2 : 0;
        swap_after_close = late || image_swap ? 2 : 0;
        sfs_native_import_with_scratch(&opts, &binding, &report);
        if (scenario == 6) {
            assert(calls == 1 && !move_conflict && report.creation_attempted && report.existing && !report.created);
            assert(report.original.status == SFS_EXISTS && report.original.system_errno == EEXIST);
            assert(report.creation.status == SFS_EXISTS && report.creation.system_errno == EEXIST);
            assert(!report.observed && !report.observed_identity[0] && !report.observed_identity[1]);
            assert(!report.candidate_complete && !report.import_committed && !report.cleanup_error);
            assert(lstat("owned/image.sfs", &st) < 0 && errno == ENOENT);
            assert(!lstat("owned/saved", &st) && !st.st_size);
            assert(!close(input) && !chdir(".."));
            continue;
        }
        if (scenario == 2 || scenario == 3) assert(lstat("other/image.sfs", &st) < 0 && errno == ENOENT);
        if (edit.stop) {
            assert(calls == 1 && report.local_error == ECANCELED && report.reason);
            assert(!strcmp(report.reason, "verification-incomplete") && !report.cleanup_error);
            assert(!report.creation_attempted && !report.created && !report.import_committed && !report.candidate_complete);
            assert(lstat("owned/image.sfs", &st) < 0 && errno == ENOENT);
            assert(!close(input) && !chdir(".."));
            continue;
        }
        if (scenario == 2) {
            assert(budget.checks == 1 && report.budget_explicit && report.budget.checks > 1);
            assert(!lstat("owned/image.sfs", &st) && st.st_ino == report.observed_identity[1]);
        }
        assert(!swap_after_close && calls == 1 && report.verified && report.reopen_close_attempted);
        assert(!report.cleanup_error && report.candidate_complete == (!late && !image_swap));
        if (image_swap) {
            assert(report.reason && !strcmp(report.reason, "publication-unknown") && report.local_error == ESTALE);
            assert(!lstat("owned/saved", &st) && st.st_ino == report.commit.inode);
            if (image_swap == 1) {
                assert(!report.observed && lstat("owned/image.sfs", &st) < 0 && errno == ENOENT);
            } else {
                assert(report.observed && !lstat("owned/image.sfs", &st) && !st.st_size);
                assert(st.st_ino == report.observed_identity[1] && st.st_ino != report.commit.inode);
            }
            image_swap = 0;
        } else if (late) {
            assert(report.reason && !strcmp(report.reason, "unsafe-path"));
            assert(!stat("input/native-ranges", &st) && !st.st_size);
        } else assert(!report.reason);
        for (unsigned i = 0; i < SFS_IMPORT_SCRATCH_FILES; ++i) {
            const char *name = sfs_import_scratch_names[i];
            assert(lstat(name, &st) < 0 && errno == ENOENT);
            if (late && !strcmp(name, "native-ranges")) name = "saved";
            assert(!fstatat(input, name, &st, AT_SYMLINK_NOFOLLOW));
            assert(st.st_ino == binding.files[i][1] && st.st_size > 0);
        }
        assert(!close(input) && !chdir(".."));
    }
}
static void check_global_admission(void) {
    assert(!mkdir("admission", 0700) && !chdir("admission"));
    assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
    file_at(AT_FDCWD, "input/repo/z");
    char source[PATH_MAX], destination[PATH_MAX];
    struct stat s, d;
    assert(realpath("input/repo", source) && realpath("owned", destination));
    assert(!stat(source, &s) && !stat(destination, &d));
    int calls = 0;
    sfs_import_options options = {
        .source=source, .destination=destination, .capacity=5 * CELL,
        .source_identity={(uint64_t)s.st_dev, (uint64_t)s.st_ino},
        .destination_identity={(uint64_t)d.st_dev, (uint64_t)d.st_ino},
        .before_create=before_create, .context=&calls
    };
    sfs_import_report report;
    sfs_native_import(&options, &report);
    assert(calls == 1 && report.entries == 2 && report.creation.status == SFS_OK);
    assert(report.reason && !strcmp(report.reason, "capacity") && report.original.status == SFS_LIMIT);
    assert(report.original.phase == SFS_PHASE_ADMISSION && report.original.physical_end == 4 * CELL);
    assert(!report.original.transaction_active && !report.import_committed && !report.candidate_complete);
    assert(report.failed_record == NONE && !report.failure_path && !report.failure_path_error);
    assert(report.close_attempted && report.close.status == SFS_OK && !report.cleanup_error);
    sfs_image *h = NULL;
    sfs_result r;
    assert(sfs_image_open_readonly(destination, "image.sfs", &h, &r) == SFS_OK && r.generation == 1);
    sfs_entry entry;
    assert(sfs_image_lookup(h, 0, 1, "repo", 4, &entry, &r) == SFS_NOT_FOUND);
    assert(sfs_image_close(h, &r) == SFS_OK && !chdir(".."));
}
/* An ordinary import fits exactly. Only the file attribute exceeds the
 * limit, whether it arrives as a tag, a whole value or a positioned fork. */
static void check_attribute_capacity(void) {
    static unsigned char value[FORK_WINDOW+17];
    const size_t lengths[] = {0, 32, 512, sizeof(value)};
    for (size_t i = 0; i < sizeof(lengths)/sizeof(lengths[0]); ++i) {
        char folder[32], source[PATH_MAX], destination[PATH_MAX];
        snprintf(folder, sizeof(folder), "attr-cap-%zu", i);
        assert(!mkdir(folder, 0700) && !chdir(folder));
        assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
        int fd = open("input/repo/z", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
        assert(fd >= 0 && write(fd, "x", 1) == 1);
        if (lengths[i]) {
            const char *name = i == 3 ? "com.apple.ResourceFork" : "org.test.tag";
            assert(!fsetxattr(fd, name, value, lengths[i], 0, 0));
        }
        struct stat sources[2];
        assert(!fstat(fd, &sources[1]));
        assert(!close(fd));
        struct stat s, d;
        assert(realpath("input/repo", source) && realpath("owned", destination));
        assert(!stat(source, &s) && !stat(destination, &d));
        sources[0] = s;
        int calls = 0;
        sfs_import_options options = {
            .source=source, .destination=destination, .capacity=10 * CELL,
            .source_identity={(uint64_t)s.st_dev, (uint64_t)s.st_ino},
            .destination_identity={(uint64_t)d.st_dev, (uint64_t)d.st_ino},
            .before_create=before_create, .context=&calls
        };
        sfs_import_report report;
        assert(!fixture_xattr_sources);
        fixture_xattr_sources = sources;
        fixture_xattr_count = 2;
        sfs_native_import(&options, &report);
        fixture_xattr_sources = NULL;
        fixture_xattr_count = 0;
        assert(calls == 1 && report.entries == 2 && report.creation.status == SFS_OK);
        assert(report.close_attempted && report.close.status == SFS_OK && !report.cleanup_error);
        if (!i) {
            assert(report.candidate_complete && report.commit.physical_end == 10 * CELL);
        } else {
            assert(report.reason && !strcmp(report.reason, "capacity"));
            assert(report.failed_record == 1 && report.failure_path && !strcmp(report.failure_path, "z"));
            assert(report.original.status == SFS_LIMIT && report.original.phase == SFS_PHASE_ADMISSION);
            assert(report.original.limit_reason == SFS_LIMIT_APPEND_CAPACITY && report.original.physical_end == 9 * CELL);
            assert(!report.original.transaction_active && !report.import_committed && !report.candidate_complete);
            free(report.failure_path);
        }
        sfs_image *h = NULL; sfs_result r;
        assert(sfs_image_open_readonly(destination, "image.sfs", &h, &r) == SFS_OK && r.generation == (i ? 1u : 2u));
        assert(sfs_image_close(h, &r) == SFS_OK && !chdir(".."));
    }
}
static size_t check_imported_attributes(sfs_image *h, const sfs_result *commit, int fd, sfs_inode id) {
    assert(!fixture_xattr_sources);
    ssize_t length = flistxattr(fd, NULL, 0, XATTR_SHOWCOMPRESSION);
    assert(length >= 0);
    char *names = length ? malloc((size_t)length) : NULL;
    assert(!length || names);
    assert(flistxattr(fd, names, (size_t)length, XATTR_SHOWCOMPRESSION) == length);
    size_t count = 0;
    sfs_result r;
    for (size_t at = 0; at < (size_t)length;) {
        const char *name = names + at;
        size_t n = strnlen(name, (size_t)length - at);
        assert(n && n < (size_t)length - at);
        ssize_t size = fgetxattr(fd, name, NULL, 0, 0, XATTR_SHOWCOMPRESSION);
        assert(size >= 0);
        unsigned char *expected = malloc(size ? (size_t)size : 1);
        unsigned char *actual = malloc(size ? (size_t)size : 1);
        assert(expected && actual);
        assert(fgetxattr(fd, name, expected, (size_t)size, 0, XATTR_SHOWCOMPRESSION) == size);
        uint64_t stored; size_t got;
        assert(sfs_image_xattr_size(h, 0, id, name, n, &stored, &r) == SFS_OK && stored == (uint64_t)size);
        assert(sfs_image_read_xattr(h, 0, id, name, n, 0, actual, (size_t)size, &got, &r) == SFS_OK);
        assert(got == (size_t)size && !memcmp(expected, actual, got));
        free(actual); free(expected);
        ++count; at += n + 1;
    }
    unsigned char after[255]; size_t after_length = 0, seen = 0;
    for (;;) {
        sfs_xattr_entry entry; int found;
        assert(sfs_image_next_xattr(h, 0, commit->generation, commit->root_digest, id,
            after_length ? after : NULL, after_length, &entry, &found, &r) == SFS_OK);
        if (!found) break;
        assert(++seen <= count && entry.name_length <= sizeof(after));
        memcpy(after, entry.name, entry.name_length); after_length = entry.name_length;
    }
    assert(seen == count);
    free(names);
    return count;
}
/* Exercise all real directory and file attributes with filtering disabled. */
static void check_unfiltered_attribute_import(void) {
    for (int full = 0; full < 2; ++full) {
        const char *folder = full ? "attr-real-full" : "attr-real-short";
        assert(!mkdir(folder, 0700) && !chdir(folder));
        assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
        int root = open("input/repo", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        int fd = open("input/repo/z", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
        assert(root >= 0 && fd >= 0 && write(fd, "x", 1) == 1);
        assert(!fsetxattr(root, "org.test.dir", "a\0b", 3, 0, 0));
        assert(!fsetxattr(fd, "org.test.file", "c\0d", 3, 0, 0));
        char source[PATH_MAX], destination[PATH_MAX];
        struct stat s, d;
        assert(realpath("input/repo", source) && realpath("owned", destination));
        assert(!stat(source, &s) && !stat(destination, &d));
        int calls = 0;
        sfs_import_options options = {
            .source=source, .destination=destination, .capacity=full ? UINT64_C(64) << 20 : 10 * CELL,
            .source_identity={(uint64_t)s.st_dev, (uint64_t)s.st_ino},
            .destination_identity={(uint64_t)d.st_dev, (uint64_t)d.st_ino},
            .before_create=before_create, .context=&calls
        };
        sfs_import_report report;
        assert(!fixture_xattr_sources);
        sfs_native_import(&options, &report);
        assert(calls == 1 && report.entries == 2 && report.creation.status == SFS_OK);
        assert(report.close_attempted && report.close.status == SFS_OK && !report.cleanup_error);
        if (full) {
            assert(!report.reason && report.candidate_complete && report.import_committed && report.verified);
            assert(report.verify.coverage == SFS_COVERAGE_FULL_REACHABLE);
        } else {
            assert(report.reason && !strcmp(report.reason, "capacity"));
            assert(report.failed_record == 0 && report.failure_path && !strcmp(report.failure_path, "."));
            assert(report.original.status == SFS_LIMIT && report.original.phase == SFS_PHASE_ADMISSION);
            assert(report.original.limit_reason == SFS_LIMIT_APPEND_CAPACITY && report.original.physical_end == 9 * CELL);
            assert(!report.original.transaction_active && !report.import_committed && !report.candidate_complete);
            free(report.failure_path);
        }
        sfs_image *h = NULL; sfs_result r;
        assert(sfs_image_open_readonly(destination, "image.sfs", &h, &r) == SFS_OK && r.generation == (full ? 2u : 1u));
        if (full) {
            check_imported_attributes(h, &report.commit, root, 2);
            check_imported_attributes(h, &report.commit, fd, 3);
        } else {
            sfs_entry entry;
            assert(sfs_image_lookup(h, 0, 1, "repo", 4, &entry, &r) == SFS_NOT_FOUND);
        }
        assert(sfs_image_close(h, &r) == SFS_OK && !close(fd) && !close(root) && !chdir(".."));
    }
}
static void complete_import(int unfiltered) {
    const char *stage = unfiltered ? "complete-real" : "complete-compact";
    assert(!mkdir(stage, 0700) && !chdir(stage));
    assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
    int fd = open("input/repo", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd >= 0);
    struct stat sources[2*NAME_PAGE + 12];
    size_t source_count = 0;
    for (unsigned i = 0; i < 2*NAME_PAGE + 1; ++i) {
        char name[16];
        snprintf(name, sizeof(name), "m-%04u", 1000 - i);
        file_at(fd, name);
        if (unfiltered) {
            const unsigned char value[11] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
            int owner = openat(fd, name, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
            assert(owner >= 0);
            assert(!fsetxattr(owner, "org.test.small", value, sizeof(value), 0, XATTR_CREATE));
            assert(!close(owner));
        }
        assert(!fstatat(fd, name, &sources[source_count++], AT_SYMLINK_NOFOLLOW));
    }
    file_at(fd, "a"); file_at(fd, "aa");
    sparse_files(fd);
    char longest[256]; memset(longest, 'z', 255); longest[255] = 0;
    file_at(fd, longest);
    assert(!mkdirat(fd, "sub", 0700));
    assert(!linkat(fd, "aa", fd, "sub/alias", 0));
    assert(!linkat(fd, "aa", fd, "b", 0));
    assert(!linkat(fd, "m-1000", fd, "sub/second", 0));
    assert(!symlinkat("../aa", fd, "sub/symlink"));
    assert(!symlinkat("absent", fd, "dangling"));
    assert(!mkdirat(fd, "sub/child", 0700));
    file_at(fd, "sub/child/file");
    int shared = openat(fd, "aa", O_RDONLY|O_CLOEXEC);
    assert(shared >= 0);
    assert(!fsetxattr(shared, "org.test.bytes", "a\0b", 3, 0, 0) && !close(shared));
    assert(!fsetxattr(fd, "org.test.dir", "value", 5, 0, 0));
    const char *paths[] = {".", "a", "aa", "islands", "blank", longest, "sub",
                           "sub/symlink", "dangling", "sub/child", "sub/child/file"};
    for (size_t i = 0; i < sizeof(paths)/sizeof(*paths); ++i) {
        assert(source_count < sizeof(sources)/sizeof(*sources));
        assert(!fstatat(fd, paths[i], &sources[source_count++], AT_SYMLINK_NOFOLLOW));
    }
    assert(source_count == sizeof(sources)/sizeof(*sources));
    assert(!close(fd));
    char source[PATH_MAX], destination[PATH_MAX];
    assert(realpath("input/repo", source) && realpath("owned", destination));
    struct stat s, d;
    assert(!stat(source, &s) && !stat(destination, &d));
    int calls = 0;
    sfs_import_options opts = {
        .source=source, .destination=destination, .capacity=UINT64_C(512) << 20,
        .source_identity={(uint64_t)s.st_dev, (uint64_t)s.st_ino},
        .destination_identity={(uint64_t)d.st_dev, (uint64_t)d.st_ino},
        .before_create=before_create, .context=&calls
    };
    if (unfiltered) opts.capacity = UINT64_C(1) << 30;
    sfs_import_report report;
    inventory_reads = visits = 0;
    inventory_bytes = 0;
    assert(!fixture_xattr_sources);
    if (!unfiltered) {
        fixture_xattr_sources = sources;
        fixture_xattr_count = source_count;
    }
    sfs_native_import(&opts, &report);
    fixture_xattr_sources = NULL;
    fixture_xattr_count = 0;
    if (report.reason) fprintf(stderr, "import failed: %s (%d) at %llu\n", report.reason, report.local_error, (unsigned long long)report.failed_record);
    assert(calls == 1 && report.candidate_complete && report.verified && !report.cleanup_error);
    assert(report.entries == 2*NAME_PAGE + 15 && report.verify.coverage == SFS_COVERAGE_FULL_REACHABLE);
    if (!unfiltered) {
        assert(report.commit.physical_end < (4u << 20));
    } else {
        assert(!report.reason && report.import_committed && report.commit.status == SFS_OK);
        assert(!report.budget_explicit && !report.budget_saturated && report.verify.status == SFS_OK);
        assert(report.close_attempted && report.close.status == SFS_OK);
        assert(report.reopen_attempted && report.reopen.status == SFS_OK);
        assert(report.reopen_close_attempted && report.reopen_close.status == SFS_OK);
        assert(report.entries == 527 && visits == 1578);
        assert(report.commit.physical_end > 0 && report.commit.physical_end <= opts.capacity);
        assert(report.reopen.physical_end == report.commit.physical_end);
    }
    /* One capture and both independent comparisons enumerate every name. */
    assert(visits == 3*(report.entries-1));
    assert(inventory_reads < 100*report.entries);
    assert(inventory_bytes < (32u << 20));
    int inventory_fd = open("native-inventory", O_RDONLY|O_CLOEXEC);
    assert(inventory_fd >= 0);
    importer c = {.options=&opts, .report=&report, .inventory=inventory_fd, .names=-1, .count=report.entries};
    uint64_t a, aa, sub, alias, missing; record entry, link;
    assert(!child_named(&c, 0, "a", 1, &a, &entry) && a != NONE);
    assert(!child_named(&c, 0, "aa", 2, &aa, &entry) && aa == a + 1);
    assert(!child_named(&c, 0, "aaa", 3, &missing, &link) && missing == NONE);
    assert(!child_named(&c, 0, "sub", 3, &sub, &link) && sub != NONE);
    assert(!child_named(&c, sub, "alias", 5, &alias, &link) && alias != NONE && link.inode == entry.inode);
    assert(!child_named(&c, sub, "aa", 2, &missing, &link) && missing == NONE);
    assert(!child_named(&c, 0, "b", 1, &alias, &link) && alias != NONE && link.inode == entry.inode);
    assert(!child_named(&c, sub, "symlink", 7, &alias, &link) && alias != NONE && S_ISLNK(link.captured.st_mode));
    if (unfiltered) {
        sfs_image *image = NULL; sfs_result result;
        assert(sfs_image_open_readonly(destination, "image.sfs", &image, &result) == SFS_OK);
        assert(result.generation == report.commit.generation && result.physical_end == report.commit.physical_end);
        assert(result.committed_end == report.commit.committed_end && result.physical_end == result.committed_end);
        assert(!memcmp(result.root_digest, report.commit.root_digest, sizeof(result.root_digest)));
        c.root = open(source, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        assert(c.root >= 0 && !get_record(&c, 0, &c.source_root));
        size_t owners = 0, attributes = 0, empty = 0, symlinks = 0;
        for (uint64_t i = 0; i < c.count; ++i) {
            record owner;
            assert(!get_record(&c, i, &owner));
            if (owner.first != i) continue;
            /* open_record uses O_SYMLINK for links, including the dangling one. */
            int host = open_record(&c, i, &owner);
            assert(host >= 0);
            size_t count = check_imported_attributes(image, &report.commit, host, owner.inode);
            assert(!close(host));
            ++owners; attributes += count; empty += !count;
            symlinks += S_ISLNK(owner.captured.st_mode) != 0;
        }
        assert(owners == 524 && symlinks == 2 && attributes >= 515);
        assert(!close(c.root) && sfs_image_close(image, &result) == SFS_OK);
        printf("inventory full: physical_end=%llu owners=%zu attributes=%zu empty_owners=%zu\n",
            (unsigned long long)report.commit.physical_end, owners, attributes, empty);
    } else {
        printf("inventory compact: physical_end=%llu entries=%llu\n",
            (unsigned long long)report.commit.physical_end, (unsigned long long)report.entries);
    }
    check_sparse(&c, destination);
    assert(!close(inventory_fd) && !chdir(".."));
}
enum run_fault { GOOD, UNORDERED, REPEAT, FORWARD, NON_DIRECTORY, BAD_RUN, BAD_EOF,
                 DUPLICATE_BLOCK, NUL_TARGET, EMPTY_TARGET, LONG_TARGET, LINK_HOLE,
                 STOP_DATA, STOP_ENTRY, STOP_FINISH, STOP_EARLY, STOP_CHUNK, STOP_CHECK };
typedef struct { enum run_fault fault; unsigned chunk, entries, finished; } stream_input;
static int stream_entry(void *context, sfs_inode id, sfs_load_entry *e) {
    stream_input *input = context;
    input->entries++;
    int dir = id == 2 && input->fault != NON_DIRECTORY;
    e->kind = dir ? SFS_DIRECTORY : SFS_FILE;
    e->metadata.mode = dir ? S_IFDIR|0700 : S_IFREG|0600;
    e->parent = id == 2 ? 1 : 2;
    unsigned name = (unsigned)id;
    if (id == 10) {
        if (input->fault == FORWARD) e->parent = id;
        if (input->fault == REPEAT) name--;
        if (input->fault == UNORDERED) name -= 2;
        if (input->fault == STOP_ENTRY) return -1;
    }
    e->length = (size_t)snprintf((char *)e->name, sizeof(e->name), "e%05u", name);
    if (id == 3) { e->size = 100 * CELL + 13; e->blocks = 49; }
    if (id == 4) {
        e->kind = SFS_SYMLINK;
        e->metadata.mode = S_IFLNK|0777;
        e->size = input->fault == EMPTY_TARGET ? 0 : input->fault == LONG_TARGET ? CELL+1 : 6;
        e->blocks = input->fault == LINK_HOLE ? 0 : 1;
    }
    return 0;
}
static int stream_data(void *context, uint64_t *at, uint8_t *bytes, size_t capacity, size_t *n) {
    stream_input *input = context;
    unsigned chunk = input->chunk++;
    assert(capacity == 65536 && chunk <= 4);
    if (chunk == 4) {
        *at = 0; *n = 6;
        memcpy(bytes, "e00003", *n);
        if (input->fault == NUL_TARGET) bytes[3] = 0;
        return 0;
    }
    *at = chunk == 3 ? 100 * CELL : chunk * capacity;
    *n = chunk == 3 ? 13 : capacity;
    memset(bytes, (int)chunk+1, *n);
    if (chunk == 1) {
        if (input->fault == BAD_RUN) *at += 1;
        if (input->fault == BAD_EOF) --*n;
        if (input->fault == DUPLICATE_BLOCK) *at = 0;
        if (input->fault == STOP_DATA) return -1;
    }
    return 0;
}
static int stream_finish(void *context) {
    stream_input *input = context;
    input->finished++;
    return input->fault == STOP_FINISH;
}
static int stream_cancelled(void *context) {
    stream_input *input = context;
    return input->fault == STOP_EARLY || (input->fault == STOP_CHUNK && input->chunk == 1) ||
           (input->fault == STOP_CHECK && input->finished == 14);
}
static int fail_second_cell(void *context, size_t pos, uint8_t *data, size_t length) {
    size_t *calls = context;
    assert(pos == *calls * CELL && length == CELL);
    memset(data, 0x16, length);
    return ++*calls > 1;
}

static void check_fork(void) {
    const char *name = "com.apple.ResourceFork";
    const size_t length = 2 * FORK_WINDOW + 37;
    unsigned char *bytes = malloc(length);
    assert(bytes);
    for (size_t i = 0; i < length; ++i) bytes[i] = (unsigned char)(i % 251);
    int fd = open("document", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    int saved = open("fork.tmp", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    assert(fd >= 0 && saved >= 0 && !fsetxattr(fd, name, bytes, length, 0, 0));
    sfs_import_options opts = {0};
    sfs_import_report report = {0};
    importer c = {.options=&opts, .report=&report, .values=saved};
    record file = {.inode=1};
    assert(!attribute_value(&c, fd, &file, name, strlen(name), 9, length, VALUE_CAPTURE, NULL));
    assert(report.xattr_memory_high_water == FORK_WINDOW);
    assert(!attribute_value(&c, fd, &file, name, strlen(name), 9, length, VALUE_RECHECK, NULL));
    bytes[length - 1] ^= 1;
    assert(!fsetxattr(fd, name, bytes, length, 0, 0));
    assert(attribute_value(&c, fd, &file, name, strlen(name), 9, length, VALUE_RECHECK, NULL));
    assert(report.reason && !strcmp(report.reason, "source-changed") && report.local_error == ESTALE);
    assert(!close(saved) && !close(fd));
    free(bytes);

    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_result r;
    sfs_image *h = NULL;
    assert(sfs_image_create_metadata_version(directory, "stopped-fork", UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
    size_t calls = 0;
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_load_xattr(h, 1, name, strlen(name), 0, NULL, NULL, &r) == SFS_INVALID);
    assert(r.transaction_active && !r.fence_attempted && !r.fence_succeeded);
    assert(sfs_image_load_xattr(h, 1, name, strlen(name), 2*CELL, fail_second_cell, &calls, &r) == SFS_INCOMPLETE);
    assert(calls == 2 && !r.transaction_active && !r.poisoned && r.generation == 1);
    assert(sfs_image_close(h, &r) == SFS_OK);
    assert(sfs_image_open(directory, "stopped-fork", &h, &r) == SFS_OK && r.generation == 1);
    uint64_t size;
    assert(sfs_image_xattr_size(h, 0, 1, name, strlen(name), &size, &r) == SFS_NOT_FOUND);
    assert(sfs_image_close(h, &r) == SFS_OK);
}

static void check_attribute_passes(void) {
    const char *fork = "com.apple.ResourceFork";
    static unsigned char bytes[FORK_WINDOW + 37];
    for (size_t i = 0; i < sizeof(bytes); ++i) bytes[i] = (unsigned char)(i % 251);
    int fd = open("tagged", O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, 0600);
    sfs_import_options opts = {0};
    sfs_import_report report = {0};
    importer c = {.options=&opts, .report=&report, .values=open("saved-tags", O_CREAT|O_EXCL|O_RDWR, 0600),
                  .names=open("tag-names", O_CREAT|O_EXCL|O_RDWR, 0600)};
    assert(fd >= 0 && c.names >= 0 && c.values >= 0);
    assert(!fsetxattr(fd, "org.test.aa", "a\0b", 3, 0, 0));
    assert(!fsetxattr(fd, fork, bytes, sizeof(bytes), 0, 0));
    assert(!fsetxattr(fd, "org.test.a", "prefix", 6, 0, 0));
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_result r;
    assert(sfs_image_create_metadata_version(directory, "tags", UINT64_C(64)<<20, 6, &root, &c.image, &r) == SFS_OK);
    record file = {.inode=1};
    assert(!attributes(&c, fd, &file, VALUE_CAPTURE));
    assert(sfs_image_begin(c.image, &r) == SFS_OK);
    assert(!attributes(&c, fd, &file, VALUE_LOAD));
    assert(sfs_image_commit(c.image, &report.commit) == SFS_OK);
    assert(c.value_end > sizeof(bytes));
    for (int pass = 0; pass < 2; ++pass) {
        inventory_bytes = 0;
        assert(!attributes(&c, fd, &file, VALUE_COMPARE));
        assert(inventory_bytes == c.value_end);
    }
    /* Enumeration must detect even an unexpected empty value. */
    assert(sfs_image_begin(c.image, &r) == SFS_OK);
    assert(sfs_image_set_xattr(c.image, 1, "extra", 5, NULL, 0, &r) == SFS_OK);
    assert(sfs_image_commit(c.image, &report.commit) == SFS_OK);
    assert(attributes(&c, fd, &file, VALUE_COMPARE));
    assert(report.reason && !strcmp(report.reason, "verification-mismatch"));
    report = (sfs_import_report){0};
    /* A different but structurally valid final window must also fail. */
    bytes[sizeof(bytes)-1] ^= 1;
    assert(sfs_image_begin(c.image, &r) == SFS_OK);
    assert(sfs_image_remove_xattr(c.image, 1, "extra", 5, &r) == SFS_OK);
    assert(sfs_image_set_xattr(c.image, 1, fork, strlen(fork), bytes, sizeof(bytes), &r) == SFS_OK);
    assert(sfs_image_commit(c.image, &report.commit) == SFS_OK);
    assert(attributes(&c, fd, &file, VALUE_COMPARE));
    assert(report.reason && !strcmp(report.reason, "verification-mismatch"));
    assert(sfs_image_close(c.image, &r) == SFS_OK);
    assert(!close(c.names) && !close(c.values) && !close(fd));
}

static void check_many_attribute_names(void) {
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_result r;
    sfs_import_options opts = {0};
    sfs_import_report report = {0};
    importer c = {.options=&opts, .report=&report, .values=open("many-tags", O_CREAT|O_EXCL|O_RDWR, 0600)};
    record file = {.inode=1};
    assert(c.values >= 0);
    assert(sfs_image_create_metadata_version(directory, "many", UINT64_C(64)<<20, 6, &root, &c.image, &r) == SFS_OK);
    assert(sfs_image_begin(c.image, &r) == SFS_OK);
    for (unsigned i = ATTRIBUTE_RUN + 1; i; --i) {
        char key[32];
        int n = snprintf(key, sizeof(key), "tag-%04u", i);
        assert(n == 8);
        attribute a = {.name_length=(uint32_t)n};
        assert(!transfer(&c, c.values, &a, sizeof(a), file.attributes_end, 1));
        file.attributes_end += sizeof(a);
        assert(!transfer(&c, c.values, key, (size_t)n, file.attributes_end, 1));
        file.attributes_end += (size_t)n;
        assert(sfs_image_set_xattr(c.image, 1, key, (size_t)n, NULL, 0, &r) == SFS_OK);
    }
    assert(sfs_image_commit(c.image, &report.commit) == SFS_OK);
    assert(!verify_attribute_names(&c, &file, NULL, ATTRIBUTE_RUN+1));
    assert(pwrite(c.values, "X", 1, sizeof(attribute)) == 1);
    assert(verify_attribute_names(&c, &file, NULL, ATTRIBUTE_RUN+1));
    assert(report.reason && !strcmp(report.reason, "verification-mismatch"));
    assert(sfs_image_close(c.image, &r) == SFS_OK && !close(c.values));
}

enum { ALIAS_COUNT = 149 };
enum alias_fault { ALIAS_OK, BAD_OWNER, DIRECTORY_OWNER, BAD_COUNT, WRONG_KEY, DUPLICATE_KEY, ALIAS_FLAGS, ALIAS_TIME, STOP_ALIAS };
typedef struct { enum alias_fault fault; unsigned entry, reverse; } alias_input;
static int linked_entry(void *context, sfs_inode id, sfs_load_entry *entry) {
    alias_input *src = context;
    unsigned i = src->entry++;
    if (i < 2) {
        assert(id == i + 2);
        entry->parent = 1;
        entry->name[0] = (uint8_t)('a' + i);
        entry->length = 1;
        entry->kind = i ? SFS_DIRECTORY : SFS_FILE;
        entry->metadata.mode = i ? S_IFDIR|0700 : S_IFREG|0600;
        if (!i) entry->extra_names = ALIAS_COUNT + (src->fault == BAD_COUNT);
    } else {
        assert(id == 4);
        entry->parent = 3;
        entry->alias_of = src->fault == BAD_OWNER ? 4 : src->fault == DIRECTORY_OWNER ? 3 : 2;
        if (src->fault == ALIAS_FLAGS) entry->metadata.flags = 2;
        if (src->fault == ALIAS_TIME) entry->metadata.access.nanoseconds = 1;
        entry->length = 4;
        assert(snprintf((char *)entry->name, SFS_NAME_MAX, "k%03u", i-2) == 4);
    }
    return 0;
}
static int next_linked(void *context, sfs_inode *parent, uint8_t *name, size_t *length) {
    alias_input *src = context;
    unsigned i = src->reverse++;
    if (src->fault == STOP_ALIAS && i == 100) return -1;
    if (src->fault == DUPLICATE_KEY && i == 50) --i;
    if (src->fault == WRONG_KEY && i == ALIAS_COUNT-1) ++i;
    *parent = 3;
    *length = 4;
    assert(snprintf((char *)name, SFS_NAME_MAX, "k%03u", i) == 4);
    return 0;
}
static int linked_finish(void *context) {
    (void)context;
    return 0;
}
static int no_data(void *context, uint64_t *offset, uint8_t *data, size_t capacity, size_t *length) {
    (void)context; (void)offset; (void)data; (void)capacity; (void)length;
    assert(0);
    return -1;
}
static void check_sorted_links(void) {
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    for (int fault = ALIAS_OK; fault <= STOP_ALIAS; ++fault) {
        char name[32];
        snprintf(name, sizeof(name), "alias-%d", fault);
        alias_input src = {.fault=(enum alias_fault)fault};
        sfs_load_source source = {.context=&src, .entry=linked_entry, .data=no_data,
            .finish=linked_finish, .aliases=ALIAS_COUNT, .next_alias=next_linked};
        sfs_result r;
        sfs_image *h = NULL;
        assert(sfs_image_create_metadata_version(directory, name, UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        enum sfs_status code = sfs_image_load_sorted(h, 2, &source, &r);
        if (fault) {
            assert(code == (fault == STOP_ALIAS ? SFS_INCOMPLETE : SFS_INVALID));
            assert(r.generation == 1 && !r.transaction_active && !r.poisoned && !r.fence_attempted);
            assert(sfs_image_commit(h, &r) == SFS_STATE);
        } else {
            assert(code == SFS_OK && src.entry == ALIAS_COUNT+2 && src.reverse == ALIAS_COUNT);
            assert(sfs_image_commit(h, &r) == SFS_OK && r.generation == 2);
        }
        assert(sfs_image_close(h, &r) == SFS_OK);
        assert(sfs_image_open(directory, name, &h, &r) == SFS_OK && r.generation == (fault ? 1u : 2u));
        sfs_entry entry;
        assert(sfs_image_lookup(h, 0, 1, "a", 1, &entry, &r) == (fault ? SFS_NOT_FOUND : SFS_OK));
        if (!fault) {
            int saturated = 0;
            sfs_verify_budget budget = sfs_import_default_budget(r.physical_end, ALIAS_COUNT+2, ALIAS_COUNT, &saturated);
            assert(sfs_image_verify(h, &budget, &r) == SFS_OK && r.coverage == SFS_COVERAGE_FULL_REACHABLE);
            sfs_metadata_entry m;
            assert(sfs_image_stat_metadata(h, 0, 2, &m, &r) == SFS_OK && m.link_count == ALIAS_COUNT+1);
            assert(sfs_image_begin(h, &r) == SFS_OK);
            assert(sfs_image_unlink(h, 1, "a", 1, &r) == SFS_OK);
            assert(sfs_image_commit(h, &r) == SFS_OK);
            assert(sfs_image_stat_metadata(h, 0, 2, &m, &r) == SFS_OK && m.link_count == ALIAS_COUNT);
            assert(m.entry.parent == 3 && m.entry.name_length == 4 && !memcmp(m.entry.name, "k000", 4));
            /* Removing the first name appends new paths. The auxiliary
             * table must cover the larger physical file, including its tail. */
            uint64_t end = r.physical_end;
            assert(sfs_image_verify(h, &budget, &r) == SFS_INCOMPLETE);
            assert(r.incomplete_reason == SFS_INCOMPLETE_AUX_LENGTH && !r.poisoned);
            budget = sfs_import_default_budget(end, ALIAS_COUNT+1, ALIAS_COUNT, &saturated);
            assert(!saturated && sfs_image_verify(h, &budget, &r) == SFS_OK);
            assert(r.coverage == SFS_COVERAGE_FULL_REACHABLE);
        }
        assert(sfs_image_close(h, &r) == SFS_OK);
    }
}

static void check_sorted_stream(void) {
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    for (int fault = GOOD; fault <= STOP_CHECK; ++fault) {
        char name[36];
        snprintf(name, sizeof(name), "ordered-%d", fault);
        stream_input input = {.fault=(enum run_fault)fault};
        sfs_load_source source = {&input, stream_entry, stream_data, stream_finish, stream_cancelled, 0, NULL};
        sfs_result r; sfs_image *h = NULL;
        assert(sfs_image_create_metadata_version(directory, name, UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        enum sfs_status code = sfs_image_load_sorted(h, fault ? 14 : 773, &source, &r);
        if (fault) {
            assert(code == (fault >= STOP_DATA ? SFS_INCOMPLETE : SFS_INVALID));
            assert(!r.transaction_active && !r.poisoned);
            if (fault == STOP_EARLY) assert(!input.entries && !input.chunk && r.physical_end == r.committed_end);
            if (fault == STOP_CHUNK) assert(input.entries == 2 && input.chunk == 1 && input.finished == 1);
            if (fault == STOP_CHECK) assert(input.finished == 14 && r.physical_end > r.committed_end);
        } else {
            assert(code == SFS_OK && r.transaction_active);
            assert(sfs_image_load_sorted(h, 1, &source, &r) == SFS_STATE);
            assert(sfs_image_commit(h, &r) == SFS_OK && r.generation == 2);
            assert(r.physical_end < (2u << 20));
        }
        assert(sfs_image_close(h, &r) == SFS_OK);
        assert(sfs_image_open(directory, name, &h, &r) == SFS_OK);
        assert(r.generation == (fault ? 1 : 2));
        sfs_entry e;
        if (fault) {
            assert(sfs_image_lookup(h, 0, 1, "e00002", 6, &e, &r) == SFS_NOT_FOUND);
        } else {
            int saturated = 0;
            sfs_verify_budget budget = sfs_import_default_budget(r.physical_end, 773, 773, &saturated);
            assert(!saturated && sfs_image_verify(h, &budget, &r) == SFS_OK && r.coverage == SFS_COVERAGE_FULL_REACHABLE);
            assert(sfs_image_lookup(h, 0, 2, "e00003", 6, &e, &r) == SFS_OK && e.inode == 3);
            for (unsigned i = 3; i <= 774; ++i) {
                char key[16];
                snprintf(key, sizeof(key), "e%05u!", i);
                assert(sfs_image_lookup(h, 0, 2, key, 6, &e, &r) == SFS_OK && e.inode == i);
                assert(sfs_image_lookup(h, 0, 2, key, 7, &e, &r) == SFS_NOT_FOUND);
                assert(sfs_image_lookup(h, 0, 1, key, 6, &e, &r) == SFS_NOT_FOUND);
            }
            uint8_t buf[4110]; size_t got;
            assert(sfs_image_readlink(h, 0, 4, buf, sizeof(buf), &got, &r) == SFS_OK && got == 6);
            assert(!memcmp(buf, "e00003", 6));
            assert(sfs_image_read(h, 0, 3, 99 * CELL, buf, sizeof(buf), &got, &r) == SFS_OK && got == 4109);
            for (unsigned i = 0; i < got; ++i) assert(buf[i] == (i < CELL ? 0 : 4));
            /* A packed page must remain editable through the ordinary COW path. */
            assert(sfs_image_begin(h, &r) == SFS_OK);
            assert(sfs_image_remove(h, 57, &r) == SFS_OK);
            assert(sfs_image_rename(h, 3, 2, "active", 6, &r) == SFS_OK);
            assert(sfs_image_write(h, 3, 0, "abc", 3, &r) == SFS_OK);
            assert(sfs_image_commit(h, &r) == SFS_OK);
            budget = sfs_import_default_budget(r.physical_end, 773, 773, &saturated);
            assert(sfs_image_verify(h, &budget, &r) == SFS_OK && r.coverage == SFS_COVERAGE_FULL_REACHABLE);
        }
        assert(sfs_image_close(h, &r) == SFS_OK);
    }
}
typedef struct { unsigned id, reads, finished, interrupt, flags_at, clock_at; } copy_input;
static int copy_entry(void *context, sfs_inode id, sfs_load_entry *e) {
    copy_input *input = context;
    input->id = (unsigned)id;
    e->parent = 1; e->length = 1; e->name[0] = (uint8_t)('a' + id - 2);
    e->kind = SFS_FILE; e->metadata.mode = S_IFREG|0600;
    if (id == input->flags_at) e->metadata.flags = 2;
    if (id == input->clock_at) fail_clock = 1;
    e->size = id == 6 ? CELL+9 : 65536;
    e->blocks = (e->size+CELL-1) / CELL;
    return 0;
}
static int copy_data(void *context, uint64_t *at, uint8_t *bytes, size_t capacity, size_t *n) {
    copy_input *input = context;
    assert(capacity == 65536 && input->id == 2 + input->reads);
    input->reads++;
    *at = 0; *n = input->id == 6 ? CELL+9 : capacity;
    memset(bytes, input->id <= 4 ? 'a' : 0, *n);
    /* Same length and sampled bytes as a and b. A full comparison must miss. */
    if (input->id == 4) bytes[31] = 'c';
    return 0;
}
static int copy_finish(void *context) {
    copy_input *input = context;
    input->finished++;
    return input->interrupt && input->id == 3;
}
static void check_copy_bytes(sfs_image *h, sfs_view view, int changed) {
    sfs_result r;
    for (unsigned id = 2; id <= 6; ++id) {
        sfs_metadata_entry meta;
        assert(sfs_image_stat_metadata(h, view, id, &meta, &r) == SFS_OK);
        assert(meta.entry.inode == id && meta.link_count == 1);
        assert(meta.referenced_data_bytes == (id == 6 ? 2*CELL : 65536));
        uint8_t bytes[65536];
        size_t n;
        memset(bytes, 0xcc, sizeof(bytes));
        assert(sfs_image_read(h, view, id, 0, bytes, sizeof(bytes), &n, &r) == SFS_OK);
        assert(n == (id == 6 ? CELL+9 : sizeof(bytes)));
        for (size_t i = 0; i < n; ++i) {
            int expected = id <= 4 ? 'a' : 0;
            if (id == 4 && i == 31) expected = 'c';
            if (changed && (id == 3 || id == 5) && i == CELL+4) expected = 'z';
            assert(bytes[i] == expected);
        }
        if (id == 6) assert(bytes[n] == 0xcc);
    }
}
static void check_stream_input(void) {
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    for (int pass = 0; pass < 3; ++pass) {
        const char *name = pass == 0 ? "bad-flags" : pass == 1 ? "late-flags" : "late-clock";
        copy_input input = {.flags_at=pass == 0 ? 2 : pass == 1 ? 3 : 0, .clock_at=pass == 2 ? 3 : 0};
        sfs_load_source source = {&input, copy_entry, copy_data, copy_finish, NULL, 0, NULL};
        sfs_image *h = NULL;
        sfs_result r;
        assert(sfs_image_create_metadata_version(directory, name, UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
        uint64_t selected = r.physical_end, tail = selected + (pass ? 17*CELL : 0);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        enum sfs_status status = sfs_image_load_sorted(h, 5, &source, &r);
        assert(status == (pass == 2 ? SFS_TIME_UNAVAILABLE : SFS_UNSUPPORTED));
        assert(r.status == status && r.phase == SFS_PHASE_NONE && r.system_errno == (pass == 2 ? ENXIO : 0));
        assert(!fail_clock && !r.poisoned && !r.transaction_active && !r.fence_attempted);
        assert(input.finished == (pass ? 1u : 0u));
        assert(r.generation == 1 && r.committed_end == selected && r.physical_end == tail);
        assert(sfs_image_commit(h, &r) == SFS_STATE);
        sfs_entry entry;
        assert(sfs_image_lookup(h, 0, 1, "a", 1, &entry, &r) == SFS_NOT_FOUND);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        assert(sfs_image_abort(h, &r) == SFS_OK);
        assert(sfs_image_close(h, &r) == SFS_OK);
        assert(sfs_image_open_readonly(directory, name, &h, &r) == SFS_OK);
        assert(r.generation == 1 && r.committed_end == selected && r.physical_end == tail);
        assert(sfs_image_close(h, &r) == SFS_OK);
    }
}
static void check_copies(void) {
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    for (int pass = 0; pass < 3; ++pass) {
        const char *name = pass == 0 ? "cancel-copy" : pass == 1 ? "short-copy" : "copies";
        copy_input input = {.interrupt=pass == 0};
        sfs_load_source source = {&input, copy_entry, copy_data, copy_finish, NULL, 0, NULL};
        sfs_image *h = NULL;
        sfs_result r;
        assert(sfs_image_create_metadata_version(directory, name, UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
        /* 33 distinct RAW cells, four extent leaves, inode and name leaves,
         * one namespace and a root. b has its own inode but shares a's tree. */
        uint64_t end = r.physical_end + 41*CELL;
        sfs_image_diagnostic_capacity(h, end - (pass == 1 ? CELL : 0));
        assert(sfs_image_begin(h, &r) == SFS_OK);
        enum sfs_status code = sfs_image_load_sorted(h, 5, &source, &r);
        if (pass < 2) {
            assert(code == (pass ? SFS_LIMIT : SFS_INCOMPLETE));
            assert(!r.transaction_active && !r.poisoned);
            uint64_t selected = end - 41*CELL;
            uint64_t tail = selected + (pass ? 36 : 17)*CELL;
            assert(r.generation == 1 && r.committed_end == selected && r.physical_end == tail);
            if (pass) assert(r.phase == SFS_PHASE_ADMISSION && !r.system_errno &&
                             r.limit_reason == SFS_LIMIT_APPEND_CAPACITY);
            if (!pass) assert(input.reads == 2 && input.finished == 2);
            assert(sfs_image_commit(h, &r) == SFS_STATE);
            assert(sfs_image_close(h, &r) == SFS_OK);
            assert(sfs_image_open_readonly(directory, name, &h, &r) == SFS_OK && r.generation == 1);
            assert(r.committed_end == selected && r.physical_end == tail);
            sfs_entry entry;
            assert(sfs_image_lookup(h, 0, 1, "a", 1, &entry, &r) == SFS_NOT_FOUND);
        } else {
            assert(code == SFS_OK && input.reads == 5 && input.finished == 5);
            assert(sfs_image_commit(h, &r) == SFS_OK && r.physical_end == end);
            sfs_image_diagnostic_capacity(h, 0);
            int saturated = 0;
            sfs_verify_budget budget = sfs_import_default_budget(end, 5, 0, &saturated);
            assert(!saturated);
            budget.raw_cells = 32;
            assert(sfs_image_verify(h, &budget, &r) == SFS_INCOMPLETE && r.incomplete_reason == SFS_INCOMPLETE_RAW);
            budget.raw_cells = 33;
            assert(sfs_image_verify(h, &budget, &r) == SFS_OK && r.coverage == SFS_COVERAGE_FULL_REACHABLE);
            check_copy_bytes(h, 0, 0);
            sfs_view original;
            assert(sfs_image_begin(h, &r) == SFS_OK);
            assert(sfs_image_snapshot(h, "first", 5, &original, &r) == SFS_OK);
            assert(sfs_image_write(h, 3, CELL+4, "z", 1, &r) == SFS_OK);
            assert(sfs_image_write(h, 5, CELL+4, "z", 1, &r) == SFS_OK);
            assert(sfs_image_commit(h, &r) == SFS_OK);
            assert(sfs_image_close(h, &r) == SFS_OK);
            assert(sfs_image_open_readonly(directory, name, &h, &r) == SFS_OK);
            budget = sfs_import_default_budget(r.physical_end, 10, 0, &saturated);
            assert(!saturated && sfs_image_verify(h, &budget, &r) == SFS_OK);
            check_copy_bytes(h, original, 0);
            check_copy_bytes(h, 0, 1);
        }
        assert(sfs_image_close(h, &r) == SFS_OK);
    }
}
static void check_tag_group(void) {
    char directory[PATH_MAX]; assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_result r; sfs_image *h = NULL;
    assert(sfs_image_create_metadata_version(directory, "tag-group", UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
    sfs_load_tag tags[] = {
        {"z", 1, 3, {'z',0,'z'}}, {"empty", 5, 0, {0}}, {"a", 1, SFS_LOAD_TAG_BYTES, {29}}
    };
    const uint64_t before = r.physical_end;
    /* Two RAW cells and their two leaves, one shared attribute leaf,
     * one namespace and the commit root. */
    const uint64_t end = before + 7 * CELL;
    sfs_image_diagnostic_capacity(h, end-CELL);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_load_tags(h, 1, tags, 3, &r) == SFS_LIMIT);
    assert(r.phase == SFS_PHASE_ADMISSION && !r.transaction_active && r.physical_end == before && !r.poisoned);
    uint64_t size;
    assert(sfs_image_xattr_size(h, 0, 1, "z", 1, &size, &r) == SFS_NOT_FOUND);
    sfs_image_diagnostic_capacity(h, end);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    tags[2].size++;
    assert(sfs_image_load_tags(h, 1, tags, 3, &r) == SFS_INVALID && r.physical_end == before);
    tags[2].size--;
    assert(sfs_image_load_tags(h, 1, tags, 3, &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK && r.generation == 2 && r.physical_end == end);
    assert(sfs_image_close(h, &r) == SFS_OK);
    assert(sfs_image_open_readonly(directory, "tag-group", &h, &r) == SFS_OK);
    for (size_t i = 0; i < 3; ++i) {
        uint8_t bytes[SFS_LOAD_TAG_BYTES]; size_t got;
        assert(sfs_image_xattr_size(h, 0, 1, tags[i].name, tags[i].name_length, &size, &r) == SFS_OK);
        assert(size == tags[i].size);
        assert(sfs_image_read_xattr(h, 0, 1, tags[i].name, tags[i].name_length, 0, bytes, sizeof(bytes), &got, &r) == SFS_OK);
        assert(got == size && !memcmp(bytes, tags[i].bytes, got));
    }
    assert(sfs_image_close(h, &r) == SFS_OK);
}

static void check_value_capacity(void) {
    char directory[PATH_MAX]; assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_result r; sfs_image *h = NULL;
    assert(sfs_image_create_metadata_version(directory, "value-limits", UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
    uint8_t value[65537];
    memset(value, 'v', sizeof(value));
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_set_xattr(h, 1, "tag", 3, value, sizeof(value), &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK);
    for (int edit = 0; edit < 2; ++edit) {
        if (edit) value[65536] = 'w';
        uint64_t before = r.physical_end;
        /* An attribute leaf, namespace and commit root plus, for an edit,
         * one changed RAW cell and its sole extent leaf. */
        uint64_t end = before + (edit ? 5 : 3)*CELL;
        sfs_image_diagnostic_capacity(h, end-CELL);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        assert(sfs_image_set_xattr(h, 1, "tag", 3, value, sizeof(value), &r) == SFS_LIMIT);
        assert(r.phase == SFS_PHASE_ADMISSION && r.physical_end == before && !r.transaction_active);
        sfs_image_diagnostic_capacity(h, end);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        assert(sfs_image_set_xattr(h, 1, "tag", 3, value, sizeof(value), &r) == SFS_OK);
        assert(sfs_image_commit(h, &r) == SFS_OK && r.physical_end == end);
    }
    assert(sfs_image_close(h, &r) == SFS_OK);
    assert(sfs_image_open_readonly(directory, "value-limits", &h, &r) == SFS_OK);
    uint8_t output[65537]; size_t got;
    assert(sfs_image_read_xattr(h, 0, 1, "tag", 3, 0, output, sizeof(output), &got, &r) == SFS_OK);
    assert(got == sizeof(output) && !memcmp(output, value, got));
    assert(sfs_image_close(h, &r) == SFS_OK);
}
/* Each iteration has room for exactly two RAW cells, one extent leaf, one
 * inode leaf, a namespace and a root. A spurious rollover cannot fit. */
static void check_dirty_span(void) {
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_metadata_initial mode = {.mode=S_IFREG|0600, .uid=geteuid(), .gid=getegid()};
    sfs_result r;
    sfs_image *h = NULL;
    sfs_inode id;
    assert(sfs_image_create_metadata_version(directory, "edges", UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_add_metadata(h, 1, "cells", 5, SFS_FILE, &mode, &id, &r) == SFS_OK);
    unsigned char a[8192], b[8192], observed[8192];
    memset(a, 1, sizeof(a)); memset(b, 2, sizeof(b));
    assert(sfs_image_write(h, id, 0, a, sizeof(a), &r) == SFS_OK);
    assert(sfs_image_write(h, id, 255*CELL, b, sizeof(b), &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK);
    for (int pass = 0; pass < 5; ++pass) {
        uint64_t limit = r.physical_end + 6 * CELL;
        sfs_image_diagnostic_capacity(h, limit);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        /* Also exercise a pending timestamp-only update at the opposite edge. */
        assert(sfs_image_write(h, id, 0, a, CELL, &r) == SFS_OK);
        if (pass < 3) {
            ++a[0]; ++b[0];
            if (pass == 2) assert(sfs_image_write(h, id, 255*CELL, b, sizeof(b), &r) == SFS_OK);
            assert(sfs_image_write(h, id, 0, a, CELL, &r) == SFS_OK);
            if (pass < 2) assert(sfs_image_write(h, id, 255*CELL, b, pass ? sizeof(b) : CELL, &r) == SFS_OK);
        } else {
            ++a[CELL]; ++b[CELL];
            if (pass == 4) assert(sfs_image_write(h, id, 0, a, sizeof(a), &r) == SFS_OK);
            assert(sfs_image_write(h, id, 256*CELL, b+CELL, CELL, &r) == SFS_OK);
            if (pass == 3) assert(sfs_image_write(h, id, 0, a, sizeof(a), &r) == SFS_OK);
        }
        assert(sfs_image_commit(h, &r) == SFS_OK && r.physical_end == limit);
        assert(r.fence_attempted == 3 && r.fence_succeeded == 3);
        assert(sfs_image_load_xattr(h, 1, "a", 1, 0, NULL, NULL, &r) == SFS_STATE);
        assert(!r.fence_attempted && !r.fence_succeeded && !r.transaction_active);
        size_t count;
        assert(sfs_image_read(h, 0, id, 0, observed, sizeof(a), &count, &r) == SFS_OK);
        assert(count == sizeof(a) && !memcmp(observed, a, count));
        assert(sfs_image_read(h, 0, id, 255*CELL, observed, sizeof(b), &count, &r) == SFS_OK);
        assert(count == sizeof(b) && !memcmp(observed, b, count));
    }
    assert(sfs_image_close(h, &r) == SFS_OK);
    assert(sfs_image_open_readonly(directory, "edges", &h, &r) == SFS_OK && r.generation == 7);
    assert(sfs_image_close(h, &r) == SFS_OK);
}

/* Two groups repeat, including an allocated zero cell followed by a
 * partial tail. A one-byte difference at the opposite end must survive. */
static void check_repeated_writes(void) {
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    sfs_metadata_initial mode = {.mode=S_IFREG|0600, .uid=geteuid(), .gid=getegid()};
    sfs_result r;
    sfs_image *h = NULL;
    sfs_inode id;
    assert(sfs_image_create_metadata_version(directory, "repeated", UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_add_metadata(h, 1, "run", 3, SFS_FILE, &mode, &id, &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK);
    unsigned char input[5*CELL+29] = {0}, actual[sizeof(input)];
    memset(input, 0x3d, 4*CELL);
    ++input[4*CELL-1];
    uint64_t start = r.physical_end, end = start + 7*CELL;
    sfs_image_diagnostic_capacity(h, end-CELL);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_write(h, id, 0, input, sizeof(input), &r) == SFS_LIMIT);
    assert(!r.transaction_active && r.physical_end == start && r.limit_reason == SFS_LIMIT_APPEND_CAPACITY);
    sfs_image_diagnostic_capacity(h, end);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_write(h, id, 0, input, sizeof(input), &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK && r.physical_end == end);
    sfs_image_diagnostic_capacity(h, 0);
    sfs_view snap;
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_snapshot(h, "before", 6, &snap, &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK);
    assert(sfs_image_begin(h, &r) == SFS_OK);
    assert(sfs_image_write(h, id, CELL+19, "X", 1, &r) == SFS_OK);
    assert(sfs_image_write(h, id, 5*CELL+3, "Z", 1, &r) == SFS_OK);
    assert(sfs_image_commit(h, &r) == SFS_OK);
    assert(sfs_image_close(h, &r) == SFS_OK);
    assert(sfs_image_open_readonly(directory, "repeated", &h, &r) == SFS_OK);
    const sfs_verify_budget budget = {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                      UINT64_MAX, UINT64_MAX, NULL, NULL};
    assert(sfs_image_verify(h, &budget, &r) == SFS_OK && r.coverage == SFS_COVERAGE_FULL_REACHABLE);
    for (int current = 0; current <= 1; ++current) {
        sfs_view view = current ? 0 : snap;
        if (current) { input[CELL+19] = 'X'; input[5*CELL+3] = 'Z'; }
        sfs_metadata_entry meta;
        assert(sfs_image_stat_metadata(h, view, id, &meta, &r) == SFS_OK);
        assert(meta.entry.size == sizeof(input) && meta.referenced_data_bytes == 6*CELL);
        size_t got;
        assert(sfs_image_read(h, view, id, 0, actual, sizeof(actual), &got, &r) == SFS_OK);
        assert(got == sizeof(actual) && !memcmp(input, actual, got));
    }
    assert(sfs_image_close(h, &r) == SFS_OK);
}

int main(int argc, char **argv) {
    assert(argc == 2 && !mkdir(argv[1], 0700) && !chdir(argv[1]));
    check_identities();
    check_runs();
    check_deep_reopen();
    check_alias_failure();
    check_attribute_capacity();
    check_unfiltered_attribute_import();
    check_global_admission();
    check_owned_scratch();
    complete_import(0);
    complete_import(1);
    assert(!mkdir("owned", 0700));
    check_sorted_stream();
    check_sorted_links();
    check_attribute_passes();
    check_many_attribute_names();
    check_fork();
    check_tag_group();
    check_value_capacity();
    check_repeated_writes();
    check_dirty_span();
    check_copies();
    check_stream_input();
    puts("PASS inventory");
    return 0;
}
