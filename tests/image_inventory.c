/* Check native producer work bounds independently of runner timing. */
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../stallionfs/_native_import.h"

static size_t visits, inventory_reads, fault_at;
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
    return pread(fd, p, size, offset);
}
static int no_pool;
static void *inventory_malloc(size_t n) {
    if (no_pool) { errno = ENOMEM; return NULL; }
    return malloc(n);
}
#define malloc inventory_malloc
#define readdir count_readdir
#define pread count_pread
#define sfs_image_next_mapped_block query_map
#define sfs_image_seek_region query_region
#include "../stallionfs/_native_import.c"
#undef sfs_image_seek_region
#undef sfs_image_next_mapped_block
#undef pread
#undef readdir
#undef malloc

static void file_at(int fd, const char *name) {
    int f = openat(fd, name, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
    assert(f >= 0 && !close(f));
}
static int cancel_after_scan(void *unused) {
    (void)unused;
    return visits >= NAME_PAGE + 3;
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
        if (n == NAME_PAGE + 1) {
            assert(list.packed);
            free(c.pool); c.pool = NULL; no_pool = 1;
            assert(!list_directory(&c, fd, &list) && list.count == n && !list.packed);
            memset(name, 0, sizeof(name));
            for (unsigned j = 0; j < n; ++j) {
                char expected[16];
                snprintf(expected, sizeof(expected), "x-%04u", 10000 - n + j);
                assert(!listed_name(&c, &list, j, name) && !strcmp(name, expected));
            }
            assert(c.directory_scratch == 2 * n * sizeof(raw_name));
            c.directory_scratch = 0; no_pool = 0;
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
    unsigned limit = sizeof(c.pool->text) / sizeof(raw_name);
    for (unsigned j = 0; j <= limit; ++j) {
        raw_name name;
        assert(snprintf(name, sizeof(name), "%0255u", j) == 255);
        file_at(fd, name);
        if (j + 1 < limit) continue;
        assert(!list_directory(&c, fd, &list) && list.count == j+1);
        assert((list.packed != NULL) == (j+1 == limit));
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
    assert(fd >= 0 && scratch >= 0);
    sfs_import_options opts = {0};
    sfs_import_report report = {0};
    importer c = {.options=&opts, .report=&report, .root=fd, .inventory=scratch, .count=136};
    int cur = dup(fd);
    assert(cur >= 0);
    for (uint64_t i = 0; i < c.count; ++i) {
        if (i + 1 < c.count) assert(!mkdirat(cur, "d", 0700));
        record r = {.parent=i ? i-1 : NONE, .length=1, .name="d"};
        assert(!fstat(cur, &r.captured) && !put_record(&c, i, &r));
        if (i + 1 < c.count) {
            int next = openat(cur, "d", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
            assert(next >= 0 && !close(cur));
            cur = next;
        }
    }
    struct stat last;
    assert(!fstat(cur, &last) && !close(cur));
    const unsigned depths[] = {0, 1, 63, 64, 65, 128, 135};
    for (size_t j = 0; j < sizeof(depths)/sizeof(*depths); ++j) {
        unsigned depth = depths[j];
        inventory_reads = 0;
        cur = open_record(&c, depth);
        assert(cur >= 0 && inventory_reads <= 4 * depth + 1);
        record r;
        assert(!get_record(&c, depth, &r) && !check_fd(&c, cur, &r));
        if (depth == 135) assert(stable_stat(&r.captured, &last));
        assert(!close(cur));
    }
    record bad;
    assert(!get_record(&c, 65, &bad));
    bad.parent = 65;
    assert(!put_record(&c, 65, &bad) && open_record(&c, 135) < 0);
    assert(report.reason && !strcmp(report.reason, "source-changed"));
    assert(!close(scratch) && !close(fd));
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
static void complete_import(void) {
    assert(!mkdir("input", 0700) && !mkdir("input/repo", 0700) && !mkdir("owned", 0700));
    int fd = open("input/repo", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd >= 0);
    for (unsigned i = 0; i < 2*NAME_PAGE + 1; ++i) {
        char name[16];
        snprintf(name, sizeof(name), "m-%04u", 1000 - i);
        file_at(fd, name);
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
    sfs_import_report report;
    inventory_reads = visits = 0;
    inventory_bytes = 0;
    sfs_native_import(&opts, &report);
    if (report.reason) fprintf(stderr, "import failed: %s (%d) at %llu\n", report.reason, report.local_error, (unsigned long long)report.failed_record);
    assert(calls == 1 && report.candidate_complete && report.verified && !report.cleanup_error);
    assert(report.entries == 2*NAME_PAGE + 15 && report.verify.coverage == SFS_COVERAGE_FULL_REACHABLE);
    assert(report.commit.physical_end < (4u << 20));
    /* One capture and both independent comparisons enumerate every name. */
    assert(visits == 3*(report.entries-1));
    assert(inventory_reads < 100*report.entries);
    assert(inventory_bytes < (32u << 20));
    int inventory_fd = open("native-inventory", O_RDONLY|O_CLOEXEC);
    assert(inventory_fd >= 0);
    importer c = {.options=&opts, .report=&report, .inventory=inventory_fd, .count=report.entries};
    uint64_t a, aa, sub, alias, missing; record entry, link;
    assert(!child_named(&c, 0, "a", 1, &a, &entry) && a != NONE);
    assert(!child_named(&c, 0, "aa", 2, &aa, &entry) && aa == a + 1);
    assert(!child_named(&c, 0, "aaa", 3, &missing, &link) && missing == NONE);
    assert(!child_named(&c, 0, "sub", 3, &sub, &link) && sub != NONE);
    assert(!child_named(&c, sub, "alias", 5, &alias, &link) && alias != NONE && link.inode == entry.inode);
    assert(!child_named(&c, sub, "aa", 2, &missing, &link) && missing == NONE);
    assert(!child_named(&c, 0, "b", 1, &alias, &link) && alias != NONE && link.inode == entry.inode);
    assert(!child_named(&c, sub, "symlink", 7, &alias, &link) && alias != NONE && S_ISLNK(link.captured.st_mode));
    check_sparse(&c, destination);
    assert(!close(inventory_fd));
}
enum run_fault { GOOD, UNORDERED, REPEAT, FORWARD, NON_DIRECTORY, BAD_RUN, BAD_EOF,
                 DUPLICATE_BLOCK, NUL_TARGET, EMPTY_TARGET, LONG_TARGET, LINK_HOLE, STOP_DATA, STOP_ENTRY, STOP_FINISH, STOP_CHECK };
typedef struct { enum run_fault fault; unsigned chunk; } stream_input;
static int stream_entry(void *context, sfs_inode id, sfs_load_entry *e) {
    stream_input *input = context;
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
static int stream_finish(void *context) { return ((stream_input *)context)->fault == STOP_FINISH; }
static int stream_cancelled(void *context) { return ((stream_input *)context)->fault == STOP_CHECK; }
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
    assert(!attribute_value(&c, fd, &file, name, strlen(name), 9, length, 1, 0));
    assert(report.xattr_memory_high_water == FORK_WINDOW);
    assert(!attribute_value(&c, fd, &file, name, strlen(name), 9, length, 0, 0));
    bytes[length - 1] ^= 1;
    assert(!fsetxattr(fd, name, bytes, length, 0, 0));
    assert(attribute_value(&c, fd, &file, name, strlen(name), 9, length, 0, 0));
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

static void check_sorted_stream(void) {
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    for (int fault = GOOD; fault <= STOP_CHECK; ++fault) {
        char name[36];
        snprintf(name, sizeof(name), "ordered-%d", fault);
        stream_input input = {.fault=(enum run_fault)fault};
        sfs_load_source source = {&input, stream_entry, stream_data, stream_finish, stream_cancelled};
        sfs_result r; sfs_image *h = NULL;
        assert(sfs_image_create_metadata_version(directory, name, UINT64_C(64)<<20, 6, &root, &h, &r) == SFS_OK);
        assert(sfs_image_begin(h, &r) == SFS_OK);
        enum sfs_status code = sfs_image_load_sorted(h, fault ? 14 : 773, &source, &r);
        if (fault) {
            assert(code == (fault >= STOP_DATA ? SFS_INCOMPLETE : SFS_INVALID));
            assert(!r.transaction_active && !r.poisoned);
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
typedef struct { unsigned id, reads, finished, interrupt; } copy_input;
static int copy_entry(void *context, sfs_inode id, sfs_load_entry *e) {
    copy_input *input = context;
    input->id = (unsigned)id;
    e->parent = 1; e->length = 1; e->name[0] = (uint8_t)('a' + id - 2);
    e->kind = SFS_FILE; e->metadata.mode = S_IFREG|0600;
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
static void check_copies(void) {
    sfs_metadata_initial root = {.mode=S_IFDIR|0700, .uid=geteuid(), .gid=getegid()};
    char directory[PATH_MAX];
    assert(realpath("owned", directory));
    for (int pass = 0; pass < 3; ++pass) {
        const char *name = pass == 0 ? "cancel-copy" : pass == 1 ? "short-copy" : "copies";
        copy_input input = {.interrupt=pass == 0};
        sfs_load_source source = {&input, copy_entry, copy_data, copy_finish, NULL};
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
            if (!pass) assert(input.reads == 2 && input.finished == 2);
            assert(sfs_image_close(h, &r) == SFS_OK);
            assert(sfs_image_open_readonly(directory, name, &h, &r) == SFS_OK && r.generation == 1);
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

int main(int argc, char **argv) {
    assert(argc == 2 && !mkdir(argv[1], 0700) && !chdir(argv[1]));
    check_runs();
    check_deep_reopen();
    complete_import();
    check_sorted_stream();
    check_fork();
    check_dirty_span();
    check_copies();
    puts("PASS inventory");
    return 0;
}
