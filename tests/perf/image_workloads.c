/* Paired offline image workloads. Instrument both the importer and image core. */
#include "image.h"
#include "_native_import.h"
#include <CommonCrypto/CommonDigest.h>
#include <dirent.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define BLOCK 4096u
#define CHUNK 65536u
#define SPAN (64u * 1024 * 1024)
#define MAX_FILES 4096u
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
#define OK(expr) do { enum sfs_status code = (expr); if (code != SFS_OK) { \
    fprintf(stderr, "line %d: %s: status=%d phase=%d errno=%d\n", __LINE__, #expr, code, result.phase, result.system_errno); exit(1); } } while (0)

static sfs_result result;
static sfs_image *image;
static uint64_t reads, writes, bytes_in, bytes_out, directory_entries;
static uint64_t attribute_bytes, attribute_reads;
static uint8_t buffer[CHUNK];
static const sfs_metadata_initial dir_mode = {.mode = 0040755}, file_mode = {.mode = 0100644};

/* Count explicitly requested importer heap bytes without changing allocation
 * sizes. The core, system libraries, stack and allocator overhead are outside
 * this metric. ru_maxrss still covers the entire worker. */
static struct { void *ptr; size_t bytes; } live[16];
static uint64_t import_heap, import_heap_peak;
void *workload_malloc(size_t n) {
    void *p = malloc(n);
    if (!p) return NULL;
    size_t i = 0;
    while (i < 16 && live[i].ptr) ++i;
    CHECK(i < 16 && n <= UINT64_MAX - import_heap);
    live[i].ptr = p;
    live[i].bytes = n;
    import_heap += n;
    if (import_heap > import_heap_peak) import_heap_peak = import_heap;
    return p;
}
void workload_free(void *p) {
    if (!p) return;
    size_t i = 0;
    while (i < 16 && live[i].ptr != p) ++i;
    CHECK(i < 16 && live[i].bytes <= import_heap);
    import_heap -= live[i].bytes;
    live[i].ptr = NULL;
    free(p);
}

struct dirent *workload_readdir(DIR *directory) {
    struct dirent *entry = readdir(directory);
    if (entry) ++directory_entries;
    return entry;
}
ssize_t workload_fgetxattr(int fd, const char *name, void *p, size_t size, uint32_t pos, int options) {
    ssize_t rc = fgetxattr(fd, name, p, size, pos, options);
    if (size) {
        ++attribute_reads;
        if (rc > 0) attribute_bytes += (uint64_t)rc;
    }
    return rc;
}
ssize_t workload_pread(int fd, void *p, size_t n, off_t off) {
    ssize_t rc = pread(fd, p, n, off);
    ++reads;
    if (rc > 0) bytes_in += (uint64_t)rc;
    return rc;
}
ssize_t workload_pwrite(int fd, const void *p, size_t n, off_t off) {
    ssize_t rc = pwrite(fd, p, n, off);
    ++writes;
    if (rc > 0) bytes_out += (uint64_t)rc;
    return rc;
}

/* Only fixture construction uses the marker. Measured work samples the
 * system clock. Record the exact value so a skipped save cannot pass merely
 * by committing an empty transaction over identical bytes. */
static int seeding;
static sfs_timestamp last_sample;
int workload_clock_gettime(clockid_t id, struct timespec *value) {
    int status = clock_gettime(id, value);
    if (!status && id == CLOCK_REALTIME) {
        if (seeding) *value = (struct timespec){100, 1};
        last_sample = (sfs_timestamp){.seconds=value->tv_sec, .nanoseconds=(uint32_t)value->tv_nsec};
    }
    return status;
}
static int same_timestamp(sfs_timestamp a, sfs_timestamp b) {
    return a.seconds == b.seconds && a.nanoseconds == b.nanoseconds;
}
static int saved_metadata(sfs_inode id, int attribute) {
    sfs_view snap;
    sfs_metadata_entry current, old;
    OK(sfs_image_snapshot_view(image, "original", 8, &snap, &result));
    OK(sfs_image_stat_metadata(image, snap, id, &old, &result));
    OK(sfs_image_stat_metadata(image, 0, id, &current, &result));
    CHECK(old.change.seconds == 100 && old.change.nanoseconds == 1);
    return !same_timestamp(current.change, old.change) && same_timestamp(current.change, last_sample)
        && same_timestamp(current.modification, attribute ? old.modification : last_sample);
}

static uint64_t now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static uint64_t cpu(const struct rusage *r) {
    return (r->ru_utime.tv_sec + r->ru_stime.tv_sec) * UINT64_C(1000000)
           + r->ru_utime.tv_usec + r->ru_stime.tv_usec;
}
static sfs_inode add(sfs_inode parent, const char *name, int directory) {
    sfs_inode id;
    OK(sfs_image_add_metadata(image, parent, name, strlen(name), directory ? SFS_DIRECTORY : SFS_FILE,
                              directory ? &dir_mode : &file_mode, &id, &result));
    return id;
}
static sfs_inode lookup(sfs_inode parent, const char *name) {
    sfs_entry entry;
    OK(sfs_image_lookup(image, 0, parent, name, strlen(name), &entry, &result));
    CHECK(entry.parent == parent && entry.name_length == strlen(name) &&
          !memcmp(entry.name, name, entry.name_length));
    return entry.inode;
}
static void put(sfs_inode id, const uint8_t *data, size_t length) {
    for (size_t pos = 0; pos < length; pos += CHUNK)
        OK(sfs_image_write(image, id, pos, data + pos, length - pos < CHUNK ? length - pos : CHUNK, &result));
}
static void get(sfs_inode id, sfs_view view, size_t pos, size_t n) {
    size_t count;
    CHECK(n <= sizeof(buffer));
    OK(sfs_image_read(image, view, id, pos, buffer, n, &count, &result));
    CHECK(count == n);
}
static void compare(sfs_inode id, sfs_view view, const uint8_t *data, size_t size) {
    sfs_entry e;
    OK(sfs_image_stat(image, view, id, &e, &result));
    CHECK(e.size == size);
    for (size_t pos = 0; pos < size; pos += CHUNK) {
        size_t n = size - pos < CHUNK ? size - pos : CHUNK;
        get(id, view, pos, n);
        CHECK(!memcmp(buffer, data + pos, n));
    }
}
/* Hash actual bytes as they cross the timed API. Replay the same sequence
 * against the source database after sampling RSS, before accepting a row. */
static uint64_t random_trace(sfs_inode id, size_t size, const uint8_t *oracle,
                             int inject_error, uint8_t digest[CC_SHA256_DIGEST_LENGTH]) {
    CC_SHA256_CTX hash;
    CC_SHA256_Init(&hash);
    uint32_t x = 1;
    for (unsigned i = 0; i < 8192; ++i) {
        x = 1664525u * x + 1013904223u;
        size_t position = (x % (size / BLOCK)) * BLOCK;
        if (!oracle) {
            get(id, 0, position, BLOCK);
            if (inject_error && i == 4097) buffer[BLOCK-1] ^= 1;
        }
        CC_SHA256_Update(&hash, oracle ? oracle + position : buffer, BLOCK);
    }
    CC_SHA256_Final(digest, &hash);
    return 8192 * BLOCK;
}
static enum sfs_status verify_with_limit(uint64_t cells) {
    const sfs_verify_budget budget = {cells, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                      UINT64_MAX, UINT64_MAX, NULL, NULL};
    return sfs_image_verify(image, &budget, &result);
}
static void verify(void) {
    OK(verify_with_limit(UINT64_MAX));
    CHECK(result.coverage == SFS_COVERAGE_FULL_REACHABLE);
}

typedef struct { unsigned parent, directory, length; char name[256]; sfs_inode id; } item;
static item files[MAX_FILES];
static unsigned entries;
static void manifest(const char *path, int create) {
    FILE *f = fopen(path, "rb");
    CHECK(f);
    files[0].id = SFS_ROOT_INODE;
    while (1) {
        CHECK(entries + 1 < MAX_FILES);
        item *it = &files[entries + 1];
        int rc = fscanf(f, "%u %u %u %255[^\n]", &it->parent, &it->directory, &it->length, it->name);
        if (rc == EOF) break;
        CHECK(rc == 4 && it->parent <= entries && it->directory <= 1);
        CHECK(fgetc(f) == '\n');
        sfs_inode parent = files[it->parent].id;
        if (create) {
            it->id = add(parent, it->name, it->directory);
            if (it->length) OK(sfs_image_resize(image, it->id, it->length, &result));
        }
        ++entries;
    }
    CHECK(entries && feof(f) && !ferror(f) && fclose(f) == 0);
}
static void scan(void) {
    for (unsigned i = 1; i <= entries; ++i) {
        item *it = &files[i];
        /* The reference seed allocates one inode per manifest row after root. */
        it->id = i + 1;
        CHECK(lookup(files[it->parent].id, it->name) == it->id);
        sfs_metadata_entry stat;
        OK(sfs_image_stat_metadata(image, 0, it->id, &stat, &result));
        CHECK(stat.entry.inode == it->id && stat.entry.size == it->length);
        CHECK(stat.entry.kind == (it->directory ? SFS_DIRECTORY : SFS_FILE));
    }
}
/* Model Volume's positioned enumeration, metadata requests and partial
 * replies. The expected order comes from the source manifest, independently
 * of the directory index and the implementation's opaque positions. */
static item *ordered[MAX_FILES];
static int entry_order(const void *a, const void *b) {
    const item *left = *(item *const *)a, *right = *(item *const *)b;
    if (left->parent != right->parent) return left->parent < right->parent ? -1 : 1;
    return strcmp(left->name, right->name);
}
static void prepare_listing(size_t size) {
    CHECK(entries + 3 < MAX_FILES && size <= UINT_MAX);
    files[0].directory = 1;
    files[++entries] = (item){.name="workload.sqlite", .length=(unsigned)size};
    files[++entries] = (item){.name="export.sqlite"};
    files[++entries] = (item){.name="disk.sparse", .length=SPAN};
    for (unsigned i = 1; i <= entries; ++i) {
        files[i].id = i+1;  /* The seed allocates in manifest order. */
        ordered[i-1] = files+i;
    }
    qsort(ordered, entries, sizeof(*ordered), entry_order);
}
static unsigned list_tree(void) {
    uint8_t digest[32];
    uint64_t generation = result.generation;
    memcpy(digest, result.root_digest, sizeof(digest));
    unsigned index = 0, resumes = 0;
    for (unsigned i = 0; i <= entries; ++i) {
        if (!files[i].directory) continue;
        sfs_inode parent = files[i].id;
        sfs_cookie cookie = {0};
        for (unsigned packed = 0; ; ++packed) {
            sfs_entry e;
            int found;
            uint64_t position;
            OK(sfs_image_next_position(image, 0, parent, &cookie, &e, &position, &found, &result));
            if (!found) break;
            CHECK(index < entries);
            item *it = ordered[index++];
            CHECK(it->parent == i && e.parent == parent && e.inode == it->id && e.size == it->length);
            CHECK(e.kind == (it->directory ? SFS_DIRECTORY : SFS_FILE));
            CHECK(e.name_length == strlen(it->name) && !memcmp(e.name, it->name, e.name_length));
            sfs_metadata_entry m;
            OK(sfs_image_stat_metadata(image, 0, e.inode, &m, &result));
            CHECK(m.entry.inode == it->id && m.entry.size == it->length && m.entry.kind == e.kind);
            if ((packed+1) % 16 == 0) {
                memset(&cookie, 0, sizeof(cookie));
                OK(sfs_image_resume_after_position(image, 0, generation, digest, parent, position, &cookie, &result));
                ++resumes;
            }
        }
    }
    CHECK(index == entries && resumes);
    return index;
}

static uint8_t *load(const char *path, size_t *size) {
    struct stat st;
    CHECK(stat(path, &st) == 0 && st.st_size >= BLOCK && st.st_size <= 64 * 1024 * 1024);
    *size = (size_t)st.st_size;
    uint8_t *data = malloc(*size);
    FILE *f = fopen(path, "rb");
    CHECK(data && f && fread(data, 1, *size, f) == *size && fclose(f) == 0);
    return data;
}

static void seed(const char *directory, const char *paths, const uint8_t *db, size_t size) {
    OK(sfs_image_create_metadata_version(directory, "image", UINT64_C(1) << 30, 6, &dir_mode, &image, &result));
    OK(sfs_image_begin(image, &result));
    manifest(paths, 1);
    sfs_inode data = add(1, "workload.sqlite", 0);
    put(data, db, size);
    add(1, "export.sqlite", 0);
    sfs_inode sparse = add(1, "disk.sparse", 0);
    OK(sfs_image_resize(image, sparse, SPAN, &result));
    OK(sfs_image_write(image, sparse, 0, db, BLOCK, &result));
    OK(sfs_image_write(image, sparse, SPAN - BLOCK, db, BLOCK, &result));
    OK(sfs_image_commit(image, &result));
    OK(sfs_image_begin(image, &result));
    sfs_view snap;
    OK(sfs_image_snapshot(image, "original", 8, &snap, &result));
    OK(sfs_image_commit(image, &result));
    verify();
    OK(sfs_image_close(image, &result));
}

static const char fork_name[] = "com.apple.ResourceFork";
#define FORK_NAME_SIZE (sizeof(fork_name) - 1)
#define FORK_BYTES ((1u << 20) - 23)
static uint8_t *fork_value(const char *path) {
    uint8_t *data = malloc(FORK_BYTES);
    FILE *f = fopen(path, "rb");
    CHECK(data && f && fread(data, 1, FORK_BYTES, f) == FORK_BYTES && fclose(f) == 0);
    return data;
}
static void seed_fork(const char *directory, const uint8_t *data) {
    OK(sfs_image_create_metadata_version(directory, "image", UINT64_C(1) << 30, 6, &dir_mode, &image, &result));
    OK(sfs_image_begin(image, &result));
    sfs_inode owner = add(1, "document", 0);
    OK(sfs_image_set_xattr(image, owner, fork_name, FORK_NAME_SIZE, data, FORK_BYTES, &result));
    OK(sfs_image_commit(image, &result));
    OK(sfs_image_begin(image, &result));
    sfs_view snap;
    OK(sfs_image_snapshot(image, "original", 8, &snap, &result));
    OK(sfs_image_commit(image, &result));
    verify();
    OK(sfs_image_close(image, &result));
}
static void compare_fork(sfs_inode owner, sfs_view view, const uint8_t *data) {
    uint64_t size;
    OK(sfs_image_xattr_size(image, view, owner, fork_name, FORK_NAME_SIZE, &size, &result));
    CHECK(size == FORK_BYTES);
    for (size_t pos = 0; pos < size; pos += CHUNK) {
        size_t got;
        OK(sfs_image_read_xattr(image, view, owner, fork_name, FORK_NAME_SIZE, pos,
                                buffer, sizeof(buffer), &got, &result));
        CHECK(got == (size-pos < CHUNK ? size-pos : CHUNK) && !memcmp(data+pos, buffer, got));
    }
}

static uint64_t captured, capture_reads, capture_dirents;
static struct rusage capture_usage;
static int captured_inventory(void *context) {
    (void)context;
    CHECK(!captured);
    captured = now();
    CHECK(getrusage(RUSAGE_SELF, &capture_usage) == 0);
    capture_reads = bytes_in;
    capture_dirents = directory_entries;
    return 0;
}

static void import_tree(const char *source, const char *destination, const char *image_path) {
    struct stat s, d, st;
    CHECK(!stat(source, &s) && !stat(destination, &d));
    sfs_import_options options = {
        .source = source, .destination = destination, .capacity = UINT64_C(4) << 30,
        .source_identity = {(uint64_t)s.st_dev, (uint64_t)s.st_ino},
        .destination_identity = {(uint64_t)d.st_dev, (uint64_t)d.st_ino},
        .before_create = captured_inventory
    };
    sfs_import_report report;
    struct rusage start, stop;
    CHECK(getrusage(RUSAGE_SELF, &start) == 0);
    uint64_t t = now();
    sfs_native_import(&options, &report);
    uint64_t ns = now() - t;
    CHECK(getrusage(RUSAGE_SELF, &stop) == 0);
    if (report.reason) fprintf(stderr, "import: %s, errno=%d, record=%" PRIu64 ", status=%d\n",
                               report.reason, report.local_error, report.failed_record, report.original.status);
    CHECK(captured && report.candidate_complete && report.verified && report.import_committed);
    CHECK(!report.reason && !report.cleanup_error && report.verify.coverage == SFS_COVERAGE_FULL_REACHABLE);
    CHECK(report.close_attempted && report.reopen_attempted && report.reopen_close_attempted);
    CHECK(!stat(image_path, &st) && (uint64_t)st.st_size == report.commit.physical_end);
    CHECK(capture_dirents && report.entries && import_heap_peak && !import_heap);
    printf("{\"wall_ns\":%" PRIu64 ",\"cpu_us\":%" PRIu64 ",\"peak_rss\":%ld,"
           "\"read_bytes\":%" PRIu64 ",\"write_bytes\":%" PRIu64 ",\"reads\":%" PRIu64 ",\"writes\":%" PRIu64
           ",\"growth\":%lld,\"allocated_delta\":%lld,\"units\":%" PRIu64 ",\"directory_entries\":%" PRIu64
           ",\"inventory_ns\":%" PRIu64 ",\"inventory_cpu_us\":%" PRIu64 ",\"inventory_read_bytes\":%" PRIu64
           ",\"inventory_dirents\":%" PRIu64 ",\"scratch_bytes\":%" PRIu64
           ",\"import_heap_peak\":%" PRIu64 ",\"xattr_value_peak\":%" PRIu64 ",\"xattr_bytes\":%" PRIu64 ",\"xattr_reads\":%" PRIu64 "}\n",
           ns, cpu(&stop) - cpu(&start), stop.ru_maxrss, bytes_in, bytes_out, reads, writes,
           (long long)st.st_size, (long long)st.st_blocks * 512, report.entries, directory_entries,
           captured - t, cpu(&capture_usage) - cpu(&start), capture_reads, capture_dirents, report.scratch_bytes,
           import_heap_peak, report.xattr_memory_high_water, attribute_bytes, attribute_reads);
}

/* Run in a fresh process linked with the reference reader. The mapping
 * list was obtained from the host before the producer saw these files. */
static int sparse_audit(const char *directory, const char *op, const char *disk_path,
                        const char *blank_path, const char *map_path) {
    FILE *disk = fopen(disk_path, "rb"), *map = fopen(map_path, "rb");
    struct stat d, b;
    CHECK(disk && map && !fstat(fileno(disk), &d) && !stat(blank_path, &b));
    const uint64_t size = (uint64_t)d.st_size, blank_size = (uint64_t)b.st_size;
    int build = strcmp(op, "audit-sparse") != 0;
    sfs_inode raw, blank;
    sfs_result binding = {0};
    if (build) {
        /* Valid images with the right lengths but omitted data, a missing
         * allocated zero block, or incorrect bytes at the partial tail. */
        OK(sfs_image_create_metadata_version(directory, "image.sfs", UINT64_C(4) << 30, 6,
                                              &dir_mode, &image, &result));
        OK(sfs_image_begin(image, &result));
        sfs_inode repo = add(SFS_ROOT_INODE, "repo", 1);
        raw = add(repo, "disk.raw", 0);
        blank = add(repo, "blank.raw", 0);
        OK(sfs_image_resize(image, raw, size, &result));
        OK(sfs_image_resize(image, blank, blank_size, &result));
    } else {
        OK(sfs_image_open_readonly(directory, "image.sfs", &image, &binding));
        CHECK(binding.generation == 2);
        verify();
        sfs_inode repo = lookup(SFS_ROOT_INODE, "repo");
        raw = lookup(repo, "disk.raw");
        blank = lookup(repo, "blank.raw");
    }
    const sfs_verify_budget budget = {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                      UINT64_MAX, UINT64_MAX, NULL, NULL};
    uint64_t index, cursor = 0, mapped = 0, actual = 0;
    int found = 0, mismatch = 0;
    while (fscanf(map, "%" SCNu64, &index) == 1) {
        CHECK(index >= cursor && index <= (size - 1) / BLOCK);
        uint64_t offset = index * BLOCK;
        size_t n = size - offset < BLOCK ? (size_t)(size - offset) : BLOCK;
        uint8_t source[BLOCK];
        CHECK(!fseeko(disk, (off_t)offset, SEEK_SET) && fread(source, 1, n, disk) == n);
        if (build) {
            if (!strcmp(op, "wrong-tail") && offset + n == size) source[n-1] ^= 1;
            if (strcmp(op, "wrong-holes") && (strcmp(op, "wrong-zero") || offset != (UINT64_C(1) << 30)))
                OK(sfs_image_write(image, raw, offset, source, n, &result));
        } else {
            OK(sfs_image_next_mapped_block(image, 0, binding.generation, binding.root_digest,
                                            raw, cursor, &budget, &actual, &found, &result));
            mismatch |= !found || actual != index;
            get(raw, 0, offset, n);
            mismatch |= memcmp(buffer, source, n) != 0;
        }
        cursor = index + 1;
        mapped += BLOCK;
    }
    CHECK(feof(map) && !ferror(map) && mapped >= 3 * BLOCK);
    CHECK(!fclose(disk) && !fclose(map));
    if (build) {
        OK(sfs_image_commit(image, &result));
        verify();
    } else {
        for (unsigned i = 0; i < 2; ++i) {
            sfs_inode id = i ? blank : raw;
            sfs_metadata_entry m;
            OK(sfs_image_stat_metadata(image, 0, id, &m, &result));
            mismatch |= m.entry.kind != SFS_FILE || m.entry.size != (i ? blank_size : size)
                || m.referenced_data_bytes != (i ? 0 : mapped);
            OK(sfs_image_next_mapped_block(image, 0, binding.generation, binding.root_digest,
                                            id, i ? 0 : cursor, &budget, &actual, &found, &result));
            mismatch |= found;
            /* Probe both ends of the unallocated file and a gap in the disk. */
            get(id, 0, i ? 0 : (UINT64_C(1) << 29), BLOCK);
            mismatch |= memcmp(buffer, (uint8_t[BLOCK]){0}, BLOCK) != 0;
            if (i) {
                get(id, 0, blank_size - BLOCK, BLOCK);
                mismatch |= memcmp(buffer, (uint8_t[BLOCK]){0}, BLOCK) != 0;
            }
        }
    }
    OK(sfs_image_close(image, &result));
    if (mismatch) fputs("sparse import oracle mismatch\n", stderr);
    return mismatch ? 2 : 0;
}

/* Directory, workload, tree manifest, original SQLite file, desired SQLite file. */
int main(int argc, char **argv) {
    CHECK(argc == 6);
    const char *op = argv[2];
    if (!strcmp(op, "audit-sparse") || !strcmp(op, "wrong-holes") ||
        !strcmp(op, "wrong-zero") || !strcmp(op, "wrong-tail"))
        return sparse_audit(argv[1], op, argv[3], argv[4], argv[5]);
    if (!strcmp(op, "import")) {
        import_tree(argv[3], argv[4], argv[5]);
        return 0;
    }
    size_t size;
    uint8_t *db = NULL;
    uint8_t trace[CC_SHA256_DIGEST_LENGTH];
    seeding = !strcmp(op, "seed") || !strcmp(op, "seed-fork");
    int inject = !strncmp(op, "wrong-", 6);
    if (inject) op += 6;
    int random_reads = !strcmp(op, "random");
    int sequential = !strcmp(op, "sequential"), sparse = !strcmp(op, "sparse");
    int mismatch = 0;
    static uint8_t first[CHUNK], middle[CHUNK], last[CHUNK];
    int fork_edit = !strcmp(op, "fork_edit"), fork_replace = !strcmp(op, "fork_replace");
    int fork_tail = !strcmp(op, "fork_tail");
    int fork_set = fork_edit || fork_tail || fork_replace || !strcmp(op, "fork_resave");
    sfs_pin pin;
    if (!strcmp(op, "seed-fork")) {
        db = fork_value(argv[4]);
        seed_fork(argv[1], db);
        free(db);
        return 0;
    }
    int initialize = !strcmp(op, "initialize");
    int exporting = initialize || !strcmp(op, "export");
    int change = exporting || !strcmp(op, "resave") || !strcmp(op, "update");
    if (!strcmp(op, "seed")) {
        db = load(argv[4], &size);
        seed(argv[1], argv[3], db, size);
        free(db);
        return 0;
    }
    if (fork_set) {
        db = fork_value(argv[4]);
        size = FORK_BYTES;
        if (fork_edit) db[size-2] ^= 1;
        if (fork_tail) for (size_t i = 0; i < 9; ++i) db[size-1-i*BLOCK] ^= 1;
        if (fork_replace) for (size_t i = 0; i < size; ++i) db[i] ^= 0xff;
    } else if (change) db = load(argv[5], &size);
    else if (sequential) db = load(argv[4], &size);
    else {
        struct stat st;
        CHECK(stat(argv[4], &st) == 0 && st.st_size > 0);
        size = (size_t)st.st_size;
    }
    if (sparse) {
        FILE *f = fopen(argv[4], "rb");
        CHECK(f && fread(first, 1, BLOCK, f) == BLOCK && fclose(f) == 0);
        memcpy(last + CHUNK - BLOCK, first, BLOCK);
    }
    CHECK(fork_set || initialize || size % BLOCK == 0);
    OK(sfs_image_open(argv[1], "image", &image, &result));
    /* The reference wrote each SQLite page and both sparse endpoints once.
     * Resizing the other files created no data cells. The snapshot shares them. */
    uint64_t seed_cells = size / BLOCK + 2;
    if (!strcmp(op, "verify-short") || !strcmp(op, "verify-damaged")) {
        if (!strcmp(op, "verify-short")) {
            CHECK(verify_with_limit(seed_cells - 1) == SFS_INCOMPLETE);
            CHECK(result.incomplete_reason == SFS_INCOMPLETE_RAW);
        } else {
            CHECK(verify_with_limit(seed_cells) == SFS_CORRUPT);
            CHECK(result.poisoned);
        }
        CHECK(result.coverage != SFS_COVERAGE_FULL_REACHABLE);
        OK(sfs_image_close(image, &result));
        return 0;
    }
    int tree = !strcmp(op, "tree"), browse = !strcmp(op, "browse");
    if (tree || browse) manifest(argv[3], 0);
    if (browse) prepare_listing(size);
    const char *name = sparse ? "disk.sparse" : exporting ? "export.sqlite" : "workload.sqlite";
    if (fork_set) name = "document";
    sfs_inode id = tree || browse ? 0 : lookup(1, name);
    if (fork_set) {
        OK(sfs_image_pin_configure(image, 4, UINT64_C(65536), &result));
        OK(sfs_image_pin_acquire(image, id, &pin, &result));
    }
    struct stat before, after;
    struct rusage start, stop;
    char path[4096];
    int length = snprintf(path, sizeof(path), "%s/image", argv[1]);
    CHECK(length > 0 && (size_t)length < sizeof(path) && stat(path, &before) == 0);
    reads = writes = bytes_in = bytes_out = 0;
    uint64_t units = 0;
    CHECK(getrusage(RUSAGE_SELF, &start) == 0);
    uint64_t t = now();
    if (fork_set) {
        OK(sfs_image_begin(image, &result));
        if (!inject) OK(sfs_image_pin_set_xattr(image, pin, fork_name, FORK_NAME_SIZE, db, size, &result));
        OK(sfs_image_commit(image, &result));
        units = size;
    } else if (change) {
        OK(sfs_image_begin(image, &result));
        if (!inject) put(id, db, size);
        OK(sfs_image_commit(image, &result));
        units = size;
    } else if (browse) {
        for (unsigned repeat = 0; repeat < 20; ++repeat) units += list_tree();
    } else if (tree) {
        for (unsigned repeat = 0; repeat < 20; repeat++) scan();
        units = 20 * entries;
    } else if (random_reads) {
        units = random_trace(id, size, NULL, inject, trace);
    } else if (sparse || sequential) {
        /* Both roles include an exact comparison of every warmed read.
         * The sequential case includes the resident SQLite oracle in RSS. */
        size_t end = sparse ? SPAN : size;
        for (unsigned repeat = 0; repeat < (sparse ? 4u : 8u); ++repeat)
            for (size_t pos = 0; pos < end; pos += CHUNK) {
                size_t n = end - pos < CHUNK ? end - pos : CHUNK;
                get(id, 0, pos, n);
                if (inject && repeat == 2 && pos == CHUNK) buffer[n-1] ^= 1;
                const uint8_t *expected = sparse ? (pos == 0 ? first : pos+n == end ? last : middle) : db+pos;
                mismatch |= memcmp(buffer, expected, n) != 0;
                units += n;
            }
    } else {
        CHECK(!strcmp(op, "verify"));
        OK(verify_with_limit(seed_cells));
        CHECK(result.coverage == SFS_COVERAGE_FULL_REACHABLE);
        units = seed_cells * BLOCK;
    }
    uint64_t ns = now() - t;
    CHECK(getrusage(RUSAGE_SELF, &stop) == 0 && stat(path, &after) == 0);
    uint64_t rd = bytes_in, wr = bytes_out, nr = reads, nw = writes;
    if (fork_set || change) {
        CHECK(result.generation == 4 && !result.transaction_active && !result.poisoned);
        CHECK(result.fence_attempted == 3 && result.fence_succeeded == 3);
    }
    if (fork_set) OK(sfs_image_pin_release(image, pin, &result));
    OK(sfs_image_close(image, &result));
    if (mismatch) {
        fprintf(stderr, "%s read oracle mismatch\n", op);
        free(db);
        return 2;
    }

    /* Verify the persisted result in a fresh handle, outside the measured interval. */
    OK(sfs_image_open(argv[1], "image", &image, &result));
    if (fork_set || change) {
        CHECK(result.generation == 4 && lookup(1, name) == id);
        if (!saved_metadata(id, fork_set)) {
            fprintf(stderr, "%s save oracle mismatch\n", op);
            free(db);
            OK(sfs_image_close(image, &result));
            return 2;
        }
    }
    if (tree) scan();
    else if (browse) CHECK(list_tree() == entries);
    else if (fork_set) {
        CHECK(lookup(1, name) == id && result.generation == 4);
        compare_fork(id, 0, db);
        free(db);
        db = fork_value(argv[4]);
        sfs_view snap;
        OK(sfs_image_snapshot_view(image, "original", 8, &snap, &result));
        compare_fork(id, snap, db);
        verify();
    }
    else if (sparse) {
        db = load(argv[4], &size);
        uint8_t expected[CHUNK] = {0};
        for (size_t pos = 0; pos < SPAN; pos += CHUNK) {
            memset(expected, 0, CHUNK);
            if (pos == 0) memcpy(expected, db, BLOCK);
            if (pos == SPAN - CHUNK) memcpy(expected + CHUNK - BLOCK, db, BLOCK);
            get(id, 0, pos, CHUNK);
            CHECK(!memcmp(buffer, expected, CHUNK));
        }
    } else {
        if (!db) db = load(argv[4], &size);
        if (random_reads) {
            uint8_t oracle[CC_SHA256_DIGEST_LENGTH];
            CHECK(random_trace(id, size, db, 0, oracle) == units);
            if (memcmp(trace, oracle, sizeof(oracle))) {
                fprintf(stderr, "random read oracle mismatch\n");
                free(db);
                OK(sfs_image_close(image, &result));
                return 2;
            }
        }
        compare(id, 0, db, size);
        if (initialize) {
            sfs_metadata_entry meta;
            OK(sfs_image_stat_metadata(image, 0, id, &meta, &result));
            CHECK(meta.referenced_data_bytes == ((size + BLOCK - 1) / BLOCK) * BLOCK);
            const sfs_verify_budget budget = {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                              UINT64_MAX, UINT64_MAX, NULL, NULL};
            uint64_t hole;
            int found;
            sfs_result binding = result;
            OK(sfs_image_seek_region(image, 0, binding.generation, binding.root_digest, id, 0,
                                      SFS_SEEK_HOLE, &budget, &hole, &found, &result));
            CHECK(found && hole == size);
        }
        if (change) {
            free(db);
            db = load(argv[4], &size);
            sfs_view snap;
            OK(sfs_image_snapshot_view(image, "original", 8, &snap, &result));
            compare(lookup(1, "workload.sqlite"), snap, db, size);
            if (exporting) {
                sfs_entry old;
                sfs_metadata_entry meta;
                OK(sfs_image_lookup(image, snap, 1, name, strlen(name), &old, &result));
                CHECK(old.inode == id && old.kind == SFS_FILE && old.size == 0);
                OK(sfs_image_stat_metadata(image, snap, id, &meta, &result));
                CHECK(!meta.entry.size && !meta.referenced_data_bytes);
                size_t n;
                OK(sfs_image_read(image, snap, id, 0, buffer, sizeof(buffer), &n, &result));
                CHECK(n == 0);
            }
            verify();
        }
    }
    free(db);
    OK(sfs_image_close(image, &result));
    printf("{\"wall_ns\":%" PRIu64 ",\"cpu_us\":%" PRIu64 ",\"peak_rss\":%ld,"
           "\"read_bytes\":%" PRIu64 ",\"write_bytes\":%" PRIu64 ",\"reads\":%" PRIu64 ",\"writes\":%" PRIu64
           ",\"growth\":%lld,\"allocated_delta\":%lld,\"units\":%" PRIu64 "}\n",
           ns, cpu(&stop) - cpu(&start), stop.ru_maxrss, rd, wr, nr, nw,
           (long long)(after.st_size - before.st_size), (long long)(after.st_blocks - before.st_blocks) * 512, units);
    return 0;
}
