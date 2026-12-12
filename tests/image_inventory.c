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

static size_t visits, inventory_reads, fault_at;
static struct dirent *count_readdir(DIR *dir) {
    if (fault_at && visits == fault_at) { errno = EIO; return NULL; }
    struct dirent *d = readdir(dir);
    if (d && strcmp(d->d_name, ".") && strcmp(d->d_name, "..")) visits++;
    return d;
}
static ssize_t count_pread(int fd, void *p, size_t size, off_t offset) {
    inventory_reads++;
    return pread(fd, p, size, offset);
}
#define readdir count_readdir
#define pread count_pread
#include "../stallionfs/_native_import.c"
#undef pread
#undef readdir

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
    const unsigned sizes[] = {0, 1, NAME_PAGE-1, NAME_PAGE, NAME_PAGE+1, 2*NAME_PAGE, 4*NAME_PAGE+5};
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
        if (n <= NAME_PAGE) assert(!c.directory_scratch);
        else assert(c.directory_scratch <= 2 * n * sizeof(raw_name));
    }
    visits = 0; fault_at = NAME_PAGE + 7;
    assert(list_directory(&c, fd, &list) < 0 && report.reason && !strcmp(report.reason, "io") && report.local_error == EIO);
    visits = fault_at = 0; report = (sfs_import_report){0};
    opts.cancelled = cancel_after_scan;
    assert(list_directory(&c, fd, &list) < 0 && report.reason && !strcmp(report.reason, "verification-incomplete"));
    assert(report.local_error == ECANCELED && !report.cleanup_error);
    assert(!close(scratch) && !close(fd));
}
static int before_create(void *context) {
    int *calls = context;
    (*calls)++;
    return 0;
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
    char longest[256]; memset(longest, 'z', 255); longest[255] = 0;
    file_at(fd, longest);
    assert(!mkdirat(fd, "sub", 0700));
    assert(!linkat(fd, "aa", fd, "sub/alias", 0));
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
    sfs_native_import(&opts, &report);
    if (report.reason) fprintf(stderr, "import failed: %s (%d) at %llu\n", report.reason, report.local_error, (unsigned long long)report.failed_record);
    assert(calls == 1 && report.candidate_complete && report.verified && !report.cleanup_error);
    assert(report.entries == 2*NAME_PAGE + 7 && report.verify.coverage == SFS_COVERAGE_FULL_REACHABLE);
    /* One capture and both independent comparisons enumerate every name. */
    assert(visits == 3*(report.entries-1));
    assert(inventory_reads < 100*report.entries);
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
    assert(!close(inventory_fd));
}
int main(int argc, char **argv) {
    assert(argc == 2 && !mkdir(argv[1], 0700) && !chdir(argv[1]));
    check_runs();
    complete_import();
    puts("PASS inventory");
    return 0;
}
