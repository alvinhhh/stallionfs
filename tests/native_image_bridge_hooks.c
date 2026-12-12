/* Diagnostic linkage only; ordinary installed modules export none of these. */
#include "native_image_bridge_hooks.h"
#include <assert.h>
#include <signal.h>
#include "fskit_write_hooks.c"
static int bridge_flags, deadline_tick, ticks, preparing, import_closes, import_hit;
void sfs_bridge_test_configure(int fault_kind, int ordinal, int flags, int deadline) {
    sfs_diag_fault(fault_kind,ordinal); bridge_flags = flags; deadline_tick = deadline; ticks = preparing = import_closes = import_hit = 0;
}
int sfs_bridge_test_clock(clockid_t clock, struct timespec *out) {
    int status = clock_gettime(clock,out);
    if (!status && clock == CLOCK_MONOTONIC && ++ticks == deadline_tick) out->tv_sec += 31;
    return status;
}
int sfs_bridge_test_close(int fd) {
    int status = close(fd);
    if (!status && (bridge_flags & 128)) { bridge_flags &= ~128; errno = EIO; return -1; }
    if (!status && (bridge_flags & 1) && sfs_diag_fences() >= 2) { bridge_flags &= ~1; errno = EIO; return -1; }
    return status;
}
int sfs_bridge_test_fcntl(int fd, int command, ...) {
    if (command == F_DUPFD_CLOEXEC) {
        va_list args; va_start(args,command); int minimum = va_arg(args,int); va_end(args);
        return sfs_diag_fcntl(fd,command,minimum);
    }
    int status = sfs_diag_fcntl(fd,command);
    if (!status && command == F_FULLFSYNC && (bridge_flags & 2) && sfs_diag_fences() == 2) { bridge_flags &= ~2; raise(SIGINT); }
    return status;
}
ssize_t sfs_bridge_test_pread(int fd, void *bytes, size_t count, off_t offset) {
    ssize_t status = sfs_diag_pread(fd,bytes,count,offset);
    if (status >= 0 && preparing && (bridge_flags & 8)) { bridge_flags &= ~8; raise(SIGINT); }
    return status;
}
enum sfs_status sfs_bridge_test_snapshot(sfs_image *h, const void *name, size_t length, sfs_view *view, sfs_result *result) {
    enum sfs_status status = sfs_image_snapshot(h,name,length,view,result);
    if (status == SFS_OK && (bridge_flags & 4)) { bridge_flags &= ~4; raise(SIGINT); }
    return status;
}
enum sfs_status sfs_bridge_test_restore(sfs_image *h, sfs_view view, const void *name, size_t length,
                                       const sfs_verify_budget *budget, sfs_view *recovery, sfs_result *result) {
    assert(budget && budget->raw_cells == 1 && budget->auxiliary_bytes == 1 && budget->auxiliary_io_bytes == 1);
    assert(budget->metadata_read_bytes == 536870912 && budget->metadata_hash_bytes == 536870912 && budget->checks == 50000000);
    sfs_verify_budget actual = *budget;
    if (bridge_flags & 16) actual.metadata_read_bytes = 1;
    preparing = 1;
    enum sfs_status status = sfs_image_prepare_restore(h,view,name,length,&actual,recovery,result);
    preparing = 0; return status;
}
PyObject *sfs_bridge_test_signed(long long value) {
    if ((bridge_flags & 64) || ((bridge_flags & 32) && sfs_diag_fences() >= 2)) { bridge_flags &= ~(32|64); return PyErr_NoMemory(); }
    return PyLong_FromLongLong(value);
}
PyObject *sfs_bridge_test_unsigned(unsigned long long value) {
    if ((bridge_flags & 64) || ((bridge_flags & 32) && sfs_diag_fences() >= 2)) { bridge_flags &= ~(32|64); return PyErr_NoMemory(); }
    return PyLong_FromUnsignedLongLong(value);
}

/* Importer-only substitutions keep phase faults out of creator parent closes. */
enum sfs_status sfs_bridge_test_import_verify(sfs_image *h, const sfs_verify_budget *budget, sfs_result *result) {
    sfs_verify_budget actual = *budget;
    if (bridge_flags & 256) { bridge_flags &= ~256; actual.raw_cells = 1; }
    enum sfs_status status = sfs_image_verify(h, &actual, result);
    if (status == SFS_OK && (bridge_flags & 32768)) {
        bridge_flags &= ~32768;
        int fd = open(getenv("SFS_TEST_MUTATE_PATH"), O_WRONLY|O_CREAT|O_EXCL, 0600);
        assert(fd >= 0); assert(!close(fd));
    }
    return status;
}
enum sfs_status sfs_bridge_test_import_open(const char *directory, const char *name, sfs_image **h, sfs_result *result) {
    if (bridge_flags & 512) { bridge_flags &= ~512; sfs_diag_fault(8, 1); }
    return sfs_image_open_readonly(directory, name, h, result);
}
enum sfs_status sfs_bridge_test_import_close(sfs_image *h, sfs_result *result) {
    ++import_closes;
    if (((bridge_flags & 1024) && import_closes == 1) || ((bridge_flags & 2048) && import_closes == 2))
        bridge_flags |= 128;
    return sfs_image_close(h, result);
}
PyObject *sfs_bridge_test_text(const char *text, Py_ssize_t length) {
    if ((bridge_flags & 4096) && sfs_diag_fences() >= 5) { bridge_flags &= ~4096; return PyErr_NoMemory(); }
    return PyUnicode_FromStringAndSize(text, length);
}

/* Intervene between a real ordered source read and its final stat. */
static _Thread_local int (*read_source)(void *, uint64_t *, uint8_t *, size_t, size_t *);
int sfs_bridge_test_import_hit(void) { return import_hit; }
static int after_import_data(void *context, uint64_t *offset, uint8_t *bytes, size_t capacity, size_t *length) {
    int status = read_source(context, offset, bytes, capacity, length);
    if (status || !*length) return status;
    if (bridge_flags & 8192) { import_hit++; bridge_flags &= ~8192; raise(SIGINT); }
    if (bridge_flags & 16384) {
        import_hit++; bridge_flags &= ~16384;
        int fd = open(getenv("SFS_TEST_MUTATE_PATH"), O_WRONLY|O_APPEND);
        assert(fd >= 0); assert(write(fd, "mutation", 8) == 8); assert(!close(fd));
    }
    return status;
}
enum sfs_status sfs_bridge_test_import_load(sfs_image *h, uint64_t count, const sfs_load_source *source, sfs_result *r) {
    sfs_load_source wrapped = *source;
    assert(!read_source);
    read_source = source->data;
    wrapped.data = after_import_data;
    enum sfs_status status = sfs_image_load_sorted(h, count, &wrapped, r);
    read_source = NULL;
    return status;
}
void *sfs_bridge_test_import_malloc(size_t size) {
    /* The importer starts with 16 two-word identities. The fixture has no
     * other allocations of either table size. */
    const size_t first_table = 16 * 2 * sizeof(uint64_t);
    if ((bridge_flags & 65536) && size==5) { bridge_flags &= ~65536; errno = ENOMEM; return NULL; }
    if ((bridge_flags & 2097152) && size==first_table) { bridge_flags &= ~2097152; errno = ENOMEM; return NULL; }
    if ((bridge_flags & 4194304) && size==2*first_table) { bridge_flags &= ~4194304; errno = ENOMEM; return NULL; }
    if ((bridge_flags & 8388608) && size==2*first_table) { bridge_flags &= ~8388608; raise(SIGINT); }
    return malloc(size);
}
ssize_t sfs_bridge_test_import_pwrite(int fd, const void *bytes, size_t size, off_t offset) {
    if (bridge_flags & 131072) { bridge_flags &= ~131072; errno = ENOSPC; return -1; }
    return pwrite(fd, bytes, size, offset);
}

int sfs_bridge_test_parent_close(int fd) {
    int status = close(fd);
    if (!status && (bridge_flags & 262144)) { bridge_flags &= ~262144; errno = EIO; return -1; }
    return status;
}
enum sfs_status sfs_bridge_test_guard_open(const char *directory, const char *name, sfs_image **out, sfs_result *r) {
    enum sfs_status status = sfs_image_open_readonly(directory,name,out,r);
    if (status == SFS_OK && (bridge_flags & 1048576)) { bridge_flags &= ~1048576; bridge_flags |= 128; }
    if (status == SFS_OK && (bridge_flags & 524288)) { bridge_flags &= ~524288; raise(SIGINT); }
    return status;
}
