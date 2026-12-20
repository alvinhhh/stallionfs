#ifndef SFS_IMAGE_H
#define SFS_IMAGE_H

#include <stddef.h>
#include <stdint.h>

/* Experimental offline core. Callers serialize access to each handle. */
typedef struct sfs_image sfs_image;
typedef uint64_t sfs_inode;
typedef uint32_t sfs_view; /* 0: current namespace; 1..32: immutable snapshots. */

#define SFS_ROOT_INODE UINT64_C(1)
#define SFS_NAME_MAX 255u
#define SFS_SYMLINK_MAX 4096u
#ifndef SFS_IMAGE_MAX
#define SFS_IMAGE_MAX UINT64_C(9223372036854771712)
#endif
#ifndef SFS_FILE_MAX
#define SFS_FILE_MAX UINT64_C(9223372036854775807)
#endif
#ifndef SFS_METADATA_MAX
#define SFS_METADATA_MAX UINT64_C(4096)
#endif
#ifndef SFS_ENTRY_MAX
#define SFS_ENTRY_MAX (UINT64_MAX - UINT64_C(2))
#endif
#ifndef SFS_SNAPSHOT_MAX
#define SFS_SNAPSHOT_MAX 32u
#endif

enum sfs_status {
    SFS_OK, SFS_INVALID, SFS_IO, SFS_BUSY, SFS_UNSUPPORTED, SFS_LIMIT,
    SFS_CORRUPT, SFS_RECOVERY_REQUIRED, SFS_OUTCOME_UNKNOWN, SFS_POISONED,
    SFS_NOT_FOUND, SFS_EXISTS, SFS_STATE, SFS_NOMEM, SFS_INCOMPLETE,
    SFS_TIME_UNAVAILABLE
};
enum sfs_limit_reason {
    SFS_LIMIT_UNSPECIFIED, SFS_LIMIT_APPEND_CAPACITY,
    SFS_LIMIT_FILE_SIZE, SFS_LIMIT_STRUCTURE, SFS_LIMIT_PIN_RESOURCES
};
enum sfs_phase {
    SFS_PHASE_NONE, SFS_PHASE_PARENT, SFS_PHASE_CREATE, SFS_PHASE_LOCK,
    SFS_PHASE_VALIDATE, SFS_PHASE_READ, SFS_PHASE_ADMISSION,
    SFS_PHASE_RECORDS, SFS_PHASE_RECORD_BARRIER, SFS_PHASE_SLOT0,
    SFS_PHASE_SLOT1, SFS_PHASE_COMMIT_BARRIER, SFS_PHASE_PARENT_BARRIER,
    SFS_PHASE_FINAL_BARRIER, SFS_PHASE_IDENTITY, SFS_PHASE_CLOSE,
    SFS_PHASE_VERIFY_AUX
};
enum sfs_kind { SFS_DIRECTORY = 1, SFS_FILE = 2, SFS_SYMLINK = 3 };
enum sfs_coverage {
    SFS_COVERAGE_NONE, SFS_COVERAGE_FULL_REACHABLE,
    SFS_COVERAGE_ROOT_ONLY, SFS_COVERAGE_TOUCHED
};
enum sfs_incomplete_reason {
    SFS_INCOMPLETE_NONE, SFS_INCOMPLETE_RAW, SFS_INCOMPLETE_METADATA_READ,
    SFS_INCOMPLETE_METADATA_HASH, SFS_INCOMPLETE_CHECKS,
    SFS_INCOMPLETE_AUX_LENGTH, SFS_INCOMPLETE_AUX_IO, SFS_INCOMPLETE_CANCELLED
};
/* All limits are positive; inspect shares them across both candidate passes. */
typedef struct {
    uint64_t raw_cells, metadata_read_bytes, metadata_hash_bytes, checks;
    uint64_t auxiliary_bytes, auxiliary_io_bytes;
    int (*cancelled)(void *context);
    void *context;
} sfs_verify_budget;

typedef struct {
    enum sfs_status status;
    enum sfs_phase phase;
    int system_errno;
    uint64_t generation, committed_end, physical_end, device, inode;
    uint8_t uuid[16], root_digest[32];
    enum sfs_coverage coverage;
    enum sfs_incomplete_reason incomplete_reason;
    /* Per-invocation receipt. begin/write/resize/commit distinguish LIMIT causes.
     * Internal arena capacity/token/allocation failures retain NOMEM.
     * Fence bits 1/2 describe actual record/publication fence calls this call. */
    enum sfs_limit_reason limit_reason;
    unsigned fence_attempted, fence_succeeded;
    int transaction_active, poisoned;
} sfs_result;
typedef struct {
    uint32_t major, minor;
    uint64_t capacity, append_headroom;
    sfs_inode root_inode;
    sfs_result committed;
} sfs_image_information;
/* Constant-work selected-state receipt: checks the open file identity, but does
 * not walk the namespace or revalidate every record. Output is unchanged on
 * failure. The committed receipt excludes staged edits. Append headroom starts
 * after the aligned physical tail, including aborted appends; it is neither
 * logical free space nor host free space, and reserves no future commit cost. */
enum sfs_status sfs_image_get_information(sfs_image *, sfs_image_information *, sfs_result *);
typedef struct {
    sfs_result slots[2]; /* Each OK candidate has passed full reachable verification. */
    int pair_valid, latest_may_be_unknown;
} sfs_recovery;
typedef struct {
    sfs_inode inode, parent;
    enum sfs_kind kind;
    uint64_t size;
    size_t name_length;
    uint8_t name[SFS_NAME_MAX];
} sfs_entry;
typedef struct { uint8_t bytes[1088]; } sfs_cookie;
/* Zero-initialize; cookies bind a committed namespace and parent, never pointers. */

typedef struct { int64_t seconds; uint32_t nanoseconds; } sfs_timestamp;
enum sfs_restore_field { SFS_RESTORE_BIRTH = 1, SFS_RESTORE_ACCESS = 2,
                         SFS_RESTORE_MODIFICATION = 4 };
enum sfs_metadata_field {
    SFS_META_MODE = 1, SFS_META_UID = 2, SFS_META_GID = 4, SFS_META_FLAGS = 8,
    SFS_META_BIRTH = 16, SFS_META_ACCESS = 32, SFS_META_MODIFICATION = 64
};
#define SFS_FLAGS_SUPPORTED UINT32_C(0x00008001) /* UF_NODUMP | UF_HIDDEN. */
typedef struct {
    uint32_t mode, uid, gid, flags, restore;
    sfs_timestamp birth, access, modification;
} sfs_metadata_initial;
typedef struct {
    uint32_t fields, now;
    uint32_t mode, uid, gid, flags;
    sfs_timestamp birth, access, modification;
} sfs_metadata_update;
typedef struct {
    sfs_entry entry;
    sfs_timestamp birth, access, modification, change;
    uint32_t mode, uid, gid, flags;
    uint64_t referenced_data_bytes, link_count;
} sfs_metadata_entry;
typedef struct { uint64_t size; size_t name_length; uint8_t name[SFS_NAME_MAX]; } sfs_xattr_entry;

/* Format0.6 only; callers serialize every operation and close. Tokens are
 * mount-lifetime ownership, not disk references or per-descriptor opens.
 * Configure once on an ordinary handle, quiescent, before acquisition. The complete slot/index/P/Q
 * allocation is charged against max_bytes; no data/xattr values are retained.
 * Token resolution is constant work. Inode lookup uses a bounded hash table.
 * Acquire only committed inodes, one owner per inode (duplicates: EXISTS).
 * Reserve quiescent before create; bind inside its transaction before commit.
 * Abort invalidates reservations; do not expose them before commit succeeds.
 * Release is memory-only and BUSY during a transaction, allowed after poison.
 * Every API rejects earlier formats before allocation or mutation. */
typedef struct { uint64_t instance, incarnation; uint32_t slot, reserved; uint8_t session[16]; } sfs_pin;
typedef struct { sfs_metadata_entry metadata; int linked; } sfs_pin_stat;
enum sfs_status sfs_image_pin_configure(sfs_image *, uint32_t max_pins,
    uint64_t max_bytes, sfs_result *);
enum sfs_status sfs_image_pin_acquire(sfs_image *, sfs_inode, sfs_pin *, sfs_result *);
enum sfs_status sfs_image_pin_reserve(sfs_image *, sfs_pin *, sfs_result *);
enum sfs_status sfs_image_pin_bind(sfs_image *, sfs_pin, sfs_inode, sfs_result *);
enum sfs_status sfs_image_pin_release(sfs_image *, sfs_pin, sfs_result *);
/* Committed view even during a transaction. Detached entry parent/name are
 * cleared: linked=0 explicitly marks those namespace fields unavailable.
 * Detached metadata is lost at close/crash; snapshots never include it. */
enum sfs_status sfs_image_pin_stat(sfs_image *, sfs_pin, sfs_pin_stat *, sfs_result *);
/* Metadata only from the active transaction on an ordinary writable handle.
 * Includes pending writes and bound creates; unbound reservations fail STATE.
 * Returns a value copy without a batch flush or data/xattr reads.
 * Keep the result private until commit succeeds. With no further mutation,
 * successful commit publishes these values; abort never publishes them. The receipt
 * still names the committed anchor and is not durability evidence.
 * Detached parent/name remain unavailable. Failure leaves output unchanged. */
enum sfs_status sfs_image_pin_stat_transaction(sfs_image *, sfs_pin,
    sfs_pin_stat *, sfs_result *);
enum sfs_status sfs_image_pin_read(sfs_image *, sfs_pin, uint64_t,
    void *, size_t, size_t *, sfs_result *);
enum sfs_status sfs_image_pin_readlink(sfs_image *, sfs_pin,
    void *, size_t, size_t *, sfs_result *);
enum sfs_status sfs_image_pin_xattr_size(sfs_image *, sfs_pin,
    const void *, size_t, uint64_t *, sfs_result *);
enum sfs_status sfs_image_pin_read_xattr(sfs_image *, sfs_pin,
    const void *, size_t, uint64_t, void *, size_t, size_t *, sfs_result *);
enum sfs_status sfs_image_pin_next_xattr(sfs_image *, sfs_pin,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    const void *, size_t, sfs_xattr_entry *, int *, sfs_result *);
enum sfs_status sfs_image_pin_write(sfs_image *, sfs_pin, uint64_t,
    const void *, size_t, sfs_result *);
enum sfs_status sfs_image_pin_resize(sfs_image *, sfs_pin, uint64_t, sfs_result *);
enum sfs_status sfs_image_pin_set_metadata(sfs_image *, sfs_pin,
    const sfs_metadata_update *, sfs_result *);
enum sfs_status sfs_image_pin_set_xattr(sfs_image *, sfs_pin,
    const void *, size_t, const void *, size_t, sfs_result *);
enum sfs_status sfs_image_pin_remove_xattr(sfs_image *, sfs_pin,
    const void *, size_t, sfs_result *);
/* Tests inclusive ancestry in the committed live namespace of a format 0.6
 * image outside a transaction. Both inodes must identify directories. The
 * output is set only after the directory's parent chain is checked to root. */
enum sfs_status sfs_image_directory_contains(sfs_image *, sfs_inode ancestor,
    sfs_inode directory, int *contains, sfs_result *);
/* Exact transaction-current identities; expected destination0 means absent.
 * Replacement is atomic in the existing transaction. Failure after its first
 * edit aborts the entire transaction, including all pending pin changes. */
enum sfs_status sfs_image_unlink_expected(sfs_image *, sfs_inode parent,
    const void *, size_t, sfs_inode expected, sfs_result *);
enum sfs_status sfs_image_rename_replace(sfs_image *, sfs_inode old_parent,
    const void *, size_t, sfs_inode expected_source, sfs_inode new_parent,
    const void *, size_t, sfs_inode expected_destination, sfs_result *);

/* Explicitly creates format0.3; legacy create continues producing0.2.
 * Initial mode includes the matching regular/directory type and07777 bits.
 * Selected restore fields are exact inputs; other times and ctime use one
 * current sample. Clock failure occurs before exclusive image creation. */
enum sfs_status sfs_image_create_metadata(const char *directory, const char *name,
                                        uint64_t capacity, const sfs_metadata_initial *root,
                                        sfs_image **out, sfs_result *result);
/* Explicit producer selection: only minor 3, 4, 5 or 6. No conversion or latest default.
 * Unsupported requested minor returns UNSUPPORTED before clock/image creation. */
enum sfs_status sfs_image_create_metadata_version(const char *directory, const char *name,
                                                uint64_t capacity, uint32_t minor,
                                                const sfs_metadata_initial *root,
                                                sfs_image **out, sfs_result *result);
/* Formats 0.4/0.5/0.6. Target is 1..4096 opaque, non-NUL bytes, never followed.
 * Mode includes S_IFLNK. Creation is atomic with the namespace edit; failure
 * leaves the inode output unchanged. Generic add remains file/directory only. */
enum sfs_status sfs_image_symlink_metadata(sfs_image *, sfs_inode parent,
                                         const void *name, size_t name_length,
                                         const void *target, size_t target_length,
                                         const sfs_metadata_initial *, sfs_inode *out,
                                         sfs_result *);
/* Reads committed target bytes without a terminator or target resolution.
 * After valid output arguments, failure sets count to zero and leaves target
 * bytes intact. A short buffer returns LIMIT without target traversal. The
 * 4096-byte stored-target policy is not a native import/export guarantee. */
enum sfs_status sfs_image_readlink(sfs_image *, sfs_view, sfs_inode,
                                 void *target, size_t capacity, size_t *read_count,
                                 sfs_result *);
enum sfs_status sfs_image_add_metadata(sfs_image *, sfs_inode parent,
                                     const void *name, size_t name_length,
                                     enum sfs_kind, const sfs_metadata_initial *,
                                     sfs_inode *out, sfs_result *);
/* Unselected fields are OMIT. now selects a subset of selected time fields.
 * No explicit change-time, size, kind or allocation setter exists.
 * A nonempty request updates ctime even when supplied values equal old values. */
enum sfs_status sfs_image_set_metadata(sfs_image *, sfs_inode,
                                     const sfs_metadata_update *, sfs_result *);
/* Committed checked-path lookup; no extent/directory scan or hidden atime write.
 * referenced_data_bytes charges4096 per logical mapping, including repeats;
 * it is not unique image/host/reclaimable allocation. link_count is stored
 * nlink on format0.6 and1 on older formats, root and directories.
 * Format0.2 capability absence returns nonpoisoning UNSUPPORTED/NONE/errno0.
 * TIME_UNAVAILABLE is an early nonpoisoning clock failure with saved errno
 * (zero for a malformed sample). Failure leaves nonnull getter output intact. */
enum sfs_status sfs_image_stat_metadata(sfs_image *, sfs_view, sfs_inode,
                                      sfs_metadata_entry *out, sfs_result *);

/* Checked committed logical mapping query, including allocated zero blocks.
 * The view binds the successful admission's generation and root digest. Seek
 * inclusively at a logical 4096-byte block index; no physical address escapes.
 * Positive budgets bound metadata reads/hashes/checks and allow cancellation.
 * Other budget dimensions are unused. No transaction overlay or atime update.
 * Errors preserve both outputs. End sets found=0 and preserves out_block. */
enum sfs_status sfs_image_next_mapped_block(sfs_image *, sfs_view,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    sfs_inode, uint64_t at_or_after_block, const sfs_verify_budget *,
    uint64_t *out_block, int *found, sfs_result *);

enum sfs_seek_region { SFS_SEEK_DATA = 1, SFS_SEEK_HOLE = 2 };
/* Finite production limits, shared with adapter and qualification tests.
 * Callers may supply smaller budgets or an observation-only cancellation
 * callback; callbacks must not reenter, mutate, clear or close the handle. */
sfs_verify_budget sfs_image_seek_budget(void);
/* Committed regular-file layout, using whole mapped 4096-byte blocks clipped
 * to EOF as data, including allocated zeros. No payload scan or atime update.
 * Both routes bind the current anchor; view selects a namespace, while a full
 * pin selects its own current committed inode (including retained detached).
 * One copied positive budget covers admission and the entire traversal.
 * Type validation precedes EOF handling. At/beyond EOF returns found=0, as
 * does exhausted data; a hole search below EOF may return EOF. Failure leaves
 * both outputs unchanged; found=0 preserves out_offset. Budget is unchanged.
 * These queries validate touched metadata, not every raw block/subtree. */
enum sfs_status sfs_image_seek_region(sfs_image *, sfs_view,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    sfs_inode, uint64_t offset, enum sfs_seek_region, const sfs_verify_budget *,
    uint64_t *out_offset, int *found, sfs_result *);
enum sfs_status sfs_image_pin_seek_region(sfs_image *, sfs_pin,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    uint64_t offset, enum sfs_seek_region, const sfs_verify_budget *,
    uint64_t *out_offset, int *found, sfs_result *);

/* Formats 0.5/0.6: opaque non-NUL names, 1..255 bytes; owners are never followed.
 * Set atomically replaces the complete binary value (NULL permits length zero).
 * The caller keeps input stable through the call, without output overlap.
 * Set/remove update only owner ctime. Reads use committed explicit views.
 * Size and next outputs remain unchanged on failure. Read reports a checked
 * prefix through read_count after valid arguments; values have no terminator.
 * Enumeration binds the successful open/select generation and commit digest.
 * NULL after_name with zero length starts; otherwise seek strictly after it. */
enum sfs_status sfs_image_set_xattr(sfs_image *, sfs_inode,
    const void *name, size_t name_length, const void *value, size_t length, sfs_result *);
/* Private synchronous importer. Supply exactly the requested slice, in
 * ascending order, without reentering the image. A nonzero callback result
 * stops the mutation and discards the staging transaction. */
typedef int (*sfs_xattr_read_fn)(void *, size_t offset, uint8_t *data, size_t length);
enum sfs_status sfs_image_load_xattr(sfs_image *, sfs_inode, const void *name,
    size_t name_length, size_t length, sfs_xattr_read_fn, void *context, sfs_result *);
/* Private importer for small attributes on one freshly imported object.
 * Names and values are borrowed only for this call. Empty values are valid. */
enum { SFS_LOAD_TAGS = 8, SFS_LOAD_TAG_BYTES = 256 };
typedef struct {
    const char *name;
    size_t name_length, size;
    uint8_t bytes[SFS_LOAD_TAG_BYTES];
} sfs_load_tag;
enum sfs_status sfs_image_load_tags(sfs_image *, sfs_inode, const sfs_load_tag *, size_t, sfs_result *);
enum sfs_status sfs_image_remove_xattr(sfs_image *, sfs_inode,
    const void *name, size_t name_length, sfs_result *);
enum sfs_status sfs_image_xattr_size(sfs_image *, sfs_view, sfs_inode,
    const void *name, size_t name_length, uint64_t *size, sfs_result *);
enum sfs_status sfs_image_read_xattr(sfs_image *, sfs_view, sfs_inode,
    const void *name, size_t name_length, uint64_t offset,
    void *data, size_t capacity, size_t *read_count, sfs_result *);
enum sfs_status sfs_image_next_xattr(sfs_image *, sfs_view,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    sfs_inode owner, const void *after_name, size_t after_length,
    sfs_xattr_entry *out, int *found, sfs_result *);

/* Format 0.6: names share one regular/symlink inode, data and attributes.
 * Directory/root links are invalid. Unlink removes one exact name; rename does
 * not replace an occupied destination. Legacy inode-only remove/rename/resume
 * return STATE for multiply named inodes. stat returns the first name by key;
 * lookup/next return the actual name. Metadata link_count reports shared nlink.
 * Mutations use component names, one clock and existing transaction semantics. */
enum sfs_status sfs_image_link(sfs_image *, sfs_inode existing,
    sfs_inode parent, const void *name, size_t length, sfs_result *);
enum sfs_status sfs_image_unlink(sfs_image *, sfs_inode parent,
    const void *name, size_t length, sfs_result *);
enum sfs_status sfs_image_rename_entry(sfs_image *,
    sfs_inode old_parent, const void *old_name, size_t old_length,
    sfs_inode new_parent, const void *new_name, size_t new_length, sfs_result *);
/* Exact existing previous name; the existing cookie layout is unchanged.
 * Bind generation/digest from open/select. Failure preserves the output cookie;
 * invalid/overlong names return INVALID without discarding a transaction. */
enum sfs_status sfs_image_resume_after_name(sfs_image *, sfs_view,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    sfs_inode parent, const void *previous_name, size_t previous_length,
    sfs_cookie *out, sfs_result *);

/* directory must be owned, private, local writable APFS; name is one component.
 * create never removes a failed image. open never initializes or repairs one.
 * All opens retain a nonblocking exclusive lock until checked close. */
enum sfs_status sfs_image_create(const char *directory, const char *name,
                               uint64_t capacity, sfs_image **out, sfs_result *result);
enum sfs_status sfs_image_open(const char *directory, const char *name,
                             sfs_image **out, sfs_result *result);
/* Normal admission with O_RDONLY: selected ROOT_ONLY, no recovery fallback.
 * Mutations return STATE; fatal reads poison this ordinary handle. */
enum sfs_status sfs_image_open_readonly(const char *directory, const char *name,
                                      sfs_image **out, sfs_result *result);
/* Pending admission is O_RDONLY, ROOT_ONLY and exclusively locked. No pins,
 * verification scratch, transactions or mutations are permitted. Only this
 * distinct policy can be activated; ordinary readonly/recovery cannot.
 * Activation borrows parent and rw_fd for this call and never closes them.
 * It duplicates rw_fd on success and retains the original lock description
 * until checked close, after closing IO and auxiliary descriptors. Caller
 * serializes all calls and validates current scoped activation authority first.
 * parent must be newly resolved through that same still-authorized resource.
 * Caller must not concurrently close/reuse borrowed descriptors or change their
 * shared status flags; close its RW descriptor before exposing the activated
 * handle. cleanup_errno reports a failed owned-candidate close separately from
 * the primary admission result; failed close is never retried. */
enum sfs_status sfs_image_open_pending(const char *directory, const char *name,
                                     sfs_image **out, sfs_result *result);
enum sfs_status sfs_image_activate_pending(sfs_image *, int parent, int rw_fd,
                                         const sfs_result *expected, int *cleanup_errno, sfs_result *result);
/* Inspection is read-only, never selects a candidate implicitly. */
enum sfs_status sfs_image_inspect(const char *directory, const char *name,
                                sfs_image **out, sfs_recovery *recovery,
                                const sfs_verify_budget *budget, sfs_result *result);
enum sfs_status sfs_image_select(sfs_image *, unsigned slot,
                                 const sfs_verify_budget *, sfs_result *);
/* Free cached metadata pages only; NULL and repeated calls are no-ops.
 * Call only on a still-owned quiescent handle, serialized with all operations
 * and close, never from a verification cancellation callback. No image I/O.
 * Retains descriptors/locks, selection/inline views, observations, poison and
 * transactions. Later reads refill through the existing checked accessors. */
void sfs_image_clear_read_cache(sfs_image *image);
enum sfs_status sfs_image_close(sfs_image *, sfs_result *);
enum sfs_status sfs_image_verify(sfs_image *, const sfs_verify_budget *, sfs_result *);

enum sfs_status sfs_image_begin(sfs_image *, sfs_result *);

/* Private prepared-clone loader. Only a fresh, empty 0.6 transaction accepts
 * this stream. Entries are ordered by (parent inode, name bytes), with
 * each parent already defined. The loader assigns consecutive inodes
 * starting at 2. Count is the number of distinct inodes. An additional
 * name supplies only parent, name, length and alias_of (an earlier inode).
 * It consumes no inode. For an owner with extra_names, next_alias supplies
 * those same keys in increasing order immediately after the owner's data,
 * before finish. Each extra key must also occur once in the main stream.
 * Entry receives the next unused inode, including for additional names.
 * Data arrives as increasing runs
 * of mapped blocks, with a short block allowed only at EOF. Symlink data is a
 * single nonempty target without embedded NUL bytes. No callbacks may
 * reenter the handle. The caller owns all source cleanup, commit and FULL
 * verification. Admission is incremental by run. A failed load (including
 * a late SFS_LIMIT) never installs a partial namespace but can leave an
 * uncommitted tail. Restart on a new image, never reuse that candidate.
 * Cancellation is checked before each entry and data run and while
 * validating the finished namespace. */
typedef struct {
    sfs_inode parent;
    enum sfs_kind kind;
    uint8_t name[SFS_NAME_MAX];
    size_t length;
    uint64_t size, blocks;
    sfs_metadata_initial metadata;
    sfs_inode alias_of;
    uint64_t extra_names;
} sfs_load_entry;
typedef struct {
    void *context;
    int (*entry)(void *, sfs_inode id, sfs_load_entry *);
    int (*data)(void *, uint64_t *offset, uint8_t *bytes, size_t capacity, size_t *length);
    int (*finish)(void *);
    int (*cancelled)(void *);
    uint64_t aliases;
    int (*next_alias)(void *, sfs_inode *parent, uint8_t *name, size_t *length);
} sfs_load_source;
enum sfs_status sfs_image_load_sorted(sfs_image *, uint64_t count,
                                      const sfs_load_source *, sfs_result *);
enum sfs_status sfs_image_abort(sfs_image *, sfs_result *);
#ifdef SFS_IMAGE_DIAGNOSTIC_TESTING
/* Private helper only: boundary injection, absent from ordinary objects. */
void sfs_image_diagnostic_counters(sfs_image *, uint64_t epoch, uint64_t token);
void sfs_image_diagnostic_capacity(sfs_image *, uint64_t capacity);
#endif
enum sfs_status sfs_image_add(sfs_image *, sfs_inode parent, const void *name,
                            size_t name_length, enum sfs_kind, sfs_inode *out,
                            sfs_result *);
enum sfs_status sfs_image_remove(sfs_image *, sfs_inode, sfs_result *);
enum sfs_status sfs_image_rename(sfs_image *, sfs_inode, sfs_inode parent,
                               const void *name, size_t name_length, sfs_result *);
/* At most 65536 bytes per call; stream calls in one transaction. Holes read zero. */
enum sfs_status sfs_image_write(sfs_image *, sfs_inode, uint64_t offset,
                              const void *data, size_t length, sfs_result *);
enum sfs_status sfs_image_resize(sfs_image *, sfs_inode, uint64_t size, sfs_result *);
/* Snapshot retains the last committed current namespace, even inside a tx. */
enum sfs_status sfs_image_snapshot(sfs_image *, const void *name, size_t length,
                                 sfs_view *out, sfs_result *);
/* Start a fresh transaction, retaining the same handle and inode lock. Refuses
 * existing transactions/batches and all active pins unchanged. Stage a committed
 * snapshot as current, plus the prior current under a unique recovery name;
 * commit or abort explicitly. recovery_view is provisional until commit and is
 * unchanged on failure; result always describes this invocation.
 * Uses ordinary ROOT_ONLY checks, not unread payload certification. Positive
 * verification budgets bound metadata reads/hashes/checks and cancellation;
 * raw/auxiliary budget dimensions are unused. No auxiliary verifier is created.
 * Failure discards only the fresh transaction owned by this call. */
enum sfs_status sfs_image_prepare_restore(sfs_image *, sfs_view target_view,
                                        const void *recovery_name, size_t length,
                                        const sfs_verify_budget *, sfs_view *recovery_view,
                                        sfs_result *);
enum sfs_status sfs_image_commit(sfs_image *, sfs_result *);

enum sfs_status sfs_image_snapshot_view(sfs_image *, const void *name, size_t length,
                                      sfs_view *out, sfs_result *);
typedef struct {
    sfs_view view;
    size_t name_length;
    uint8_t name[SFS_NAME_MAX];
} sfs_snapshot_entry;
/* Position in this handle's committed catalog, never a persistent snapshot ID.
 * Copies exact component bytes without a terminator; unused name bytes are zero.
 * Staged snapshots remain invisible. index >= count succeeds with found=0 and
 * leaves out unchanged. Errors preserve out and found; both are required.
 * The optional receipt describes the committed anchor, but physical_end can
 * include staged or aborted appends. No payload validation or allocation occurs. */
enum sfs_status sfs_image_snapshot_at(sfs_image *, uint32_t index,
                                    sfs_snapshot_entry *out, int *found, sfs_result *);
enum sfs_status sfs_image_lookup(sfs_image *, sfs_view, sfs_inode parent,
                               const void *name, size_t length, sfs_entry *, sfs_result *);
enum sfs_status sfs_image_stat(sfs_image *, sfs_view, sfs_inode, sfs_entry *, sfs_result *);
enum sfs_status sfs_image_read(sfs_image *, sfs_view, sfs_inode, uint64_t offset,
                             void *data, size_t capacity, size_t *read_count, sfs_result *);
/* At end, returns OK with *found=0. Returns one entry, never an allocated list. */
enum sfs_status sfs_image_next(sfs_image *, sfs_view, sfs_inode parent,
                             sfs_cookie *, sfs_entry *, int *found, sfs_result *);
/* Like next, with a required position output distinguishing each actual name.
 * On OK/found=1, publish entry, cookie and position together. End/error leaves
 * entry and position unchanged; cookie and found follow next's existing rules.
 * Positions encode a checked name-tree path, not an inode or physical offset. */
enum sfs_status sfs_image_next_position(sfs_image *, sfs_view, sfs_inode parent,
    sfs_cookie *, sfs_entry *out, uint64_t *position, int *found, sfs_result *);
/* Reconstruct after a position in an explicit committed view (formats 2..6).
 * Use the successful open/select generation and commit-root digest, retaining
 * image/view identity. Readiness precedes argument/binding/identity/view/parent
 * checks. Missing view is NOT_FOUND; binding mismatch is STATE; malformed
 * position or wrong parent is INVALID. Trusted-path/inode membership failures
 * retain CORRUPT/IO and normal poison rules. Failure leaves out unchanged;
 * success reports TOUCHED, including after the directory's last child.
 * No clock sample, directory scan or persistent token state is introduced. */
enum sfs_status sfs_image_resume_after_position(sfs_image *, sfs_view,
    uint64_t expected_generation, const uint8_t expected_root_digest[32],
    sfs_inode parent, uint64_t position, sfs_cookie *out, sfs_result *);
/* Reconstruct a next cookie after a canonical child in the explicit view.
 * Bind to the successful open/select generation and commit-root digest.
 * Callers retain image/view identity. Failure leaves nonnull out unchanged;
 * success reports TOUCHED, including after the directory's last child. */
enum sfs_status sfs_image_resume_after(sfs_image *image, sfs_view view,
                                     uint64_t expected_generation,
                                     const uint8_t expected_root_digest[32],
                                     sfs_inode parent, sfs_inode previous,
                                     sfs_cookie *out, sfs_result *result);

#endif
