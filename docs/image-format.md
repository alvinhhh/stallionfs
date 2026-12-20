# Experimental image formats 0.2, 0.3, 0.4, 0.5 and 0.6

This C core stores a filesystem image. Public native-image registration and
closed-image catalog commands use it. The internal prepared-tree producer also
uses it to build retained candidates; public workspace creation does not yet
expose that producer or return a mounted native repository. These formats are
incompatible with format 0.1 and carry no stable compatibility promise.
Exactly minors 2, 3, 4, 5 and 6 remain supported; unknown versions and feature bits are refused.
Legacy create produces 0.2. `sfs_image_create_metadata` explicitly creates 0.3.
`sfs_image_create_metadata_version` accepts an explicit minor 3, 4, 5 or 6.
There is no migration, conversion-on-open or automatic repair.

The backing object must be a current-user-owned, single-link regular file with
private permission bits on local writable APFS. The containing directory must be
owned by that user with mode 0700 permission bits. The final pathname component
is opened without following symlinks; creation is exclusive, requests mode 0600,
and never removes a failed image. Each handle, including ordinary read-only open
and recovery inspection,
keeps a nonblocking exclusive advisory lock on one pinned image descriptor until
checked close. Identity, filesystem, permissions and actual EOF are checked.
Locks coordinate cooperating callers; hashes do not authenticate an image against
an attacker rewriting the file and all its hashes. Callers serialize operations
on a handle, including avoiding reentry from a cancellation callback.

`sfs_image_clear_read_cache` releases the heap metadata page cache without image
or auxiliary I/O, hashing, allocation, closing or revalidation. NULL, an empty
cache and repeated calls are no-ops. The caller must own a quiescent handle and
serialize the call with all operations and close; cancellation-callback reentry
is invalid. The operation accepts selected, unselected, recovery, poisoned and
transactional handles without changing their authority or health.

Descriptors, locks, anchors, observed errors, poison, inline loaded views and
staged transactions remain intact. Inline snapshot names/counts/references,
caller-owned cookies and transaction overlays are not page-cache allocations
and are retained. Cookies keep their existing validity rules; later reads
refill and validate the cache, with their usual allocation/error contracts.
The void cleanup operation provides no verification result, ambient errno
promise, secure erasure, RSS reduction or OS cache eviction guarantee.

## Limits and ordering

| Quantity | Format or API limit |
| --- | --- |
| Physical capacity, including abandoned tails | Explicit at creation; 4096-byte multiple, 16384 through 9223372036854771712 bytes |
| Logical file size | Through 9223372036854775807 bytes, subject to compiled lower caps |
| Metadata or raw data cell | Exactly 4096 bytes |
| Ordered index height | At most 16, with leaf level 0 |
| Named snapshots | At most 32; catalog height at most 2 |
| Name | 1–255 bytes |
| Symlink target, formats 0.4/0.5/0.6 | 1–4096 non-NUL bytes; independent of the regular-file cap |
| One write call | At most 65536 bytes; at most 17 affected raw cells |
| One active write batch | One inode, inclusive changed-block span at most 256 |

Integers are unsigned little-endian unless described as keys or signed times. Reserved
bytes are zero, structures and pointers are never serialized, and hashing uses
CommonCrypto SHA-256. Names are case-sensitive raw bytes without normalization;
NUL, slash, `.` and `..` are invalid. Root inode 1 is implicit. Other inode IDs
start at 2, increase monotonically and are never reused. Kinds are directory 1 and regular file 2; formats 0.4/0.5/0.6 also admit symlink 3.
Holes below regular-file logical EOF read as zero. Link targets are never followed.

The current namespace counter cannot be below a snapshot namespace counter.
Ordinary admission and writable publication also check the predecessor namespace counter.
These are consistency checks, not authentication against a rewritten history.

## References, envelopes and raw cells

A reference is 56 bytes: type u32 at 0, reserved u32 at 4, absolute offset u64 at
8, length u64 at 16, expected digest[32] at 24. A zero reference has all 56 bytes
zero. Types are namespace 2, commit root 4, index 5 and raw data 6; old payload and
catalog types are unsupported. Every nonzero length is 4096. Cells start at offset
8192 or later on 4096-byte boundaries. A child cell must end at or before its
parent's offset and fit within physical EOF, the candidate committed end and
capacity. Equal typed references may share immutable storage. Conflicting types
or digests at one offset fail full verification.

Metadata cells have this 64-byte envelope:

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 8 | `SFSREC02` / `SFSREC03` / `SFSREC04` / `SFSREC05` / `SFSREC06` for the exact minor |
| 8 | 4 | Type |
| 12 | 4 | Zero |
| 16 | 8 | 4032, the body length |
| 24 | 16 | Image UUID |
| 40 | 24 | Zero |

Their digest covers all 4096 bytes. Raw cells contain exactly 4096 logical data
bytes, with no envelope. Their parent extent row carries the digest of a 36-byte
domain followed by the raw cell: `SFSDAT02`, `SFSDAT03`, `SFSDAT04`, `SFSDAT05` or `SFSDAT06` at 0 for the candidate
version, UUID at 8, u32 type 6 at 24,
u64 length 4096 at 28. Raw hash input is therefore 4132 bytes. Bytes after an
extent row's visible length must be zero. Missing extents and the zero suffix of
a short visible extent do not expose retained contents when a file grows.

A namespace cell contains inode-index reference at 64, name-index reference at
120, next inode u64 at 176 and entry count u64 at 184. Format 0.2 has zero bytes
from 192. Formats 0.3/0.4/0.5/0.6 store the root metadata tuple at 192.
Formats 0.3/0.4 have zero bytes from 280. Formats 0.5/0.6 store an xattr-index
reference at 280..335. Format0.5 has zero bytes from336; format0.6 stores
name_count at336..343 and has zero bytes from344. The xattr root is independent of the
inode/name count, and root-owned attributes are legal when that count is zero.
Zero entry count requires both indexes to be zero; otherwise both exist. The
implicit root is excluded from the count. The count is also bounded by the inode
leaf maximum (nine for 0.2, six for 0.3/0.4/0.5/0.6) times the candidate's physical cell count
before it bounds parent walks.

A commit-root cell contains current namespace reference at 64, optional snapshot
catalog index reference at 120, and zero bytes from 176. Snapshots reference whole
immutable namespaces; they never own mutable pages.

## Ordered index cells

Map kinds are inode 1, name 2, extent 3, snapshot 4, xattr 5 and reverse name 6.
Map 5 is admitted in minors 5/6; map 6 only in minor 6. Every index uses this header:

| Offset | Bytes | Field |
| --- | --- | --- |
| 64 | 4 | Map kind |
| 68 | 2 | Level, 0 for leaf |
| 70 | 2 | Row count |
| 72 | 8 | Birth generation, positive and no later than the candidate |
| 80 | 8 | Zero |
| 88, 90 | 2 each | Actual minimum and maximum key lengths |
| 92 | 20 | Zero |
| 112 | 263 | Minimum key, zero-padded |
| 375 | 263 | Maximum key, zero-padded |
| 638 | 2 | Zero |
| 640 | Remaining | Fixed-stride rows, then zero padding |

Inode, extent and snapshot keys are unsigned numbers encoded as big-endian eight
bytes in fences and internal rows. A name key is big-endian parent inode followed
by the raw name, compared lexicographically as unsigned bytes, with a shorter
prefix first. Rows are strictly ordered. Each internal row names its child's
actual minimum; the next minimum is an exclusive upper fence, and the final
child's actual maximum equals its parent's maximum. Expected map, level, fences,
root/nonroot occupancy, birth generation, counter and EOF context are checked on
cache hits as well as misses. An ordinary lookup can reuse a resident
page's row and padding checks for the exact same reference, image end,
inode bound and logical limit. Verification and budgeted walks retain
every check and charge. Raw data still requires authentication on each
read. All leaves have equal depth.

| Map | Leaf stride | Nonroot leaf rows | Internal stride | Nonroot children |
| --- | --- | --- | --- | --- |
| Inode, 0.2 | 352 | 3–9 | 72 | 16–48 |
| Inode, 0.3/0.4/0.5 | 440 | 2–6 | 72 | 16–48 |
| Inode, 0.6 | 496 | 2–6 | 72 | 16–48 |
| Name | 280 | 4–12 | 328 | 3–9 |
| Extent | 72 | 16–48 | 72 | 16–48 |
| Snapshot | 328 | 3–9 | 72 | 16–48 |
| Xattr, 0.5/0.6 | 352 | 3–9 | 328 | 3–9 |
| Reverse name, 0.6 | 280 | 4–12 | 328 | 3–9 |

An empty tree is a zero reference. A root leaf has 1 through the stated maximum
rows; an internal root has 2 through the maximum children. There are no sibling
or parent pointers.

Leaf row layouts, relative to each row:

- Inode: inode u64 at 0, parent u64 at 8, kind u32 at 16, name length u32 at 20,
  logical size u64 at 24, extent-index reference at 32, name[255] at 88, nine
  trailing zero bytes through offset 351. Formats 0.3, 0.4 and 0.5 add the metadata tuple at
  offset 352. Directories have size zero and no extent root; a zero-size
  file also has no extent root. Positive-size files may be entirely sparse.
- Name: parent u64 at 0, name length u32 at 8, name[255] at 12, inode u64 at 267,
  five trailing zero bytes. Each row must agree with its canonical inode row.
- Extent: block number u64 at 0, raw reference at 8, visible length u16 at 64,
  six trailing zero bytes. Visible length is 1–4096, and block plus visible length
  must fit the referencing file's EOF.
- Snapshot: view u32 at 0, zero u32 at 4, namespace reference at 8, name length
  u32 at 64, name[255] at 68, five trailing zero bytes. IDs and names are unique;
  the next ID follows the largest retained ID.

Internal rows contain key length u32 at 0, zero u32 at 4, key at 8, and child
reference at 16 for numeric maps or 271 for names. The name key area is 263 bytes
and its internal row has one final zero byte. Unused name/key bytes are zero.

Insertion splits a full child at floor(3b/2), where b is its minimum occupancy,
before descent. A full root gains a level. Deletion borrows from a left sibling
above minimum, otherwise a right sibling above minimum, otherwise merges with the
right sibling when present or the left sibling. A one-child root collapses.
Changed extrema and ancestor minima are recomputed from checked child headers.
Growth beyond height 16 is refused before image writes, including any required
batch seal.

## Format 0.3/0.4/0.5/0.6 metadata

The root namespace and every inode row carry this 88-byte tuple. Offsets are
relative to namespace byte 192 or inode-row byte 352:

| Offset | Bytes | Field |
| --- | --- | --- |
| 0, 16, 32, 48 | 16 each | Birth, access, modification, change time |
| 64, 68, 72, 76 | 4 each | Mode, UID, GID, BSD flags |
| 80 | 8 | Logical extent-row count |

Each time stores signed 64-bit seconds as little-endian two's-complement bits,
u32 nanoseconds, then u32 zero. Nanoseconds range from 0 through 999999999.
Negative seconds and times in any relative order are valid. Wall-clock rollback
and restored values are not clamped, rounded or made monotonic. Public C structs
are encoded field by field; their padding is not persisted or validated as input.

Mode includes matching regular-file `0100000`, directory `0040000`, or
format-0.4/0.5/0.6 symlink `0120000` type bits
plus permission/special bits `07777`; other type or high bits are invalid. UID/GID
are literal u32 values. The supported flag mask is `0x8001` (`UF_NODUMP|UF_HIDDEN`),
both caller-controlled advisory attributes. Other caller flags return early,
nonpoisoning `UNSUPPORTED`; unrecognized stored bits are corruption. Immutable,
append-only, restricted, compressed, dataless, firmlink and other behavioral flags
are not implemented. Stored mode/ownership is metadata, not new per-inode access
control enforcement, ACL inheritance or a complete native metadata promise.

Files count present logical extent mappings, including repeated physical
references. Counts must agree with empty/nonempty extent roots and be at most
ceil(size/4096) and the physical extent-row bound. Directories/root have count 0. Symlinks have exactly one mapping.
FULL verification compares each file count with its actual intrinsic extent-row
summary. Bounded stat checks representations and paths rather than rescanning
the file. `referenced_data_bytes` is count times 4096: holes charge zero,
allocated zeros and partial cells charge a full cell, and each file/view and each
repeated mapping is charged independently. It excludes indexes, image tails,
host allocation and global uniqueness/reclaimability. It is primary-data mapping
accounting, not an established FSKit all-fork allocation mapping.

`link_count` is stored nlink for format0.6 regular files/symlinks. Older formats,
root and directories retain the SFS convention1. Snapshot sharing does not add
links. These are core storage semantics, not native directory nlink or mounted
getattrlist/FSKit behavior. `sfs_entry` remains unchanged.


### Producers, setters and time rules

Legacy create still makes 0.2 and all legacy operations keep their 0.2 behavior,
without sampling a metadata clock or inventing old history. Explicit
`create_metadata` makes 0.3, with required root attributes. `add_metadata` accepts
required mode/UID/GID/flags and optional exact birth/access/modification
restorations. Legacy add also works on 0.3/0.4/0.5/0.6: fresh files use type+0600, directories
type+0700, actual effective process UID/GID and flags 0. These defaults are not
preserved source attributes or native permission-inheritance policy.

One validated `CLOCK_REALTIME` sample supplies each effectful single edit in
0.3/0.4/0.5/0.6 before
any required pending-batch seal or image append. Explicit create samples before
exclusive image creation. All four fresh times default to that sample; selected
restorations replace only birth/access/modification. Source ctime is not
restorable. A real clock failure returns `TIME_UNAVAILABLE`, phase NONE and its
saved errno. A malformed clock sample has the same status and errno 0. Both are
early, nonpoisoning and preserve prior staging and physical bytes; failed create
has no new image. Invalid caller timestamps return `INVALID` instead.

| Operation | Automatic timestamp updates |
| --- | --- |
| Accepted positive write, including equal bytes | File modification/change |
| Size-changing resize | File modification/change |
| Add/remove | Parent modification/change, including root |
| Real rename | Moved inode change; distinct parents modification/change |
| Nonempty setter, including equal values | Change time; selected explicit/NOW fields |
| Read/stat/iteration/resume, snapshot, commit, abort | No new sample or automatic time update |

`set_metadata` uses `fields` to select mode/UID/GID/flags/birth/access/modification.
Its `now` mask may select only a subset of selected time fields; those use the
same operation sample. Unselected fields are OMIT and are not read. Explicit
times are restored exactly, without Darwin setattrlist's earlier-mtime/birth
coupling. No ctime, size, kind, allocation or link setter exists. Wrong kind bits,
unknown masks, invalid NOW subsets and out-of-range nanoseconds are `INVALID`.
Root is a supported setter target. Mutations require the ordinary writable
transaction policy; snapshot views are immutable.

Zero-length writes preserve existing validation and then do not sample or seal.
Identical parent/name rename preserves its validations and has no new effect.
Empty/OMIT-only setters validate target existence and capability, then do not
sample or seal. Equal-size resize retains its existing pending-batch admission
and seal behavior but does not sample or change times. Commit/flush preserves
the staged operation values, never substitutes commit time. Reads never update
atime. Snapshots capture exactly the committed namespace, including its metadata,
even when a transaction has newer staged values.

### Bounded reads and complete transactions

`stat_metadata` returns the existing entry plus stored times/attributes,
referenced data bytes and link count through checked indexed paths. It performs
no extent/directory scan, raw read or auxiliary verifier pass. It returns
`TOUCHED`, not FULL, and leaves its output unchanged on failure. A healthy 0.2
handle's new metadata API returns direct nonpoisoning `UNSUPPORTED`, phase NONE,
errno 0, without changing outputs or prior staging. This capability refusal is
distinct from fatal on-disk unsupported-format handling. Readiness, poisoned
handle and read-only/recovery mutation guards still take precedence. Create
retains the existing out-handle-NULL failure contract; add publishes its inode
output only on success.

Metadata mutations deduplicate target and up to two nonroot parents; root changes
share the namespace cell. Same-parent rename updates that parent once. Complete
parent/target changes and the timestamp are validated/probed before an old batch
can seal. A pending target's effective data/count/times come from its batch.
After sealing, the final edit preserves the newly materialized extent reference
and reuses the captured changes once. It never restores stale pre-seal data.

With pending work, let `B(H)=3H+3`, `H+=min(16,H+1)` after the real height check,
and `Lold=Kold+Hi_old+1`. Add `Lold` once to these new-cell upper reservations,
which include namespace and one eventual commit root:

| New edit | Cells |
| --- | --- |
| Add with nonroot parent | `B(Hi+)+Hi+B(Hn+)+2` |
| Remove with nonroot parent | `B(Hi)+Hi+B(Hn)+2` |
| Cross-parent rename, both nonroot | `3Hi+2B(Hn+)+2` |
| Same-parent rename, nonroot | `2Hi+2B(Hn+)+2` |
| Nonroot/root setter | `Hi+2` / `2` |

Root parent roles omit their inode path. Without a pending batch, the complete
tentative edit reserves its actual dirty pages plus namespace/root. Probes are
released before old-batch sealing/final construction to retain the two-arena
bound. Only actual dirty cells are appended. LIMIT discards the whole transaction
before any rejected-call append or old seal; prior tails remain charged. Early
input/capability/clock/allocation failures retain untouched prior staging. Late
failures discard all staging; I/O/integrity still poison. Existing uncertainty,
identity, lock, counter, recovery and publication rules remain in force.

The inode leaf maximum falls from 9 to 6, increasing inode-page storage at similar
occupancy. The cache and arena caps do not grow. This is not a measured speed or
memory improvement. Complete native attributes, behavioral flags, native fork import/export,
clone import and mounted permission/SDK mapping remain separate unfinished work.

## Formats 0.4/0.5/0.6 symlinks

A symlink inode has size L in 1–4096, mode type `0120000`, the same 88-byte
metadata tuple as format 0.3, extent count 1, and a nonzero extent root. Its root
is a level-0 leaf with exactly one row: block 0, visible length L, and one raw
reference. The raw prefix contains no NUL; bytes after L are zero. Raw precedes
extent leaf, which precedes its inode page. There is no inline target, resolver,
follow option, target mutator or additional index. Names retain their usual
component rules; targets are opaque bytes and may contain slash, dot components,
non-UTF8, absolute/relative/dangling/cyclic text. No referent is checked.

The target bound and refusal of empty targets are SFS core policies. They do not
establish native import/export fidelity: the Darwin/XNU symlink interface has its
own path-length constraints. No 4096-byte OS export or mounted behavior is claimed.

`create_metadata_version(directory, name, capacity, minor, root, out, result)`
accepts only 3, 4, 5 or 6. After validating the output, capacity, directory/component
and required root pointer, an unsupported requested minor returns direct
`UNSUPPORTED/NONE/errno0`, before clock, allocation or image creation. Every
failure with a valid output pointer sets it NULL. Supported versions then validate
root metadata and use the existing creation protocol. Existing create wrappers
still produce exactly 2 and 3 with their previous argument precedence. A mixed
version slot pair or tree is not accepted; unknown stored versions remain fatal
admission failures, distinct from nonpoisoning API capability refusal.

`symlink_metadata` requires an active writable transaction, explicit initial
metadata and inode output. It first applies existing readiness/identity rules,
then validates target, name, parent, canonical absence and metadata. Empty,
NUL-containing or over-4096 target input is `INVALID` before clock/sealing and
preserves prior staging/output. Overlong names retain existing admission LIMIT
behavior. Minors 2/3 return direct nonpoisoning `UNSUPPORTED` for the capability.
The target is copied into one zeroed heap cell and one operation clock is sampled
before any old seal or append. Link and parent updates share that sample. Early
allocation/clock failure preserves staging; no times are fabricated.

Creation reuses the complete metadata-add edit. With pending work reserve
`Lold + B(Hi+) + P*Hi + B(Hn+) + 4`, where P is 0 for root parent and 1 otherwise:
the ordinary metadata-add bound plus exactly one raw cell and one extent leaf.
The old liability and final commit root occur once. The full probe includes the
one-row extent plus inode/name/parent changes using nonpublishable provisional
references. Free it before sealing the old batch, reconcile logical parent/root
state, and rebuild with the same timestamp in one fresh arena. At most two arenas
are live. The conservative new edit needs at most 263 resident overlay pages,
within the unchanged 1024-page arena; the target uses one of the existing
17-cell heap allowance. No additional cell-sized automatic buffer is added.

Before the new raw append, prepare its reference at aligned EOF and the exact
leaf reference at EOF+4096, with the leaf's staged generation already set.
References are encoded only in unsealed overlays, never read as physical cells.
The complete final edit reserves actual dirty inode/name pages plus four cells
(raw, extent, namespace, eventual commit root). Append raw, then the single
extent leaf with no intervening append; require the sealed leaf to equal its
prepared reference before any inode serialization. Append inode/name indexes and
namespace through the existing writer. Only complete success updates staged
namespace and inode output. The operation appends dirty inode/name pages plus
three cells, leaving one commit-root cell reserved. Late errors discard staging
and retain charged tails; fatal errors poison under the existing rules. No
half-link is staged or published.

`readlink` exposes only the committed selected view. Readiness and output-pointer
checks precede `*read_count=0`; early failures leave both outputs untouched.
After valid pointers, format absence returns nonpoisoning `UNSUPPORTED/NONE/0`.
The existing stable-descriptor guard precedes checked namespace/canonical inode
lookup, even on cache hits. Missing view/inode is `NOT_FOUND`; wrong kind is
`INVALID`. A buffer smaller than L (including NULL/zero capacity) returns direct
nonpoisoning `LIMIT/NONE/0` without extent/raw traversal or transaction discard;
it does not claim target integrity. With enough space, validate the complete
shape and bytes into a heap cell, then copy exactly L bytes without a terminator.
Any failure leaves target bytes unchanged and count zero. Success is `TOUCHED`;
checked-path failures retain their phase/errno and ordinary-versus-recovery poison
policy. There is no read clock or atime mutation.

Every FULL link visit validates the one-row shape and no-NUL semantics, even when
a regular inode already completed an intrinsic extent summary. A separate shape
check is charged before loading, and a semantic check before raw/memo examination.
Every checked minor-4/5/6 raw fetch, including a regular file's, computes first-zero
and last-nonzero together. A completed raw memo may satisfy no-output link checks
only when first-zero>=L and last-nonzero<=L. It never supplies output payload.
Thus shared raw or whole-extent references are safe in either regular/link order;
a regular file's interior NUL cannot become a valid link via a cache hit. Metadata
cache misses re-read/re-hash; auxiliary eviction persists the same checked
128-byte summary. Fresh passes inherit no memo. Real fetches consume raw budget;
valid summary reuse does not, and observed malformed shape/summary/bytes fail
before later controlled stops.

Generic add remains file/directory only. Generic regular read/write/resize reject
links even for zero-length/equal-size calls. Rename/remove and metadata setters
operate on the link itself; snapshots preserve its target and attributes. Links
cannot be directory parents. Canonical-name, resume and cookie contracts remain
unchanged in older formats. Format0.6 permits shared symlink inodes without
following their targets, using the explicit name APIs described below.

## Formats 0.5/0.6 xattrs

An attribute key is big-endian owner inode followed by its exact name bytes.
Names are 1..255 non-NUL bytes; slash, dot, dot-dot, case and non-UTF8 bytes are
retained. This differs from directory component validation and is a storage
policy, not a universal native name limit. Owners may be root, directories,
regular files or symlinks and are never followed. `com.apple.ResourceFork` is an
ordinary opaque value; it has no special allocation or access policy here.

Map 5 leaf stride is 352, with 3..9 rows in nonroot leaves and 1..9 in a root.
Its variable-key internal stride is 328, with 3..9 nonroot children and 2..9
root children, the child reference at 271 and zero byte 327, as for name indexes.
Leaf fields are:

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 8 | Owner inode, 1 through next_inode-1 |
| 8 | 4 | Name length |
| 12 | 255 | Exact name, zero suffix |
| 267 | 5 | Zero |
| 272 | 8 | Logical value length L |
| 280 | 56 | Extent-index reference |
| 336 | 8 | Mapping count N |
| 344 | 8 | Zero |

Values are dense binary strings through `SFS_FILE_MAX`, subject to the setter's
`size_t` representation and physical capacity. There is no 65536-byte setter cap.
N is `L/4096 + (L%4096 != 0)`; L=0 requires N=0 and null extent root but retains
an attribute row. Otherwise blocks are exactly 0..N-1, each visible length is
4096 except the final remainder, and the final raw suffix is zero. NUL bytes are
legal throughout values. References retain the ordinary type, bounds, digest and
child-before-parent requirements. No global xattr count is stored.

The five APIs are whole-value upsert, single-name remove, exact-name size, range
read and ordered next. Set requires caller-owned stable input for the whole call,
without output overlap; NULL is allowed for an empty value. Missing owner, value
or view returns NOT_FOUND. Remove of an absent name does not sample a clock or
seal work. Successful set, including identical bytes, and remove sample one clock
and update only owner ctime. Primary data, size, mtime, other metadata and parent
times are preserved, including pending primary data writes to the same owner.
Reads use committed explicit views without atime writes. Primary
`referenced_data_bytes` continues to exclude attribute mappings.

Ready, argument/name/range validation, format capability, descriptor identity
and checked lookup precede work. Invalid input returns INVALID/NONE/0 without
staging changes. Minors 2/3/4 return nonpoisoning UNSUPPORTED/NONE/0. Valid but
unrepresentable lengths and insufficient complete capacity use admission LIMIT
and discard staging. Size output remains unchanged on failure. Range read
initializes a valid read count after argument checks and returns only a checked
prefix if a later cell fails. Offset+capacity is checked; EOF/zero capacity still
checks owner and attribute existence. Missing or short requested mappings are
corruption, never holes. No byte terminator is returned.

Next binds the successful open/select generation and commit-root digest; a
mismatch is STATE with unchanged outputs. NULL/zero after-name starts; otherwise
seek strictly after that opaque name even if it is absent. Stop at the owner
boundary. Success returns one complete entry/found=1, or found=0 with entry
unchanged at end. Failure preserves both outputs. No allocated list or new cookie
exists. Every new commit invalidates prior generation binding; xattr-only changes
also change the namespace digest used by ordinary directory cookies.

Whole-value construction stages up to eight raw cells at a time, zeros the
last partial cell's suffix and uses the heap extent prefix builder with 16
cell buffers. Page counts Pe(N) use safe quotient/remainder
ceilings by 48 through one root, with the existing balanced occupancy. Every raw
precedes its extent leaf, every child precedes its parent, and the completed value
root precedes its attribute row. Producer counters and empty buffers are checked
before installation. No intermediate chunk publishes a namespace.

Let Hi and Ha be checked inode and attribute heights, Lold the old pending batch
seal cost without the final commit root, and I=Hi for nonroot owners or 0 for
root. Set reserves once, before any old seal or append:
`Lold + N + Pe(N) + Ba + I + 2`, where Ba=Ha for replacement or
`3*min(Ha+1,16)+3` for insertion. A private structural probe rejects real height
failure before sealing. Remove reserves `Lold + (3*Ha+3) + I + 2`.
The final two cells cover one namespace and one eventual commit root.
For an unlinked inode held by a live pin, replace I+2 with 1. The attribute
tree still needs space, but only the commit root publishes on disk.
These are conservative admission bounds, not minimum space requirements. All arithmetic is
checked, and actual dirty pages/appended totals must fit. Probe arenas are freed
before old batch flush; reconciliation retains primary data and mtime before
changing ctime. Attribute and owner roots remain private until one final namespace
contains both. At most one pending-primary arena and one work arena coexist;
the prefix builder is separately bounded. Existing arena caps are unchanged.

For an in-memory replacement of the same length at or above 64 KiB, a
bounded comparison can reuse the old extent tree. It checks complete dense
coverage, RAW digests, visible tails and every retained byte. An unchanged
value still rewrites the attribute path and updates the owner's change time.
For K changed cells and checked extent height H, a replacement can copy only
the affected paths when K is at most 8, K×H is at most 16 and K×(H+1) is
less than N. In that case K×(H+1) replaces N+Pe(N) in the reservation.
An unchanged value uses zero for this term. The comparison verifies the
extent root's first and last keys and authenticates up to eight cells before
examining each window for changes. An excess change switches to the dense
index builder without comparing the remaining windows. If the first P
cells before that change include K edits, the builder reuses the P−K
already authenticated, unchanged data cells. It reserves N−P+K new data
cells plus Pe(N) index cells and rewrites the entire remaining suffix.
That can add comparison reads for the edited cells and another traversal
of the prefix index. Different lengths and streaming inputs always use
the dense builder without reusing a prefix. No attributes or old
values are cached across operations.

Removing an inode first counts K owned attributes without a list, probes the
ordinary metadata removal, and reserves `Lold + K*(3*Ha+3) + R`, where R is the
existing metadata-removal bound including namespace and commit root. Each
attribute deletion seeks afresh, uses and frees one arena, seals only a private
root, and refreshes reader EOF before the next traversal. Deletion never raises
height. After exactly K deletions a final seek must find no owned row; then one
namespace publishes attribute, inode, name and parent changes together. Memory
is independent of K and there is no artificial attribute-count cap.

Before the first seal/append, clock and allocation failure retain staging; LIMIT
and fatal failures retain their existing discard rules. Any failure after that
boundary discards the transaction and retains charged tails. Fatal I/O/integrity
failures keep their existing poison policy. Abort does not reclaim storage.
Snapshots keep their old attribute roots and values unchanged.

ROOT_ONLY binds/checks the attribute root without certifying complete values.
FULL walks all attribute rows, rechecks owner existence, and checks each specific
L/N dense stream, independently of intrinsic extent memo success. Each owner/length
and dense mapping semantic check consumes CHECKS. RAW verification uses binary
semantics while preserving minor-4/5/6 first-zero summaries for later symlink use.
Shared raw memo may skip repeated no-output hashing, never per-value density
checks or output-byte fetching. Namespace semantic completion is memoized only
after these checks succeed, for current state, snapshots and recovery candidates.

The format0.5 disk namespace adds only the56-byte xattr reference. The current
decoded node/namespace sizes and row buffer maximum are listed under0.6 below.
CELL4096, PAGE_HEAD640, MAX_HEIGHT16 and arena caps remain unchanged; these are
structural limits, not measured process memory.

## Format 0.6 shared inodes and names

Regular files and symlinks may have multiple names referencing one inode. Data,
symlink target, metadata and inode-keyed xattrs belong to that inode. Directory
and root hardlinks are invalid. Root/directories keep logical nlink1 and no
reverse root, under the existing core convention. This is not native directory
nlink, mounted access enforcement, replacement rename or open-unlinked lifetime.

Minor6 uses SFSREC06/SFSDAT06 and the same major0, SFSIMG01, feature bits0 and
reference encoding. Supported sets are exactly2/3/4/5/6, metadata3/4/5/6,
symlink4/5/6, xattr5/6 and hardlink6. Old create wrappers still produce2/3.
There is no conversion, automatic latest version or mixed-version graph.

Minor6 inode leaf rows are496 bytes. Existing parent/name/kind/size/primary
reference offsets remain. Name bytes start88; their zero suffix ends342,
byte343 is zero, u64 nlink is at344, metadata remains88 bytes at352, and a56-byte
reverse INDEX reference is at440. Old minors2 and3/4/5 retain352/440-byte disk
strides and their original zero suffix through351. Codecs are minor-aware,
field-by-field; old decode supplies nlink1/null reverse and never reads new
fields. MAX_ROW496 is only a buffer maximum. Inode leaf occupancy stays2..6
for metadata formats, so640+6*496=3616 fits a4096-byte cell.

Namespace inode count stays184 and xattr reference280. Minor6 adds name_count
u64 at336 and zero tail from344; older formats decode name_count=count and
retain their prior encoded tails. Require count<=name_count<=SFS_ENTRY_MAX,
count0 iff both inode/global-name roots are null, and nonzero name_count iff the
global-name root exists. Both counts have their map's physical-row upper bound.
Root-owned xattrs remain independent. Parent walks use inode count, not name_count.
New inode creation increments both counters and next_inode; link/nonfinal unlink
changes only name_count; final unlink decrements both counts; rename changes
neither. IDs are never reused or allocated for an alias.

MAP_BACKREF6 is owner-specific reverse membership, admitted only in minor6. It
uses the same280-byte leaf encoding as ordinary names: parent at0, length at8,
name at12, owner inode at267 and zero275..279. Keys are big-endian parent plus
valid component name. Leaf occupancy is4..12 (root1..12); variable-key internal
rows are328 bytes, children3..9 (root2..9), reference at271 and final zero327.
Each row must name its reverse tree's owner. The reverse root precedes its inode
leaf. Files/symlinks require positive nlink<=name_count, null reverse for nlink1,
and nonnull reverse for nlink>1. Directories require nlink1/null reverse. Root1
is synthetic and excluded from stored-inode nlink sums.

The representative is the first parent/name key. stat and stat_metadata.entry
return it; only stat_metadata.link_count exposes stored nlink. sfs_entry is
unchanged. Lookup and next return the actual requested/enumerated name, plus the
shared inode/kind/size. Touched names check global membership, inode identity,
owner-specific reverse membership (or exact sole name), and directory parent.
Stat checks representative membership and first-key equality with bounded seeks.
A reverse root for nlink2 must be exactly a level0 two-row leaf when checking the
group. Owner-specific checks are not replaced by intrinsic memo success.

Link1->2 builds one sorted two-row reverse leaf. LinkN->N+1 inserts one reverse
key and reselects the minimum, including when the added alias sorts earlier.
Unlink2->1 checks both source rows and their global memberships/parents, keeps
the other exact name and drops the reverse root without a reverse write.
UnlinkN->N-1 deletes one key and reselects the minimum; a resulting nlink2 group
must have the exact two-row leaf. Last unlink removes the inode and cleans up its
xattrs once. Nonfinal unlink preserves xattrs. Rename of a multiply named inode
deletes/inserts reverse keys and reselects the minimum, including noncanonical
names moving ahead of the former representative. All ordinary transitions use
indexed paths, at most the exact two-row group, and permitted final-unlink xattr
prefix traversal; they do not scan the global namespace or entire link group.

The four new APIs are link(existing,parent,name), unlink(parent,name),
rename_entry(old_parent,old_name,new_parent,new_name), and resume_after_name.
New mutations require a writable active transaction, valid component names and
exact minor6 before identity/clock/seal. Invalid component names return INVALID;
length>255 uses existing admission LIMIT/discard. Valid calls on2/3/4/5 return
nonpoisoning UNSUPPORTED/NONE/0. Missing source is NOT_FOUND; missing/nondirectory
parent or directory/root link source is INVALID. Unlink of a nonempty directory
is STATE. Rename validates source membership before accepting an exact same-name
no-op. A distinct occupied destination is EXISTS even for the same inode, after
checking that destination's owner and reverse membership. It never replaces or
collapses an alias. Directory moves retain cycle/descendant checks. Domain
refusals use NONE/0 except admission LIMIT; corruption/I/O retain actual phase
and poisoning behavior.

Legacy inode-only remove/rename/resume preserve older-format behavior. On6,
after their existing argument checks and checked inode lookup, nlink>1 returns
STATE/NONE/0 before parent/destination/clock/seal work. Single-link mutations
resolve the sole name and use the same explicit-entry implementation. Inode-based
read/write/resize/readlink/metadata/xattr calls remain shared; batch reconciliation
preserves nlink/reverse and intentionally permits only primary extent-reference
replacement. Primary referenced_data_bytes is not multiplied by aliases.

Name-based resume requires valid output/digest/nonzero generation and a valid
previous component, then minor6 capability, generation/commit-root binding,
identity, selected view, directory, exact previous name and membership. Absent
previous names are NOT_FOUND, never a lower-bound continuation. Invalid/overlong
names return INVALID without discarding staging or changing the cookie. Binding
mismatch is STATE. Success publishes the existing1088-byte cookie after that
exact checked row with TOUCHED coverage; every failure leaves it unchanged.
There is no new cookie, entry ID or cross-commit continuity promise. next retains
its existing found0 initialization and unchanged entry/cookie on later failure.

Successful edits sample one clock for owner ctime and distinct affected parents'
mtime/ctime, deduplicating same parent/root. Owner birth/atime/mtime, primary data,
target and xattrs remain. Early absence/collision/ambiguity/no-op/validation
refusals attempt no clock. Clock failure itself attempts the clock; later failures
may sample once and leave charged tails without publishing metadata.

Let Hi/Hn/Hb/Ha be checked inode/global-name/reverse/xattr heights through16,
D(H)=3H+3, B(H)=3*min(H+1,16)+3, P the distinct nonroot parents updated, and
U=(1+P)*Hi. Lold is the prior pending batch seal liability. K is the owner's
xattr count only for final unlink. Complete conservative reservation is:

| Operation | Cells, including namespace and eventual commit root |
| --- | --- |
| Link1->2 | Lold+B(Hn)+1+U+2 |
| LinkN->N+1 | Lold+B(Hn)+B(Hb)+U+2 |
| Unlink2->1 | Lold+D(Hn)+U+2 |
| UnlinkN->N-1, N>=3 | Lold+D(Hn)+D(Hb)+U+2 |
| Last unlink | Lold+D(Hn)+D(Hi)+P*Hi+K*D(Ha)+2 |
| Rename nlink1 | Lold+D(Hn)+B(Hn)+U+2 |
| Rename nlink>=2 | Lold+D(Hn)+B(Hn)+D(Hb)+B(Hb)+U+2 |

All sums/products and counter updates are checked. These bounds can reject a
near-full image; they are not minimum requirements. Exact structural probes
include delete-then-insert and reject actual height overflow before old sealing.
After admission, flush/reconcile pending primary work including both namespace
counters, nlink/reverse, parent/root metadata and new primary references. Each
name/reverse tree edit seals a private root with its own fresh work arena and
refreshes reader EOF before subsequent traversal. The1->2 reverse pair is one
leaf;2->1 drops its root without writing. Distinct parent/owner inode edits also
seal sequentially, with parents before final owner deletion. Every phase checks
its dirty-cell bound. A final namespace alone publishes all roots, and total
appends leave one admitted commit cell. Preexisting unaligned tails are allowed;
old-flush accounting applies only for nonzero Lold. No intermediate namespace
publishes part of a link transition.

Late begins with a real old-batch seal or private append. An empty-tree seal
without pending cells does not turn an early operation late. Pre-late NOMEM and
TIME_UNAVAILABLE preserve staging; domain errors preserve it, LIMIT discards,
and all post-late failures discard with charged tails retained. Existing fatal
I/O/integrity poison and commit uncertainty rules remain. Snapshots keep all
old immutable roots; no reclamation or open-unlinked lifetime is added.

Decoded node is504 bytes, namespace336, primary batch640, and metadata_edit4016
in the supported64-bit builds. Node/namespace gains are64/8 bytes over0.5;
live/staged namespace storage grows16 bytes. The new edit record is heap-owned
and asserted<=4096. One reusable10272-byte heap cursor avoids a cursor-sized
new mutation/resume frame. One pending-primary arena and one work arena may
coexist, never simultaneous reverse/global/inode work arenas;1024-page/5MiB caps
remain. Single-edit resident charging A(H)=9H+8<=152 and compound two-edit probes
<=304 remain within that arena; dirty-cell bounds are independent. No allocation
scales with total names/link count. Compiler stack reports and later runtime
qualification are still required; these structural sizes are not measured RSS.

FULL checks stored inode count, global name_count and the checked sum of stored
inode nlinks excluding root. It checks every global name's owner/directory parent,
every reverse row's owner/global membership, exact reverse count and canonical
minimum, and absence of directory aliases. Per-owner reverse traversal remains
mandatory even after a shared intrinsic summary. Semantic work charges CHECKS;
raw/memo/cache budgets, cancellation/error precedence and per-snapshot/recovery
namespace validation are preserved. Ordinary touched operations do not claim
FULL coverage. Native import/export, access control, replacement rename, mounted
semantics and installation remain separate requirements.

## Slots and publication

Slots occupy bytes 0–4095 and 4096–8191. Their layout is:

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 8 | `SFSIMG01` |
| 8, 12 | 4 each | Major 0, minor 2, 3, 4, 5 or 6 |
| 16 | 8 | Feature bits, zero |
| 24 | 16 | Nonzero UUID |
| 40 | 8 | Positive generation |
| 48 | 56 | Commit-root reference |
| 104 | 8 | Committed end, exactly root offset plus 4096 |
| 112 | 32 | SHA-256 of this slot with these 32 bytes zeroed |
| 144 | 8 | Physical capacity |
| 152 | Remaining | Zero |

Creation writes the empty namespace and root, finalizes the slot bytes, performs
`F_FULLFSYNC`, writes both generation-1 slots, performs `F_FULLFSYNC`, syncs the
parent directory, then performs a final image `F_FULLFSYNC`. It checks the pinned
parent and named image identities before acknowledging. Initial EOF is 16384.

A normal open, writable or read-only, requires two coherent slots with equal version, UUID and capacity.
Equal generations are allowed only for identical generation-1 slots. Otherwise
the generations are consecutive, ends increase, and the newest generation's
parity equals its slot index. A slot failure or incoherent pair requires explicit
read-only recovery inspection; opening never initializes or repairs an image.

On an existing ordinary handle, verify (and writable commit) preserves a slot-read failure as
`SFS_IO` in the read phase, with the first slot's saved errno when both fail.
Unsupported-format status retains precedence. These failures poison the handle
and discard its transaction. A later budget or cancellation stop cannot hide an
already observed fatal slot failure. Without such a failure, a controlled stop
returns `SFS_INCOMPLETE` and preserves the otherwise unchanged transaction.
Initial-open and read-only recovery policies remain as described above.

`sfs_image_open_readonly` uses `O_RDONLY` with the same no-follow, close-on-exec,
nonblocking descriptor and exclusive lifetime lock as normal writable open. It
selects the newest coherent anchor and returns `ROOT_ONLY`; it performs no full
scan, auxiliary work, image write/truncate/barrier, repair or recovery fallback.
The existing owned/private/single-link and local writable APFS admission rules
still apply. With nonnull `out`, every failure leaves `*out` NULL. Initial slot
I/O or pair failure remains `RECOVERY_REQUIRED` with saved slot errno; unsupported
format takes precedence. Load, identity and cleanup failures retain normal-open
status/phase/errno rules. A failed close still consumes its handle exactly once.

Healthy ordinary read-only handles reject all transactions and mutations with
`STATE`, phase NONE and errno 0. Select accepts only recovery handles and returns
`INVALID` for either ordinary policy, including poisoned handles. Other
ready-guarded calls return `POISONED` before argument/transaction errors once an
ordinary handle has suffered a fatal I/O, integrity, unsupported-format or
reconciliation failure. Explicit verify freshly requires the valid pair and same
latest anchor; it does not fall back to an older still-present slot. Recovery
inspection/selection retains its separate nonpoisoning policy. Ordinary reads
use existing touched-path and stable-descriptor checks, not a fresh slot scan
per call. Explicit full verification may write only its bounded auxiliary state.

Commit freshly reconciles slots and the current root, refusing an unexpected
anchor rather than rebasing. It seals pending children, indexes and namespace,
appends the final commit root, and finalizes the new slot bytes. It then performs
`F_FULLFSYNC`, writes slot `generation % 2`, and performs `F_FULLFSYNC` again before
acknowledging. No reachable allocation, reference fixup or hashing occurs after
the first fence. An error before attempting the slot write returns I/O failure;
a failed slot attempt or later fence returns outcome unknown. Both poison the
handle. A lost acknowledgement cannot establish whether the new root persisted.

Aborted and failed appends remain immutable and consume capacity. They are never
truncated or reused. A later append aligns past a partial tail with explicit zero
padding. Initial reserved-slot space is left as a zero hole until publication.

## Transactions, batching and admission

Readers always observe committed state, including while a transaction is active.
Snapshot creation captures the last committed current namespace. There is no
read-your-writes API. Zero-length writes are no-ops.

Writable pages are bounded RAM overlays identified by transaction/batch epoch,
map, logical inode or global-map owner, namespace lineage and traversal token.
Writable reuse is never keyed only by an old physical reference. Separate inodes
sharing an immutable extent tree receive separate overlays. Splits and merges
create fresh tokens. Appended cells, even uncommitted ones, are never modified.

One file-write batch retains its inode row and extent overlay across caller
chunks while its edited numeric block span remains at most 256. Changing inode,
exceeding that span, another mutating operation, or commit seals the batch.
Sealing writes reachable changed extent pages in child-before-parent order.
A linked file also needs its inode path and a namespace. A detached pin
keeps the updated descriptor in memory. Sealing does not publish a slot.

Each existing cell covered by a write is read and authenticated, including a
full-cell overwrite. Outside the pending batch's edited span, a multi-cell
merge uses one checked cursor and retains the visible length of each mapping
separately from the bytes. A matching write within the existing file size
can leave the pending pages in place without copying them. Intersecting writes
check the overlay first. Growth always checks the latest extent boundary.
If the entire overwritten interval is already visible and
byte-identical, its mapping stays in place. Only changed mappings need
extent edits. Their first and last block numbers widen the pending batch,
even for partially matching requests. A write of zeros into a hole still
creates allocated data. Within one 0.6 write, successive changed cells with
identical padded bytes can share one immutable RAW append and readback.
The comparison includes the entire cell after merging partial writes.
A sequential append starting with a repeated cell can continue the last
run of its pending batch. It first reads and authenticates the preceding
complete cell and compares all 4096 bytes. Each mapping retains its own
visible length and counts toward allocated data. A later edit to one
mapping leaves the others and snapshots intact. A write that extends a
cell's visible interval also goes through the ordinary edit path. A nonempty, entirely matching write updates the inode's
modification and change times on metadata formats without widening the pending
extent span. It follows the same commit, abort and snapshot rules. An
unlinked file held by a live pin has no namespace or inode path to publish.
With no other pending writes, a timestamp-only update to that file requires
just one append cell for the commit root. The same holds for sparse growth by
resize. Shrinking still reserves the retained extent index and any rewritten
boundary cell.

Two arenas are allocated lazily, each bounded by 5 MiB including at most 1024
page bodies and bounded merge/path bookkeeping. A same-batch call clones only
allocated live pages, prepares at most 17 zero-initialized raw merges, applies
changes tentatively, and counts exact dirty pages. Clean pages are detached before
retaining the next batch. The 10 MiB ceiling is not a default resident footprint.
Metadata and auxiliary read caches are separately bounded by 4 MiB each.
The metadata cache adds its entry records in groups of 40 as the working
set grows. The first page and the group's records share an allocation.
A failed allocation leaves the previous pages searchable and can be retried.
Each cache uses a fixed bucket table and an exact least-recently-used list. An offset
selects a bucket. A metadata hit still requires the complete typed reference
and matching format. Eviction unlinks a slot before any replacement read, so a
failed fill cannot expose partial bytes. For ordinary reads the immutable page
may reuse its validated rows under the same next-inode counter, map-specific
size or owner, and image end. Incoming edge bounds, fences, map, height,
occupancy and generation are checked on every visit. Budgeted traversal
retains per-row checks and charges.

For ordinary live 0.6 reads, the metadata cache also holds up to four
canonical inode records. A verified single-name lookup can supply the
following stat or read. A hard link lookup still checks the queried name
and reverse membership and never caches that alias as the representative.
Reuse requires the same live namespace reference and generation, no
transaction, no verification budget and a cache that has never filled
since its last reset. Commit, cache clearing and fresh verification drop
the records. They fit inside the existing 4 MiB metadata cap. Each call
still checks the backing descriptor and authenticates any data it reads.

Range reads seek the first applicable extent once and follow the checked
cursor. Each gap up to the next mapping or requested end produces zero bytes.
Within one checked leaf, up to eight logically and physically consecutive
cells share one positional read into a 32 KiB buffer. The last cell must
intersect the request. Identical physical references for adjacent mappings
in that leaf can share a read and a hash. Each mapping still requires its
own visibility and hidden-tail checks. A corrupt cell or short read followed
by an error leaves only the already verified prefix in the caller's buffer.

The writer can append a contiguous run of up to eight raw cells from
a private buffer. It checks descriptor identity and EOF before each run,
reads the entire run back, and verifies every cell's individual digest
before accepting its references. A partial append can consume space in the
uncommitted tail. It cannot publish any prefix of a failed write.

Admission counts cells beyond the aligned physical EOF, including any
uncommitted tail. The following terms distinguish mappings from storage.

* C counts changed logical cells. D counts the new RAW cells required
  after grouping equal payloads and reusing a verified preceding cell.
  Sixteen identical changed blocks in one 0.6 call can have C = 16 and
  D = 1, or D = 0 when continuing a matching run.
* K is the exact number of dirty extent pages in the tentative batch.
* P is the publication cost. A linked file requires `Hi + 2` cells for its
  checked inode path, namespace and final commit root. A detached pin
  requires only the final root, so P = 1.
* L is the exact cost to seal an older batch, excluding the final root.
  It includes dirty extent pages and, for a linked file, its inode path
  and namespace. L = 0 when no older batch is pending.

A new or continuing batch reserves `D + K + P`. This replaces the previous
reservation for the same batch. On a transition, reserve
`L + D + C × (3 × Hplus + 3) + P` before sealing the older batch, where
`Hplus = min(16, max(1, checked extent height + 1))`. The actual new extent
shape must fit this bound. The final check uses the exact page count.
Metadata edits use checked heights and known key edits. Input and height
checks precede any required old-batch seal. Earlier appends cannot use the
space reserved for publication.

For single edits, admission/cap `SFS_LIMIT` returns admission phase with errno
0, discards the whole staged transaction, and appends nothing for the rejected
call, including no old batch seal. Earlier tails remain charged. Invalid arguments and early allocation
failure can retain unchanged prior staging; late failure after append/sealing
starts discards the whole transaction. After non-I/O discard, commit returns
`SFS_STATE`. I/O or integrity failure poisons the handle, and readiness returns
`SFS_POISONED` before transaction-state errors. Close/reopen is required.

The private fresh-image loader `sfs_image_load_sorted` accepts a stream of
edits. It reserves the namespace, root and two namespace indexes up front,
then the extent index and newly required RAW cells as each data run arrives.
An admission failure can leave an uncommitted tail from earlier runs in
that call. The loader also validates caller metadata and samples the clock
before each entry. An unsupported flag or failed clock sample is nonpoisoning
and reports phase NONE, even after earlier entries have appended cells.
All three refusals discard staging, report both ends, and leave generation
one selected on reopen. Restart the import on a new image. Individual file
writes and their dirty batches keep the single-edit admission rule.

Growth allocates no holes. Before extending a file, a lower-bound check against
its old EOF rejects an extent at or beyond the first invalid block, including an
overlong visible boundary. Partial writes verify old raw data and its zero tail,
start with zero buffers, retain only old visible bytes, then overlay caller data.
This does not prove the absence of corruption in an unvisited malformed subtree.

Nonzero shrink counts the retained extent prefix in one checked pass and rebuilds
that prefix in a second pass, without retaining a row list. An existing partial
boundary gets a newly verified raw copy with a zero tail. For R retained rows,
page counts are `n0=ceil(R/48)`, then `ni=ceil(n(i-1)/48)` through 1. Each level's
known input is divided into nearly equal groups, first remainder groups larger.
One page buffer per level streams finalized child references upward.
Shrink reserves `L + P` plus the sum of those pages and one RAW cell if
the partial boundary is mapped. A truncate to zero or growth needs only
`L + P`. A request for the current size seals any pending batch and
reserves `L + 1`. P retains the detached-pin rule above. No shrink returns
physical capacity. A tiny shrink of a large file still scans and copies its
retained metadata; this is an explicit cost of the bounded rebuild algorithm.

## Verification, coverage and iteration

`ROOT_ONLY` open/commit checks slots, the selected root, namespace and root index
headers, bounded snapshot catalog and counter floors. It does not establish global
bijection, acyclicity or payload health. `TOUCHED` operations additionally check
their actual inode/name/extent paths, changed neighbors, canonical relationships,
parent chains and requested raw cells. Parent walks use checked links, a declared
count bound and cycle detection. An unrelated mutation may succeed before full
verification later discovers unrelated damage.

`FULL_REACHABLE` requires all selected current/snapshot namespace counts,
inode/name bijection, parent directory relationships and cycles, all index
structure, EOF relationships, raw hashes and zero tails. `verify`, `inspect` and
`select` require explicit positive budgets for unique raw cells, metadata read
bytes, metadata hash-input bytes, reference/semantic checks, auxiliary length and
auxiliary I/O bytes, plus an optional cancellation callback. Inspect shares totals
across both candidate passes; completed candidates retain their individual full
result if a later candidate stops. Select starts a fresh pass. Inspection never
selects implicitly. Fresh passes discard the clean metadata cache. A successfully
decoded slot anchor is retained independently of full-verification status. An
interrupted first observation leaves no anchor to compare; the first successful
decode during selection captures it before full verification starts. That anchor
remains pinned even if verification stops, and later selection rejects a changed
known anchor. Capturing an anchor alone never selects or verifies the candidate.

A fresh pass uses a new owned mode-0600 auxiliary `memo` file in an owned
mode-0700 temporary directory below the retained image parent. It has one 128-byte
entry per physical cell at actual EOF, including tails: state u32, type u32,
digest[32], subtree count u64, maximum inode u64, maximum file end, minor6 inode maximum nlink, or raw last
nonzero position u64, and 64 zero bytes. Completed RAW entries in minors 4/5/6 use
the count slot at byte 40 for first-zero index (4096 if absent), byte 48 is zero,
and byte 56 is last-nonzero-plus-one. Both positions are at most 4096 and
first-zero is at most last-nonzero. RAW state is exactly 2 with matching type and
digest; bytes 64–127 are zero. RAW bytes 40–55 stay zero in minors 2/3. It stores no payload or namespace rows.
Intrinsic completion and exact-namespace semantic completion are distinct.
Recurrence and conflicting identities fail. The file is private temporary work,
not persistent trust or an image sidecar; length budget and actual free-space
headroom are checked before creating it. Cache-miss reads and dirty eviction
writes consume the auxiliary I/O budget. Cleanup errors prevent full coverage.

Full verification may reuse a completed raw digest/last-nonzero summary (plus first-zero for minors 4/5/6) and
intrinsic subtree counts. Every metadata reference still obtains the whole
checked cell and revalidates its current context. Distinct namespace semantics
read actual inode/name rows again. Cache eviction therefore permits and charges
full metadata rereads and rehashes. There is no metadata-once bound. Successfully
completed unique raw cells contribute 4096 bytes read and 4132 SHA input bytes
each; each metadata load or reload contributes 4096 of each, with slot/control
reads charged separately. Failed attempts are additional work. Read counters
alone are not evidence of actual hash inputs.

Charges and cancellation checks precede the work they permit. A controlled stop
returns `SFS_INCOMPLETE`, its reason, errno 0 and no full coverage. Allocation
failure remains `SFS_NOMEM`. Actual auxiliary ENOSPC is `SFS_IO`, real errno
`ENOSPC`, and `SFS_PHASE_VERIFY_AUX`; it is neither corruption nor a budget stop.
The first failure survives auxiliary cleanup. A controlled explicit verification
stop retains an otherwise unchanged active transaction; ordinary-handle
I/O/integrity failure discards any transaction and poisons the handle.

Directory iteration returns one entry at a time through a zero-initialized opaque
1088-byte cookie. It binds namespace digest[32], parent u64 at 32, depth u32 at
40, flags u32 at 44, and at most 16 frames of 64 bytes beginning at 48. A frame
contains reference[56], index u16, level u16 and four zero bytes. Flag 1 means
started and flag 2 means finished; unused frames and final padding are zero.
Each path is checked again from the bound name root. Changed namespace returns
state failure; malformed or wrong-parent cookies are invalid. Cookies contain no
process pointers. Reads report only a verified prefix in `read_count` if a later
cell fails, and do not copy unverified bytes.

`sfs_image_resume_after(image, view, expected_generation, expected_root_digest,
parent, previous, out, result)` reconstructs that same cookie after a canonical
child. It checks readiness first, then requires nonnull output/digest, nonzero
generation and a previous inode greater than root. Invalid arguments return
`INVALID`; generation or commit-root digest mismatch returns `STATE` before I/O.
Use the generation and root digest from the successful open or select receipt,
not a namespace digest. The digest distinguishes independently valid recovery
roots with the same generation. These are consistency checks, not authentication.

Resume resolves the explicit committed view, validates the parent directory and
canonical previous inode, seeks the raw `(parent, name)` key and consumes exactly
the matching name row. Missing view or previous inode is `NOT_FOUND`; invalid,
missing or nondirectory parent, or a child belonging to another directory, is
`INVALID`. A missing or inconsistent canonical name mapping is `CORRUPT`. It
uses a fixed number of indexed paths bounded by height 16 and page fanout, no
directory-prefix scan or raw data reads. It does not consume the successor.
Resuming after the last child succeeds; subsequent `next` reports found=0.

On every failure a nonnull output cookie remains byte-for-byte unchanged. Success
publishes a locally completed cookie with canonical padding and `TOUCHED`
coverage/errno 0, never FULL. Late failures retain existing phase/errno and
ordinary-versus-recovery poison rules. No budget or cancellation interface is
added. The output remains bound to the namespace and parent for `next`; no cookie
format changes. Active transactions expose only committed membership. Any new
committed generation invalidates the old resume receipt even for an unchanged
snapshot; reopening an unchanged image permits reconstruction with its fresh
receipt. Callers retain image/volume identity and original view/verifier binding
and serialize access. Passing another explicit view requests that view; this
helper proves membership, not that the caller previously emitted the inode.

`sfs_image_next_position(image, view, parent, cookie, entry, position, found,
result)` shares the existing `next` engine. It requires a nonnull position
output. A successful found entry publishes its actual alias name, cookie and
numeric position together; end or failure leaves entry and position unchanged.
Readiness and required-output checks precede the existing found=0 initialization.
As with `next`, failure leaves the cookie unchanged; a successful end saves the
finished cookie. The ordinary iterator remains available with unchanged behavior.

`sfs_image_resume_after_position(image, view, expected_generation,
expected_root_digest, parent, position, out, result)` reconstructs the same
opaque cookie from a checked structural position in formats 2 through 6. It
checks readiness, nonnull output/digest and nonzero expected generation, then
generation/commit-root binding, descriptor identity, explicit committed view,
parent directory and position, in that order. Binding mismatch returns STATE;
missing view returns NOT_FOUND; malformed numeric depth/index/sentinel, an empty
name tree or a prior row belonging to another parent returns INVALID. These
input errors do not poison or discard staging. Trusted-path digest/topology or
inode/global/reverse membership failures retain CORRUPT and I/O failures retain
their phase/errno and ordinary-versus-recovery poison rules. Allocation failure
preserves outputs and staging. Success publishes the cookie only after all
checks and reports TOUCHED. Result pointers may be NULL. Neither API samples
the clock, writes, flushes staging or changes the disk format or cookie layout.

The numeric position uses the checked global name-tree path. Starting at p=1,
for each root-to-leaf internal frame set p=9*p+chosen_child_index (0..8), then
position=16*p+leaf_next_index (1..12). The sentinel 1 identifies the depth;
leaf-root positions start at 17. The current height limit 16, nine internal
children and twelve leaf rows give maximum 6,588,516,227,028,764. Arithmetic is
integer-only with overflow checks. Those structural limits are part of this
position contract; changing them requires a reviewed contract change.

Decoding takes the low four bits as leaf-next index, divides the remaining
integer by 9 exactly root.level times, and requires sentinel 1 remains. It
checks every chosen index against its trusted page, reconstructs parent frame
indices as chosen child+1 and the leaf frame as leaf-next, and validates the
prior row at leaf-next-1. Old formats retain sole-name checks; format 6 retains
canonical inode and exact alias membership checks. The value never supplies a
physical offset. Adjacent aliases sharing an inode therefore have distinct
positions. A leaf boundary or last-child position needs no special end token:
normal `next` reaches the successor or end after resume.

The decoder follows at most 16 distinct name-tree path pages. A complete
`next_position` may reconstruct a prior cursor path and traverse a successor
in another root branch, for at most 31 distinct pages in that path union.
Directory/inode/canonical-name/reverse membership lookups are additional bounded
indexed work; repeated page validation calls and read/hash counters are not
counts of distinct path pages. Encoding adds arithmetic without reads. Decoder
storage is one existing 10,272-byte heap cursor, at most 15 branch bytes and
fixed row/node buffers; inherited indexed lookups also use automatic cursors.
These are structural bounds, not a whole-call stack/RSS or performance claim.
No registry, prefix scan or storage proportional to the number of aliases is
introduced.

Callers retain image, view and verifier identity and serialize calls. Numeric
positions refer to the explicit immutable namespace, not inode identity or
cross-commit continuity. The expected receipt binds the current committed root,
even for an old snapshot. A valid numeric position in another explicitly
requested view seeks that view; it is not proof of a prior emission or an
authorization token. Cache release does not change the binding. Platform alias
parent/cache behavior and native continuation acceptance require separate
qualification; this API defines no FSKit parentID policy.

This representation removes the earlier fixed small-file/namespace design caps.
It does not establish target-scale performance, CPU/RSS wins, recovery under real
power loss, or production reliability. Reclamation, snapshot deletion, complete
Mac attributes, ordinary FSKit installation and mounting remain later work.


## Internal prepared-tree candidates

`Store._build_owned_native_candidate` accepts a prepared folder seed and an
explicit integer capacity of 1–65536 GiB. Candidate-only production now requires
the selected companion app's qualified bundled Git payload and a successful
package verification receipt before cloning or launching Git. It does not run
Host discovery when installation is not requested. Source/wheel callers use the
same selected Host's containing app; an arbitrary PATH Git is not mutation
authority. Direct closed-image APIs and continuation of already verified images
retain their existing contracts and do not acquire this new Git prerequisite.
The producer clones the seed into private
staging, initializes a standalone workspace branch, and calls the ordinary
`_image.create_from_tree` extension. Each call exclusively creates format 0.6
with a new core UUID and imports the complete supported tree at `/repo`.
The synthetic volume root is mode 0700 with current-user ownership, zero flags
and fresh timestamps. Source-root attributes belong to `/repo`.

The private bridge keeps existing direct calls without `source.scratch` on
exclusive stage-root scratch creation. The controller supplies optional
`source.scratch` with `parent`, `repository` and `files` device/inode pairs.
It precreates and durably journals `native-inventory`, `native-values`,
`native-ranges` and `native-xattr-names` inside the recorded `input` directory,
beside `repo`. The native importer checks those identities, owner-only modes,
single links, empty initial files and the local writable APFS parent before
use. The stage, input and destination directories must have mode `0700`
and no extended ACL. The importer copies the paths, identities and limits
before calling the supplied callbacks. It checks cancellation after the
creation callback returns and rechecks the binding before creation and return.
Bound scratch remains for controller cleanup or deliberate eligible purge on
failure. The controller records each successful input-cleanup authorization
before removal. These host controls do not change image format 0.6.

The importer uses descriptor-relative nofollow traversal and retained sequential
scratch inventory. Each directory's children occupy one sorted interval in that
inventory. Capture and both comparisons each enumerate the host directory once.
The importer sorts up to 256 names in a 64 KiB page. Wider directories
share a reusable text buffer sized by actual name bytes including terminators.
It starts at 4 KiB, doubles up to 64 KiB and then grows to 160 KiB.
Growth keeps the previous allocation until the copy succeeds, so up to
224 KiB of name text can be allocated temporarily. When all names fit,
the page becomes a sorting index for up to 4,096 names. If either bound is
exceeded or an allocation fails, the same enumeration continues with
external merges in the private name scratch file, with two 256-byte slots
per name at peak. Both comparisons match each ordered name, identity and
image inode, including aliases. A link component is looked up within its
recorded parent's interval.

The source is confined to one device. The importer checks that device on
every identity lookup and stores the complete inode number in a 16-byte
slot. The table grows at two-thirds occupancy and temporarily holds the
old and new tables during growth. After capture, a backwards pass through
the inventory counts every name for each inode before checking its first
record. This reuses the record-index field for link counts and keeps the
earliest failing path for external hardlinks. The table is freed before
the image is created.

For a source reopen at depth D, the importer walks the inventory up once,
then opens and checks each component going down. It checks the held root
against its initial stat on each reopen and duplicates its descriptor only
when returning the root. The eight records nearest the target stay on the
stack for this walk. The walk reads D + max(0, D−9) inventory records,
saving one more if the caller has the nonroot target record. Each path
component still gets a no-follow name check and an open-descriptor stat.
A 128-index stack spills
full segments to the private name scratch file as needed, one KiB per
additional group of up to 128 levels. Path reopening, directory sorting
and xattr enumeration use this file at separate times. The scratch
estimate includes the largest of these three uses.

The first occurrence of each file, directory and symlink in the inventory
is already ordered by assigned inode and (parent inode, name). The fresh
0.6 transaction streams both indexes and each file's mapped blocks into
balanced pages. Each builder holds one open cell per level. Pages use the
ordinary format, append readback and generation. Parent IDs must precede the
child and resolve to directories in the finished indexes. The namespace
becomes staged only after all three streams close consistently. Failed input,
capacity, cancellation or readback leaves the previous generation selected.
An additional hardlink consumes one name and no inode. Once the external
link check and depth accounting finish, the importer reuses each linked
record's depth slot to chain names in sorted order. The file-data builder
is free to build that inode's reverse index before emitting the inode row.
The main name stream remains ordered across all parents. The loader checks
the total number of extra names, strict ordering in both streams and every
forward alias against its owner's reverse index before staging. This avoids
a separate metadata rewrite per alias and preserves captured directory
modification times. Each attribute is installed once per inode. Every tree
requires the same commit barriers, two source comparisons, FULL verification,
close and checked read-only reopen.

During this fresh import only, an optional 128 KiB byte pool with 256
slots remembers complete dense regular files delivered in one run (up
to 64 KiB). A sample chooses a slot. Equal length and equality of every
byte are required to reuse an immutable extent tree. Eviction or failure
to allocate the pool just loses reuse. Separate files retain distinct
inodes, metadata, attributes and link counts. Later edits copy the affected
paths independently. Identical allocated zero cells can also share one
RAW cell within this import. Every logical mapping remains present,
including a short final block. Reads can authenticate the shared bytes
once within a leaf and still check every mapping's digest and visible tail.
A hole remains distinct from an allocated zero block.

The importer preserves regular files, directories, exact symlink text,
complete internal hardlink groups, logical EOF and mapped logical 4096-byte
positions, including allocated zero blocks. It preserves mode, UID/GID,
`UF_NODUMP|UF_HIDDEN`, birth/access/modification times and opaque xattr bytes,
including resource forks. New native ctime is generated by the producer.
Darwin directory link counts, physical allocation, compression and clone sharing
are outside that preservation contract. Import fidelity begins at the private
prepared clone, not arbitrary untracked source-checkout files.

Nonempty ACLs, unsupported flags/compression, special files, nested volumes or
Git repositories, external hardlink aliases, and unrepresentable sparse
boundaries fail preflight. This includes `UF_TRACKED`, which macOS document
tools may add; the producer does not clear or discard that flag. The Store's
relative/internal symlink policy also
applies; the core format itself continues to store opaque link text. Link
metadata is inspected through held `O_SYMLINK` descriptors; an unavailable or
failed metadata query is a refusal. Source identity, namespace membership,
attributes, sparse ranges and contents are checked again during comparison.
These checks detect observable change and require a quiescent private input;
they do not make an atomic host snapshot.

Both comparisons independently enumerate the host's data ranges using
[Darwin's data and hole seeks](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/lseek.2#L122-L153).
They check the ranges against the captured inventory, compare every data byte
and exhaust the committed image's ordered block map, including allocated
zero blocks. Matching file lengths and exactly matching maps let the importer
skip the intervening holes on both sides. A host that describes an entire
file as data gets a full byte comparison. Missing, additional or displaced
mappings, invalid boundaries and changes to either data or range membership
block publication. The importer uses generation/root-bound mapped-block
successor and hole seeks to check each captured data run and the gaps, including
the final gap. These checks consume the same finite verification budget.

During a fresh 0.6 import, the writer groups up to eight consecutive
attributes of at most 256 bytes each on one object. It plans the exact
index edits and reserves the whole group, including the namespace and
space for the final root, before appending. Every nonempty value retains
a separate data cell and extent leaf. Empty values retain their names
without acquiring a data cell. The importer stages one change time and
one namespace per group, flushes the group before a larger value and
checks each attribute separately against the source on both sides of
FULL verification. Reopen separately checks the committed identity. The public single-value operations keep their ordinary
timestamp and admission behavior.

The native importer reads large `com.apple.ResourceFork` values in 64 KiB
windows when the last byte is addressable and the host supports Darwin's
[positioned xattr reads](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getxattr.2).
It compares each window with the retained bytes before staging its image cells
and checks the length again after each pass. During both comparisons
the importer checks the live bytes against the saved value, then reuses
the comparison buffer to read the same range from the image. A short
read or changed byte stops the import. It separately enumerates image
attribute names and lengths, including empty values. Up to 256 names
per object are sorted as references into the current host list. Larger
lists use the bounded on-disk lookup without a new attribute count limit. Other attributes and hosts without positioned reads use
one complete value allocation at a time. `xattr_memory_high_water` counts
the largest logical source buffer capacity. An empty value counts as zero
and uses a one-byte allocation. The counter excludes the eight-tag staging array, comparison buffers,
the image cache and the scratch mapping for Darwin's complete xattr-name
list. There is no fixed tree-entry or xattr-value refusal threshold.
Allocation, address-space, disk-capacity and core transaction failures retain
staging. FULL verification budgets are positive finite allowances based on physical
image cells, captured entries, measured parent-chain steps and the core
traversal operations. Checked arithmetic saturates at uint64 maximum; saturation
is reported and means a finite work allowance, not a proof that worst-case work
fits. It never imposes a new input-size refusal. The private bridge and Store
producer also accept all six explicit positive uint64 budget dimensions. Actual
budget exhaustion or cancellation leaves an incomplete candidate.

After a definite single-transaction import, independent committed comparison
checks names, metadata, bytes, xattrs, hardlinks and every mapped block position.
FULL reachable verification, successful consumed close, fresh read-only
identity/anchor admission and successful final close are required before a
candidate proof can be written. After closing the reopened image, the importer
also checks the final directory entry against the committed device and inode.
Receipts distinguish an attempted creation from known-created, known-existing
and unknown creation. `observed_file` reports the final lookup independently.
For example, an exclusive create can return `EEXIST` and the last lookup can
find no entry. A missing UUID or file receipt never establishes that no
output exists.

A stage sentinel and typed host journal precede any image creation. Candidates,
partial images and ambiguous records remain retained; generic staging cleanup
and retained-object purge refuse native-marked data. Generic move, seed
forgetting, trash collection and automatic retirement check holds and registered
backing identities under the store lock before changing locations or deleting.
Uncertain references fail closed. External registrations
remain references and cannot acquire ownership through path containment.
Successful candidate production is neither installation nor mounted workspace
readiness, lifecycle closure, enrollment or deletion authorization. Public
native creation requires the separate mounted repository-path contract.

Store-level error receipts retain candidate, stage and journal locations, raw
core receipts and host-input cleanup disposition across outer lock-close errors.
The minimum location receipt exists before creation and remains available via a
preallocated exception context if later response attachment runs out of memory.
