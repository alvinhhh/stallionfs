#include "_native_import.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <CommonCrypto/CommonDigest.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CELL UINT64_C(4096)
#define NONE UINT64_MAX
/* These are private scratch records, never an image or recovery format.
 * Inventory and payloads remain disk-backed. Identity lookup uses O(unique
 * inodes) auxiliary RAM: 16-byte slots at up to two-thirds occupancy, with both
 * tables resident while growing. Directory enumeration remains constant RAM. */
typedef struct {
    struct stat captured;
    uint64_t parent;
    union { uint64_t depth, next_alias; };
    uint64_t first, inode, attributes, attributes_end;
    union {
        struct { uint64_t ranges, range_count; };
        struct { uint64_t child_start, child_count; };
    };
    uint32_t length;
    char name[256];
} record;
typedef struct { uint64_t start, end; } range;
typedef struct { uint64_t length; uint32_t name_length; } attribute;
/* All records belong to one admitted device. The index is needed only
 * during capture, the link count only during the subsequent reverse pass. */
typedef struct { uint64_t inode, state; } identity_slot;
_Static_assert(sizeof(identity_slot)==16, "import identity slot");
#define COUNTING_LINKS (UINT64_C(1)<<63)
typedef struct {
    const sfs_import_options *options;
    sfs_import_report *report;
    int root, destination, stage, input, inventory, values, ranges, names;
    const sfs_import_scratch *scratch;
    struct stat before[SFS_IMPORT_SCRATCH_FILES];
    uint64_t count, value_end, range_end, current, directory_scratch;
    identity_slot *identities;
    size_t identity_capacity, identity_used;
    uint64_t unique;
    int has_attributes;
    record source_root;
    char *pool;
    size_t pool_bytes;
    sfs_image *image;
} importer;

static int fail(importer *c, const char *reason, int error) {
    if (!c->report->reason) { c->report->reason = reason; c->report->local_error = error; c->report->failed_record = c->current; }
    return -1;
}
static int poll(importer *c) {
    return c->options->cancelled && c->options->cancelled(c->options->context)
        ? fail(c, "verification-incomplete", ECANCELED) : 0;
}
static int add_size(importer *c, uint64_t a, uint64_t b, uint64_t *out) {
    if (a > INT64_MAX || b > (uint64_t)INT64_MAX - a) return fail(c, "representation-limit", EOVERFLOW);
    *out = a + b; return 0;
}
static int transfer(importer *c, int fd, void *data, size_t size, uint64_t offset, int writing) {
    uint64_t end; if (add_size(c, offset, size, &end)) return -1;
    size_t done = 0;
    while (done < size) {
        if (poll(c)) return -1;
        ssize_t n = writing ? pwrite(fd, (char *)data + done, size - done, (off_t)(offset + done))
                            : pread(fd, (char *)data + done, size - done, (off_t)(offset + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return fail(c, "io", n < 0 ? errno : EIO);
        done += (size_t)n;
    }
    return 0;
}
static int get_record(importer *c, uint64_t index, record *r) {
    if (index >= c->count || index > INT64_MAX / sizeof(*r)) return fail(c, "source-changed", EINVAL);
    return transfer(c, c->inventory, r, sizeof(*r), index * sizeof(*r), 0);
}
static int put_record(importer *c, uint64_t index, record *r) {
    if (index > INT64_MAX / sizeof(*r)) return fail(c, "representation-limit", EOVERFLOW);
    return transfer(c, c->inventory, r, sizeof(*r), index * sizeof(*r), 1);
}
static int same_time(struct timespec a, struct timespec b) { return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec; }
static int stable_stat(const struct stat *a, const struct stat *b) {
    /* Reading this private input may update atime. Preserve its pre-read value,
     * but do not misclassify that expected access as source mutation. */
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode &&
        a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_flags == b->st_flags &&
        a->st_nlink == b->st_nlink && a->st_size == b->st_size &&
        same_time(a->st_birthtimespec,b->st_birthtimespec) && same_time(a->st_mtimespec,b->st_mtimespec) &&
        same_time(a->st_ctimespec,b->st_ctimespec);
}
static uint64_t identity_hash(uint64_t device, uint64_t inode) {
    uint64_t key=inode ^ (device+UINT64_C(0x9e3779b97f4a7c15));
    key=(key^(key>>30))*UINT64_C(0xbf58476d1ce4e5b9);
    key=(key^(key>>27))*UINT64_C(0x94d049bb133111eb);
    return key^(key>>31);
}
static identity_slot *identity_find(importer *c,identity_slot *table,size_t capacity,uint64_t device,uint64_t inode) {
    if (device!=c->options->source_identity[0]) { fail(c,"unsafe-path",EXDEV); return NULL; }
    size_t at=(size_t)identity_hash(device,inode)&(capacity-1);
    for (size_t probes=0;probes<capacity;probes++,at=(at+1)&(capacity-1)) {
        if (poll(c)) return NULL;
        identity_slot *slot=&table[at];
        if (!slot->state || slot->inode==inode) return slot;
    }
    fail(c,"representation-limit",EOVERFLOW); return NULL;
}
static int identity_grow(importer *c) {
    if (c->identity_capacity>SIZE_MAX/2) return fail(c,"representation-limit",EOVERFLOW);
    size_t capacity=c->identity_capacity ? c->identity_capacity*2 : 16;
    if (capacity>SIZE_MAX/sizeof(identity_slot)) return fail(c,"representation-limit",EOVERFLOW);
    identity_slot *table=malloc(capacity*sizeof(*table));
    if (!table) return fail(c,"io",ENOMEM);
    memset(table,0,capacity*sizeof(*table));
    for (size_t i=0;i<c->identity_capacity;i++) {
        if (poll(c)) { free(table); return -1; }
        identity_slot *old=&c->identities[i];
        if (!old->state) continue;
        identity_slot *slot=identity_find(c,table,capacity,c->options->source_identity[0],old->inode);
        if (!slot) { free(table); return -1; }
        *slot=*old;
    }
    free(c->identities); c->identities=table; c->identity_capacity=capacity;
    return 0;
}
static int identity_capture(importer *c,uint64_t index,record *r) {
    if (!c->identity_capacity && identity_grow(c)) return -1;
    uint64_t device=(uint64_t)r->captured.st_dev,inode=(uint64_t)r->captured.st_ino;
    identity_slot *slot=identity_find(c,c->identities,c->identity_capacity,device,inode);
    if (!slot) return -1;
    if (!slot->state) {
        if (c->identity_used>=c->identity_capacity*2/3) {
            if (identity_grow(c)) return -1;
            slot=identity_find(c,c->identities,c->identity_capacity,device,inode);
            if (!slot) return -1;
        }
        if (index>INT64_MAX/sizeof(*r)) return fail(c,"representation-limit",EOVERFLOW);
        *slot=(identity_slot){.inode=inode,.state=index+1};
        c->identity_used++; return 0;
    }
    record first;
    if (get_record(c,slot->state-1,&first)) return -1;
    if (S_ISDIR(r->captured.st_mode) || !stable_stat(&first.captured,&r->captured)) return fail(c,"source-changed",ESTALE);
    r->first=first.first; r->captured.st_atimespec=first.captured.st_atimespec;
    return 0;
}
/* First records precede every alias. Walk back to each first record so the
 * last comparison has the complete group count. The signed inventory byte
 * limit leaves the top bit free in both record indices and counts. */
static int reconcile_links(importer *c) {
    size_t pending=c->identity_used;
    uint64_t mismatch=NONE;
    for (uint64_t i=c->count;i;) {
        c->current=--i;
        record r;
        if (get_record(c,i,&r)) return -1;
        c->report->parent_steps=sfs_import_budget_add(c->report->parent_steps,r.depth,&c->report->budget_saturated);
        identity_slot *slot=identity_find(c,c->identities,c->identity_capacity,
                                         (uint64_t)r.captured.st_dev,(uint64_t)r.captured.st_ino);
        if (!slot) return -1;
        if (!slot->state || slot->state==NONE || r.first>i) return fail(c,"source-changed",ESTALE);
        if (!(slot->state&COUNTING_LINKS)) {
            if (slot->state!=r.first+1) return fail(c,"source-changed",ESTALE);
            slot->state=COUNTING_LINKS;
        }
        slot->state++;
        if (r.first==i) {
            uint64_t count=slot->state-COUNTING_LINKS;
            if (S_ISDIR(r.captured.st_mode)) {
                if (count!=1) return fail(c,"source-changed",ESTALE);
            } else if (count!=(uint64_t)r.captured.st_nlink) mismatch=i;
            slot->state=NONE;
            pending--;
        }
    }
    if (pending) return fail(c,"source-changed",ESTALE);
    /* Preserve the forward scan's earliest failing path. */
    if (mismatch!=NONE) {
        c->current=mismatch;
        return fail(c,"external-hardlink",ENOTSUP);
    }
    return 0;
}
static int close_fd(importer *c, int fd) {
    if (fd < 0 || !close(fd)) return 0;
    int error = errno; if (!c->report->cleanup_error) c->report->cleanup_error = error;
    return fail(c, "io", error);
}
static int check_fd(importer *c, int fd, const record *r) {
    struct stat st;
    if (fstat(fd, &st)) return fail(c, "io", errno);
    if (!stable_stat(&r->captured, &st)) return fail(c, "source-changed", ESTALE);
    return 0;
}
static int open_absolute(importer *c, const char *path) {
    if (!path || path[0] != '/') { fail(c, "unsafe-path", EINVAL); return -1; }
    int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd < 0) { fail(c, "io", errno); return -1; }
    const char *p = path + 1;
    while (*p) {
        const char *end = strchr(p, '/'); size_t n = end ? (size_t)(end-p) : strlen(p);
        if (!n || n > 255 || (n == 1 && *p == '.') || (n == 2 && p[0] == '.' && p[1] == '.')) {
            fail(c,"unsafe-path",EINVAL); close_fd(c,fd); return -1;
        }
        char name[256]; memcpy(name,p,n); name[n]=0;
        int next = openat(fd,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (next < 0) { fail(c,"unsafe-path",errno); close_fd(c,fd); return -1; }
        if (close_fd(c,fd)) { close_fd(c,next); return -1; }
        fd=next; p = end ? end+1 : p+n;
    }
    return fd;
}
static int private_directory(const struct stat *st) {
    return S_ISDIR(st->st_mode) && st->st_uid==geteuid() && (st->st_mode&07777)==0700;
}
static int identity_fd(importer *c, int fd, const uint64_t pair[2], int private) {
    struct stat st;
    if (fstat(fd,&st)) return fail(c,"io",errno);
    if (!S_ISDIR(st.st_mode) || (uint64_t)st.st_dev != pair[0] || (uint64_t)st.st_ino != pair[1] ||
        (private && !private_directory(&st))) return fail(c,"unsafe-path",ESTALE);
    return 0;
}
/* Reopen one path using record-parent offsets and one held directory at a time.
 * No depth-sized path allocation, unbounded descriptor stack, or followed link. */
enum { NEAR_RECORDS = 8 };
static int open_record(importer *c, uint64_t target, const record *known) {
    if (target>=c->count) return fail(c,"source-changed",ESTALE);
    if (poll(c) || check_fd(c,c->root,&c->source_root)) return -1;
    /* A caller always owns the returned descriptor. The root is already
     * held for the import, so only duplicate it when returning it directly. */
    if (!target) {
        int duplicate=fcntl(c->root,F_DUPFD_CLOEXEC,0);
        return duplicate<0 ? fail(c,"io",errno) : duplicate;
    }
    int fd=c->root;
    record r;
    struct { uint64_t index; record item; } near[NEAR_RECORDS];
    unsigned held=0;
    /* Push each component once on ascent, then pop in forward path order.
     * No name enumeration or attribute mapping is active during a reopen.
     * Borrow their scratch file only for stretches deeper than the stack. */
    enum { SEGMENT = 128 };
    uint64_t path[SEGMENT], saved=0, current=0;
    unsigned used=0;
    for (uint64_t child=target;child;child=r.parent) {
        if (used==SEGMENT) {
            if (transfer(c,c->names,path,sizeof(path),saved,1)) goto failed;
            saved+=sizeof(path);
            if (saved>c->directory_scratch) c->directory_scratch=saved;
            used=0;
        }
        if (child==target && known) r=*known;
        else if (get_record(c,child,&r)) goto failed;
        if (r.parent>=child) { fail(c,"source-changed",ESTALE); goto failed; }
        if (held<NEAR_RECORDS) {
            near[held].index=child;
            near[held++].item=r;
        }
        path[used++]=child;
    }
    while (used) {
        uint64_t child=path[--used];
        if (!saved && used<held) {
            if (near[used].index!=child) { fail(c,"source-changed",ESTALE); goto failed; }
            if (poll(c)) goto failed;
            r=near[used].item;
        } else if (current && get_record(c,child,&r)) goto failed;
        if (child<=current || child>target || r.parent!=current ||
            (child==target)!=(used==0 && saved==0) || (child!=target && !S_ISDIR(r.captured.st_mode))) {
            fail(c,"source-changed",ESTALE); goto failed;
        }
        struct stat named;
        if (fstatat(fd,r.name,&named,AT_SYMLINK_NOFOLLOW)) { fail(c,"io",errno); goto failed; }
        if (!stable_stat(&r.captured,&named)) { fail(c,"source-changed",ESTALE); goto failed; }
        int flags=O_RDONLY|O_CLOEXEC|O_NONBLOCK;
        flags|=S_ISLNK(r.captured.st_mode) ? O_SYMLINK : O_NOFOLLOW;
        if (S_ISDIR(r.captured.st_mode)) flags|=O_DIRECTORY;
        int next=openat(fd,r.name,flags);
        if (next < 0) { fail(c,"io",errno); goto failed; }
        int failed=check_fd(c,next,&r);
        if (fd!=c->root && close_fd(c,fd)) failed=1;
        if (failed) { close_fd(c,next); return -1; }
        fd=next; current=child;
        if (!used && saved) {
            saved-=sizeof(path);
            if (transfer(c,c->names,path,sizeof(path),saved,0)) goto failed;
            used=SEGMENT;
        }
    }
    return fd;
failed:
    if (fd!=c->root) close_fd(c,fd);
    return -1;
}
static int supported_stat(importer *c, const struct stat *st) {
    if (!(S_ISREG(st->st_mode)||S_ISDIR(st->st_mode)||S_ISLNK(st->st_mode))) return fail(c,"unsupported-kind",ENOTSUP);
    if ((uint64_t)st->st_dev != c->options->source_identity[0]) return fail(c,"unsafe-path",EXDEV);
    if (st->st_flags & ~SFS_FLAGS_SUPPORTED) return fail(c,"unsupported-metadata",ENOTSUP);
    if (st->st_size < 0 || (S_ISREG(st->st_mode) && (uint64_t)st->st_size > SFS_FILE_MAX)) return fail(c,"representation-limit",EOVERFLOW);
    if ((st->st_mode & ~(S_IFMT|07777)) || st->st_birthtimespec.tv_nsec < 0 || st->st_birthtimespec.tv_nsec >= 1000000000 ||
        st->st_atimespec.tv_nsec < 0 || st->st_atimespec.tv_nsec >= 1000000000 ||
        st->st_mtimespec.tv_nsec < 0 || st->st_mtimespec.tv_nsec >= 1000000000) return fail(c,"unsupported-metadata",EINVAL);
    return 0;
}
static int empty_acl(importer *c,int fd) {
    errno=0; acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if (!acl && errno==ENOENT) acl=acl_init(0);
    if (!acl) return fail(c,"unsupported-acl",errno ? errno : EIO);
    acl_entry_t entry; int error=0,empty=0;
    if (acl_valid(acl)) error=errno ? errno : EIO;
    if (!error) { errno=0; if (acl_get_entry(acl,ACL_FIRST_ENTRY,&entry)) {
        if (errno==EINVAL) empty=1; else error=errno ? errno : EIO;
    } }
    if (acl_free(acl) && !error) error=errno ? errno : EIO;
    if (error) return fail(c,"unsupported-acl",error);
    return empty ? 0 : fail(c,"unsupported-acl",ENOTSUP);
}
/* Darwin enumerates all names in one call. Back that address range with a
 * retained scratch mapping, not an in-memory whole-tree/name inventory.
 * Values remain one allocation at a time; mapping/address-space and paging
 * failures are operational failures, never a new supported-size class. */
static int names_digest(importer *c,const char *names,size_t length,unsigned char out[32]) {
    CC_SHA256_CTX hash; CC_SHA256_Init(&hash);
    while (length) { if (poll(c)) return -1; CC_LONG n=length>65536 ? 65536 : (CC_LONG)length; CC_SHA256_Update(&hash,names,n); names+=n; length-=n; }
    CC_SHA256_Final(out,&hash); return 0;
}
/* Only the Darwin resource fork admits positioned xattr reads. Keep one
 * window for the current source bytes. During comparison the scratch read
 * is bounded by the same window and every byte must agree before use. */
enum { FORK_WINDOW = 65536, ATTRIBUTE_RUN = 256 };
enum attribute_pass { VALUE_CAPTURE, VALUE_RECHECK, VALUE_LOAD, VALUE_COMPARE };
typedef struct { const char *name; size_t length; uint64_t size; } expected_attribute;

static int core(importer *c,enum sfs_status status);
static int verify_attribute_names(importer *,const record *,expected_attribute *,size_t);

/* Compare the same source window with both the retained bytes and the
 * committed image. Reuse the scratch buffer only after its bytes match. */
static int check_value(importer *c,sfs_inode id,const char *name,size_t n,
                       uint64_t saved,size_t pos,const unsigned char *source,
                       unsigned char *scratch,size_t count,int comparing) {
    if (transfer(c,c->values,scratch,count,saved+pos,0)) return -1;
    if (memcmp(source,scratch,count)) return fail(c,"source-changed",ESTALE);
    if (comparing) {
        size_t got=0;
        enum sfs_status status=sfs_image_read_xattr(c->image,0,id,name,n,pos,scratch,count,
                                                    &got,&c->report->original);
        if (status==SFS_NOT_FOUND) return fail(c,"verification-mismatch",EIO);
        if (core(c,status)) return -1;
        if (got!=count || memcmp(source,scratch,count)) return fail(c,"verification-mismatch",EIO);
    }
    return 0;
}
typedef struct {
    importer *c;
    int fd;
    const char *name;
    size_t length, start, available, name_length;
    uint64_t saved;
    sfs_inode id;
    unsigned char *bytes;
} fork_reader;
static int fork_read(fork_reader *f,size_t pos,enum attribute_pass pass) {
    importer *c=f->c;
    unsigned char previous[FORK_WINDOW];
    if (poll(c)) return -1;
    size_t count=f->length-pos;
    if (count>FORK_WINDOW) count=FORK_WINDOW;
    ssize_t n=fgetxattr(f->fd,f->name,f->bytes,count,(uint32_t)pos,XATTR_SHOWCOMPRESSION);
    if (n!=(ssize_t)count) return fail(c,"source-changed",n<0 ? errno : ESTALE);
    if (pass==VALUE_CAPTURE) {
        if (transfer(c,c->values,f->bytes,count,f->saved+pos,1)) return -1;
    } else if (check_value(c,f->id,f->name,f->name_length,f->saved,pos,f->bytes,
                           previous,count,pass==VALUE_COMPARE)) return -1;
    f->start=pos; f->available=count;
    return 0;
}
static int fork_cell(void *context,size_t pos,uint8_t *data,size_t length) {
    fork_reader *f=context;
    if (pos==f->start+f->available && fork_read(f,pos,VALUE_LOAD)) return -1;
    if (pos<f->start || pos>f->start+f->available || length>f->start+f->available-pos)
        return fail(f->c,"verification-mismatch",EIO);
    memcpy(data,f->bytes+(pos-f->start),length);
    return 0;
}
typedef struct {
    sfs_load_tag items[SFS_LOAD_TAGS];
    size_t count;
} tag_buffer;
static int flush_tags(importer *c,const record *r,tag_buffer *tags) {
    if (!tags->count) return 0;
    enum sfs_status status=sfs_image_load_tags(c->image,r->inode,tags->items,tags->count,&c->report->original);
    tags->count=0;
    return core(c,status);
}
static int attribute_value(importer *c,int fd,const record *r,const char *name,size_t n,
                           uint64_t offset,size_t size,enum attribute_pass pass,tag_buffer *tags) {
    int capture=pass==VALUE_CAPTURE, importing=pass==VALUE_LOAD;
    if (importing && size>SFS_LOAD_TAG_BYTES && flush_tags(c,r,tags)) return -1;
    int positioned=0;
    if (size>FORK_WINDOW && size-1<=UINT32_MAX && !strcmp(name,"com.apple.ResourceFork")) {
        unsigned char tail;
        ssize_t probe=fgetxattr(fd,name,&tail,1,(uint32_t)(size-1),XATTR_SHOWCOMPRESSION);
        if (probe==1) positioned=1;
        else if (probe>=0 || (errno!=ERANGE && errno!=EINVAL && errno!=ENOTSUP))
            return fail(c,"source-changed",probe<0 ? errno : ESTALE);
    }
    size_t capacity=positioned ? FORK_WINDOW : size;
    unsigned char *value=malloc(capacity ? capacity : 1);
    if (!value) return fail(c,"io",ENOMEM);
    if (capacity>c->report->xattr_memory_high_water) c->report->xattr_memory_high_water=capacity;
    int failed=0;
    if (positioned) {
        fork_reader f={.c=c,.fd=fd,.name=name,.name_length=n,.length=size,
                       .saved=offset,.bytes=value,.id=r->inode};
        if (importing) {
            failed=core(c,sfs_image_load_xattr(c->image,r->inode,name,n,size,fork_cell,&f,&c->report->original));
        } else {
            for (size_t pos=0;pos<size;pos+=f.available)
                if (fork_read(&f,pos,pass)) { failed=1; break; }
        }
        if (!failed) {
            ssize_t current=fgetxattr(fd,name,NULL,0,0,XATTR_SHOWCOMPRESSION);
            if (current!=(ssize_t)size) failed=fail(c,"source-changed",current<0 ? errno : ESTALE);
        }
    } else {
        ssize_t got=fgetxattr(fd,name,value,size,0,XATTR_SHOWCOMPRESSION);
        if (got!=(ssize_t)size) failed=fail(c,"source-changed",got<0 ? errno : ESTALE);
        else if (capture) failed=transfer(c,c->values,value,size,offset,1);
        else {
            unsigned char block[65536];
            for (size_t pos=0;pos<size;) {
                size_t take=size-pos>sizeof(block) ? sizeof(block) : size-pos;
                if (check_value(c,r->inode,name,n,offset,pos,value+pos,block,take,pass==VALUE_COMPARE)) {
                    failed=1; break;
                }
                pos+=take;
            }
        }
        if (!failed && importing) {
            if (size<=SFS_LOAD_TAG_BYTES) {
                sfs_load_tag *tag=tags->items+tags->count++;
                tag->name=name; tag->name_length=n; tag->size=size;
                memcpy(tag->bytes,value,size);
                if (tags->count==SFS_LOAD_TAGS) failed=flush_tags(c,r,tags);
            } else failed=core(c,sfs_image_set_xattr(c->image,r->inode,name,n,value,size,&c->report->original));
        }
    }
    free(value);
    return failed ? -1 : 0;
}
static int attributes(importer *c,int fd,record *r,enum attribute_pass pass) {
    int capture=pass==VALUE_CAPTURE;
    ssize_t length=flistxattr(fd,NULL,0,XATTR_SHOWCOMPRESSION);
    if (length < 0) return fail(c,"io",errno);
    if (!length) {
        if (capture) r->attributes=r->attributes_end=c->value_end;
        else if (r->attributes!=r->attributes_end) return fail(c,"source-changed",ESTALE);
        /* Repeat the list query even when there was no payload to copy. */
        ssize_t again=flistxattr(fd,NULL,0,XATTR_SHOWCOMPRESSION);
        if (again) return fail(c,"source-changed",again<0 ? errno : ESTALE);
        return pass==VALUE_COMPARE ? verify_attribute_names(c,r,NULL,0) : 0;
    }
    size_t mapped=(size_t)length;
    if (c->scratch) {
        /* This file also holds directory runs. Only extend it for the mapping. */
        struct stat st;
        if (fstat(c->names,&st)) return fail(c,"io",errno);
        if (st.st_size<length && transfer(c,c->names,"",1,mapped-1,1)) return -1;
    } else if (ftruncate(c->names,(off_t)mapped)) return fail(c,"io",errno);
    char *names=mmap(NULL,mapped,PROT_READ|PROT_WRITE,MAP_SHARED,c->names,0);
    if (names==MAP_FAILED) return fail(c,"io",errno);
    if (mapped>c->report->xattr_names_scratch_high_water) c->report->xattr_names_scratch_high_water=mapped;
    int failed=0;
    if (flistxattr(fd,names,(size_t)length,XATTR_SHOWCOMPRESSION)!=length) { fail(c,"source-changed",errno ? errno : ESTALE); failed=1; goto done; }
    expected_attribute expected[ATTRIBUTE_RUN];
    tag_buffer tags;
    tags.count=0;
    size_t count=0;
    uint64_t offset=capture ? c->value_end : r->attributes;
    if (capture) r->attributes=offset;
    for (size_t at=0; at<(size_t)length;) {
        char *name=names+at; size_t n=strnlen(name,(size_t)length-at);
        if (!n || n>255 || n==(size_t)length-at) { fail(c,"representation-limit",EOVERFLOW); failed=1; break; }
        if (!strcmp(name,"com.apple.decmpfs")) {
            fail(c,"unsupported-metadata",ENOTSUP); failed=1; break;
        }
        ssize_t size=fgetxattr(fd,name,NULL,0,0,XATTR_SHOWCOMPRESSION);
        if (size<0) { fail(c,"io",errno); failed=1; break; }
        if ((uint64_t)size>SFS_FILE_MAX || (uint64_t)size>SIZE_MAX || (uint64_t)size>SSIZE_MAX) { fail(c,"representation-limit",EOVERFLOW); failed=1; break; }
        attribute a={.length=(uint64_t)size,.name_length=(uint32_t)n};
        if (capture) {
            if (transfer(c,c->values,&a,sizeof(a),offset,1) || add_size(c,offset,sizeof(a),&offset) ||
                transfer(c,c->values,name,n,offset,1) || add_size(c,offset,n,&offset)) { failed=1; break; }
        } else {
            attribute saved; char saved_name[256];
            if (transfer(c,c->values,&saved,sizeof(saved),offset,0) || add_size(c,offset,sizeof(saved),&offset) ||
                saved.name_length!=n || saved.length!=(uint64_t)size || transfer(c,c->values,saved_name,n,offset,0) ||
                memcmp(name,saved_name,n) || add_size(c,offset,n,&offset)) { fail(c,"source-changed",ESTALE); failed=1; }
        }
        uint64_t end;
        if (failed || add_size(c,offset,(uint64_t)size,&end) ||
            attribute_value(c,fd,r,name,n,offset,(size_t)size,pass,&tags)) { failed=1; break; }
        if (pass==VALUE_COMPARE && count<ATTRIBUTE_RUN)
            expected[count]=(expected_attribute){name,n,(uint64_t)size};
        ++count;
        offset=end; at+=n+1;
    }
    if (!failed && capture) { c->value_end=offset; r->attributes_end=offset; }
    if (!failed && !capture && offset!=r->attributes_end) { fail(c,"source-changed",ESTALE); failed=1; }
    /* The tag names point into the first, still unmodified list mapping. */
    if (!failed && pass==VALUE_LOAD && flush_tags(c,r,&tags)) failed=1;
    if (!failed && pass==VALUE_COMPARE && verify_attribute_names(c,r,expected,count)) failed=1;
    if (!failed) {
        unsigned char before[32],after[32];
        if (names_digest(c,names,(size_t)length,before)) { failed=1; goto done; }
        if (flistxattr(fd,names,(size_t)length,XATTR_SHOWCOMPRESSION)!=length) { fail(c,"source-changed",errno ? errno : ESTALE); failed=1; }
        else { if (names_digest(c,names,(size_t)length,after)) { failed=1; goto done; } if (memcmp(before,after,32)) { fail(c,"source-changed",ESTALE); failed=1; } }
    }
done:
    if (munmap(names,mapped)) { if (!c->report->cleanup_error) c->report->cleanup_error=errno; fail(c,"io",errno); failed=1; }
    return failed ? -1 : 0;
}
/* One checked interpretation of SEEK_DATA/SEEK_HOLE for both capture and
 * verification. A filesystem that reports the entire file as data takes
 * the dense path. Never infer a hole from zero contents or st_blocks. */
static int next_range(importer *c,int fd,uint64_t pos,uint64_t size,range *area) {
    if (pos>=size) return 0;
    if (poll(c)) return -1;
    errno=0; off_t data=lseek(fd,(off_t)pos,SEEK_DATA);
    if (data<0 && errno==ENXIO) return 0;
    if (data<0) return fail(c,"unsupported-sparse-layout",errno);
    off_t hole=lseek(fd,data,SEEK_HOLE);
    if (hole<0) return fail(c,"unsupported-sparse-layout",errno);
    if ((uint64_t)data<pos || (uint64_t)data>=size || hole<=data || (uint64_t)hole>size ||
        (uint64_t)data % CELL || ((uint64_t)hole!=size && (uint64_t)hole % CELL))
        return fail(c,"unsupported-sparse-layout",ENOTSUP);
    *area=(range){(uint64_t)data,(uint64_t)hole};
    return 1;
}
static int capture_ranges(importer *c,int fd,record *r) {
    uint64_t pos=0;
    r->ranges=c->range_end; r->range_count=0;
    range area; int found;
    while ((found=next_range(c,fd,pos,(uint64_t)r->captured.st_size,&area))>0) {
        if (transfer(c,c->ranges,&area,sizeof(area),c->range_end,1) ||
            add_size(c,c->range_end,sizeof(area),&c->range_end)) return -1;
        r->range_count++; pos=area.end;
    }
    return found;
}
/* Use one 64 KiB page for small directories. A bounded, optional pool
 * packs common wider directories by actual name length. If either bound
 * is reached, continue the same scan using sorted runs on scratch disk. */
enum { NAME_PAGE = 256, INPUT_RUN = NAME_PAGE / 4, POOL_NAMES = 4096, POOL_BYTES = 160 * 1024 };
typedef char raw_name[256];
typedef struct {
    /* Build the pointer index only after the directory fits in the pool.
     * Until then the page is available for an allocation-free spill. */
    union { raw_name names[NAME_PAGE]; char *items[POOL_NAMES]; };
    uint64_t count, source;
    int packed;
    size_t used;
} directory_names;
typedef struct { uint64_t at, end; unsigned next, used; raw_name *buffer; } name_run;

static int name_order(const void *a,const void *b) { return memcmp(a,b,sizeof(raw_name)); }
static int name_io(importer *c,raw_name *buffer,unsigned count,uint64_t at,int writing) {
    if (at>(uint64_t)INT64_MAX/sizeof(raw_name)-count) return fail(c,"representation-limit",EOVERFLOW);
    return transfer(c,c->names,buffer,count*sizeof(raw_name),at*sizeof(raw_name),writing);
}
static int refill(importer *c,name_run *run) {
    if (run->next!=run->used || run->at==run->end) return 0;
    uint64_t left=run->end-run->at;
    run->next=0; run->used=left<INPUT_RUN ? (unsigned)left : INPUT_RUN;
    if (name_io(c,run->buffer,run->used,run->at,0)) return -1;
    run->at+=run->used;
    return 0;
}
static int merge_names(importer *c,directory_names *list) {
    uint64_t count=list->count;
    if (count>(uint64_t)INT64_MAX/(2*sizeof(raw_name))) return fail(c,"representation-limit",EOVERFLOW);
    uint64_t scratch=count*2*sizeof(raw_name);
    if (scratch>c->directory_scratch) c->directory_scratch=scratch;
    raw_name *output=list->names+2*INPUT_RUN;
    for (uint64_t width=NAME_PAGE;width<count;width*=2) {
        uint64_t dest=count-list->source;
        for (uint64_t start=0;start<count;start+=2*width) {
            uint64_t mid=start+width<count ? start+width : count;
            uint64_t end=mid+width<count ? mid+width : count;
            name_run a={.at=list->source+start,.end=list->source+mid,.buffer=list->names};
            name_run b={.at=list->source+mid,.end=list->source+end,.buffer=list->names+INPUT_RUN};
            unsigned used=0;
            for (uint64_t i=start;i<end;i++) {
                if (refill(c,&a) || refill(c,&b)) return -1;
                name_run *take=b.next==b.used || (a.next<a.used && name_order(a.buffer[a.next],b.buffer[b.next])<0) ? &a : &b;
                memcpy(output[used++],take->buffer[take->next++],sizeof(raw_name));
                if (used==2*INPUT_RUN || i+1==end) {
                    if (name_io(c,output,used,dest+i+1-used,1)) return -1;
                    used=0;
                }
            }
        }
        list->source=dest;
    }
    return 0;
}
static int packed_order(const void *a,const void *b) {
    return strcmp(*(char *const *)a,*(char *const *)b);
}
static int push_name(importer *c,directory_names *list,uint64_t index,const char *name) {
    unsigned slot=(unsigned)(index%NAME_PAGE);
    if (index && !slot) {
        qsort(list->names,NAME_PAGE,sizeof(raw_name),name_order);
        if (name_io(c,list->names,NAME_PAGE,index-NAME_PAGE,1)) return -1;
    }
    memset(list->names[slot],0,sizeof(raw_name));
    memcpy(list->names[slot],name,strlen(name));
    return 0;
}
/* The text is contiguous and remains in enumeration order until sorting.
 * Keep the old allocation intact if growth fails so every name can spill.
 * Above 64 KiB grow directly to the bound, limiting overlap to 224 KiB. */
static int name_space(importer *c,size_t keep,size_t need) {
    if (need<=c->pool_bytes) return 1;
    size_t capacity=4096;
    while (capacity<need && capacity<65536) capacity*=2;
    if (capacity<need) capacity=POOL_BYTES;
    char *pool=malloc(capacity);
    if (!pool) return 0;
    if (keep) memcpy(pool,c->pool,keep);
    free(c->pool);
    c->pool=pool;
    c->pool_bytes=capacity;
    return 1;
}
static int remember_name(importer *c,directory_names *list,const char *name,size_t bytes) {
    if (list->count<NAME_PAGE) {
        list->used+=bytes;
    } else if (list->count==NAME_PAGE && name_space(c,0,list->used+bytes)) {
        char *p=c->pool;
        for (unsigned i=0;i<NAME_PAGE;++i) {
            size_t n=strlen(list->names[i])+1;
            memcpy(p,list->names[i],n);
            p+=n;
        }
        list->packed=1;
    }
    if (list->packed) {
        if (list->count<POOL_NAMES && bytes<=POOL_BYTES-list->used &&
            name_space(c,list->used,list->used+bytes)) {
            memcpy(c->pool+list->used,name,bytes);
            list->used+=bytes;
            return 0;
        }
        const char *p=c->pool;
        for (unsigned i=0;i<list->count;++i) {
            if (push_name(c,list,i,p)) return -1;
            p+=strlen(p)+1;
        }
        list->packed=0;
    }
    return push_name(c,list,list->count,name);
}
static int list_directory(importer *c,int fd,directory_names *list) {
    int duplicate=openat(fd,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (duplicate<0) return fail(c,"io",errno);
    DIR *dir=fdopendir(duplicate);
    if (!dir) { int error=errno; close_fd(c,duplicate); return fail(c,"io",error); }
    list->count=list->source=list->used=0;
    list->packed=0;
    for (;;) {
        if (poll(c)) break;
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) fail(c,"io",errno); break; }
        const char *name=entry->d_name;
        if (!strcmp(name,".") || !strcmp(name,"..")) continue;
        size_t n=strlen(name);
        if (!n || n>255 || strchr(name,'/')) { fail(c,"representation-limit",EOVERFLOW); break; }
        if (remember_name(c,list,name,n+1)) break;
        list->count++;
    }
    if (closedir(dir)) {
        int error=errno;
        if (!c->report->cleanup_error) c->report->cleanup_error=error;
        fail(c,"io",error);
    }
    if (c->report->reason) return -1;
    if (list->packed) {
        char *p=c->pool;
        for (size_t i=0;i<list->count;++i) {
            list->items[i]=p;
            p+=strlen(p)+1;
        }
        qsort(list->items,(size_t)list->count,sizeof(char *),packed_order);
        return 0;
    }
    unsigned used=list->count ? (unsigned)((list->count-1)%NAME_PAGE)+1 : 0;
    qsort(list->names,used,sizeof(raw_name),name_order);
    if (list->count<=NAME_PAGE) return 0;
    if (name_io(c,list->names,used,list->count-used,1)) return -1;
    return merge_names(c,list);
}
/* Calls are sequential. Copy each name out before loading the next page. */
static int listed_name(importer *c,directory_names *list,uint64_t at,raw_name previous) {
    if (poll(c)) return -1;
    if (!list->packed && list->count>NAME_PAGE && !(at%NAME_PAGE)) {
        uint64_t left=list->count-at;
        if (name_io(c,list->names,left<NAME_PAGE ? (unsigned)left : NAME_PAGE,list->source+at,0)) return -1;
    }
    const char *name=list->packed ? list->items[at] : list->names[at%NAME_PAGE];
    size_t length=strnlen(name,sizeof(raw_name));
    if (!length || length==sizeof(raw_name) || strchr(name,'/') ||
        !strcmp(name,".") || !strcmp(name,"..") || strcmp(name,previous)<=0)
        return fail(c,"source-changed",ESTALE);
    memcpy(previous,name,length+1);
    return 0;
}
static int read_target(importer *,const record *,char [4097],size_t *);
/* Link counts and the depth budget are final. Reuse the identity table
 * and the now-unused depth field to thread aliases in namespace order.
 * Distinct-file imports need no additional pass or scratch space. */
static int chain_aliases(importer *c) {
    for (uint64_t i=c->count;i;) {
        record r;
        c->current=--i;
        if (poll(c) || get_record(c,i,&r)) return -1;
        if (S_ISDIR(r.captured.st_mode) || r.captured.st_nlink==1) continue;
        identity_slot *slot=identity_find(c,c->identities,c->identity_capacity,
                                         (uint64_t)r.captured.st_dev,(uint64_t)r.captured.st_ino);
        if (!slot) return -1;
        if (!slot->state || slot->state<=i) return fail(c,"source-changed",ESTALE);
        r.next_alias=slot->state;
        slot->state=i;
        if (put_record(c,i,&r)) return -1;
    }
    return 0;
}
static int inventory(importer *c) {
    record root={.parent=NONE,.first=0};
    if (fstat(c->root,&root.captured)) return fail(c,"io",errno);
    if (supported_stat(c,&root.captured) || put_record(c,0,&root)) return -1;
    c->source_root=root;
    c->count=1;
    if (identity_capture(c,0,&root)) return -1;
    uint64_t next_inode=2;
    for (uint64_t i=0;i<c->count;i++) {
        c->current=i; record r; if (get_record(c,i,&r)) return -1;
        if (r.first==i) r.inode=next_inode++;
        else {
            record owner;
            if (r.first>=i || get_record(c,r.first,&owner)) return fail(c,"source-changed",ESTALE);
            r.inode=owner.inode;
        }
        int fd=open_record(c,i,&r); if (fd<0) return -1;
        int failed=empty_acl(c,fd) || attributes(c,fd,&r,VALUE_CAPTURE);
        if (!failed && r.attributes!=r.attributes_end) c->has_attributes=1;
        if (!failed && S_ISREG(r.captured.st_mode)) failed=capture_ranges(c,fd,&r);
        if (!failed && S_ISLNK(r.captured.st_mode)) {
            char target[4097]; size_t n=0;
            failed=read_target(c,&r,target,&n);
            /* Preserve exact target bytes; validate resolution after inventory. */
            if (!failed) { uint64_t end; r.ranges=c->value_end; r.range_count=(uint64_t)n;
                failed=transfer(c,c->values,target,(size_t)n,c->value_end,1) || add_size(c,c->value_end,(uint64_t)n,&end);
                if (!failed) c->value_end=end;
            }
        }
        if (!failed && S_ISDIR(r.captured.st_mode)) {
            directory_names list; raw_name name={0};
            failed=list_directory(c,fd,&list);
            r.child_start=c->count;
            for (uint64_t j=0;!failed && j<list.count;j++) {
                if (listed_name(c,&list,j,name)) { failed=1; break; }
                if (i && !strcmp(name,".git")) { failed=fail(c,"unsafe-path",EINVAL); break; }
                record child={.parent=i,.depth=r.depth+1,.first=c->count,.length=(uint32_t)strlen(name)};
                memcpy(child.name,name,child.length+1);
                if (fstatat(fd,name,&child.captured,AT_SYMLINK_NOFOLLOW)) { failed=fail(c,"io",errno); break; }
                if (put_record(c,c->count,&child)) { failed=1; break; }
                uint64_t child_index=c->count++; c->current=child_index;
                if (supported_stat(c,&child.captured)) { failed=1; break; }
                failed=identity_capture(c,child_index,&child);
                /* The initial record also supports failure-path reporting.
                 * Only a previously captured inode changes it here. */
                if (failed || (child.first!=child_index && put_record(c,child_index,&child))) { failed=1; break; }
                c->current=i;
            }
            r.child_count=c->count-r.child_start;
        }
        if (!failed) failed=put_record(c,i,&r);
        if (!failed) failed=check_fd(c,fd,&r);
        if (close_fd(c,fd)) failed=1;
        if (failed) return -1;
    }
    if (reconcile_links(c)) return -1;
    c->report->entries=c->count;
    c->unique=c->identity_used;
    if (next_inode!=c->unique+2) return fail(c,"source-changed",ESTALE);
    if (c->unique!=c->count && chain_aliases(c)) return -1;
    /* All link counts have been reconciled. Population, comparison and
     * verification use only the retained records from this point on. */
    free(c->identities); c->identities=NULL;
    c->identity_capacity=c->identity_used=0;
    uint64_t bytes;
    uint64_t names=c->report->xattr_names_scratch_high_water;
    if (c->directory_scratch>names) names=c->directory_scratch;
    if (add_size(c,c->count*sizeof(record),c->value_end,&bytes) || add_size(c,bytes,c->range_end,&bytes) || add_size(c,bytes,names,&bytes)) return -1;
    c->report->scratch_bytes=bytes;
    return 0;
}
/* Breadth-first capture appends each directory's sorted children together.
 * The slice belongs to this parent even when siblings share a file inode. */
static int child_bounds(importer *c,uint64_t index,const record *parent) {
    if (!S_ISDIR(parent->captured.st_mode) || parent->child_start<=index ||
        parent->child_start>c->count || parent->child_count>c->count-parent->child_start)
        return fail(c,"source-changed",ESTALE);
    return 0;
}
static int child_named(importer *c,uint64_t index,const char *name,size_t length,uint64_t *child,record *out) {
    record parent;
    if (get_record(c,index,&parent) || child_bounds(c,index,&parent)) return -1;
    *child=NONE;
    uint64_t lo=parent.child_start,hi=lo+parent.child_count;
    while (lo<hi) {
        uint64_t mid=lo+(hi-lo)/2;
        if (get_record(c,mid,out)) return -1;
        if (out->parent!=index || !out->length || out->length>255) return fail(c,"source-changed",ESTALE);
        int cmp=memcmp(out->name,name,out->length<length ? out->length : length);
        if (!cmp && out->length==length) { *child=mid; return 0; }
        if (cmp<0 || (!cmp && out->length<length)) lo=mid+1;
        else hi=mid;
    }
    return 0;
}
/* Resolve relative link targets in the captured namespace. No target is opened
 * through the host filesystem, and every intermediate component must be an
 * inventoried directory or link while present. Missing components remain
 * lexical, matching Store validation of contained dangling targets. */
static int validate_link(importer *c,const record *link) {
    long limit=sysconf(_SC_SYMLOOP_MAX);
    if (limit<=0) return fail(c,"unsupported-metadata",errno ? errno : ENOTSUP);
    size_t length=(size_t)link->range_count;
    char *pending=malloc(length+1);
    if (!pending) return fail(c,"io",ENOMEM);
    if (transfer(c,c->values,pending,length,link->ranges,0)) { free(pending); return -1; }
    pending[length]=0; uint64_t parent=link->parent, missing_depth=0; long followed=1; int failed=0;
    while (*pending && !failed) {
        char *slash=strchr(pending,'/'); size_t n=slash ? (size_t)(slash-pending) : strlen(pending);
        char *rest=slash ? slash+1 : pending+n;
        if (!n || (n==1 && pending[0]=='.')) { memmove(pending,rest,strlen(rest)+1); continue; }
        if (n==2 && pending[0]=='.' && pending[1]=='.') {
            if (missing_depth) { missing_depth--; memmove(pending,rest,strlen(rest)+1); continue; }
            record node;
            if (!parent || get_record(c,parent,&node)) { failed=fail(c,"unsafe-path",EINVAL); break; }
            parent=node.parent; memmove(pending,rest,strlen(rest)+1); continue;
        }
        if (missing_depth) {
            if (missing_depth==UINT64_MAX) { failed=fail(c,"representation-limit",EOVERFLOW); break; }
            missing_depth++; memmove(pending,rest,strlen(rest)+1); continue;
        }
        uint64_t child; record node;
        if (child_named(c,parent,pending,n,&child,&node)) { failed=1; break; }
        if (child==NONE) { missing_depth=1; memmove(pending,rest,strlen(rest)+1); continue; }
        if (S_ISLNK(node.captured.st_mode)) {
            if (followed++>=limit) { failed=fail(c,"unsafe-path",ELOOP); break; }
            size_t tail=strlen(rest);
            if (node.range_count>SIZE_MAX-tail-2) { failed=fail(c,"representation-limit",EOVERFLOW); break; }
            size_t total=(size_t)node.range_count+(tail ? tail+1 : 0);
            char *next=malloc(total+1);
            if (!next) { failed=fail(c,"io",ENOMEM); break; }
            if (transfer(c,c->values,next,(size_t)node.range_count,node.ranges,0)) { free(next); failed=1; break; }
            size_t end=(size_t)node.range_count;
            if (tail) { next[end++]='/'; memcpy(next+end,rest,tail); end+=tail; }
            next[end]=0; free(pending); pending=next;
        } else {
            if (*rest && !S_ISDIR(node.captured.st_mode)) missing_depth=1;
            else parent=child;
            memmove(pending,rest,strlen(rest)+1);
        }
    }
    free(pending); return failed ? -1 : 0;
}
static int validate_links(importer *c) {
    for (uint64_t i=0;i<c->count;i++) {
        c->current=i; record r; if (get_record(c,i,&r)) return -1;
        if (S_ISLNK(r.captured.st_mode) && validate_link(c,&r)) return -1;
    }
    return 0;
}
static int named_directories(importer *c) {
    int source=open_absolute(c,c->options->source);
    if (source<0) return -1;
    int destination=open_absolute(c,c->options->destination),failed=destination<0;
    if (!failed) failed=identity_fd(c,source,c->options->source_identity,0) || identity_fd(c,destination,c->options->destination_identity,1);
    if (close_fd(c,source)) failed=1;
    if (close_fd(c,destination)) failed=1;
    return failed ? -1 : 0;
}
static sfs_timestamp timestamp(struct timespec t) { return (sfs_timestamp){.seconds=t.tv_sec,.nanoseconds=(uint32_t)t.tv_nsec}; }
static sfs_metadata_initial initial(const record *r) {
    return (sfs_metadata_initial){.mode=r->captured.st_mode,.uid=r->captured.st_uid,.gid=r->captured.st_gid,
        .flags=r->captured.st_flags,.restore=7,.birth=timestamp(r->captured.st_birthtimespec),
        .access=timestamp(r->captured.st_atimespec),.modification=timestamp(r->captured.st_mtimespec)};
}
static int core(importer *c,enum sfs_status status) { return status==SFS_OK ? 0 : fail(c,status==SFS_INCOMPLETE ? "verification-incomplete" : status==SFS_LIMIT ? "capacity" : "core",0); }
/* The main stream visits every name. A second cursor follows a single
 * owner's aliases without opening their data or buffering a directory. */
typedef struct {
    importer *c;
    record item;
    int fd;
    uint64_t next, range_index, alias;
    range data;
} ordered_input;
static int load_cancelled(void *context) {
    ordered_input *input=context;
    return poll(input->c);
}
static int load_alias(void *context,sfs_inode *parent,uint8_t *name,size_t *length) {
    ordered_input *input=context;
    importer *c=input->c;
    uint64_t i=input->alias,owner=c->current;
    if (i<=owner || i>=c->count) return fail(c,"source-changed",ESTALE);
    c->current=i;
    record alias,directory;
    if (get_record(c,i,&alias)) return -1;
    if (alias.first!=owner || alias.inode!=input->item.inode || alias.parent>=i ||
        alias.next_alias<=i || !alias.length || alias.length>SFS_NAME_MAX)
        return fail(c,"source-changed",ESTALE);
    if (get_record(c,alias.parent,&directory)) return -1;
    *parent=directory.inode;
    *length=alias.length;
    memcpy(name,alias.name,*length);
    input->alias=alias.next_alias;
    c->current=owner;
    return 0;
}
static int load_entry(void *context,sfs_inode id,sfs_load_entry *out) {
    ordered_input *input=context;
    importer *c=input->c; record *r=&input->item;
    uint64_t i=c->current=input->next++;
    if (poll(c) || get_record(c,i,r)) return -1;
    if (r->first>i || (i && (r->parent>=i || !r->length || r->length>SFS_NAME_MAX)))
        return fail(c,"source-changed",ESTALE);
    out->parent=i ? r->parent+2 : SFS_ROOT_INODE;
    if (i && c->unique!=c->count) {
        record parent;
        if (get_record(c,r->parent,&parent)) return -1;
        out->parent=parent.inode;
    }
    input->fd=open_record(c,i,r);
    if (input->fd<0) return -1;
    out->length=i ? r->length : 4;
    memcpy(out->name,i ? r->name : "repo",out->length);
    input->alias=NONE;
    if (r->first!=i) {
        if (r->inode<2 || r->inode>=id) return fail(c,"source-changed",ESTALE);
        out->alias_of=r->inode;
        return 0;
    }
    if (r->inode!=id) return fail(c,"source-changed",ESTALE);
    out->kind=S_ISDIR(r->captured.st_mode) ? SFS_DIRECTORY :
              S_ISLNK(r->captured.st_mode) ? SFS_SYMLINK : SFS_FILE;
    if (out->kind!=SFS_DIRECTORY && r->captured.st_nlink>1) {
        out->extra_names=r->captured.st_nlink-1;
        input->alias=r->next_alias;
    }
    out->metadata=initial(r);
    input->range_index=0; input->data=(range){0};
    if (out->kind==SFS_DIRECTORY) return 0;
    out->size=(uint64_t)r->captured.st_size;
    if (out->kind==SFS_SYMLINK) {
        if (r->range_count!=out->size || !out->size || out->size>SFS_SYMLINK_MAX)
            return fail(c,"source-changed",ESTALE);
        out->blocks=1;
        return 0;
    }
    if (!S_ISREG(r->captured.st_mode) || r->ranges>c->range_end || r->range_count>(c->range_end-r->ranges)/sizeof(range))
        return fail(c,"source-changed",ESTALE);
    uint64_t end=0;
    for (uint64_t j=0;j<r->range_count;++j) {
        range area;
        if (transfer(c,c->ranges,&area,sizeof(area),r->ranges+j*sizeof(area),0)) return -1;
        if (area.start<end || area.start%CELL || area.end<=area.start || area.end>out->size ||
            (area.end!=out->size && area.end%CELL)) return fail(c,"source-changed",ESTALE);
        out->blocks+=(area.end-area.start)/CELL+!!(area.end%CELL);
        if (!j) { input->data=area; input->range_index=1; }
        end=area.end;
    }
    return 0;
}
static int load_data(void *context,uint64_t *offset,uint8_t *bytes,size_t capacity,size_t *length) {
    ordered_input *input=context; record *r=&input->item; range *d=&input->data;
    if (S_ISLNK(r->captured.st_mode)) {
        if (r->range_count>capacity) return fail(input->c,"source-changed",ESTALE);
        *offset=0; *length=(size_t)r->range_count;
        return transfer(input->c,input->c->values,bytes,*length,r->ranges,0);
    }
    if (d->start==d->end) {
        if (input->range_index>=r->range_count) return fail(input->c,"source-changed",ESTALE);
        if (transfer(input->c,input->c->ranges,d,sizeof(*d),r->ranges+input->range_index*sizeof(*d),0)) return -1;
        input->range_index++;
        if (d->start>=d->end || d->end>(uint64_t)r->captured.st_size) return fail(input->c,"source-changed",ESTALE);
    }
    *offset=d->start; *length=d->end-d->start>capacity ? capacity : (size_t)(d->end-d->start);
    if (transfer(input->c,input->fd,bytes,*length,*offset,0)) return -1;
    d->start+=*length;
    return 0;
}
static int load_finish(void *context) {
    ordered_input *input=context; importer *c=input->c; record *r=&input->item;
    if (input->alias!=NONE || (r->first==c->current && S_ISREG(r->captured.st_mode) &&
        (input->range_index!=r->range_count || input->data.start!=input->data.end)))
        return fail(c,"source-changed",ESTALE);
    /* Nonempty attributes are read and compared while being installed. */
    int failed=(r->attributes==r->attributes_end && attributes(c,input->fd,r,VALUE_RECHECK)) ||
        check_fd(c,input->fd,r);
    if (close_fd(c,input->fd)) failed=1;
    input->fd=-1;
    if (!failed) c->current=NONE;
    return failed ? -1 : 0;
}
static int populate_ordered(importer *c) {
    ordered_input input={.c=c,.fd=-1};
    const sfs_load_source source={.context=&input,.entry=load_entry,.data=load_data,
                                  .finish=load_finish,.cancelled=load_cancelled,
                                  .aliases=c->count-c->unique,.next_alias=load_alias};
    int failed=core(c,sfs_image_load_sorted(c->image,c->unique,&source,&c->report->original));
    if (close_fd(c,input.fd)) failed=1;
    return failed ? -1 : 0;
}
static int populate_extras(importer *c) {
    if (!c->has_attributes) return 0;
    for (uint64_t i=0;i<c->count;i++) {
        c->current=i;
        record r;
        if (poll(c) || get_record(c,i,&r)) return -1;
        if (r.first!=i || r.attributes==r.attributes_end) continue;
        int fd=open_record(c,i,&r); if (fd<0) return -1;
        int failed=attributes(c,fd,&r,VALUE_LOAD) || check_fd(c,fd,&r);
        if (close_fd(c,fd)) failed=1;
        if (failed) return -1;
    }
    return 0;
}
static int populate(importer *c) {
    c->current=NONE;
    if (core(c,sfs_image_begin(c->image,&c->report->original))) return -1;
    if (populate_ordered(c) || populate_extras(c)) return -1;
    c->current=NONE;
    enum sfs_status status=sfs_image_commit(c->image,&c->report->commit);
    c->report->original=c->report->commit;
    if (core(c,status)) return -1;
    c->report->import_committed=1; return 0;
}
static int verification_budget(importer *c) {
    if (c->options->verification_budget) {
        c->report->budget=*c->options->verification_budget;
        c->report->budget_explicit=1;
    } else {
        c->report->budget=sfs_import_default_budget(c->report->commit.physical_end,
            c->count,c->report->parent_steps,&c->report->budget_saturated);
    }
    c->report->budget.cancelled=c->options->cancelled;
    c->report->budget.context=c->options->context;
    return 0;
}
static int equal_time(sfs_timestamp a,struct timespec b) { return a.seconds==b.tv_sec && a.nanoseconds==(uint32_t)b.tv_nsec; }
static int attribute_order(const void *a,const void *b) {
    const expected_attribute *x=a,*y=b;
    int cmp=memcmp(x->name,y->name,x->length<y->length ? x->length : y->length);
    if (cmp) return cmp;
    return (x->length>y->length)-(x->length<y->length);
}
/* Very large name lists retain the bounded disk lookup. Payload bytes were
 * already compared in source order, including for the last partial window. */
static int match_saved_attribute(importer *c,const record *r,const sfs_xattr_entry *entry) {
    for (uint64_t offset=r->attributes;offset<r->attributes_end;) {
        attribute a; char name[255];
        if (transfer(c,c->values,&a,sizeof(a),offset,0) || add_size(c,offset,sizeof(a),&offset) ||
            !a.name_length || a.name_length>sizeof(name) || transfer(c,c->values,name,a.name_length,offset,0) ||
            add_size(c,offset,a.name_length,&offset) || add_size(c,offset,a.length,&offset) ||
            offset>r->attributes_end) return fail(c,"source-changed",ESTALE);
        if (a.name_length==entry->name_length && !memcmp(name,entry->name,a.name_length))
            return a.length==entry->size ? 0 : fail(c,"verification-mismatch",EIO);
    }
    return fail(c,"verification-mismatch",EIO);
}
static int verify_attribute_names(importer *c,const record *r,expected_attribute *expected,size_t count) {
    unsigned char after[255]; size_t after_length=0,seen=0;
    if (count>1 && count<=ATTRIBUTE_RUN) qsort(expected,count,sizeof(*expected),attribute_order);
    for (;;) {
        if (poll(c)) return -1;
        sfs_xattr_entry entry; int found=0;
        if (core(c,sfs_image_next_xattr(c->image,0,c->report->commit.generation,c->report->commit.root_digest,r->inode,
            after_length ? after : NULL,after_length,&entry,&found,&c->report->original))) return -1;
        if (!found) break;
        if (seen==count) return fail(c,"verification-mismatch",EIO);
        if (count<=ATTRIBUTE_RUN) {
            const expected_attribute *item=&expected[seen];
            if (item->length!=entry.name_length || item->size!=entry.size ||
                memcmp(item->name,entry.name,item->length)) return fail(c,"verification-mismatch",EIO);
        } else if (match_saved_attribute(c,r,&entry)) return -1;
        memcpy(after,entry.name,entry.name_length); after_length=entry.name_length; seen++;
    }
    return seen==count ? 0 : fail(c,"verification-mismatch",EIO);
}
static int verify_directory(importer *c,uint64_t index,int fd,const record *r) {
    directory_names list; raw_name name={0};
    if (child_bounds(c,index,r) || list_directory(c,fd,&list)) return -1;
    if (list.count!=r->child_count) return fail(c,"source-changed",ESTALE);
    sfs_cookie cookie={0}; sfs_entry entry; int found;
    for (uint64_t j=0;j<list.count;j++) {
        record child;
        if (listed_name(c,&list,j,name) || get_record(c,r->child_start+j,&child)) return -1;
        if (child.parent!=index || child.length!=strlen(name) || memcmp(child.name,name,child.length))
            return fail(c,"source-changed",ESTALE);
        struct stat st;
        if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)) return fail(c,"io",errno);
        if (!stable_stat(&child.captured,&st)) return fail(c,"source-changed",ESTALE);
        if (core(c,sfs_image_next(c->image,0,r->inode,&cookie,&entry,&found,&c->report->original))) return -1;
        if (!found || child.length!=entry.name_length || memcmp(child.name,entry.name,child.length) ||
            child.inode!=entry.inode) return fail(c,"verification-mismatch",EIO);
    }
    if (core(c,sfs_image_next(c->image,0,r->inode,&cookie,&entry,&found,&c->report->original))) return -1;
    return found ? fail(c,"verification-mismatch",EIO) : 0;
}
static int read_target(importer *c,const record *r,char target[4097],size_t *length) {
    int parent=open_record(c,r->parent,NULL);
    if (parent<0) return -1;
    struct stat before,after; int failed=0;
    if (fstatat(parent,r->name,&before,AT_SYMLINK_NOFOLLOW)) failed=fail(c,"io",errno);
    if (!failed && !stable_stat(&r->captured,&before)) failed=fail(c,"source-changed",ESTALE);
    ssize_t n=-1;
    if (!failed) { n=readlinkat(parent,r->name,target,4097); if (n<0) failed=fail(c,"io",errno); }
    if (!failed && (fstatat(parent,r->name,&after,AT_SYMLINK_NOFOLLOW) || !stable_stat(&r->captured,&after))) failed=fail(c,"source-changed",ESTALE);
    if (!failed && (!n || n>4096 || target[0]=='/' || memchr(target,0,(size_t)n))) failed=fail(c,"unsafe-path",EINVAL);
    if (close_fd(c,parent)) failed=1;
    if (!failed) *length=(size_t)n;
    return failed ? -1 : 0;
}
static int verify_file(importer *c,int fd,const record *r,uint64_t referenced) {
    /* EOF already matches. Compare the observed ranges to the inventory,
     * every data byte to the image, and every mapped position to the observed
     * ranges. Exhausting both maps proves both complements consist of holes. */
    uint64_t pos=0,offset=r->ranges,count=0,seek=0,actual=0,mapped=0;
    unsigned char host[65536],stored[65536];
    range area; int present;
    while ((present=next_range(c,fd,pos,(uint64_t)r->captured.st_size,&area))>0) {
        range saved;
        if (count>=r->range_count || transfer(c,c->ranges,&saved,sizeof(saved),offset,0) ||
            saved.start!=area.start || saved.end!=area.end) return fail(c,"source-changed",ESTALE);
        if (add_size(c,offset,sizeof(saved),&offset)) return -1;
        count++; pos=area.end;
        for (uint64_t at=area.start;at<area.end;) {
            size_t n=area.end-at>sizeof(host) ? sizeof(host) : (size_t)(area.end-at),got=0;
            if (transfer(c,fd,host,n,at,0) || core(c,sfs_image_read(c->image,0,r->inode,at,stored,n,&got,&c->report->original))) return -1;
            if (got!=n || memcmp(host,stored,n)) return fail(c,"verification-mismatch",EIO);
            at+=n;
        }
        /* The successor proves the entire preceding gap and the first
         * mapping. The first hole search checks every following row of the
         * run using one budgeted cursor. The next successor (including the
         * final one below) rejects any mappings beyond this host range. */
        uint64_t first=area.start/CELL,end=area.end/CELL+!!(area.end%CELL);
        int found=0;
        if (core(c,sfs_image_next_mapped_block(c->image,0,c->report->commit.generation,c->report->commit.root_digest,
            r->inode,seek,&c->report->budget,&actual,&found,&c->report->original))) return -1;
        if (!found || actual!=first) return fail(c,"verification-mismatch",EIO);
        if (end-first>1) {
            if (core(c,sfs_image_seek_region(c->image,0,c->report->commit.generation,c->report->commit.root_digest,
                r->inode,area.start,SFS_SEEK_HOLE,&c->report->budget,&actual,&found,&c->report->original))) return -1;
            if (!found || actual<area.end) return fail(c,"verification-mismatch",EIO);
        }
        if (end-first>(UINT64_MAX-mapped)/CELL) return fail(c,"representation-limit",EOVERFLOW);
        mapped+=(end-first)*CELL; seek=end;
    }
    if (present<0) return -1;
    if (count!=r->range_count) return fail(c,"source-changed",ESTALE);
    int found=0;
    if (core(c,sfs_image_next_mapped_block(c->image,0,c->report->commit.generation,c->report->commit.root_digest,
        r->inode,seek,&c->report->budget,&actual,&found,&c->report->original))) return -1;
    return found || mapped!=referenced ? fail(c,"verification-mismatch",EIO) : 0;
}
static int compare(importer *c) {
    for (uint64_t i=0;i<c->count;i++) {
        c->current=i; if (poll(c)) return -1;
        record r,parent; if (get_record(c,i,&r) || (i && get_record(c,r.parent,&parent))) return -1;
        int fd=open_record(c,i,&r); if (fd<0) return -1;
        sfs_entry entry; sfs_metadata_entry m;
        int failed=core(c,sfs_image_lookup(c->image,0,i ? parent.inode : SFS_ROOT_INODE,i ? r.name : "repo",i ? r.length : 4,&entry,&c->report->original));
        if (!failed && entry.inode!=r.inode) failed=fail(c,"verification-mismatch",EIO);
        if (!failed) failed=core(c,sfs_image_stat_metadata(c->image,0,r.inode,&m,&c->report->original));
        if (!failed && (m.mode!=(uint32_t)r.captured.st_mode || m.uid!=r.captured.st_uid || m.gid!=r.captured.st_gid ||
            m.flags!=r.captured.st_flags || !equal_time(m.birth,r.captured.st_birthtimespec) ||
            !equal_time(m.access,r.captured.st_atimespec) || !equal_time(m.modification,r.captured.st_mtimespec) ||
            m.link_count!=(S_ISDIR(r.captured.st_mode) ? 1 : (uint64_t)r.captured.st_nlink) ||
            (!S_ISDIR(r.captured.st_mode) && m.entry.size!=(uint64_t)r.captured.st_size))) failed=fail(c,"verification-mismatch",EIO);
        if (!failed) failed=empty_acl(c,fd) || attributes(c,fd,&r,VALUE_COMPARE);
        if (!failed && S_ISREG(r.captured.st_mode)) failed=verify_file(c,fd,&r,m.referenced_data_bytes);
        if (!failed && S_ISDIR(r.captured.st_mode)) failed=verify_directory(c,i,fd,&r);
        if (!failed && S_ISLNK(r.captured.st_mode)) {
            char target[4097],original[4096],stored[4096]; size_t length=0,got=0;
            failed=read_target(c,&r,target,&length) || transfer(c,c->values,original,(size_t)r.range_count,r.ranges,0) ||
                core(c,sfs_image_readlink(c->image,0,r.inode,stored,sizeof(stored),&got,&c->report->original));
            if (!failed && (length!=r.range_count || got!=length || memcmp(target,original,length) || memcmp(target,stored,length))) failed=fail(c,"verification-mismatch",EIO);
        }
        if (!failed) failed=check_fd(c,fd,&r);
        if (close_fd(c,fd)) failed=1;
        if (failed) return -1;
    }
    c->current=NONE;
    /* The synthetic root has exactly one child; it is not copied source data. */
    sfs_cookie cookie={0}; sfs_entry entry; int found=0; sfs_metadata_entry root;
    if (core(c,sfs_image_stat_metadata(c->image,0,SFS_ROOT_INODE,&root,&c->report->original)) ||
        root.mode!=(S_IFDIR|0700) || root.uid!=geteuid() || root.gid!=getegid() || root.flags ||
        core(c,sfs_image_next(c->image,0,SFS_ROOT_INODE,&cookie,&entry,&found,&c->report->original)) ||
        !found || entry.name_length!=4 || memcmp(entry.name,"repo",4) ||
        core(c,sfs_image_next(c->image,0,SFS_ROOT_INODE,&cookie,&entry,&found,&c->report->original)) || found)
        return fail(c,"verification-mismatch",EIO);
    return 0;
}
const char *const sfs_import_scratch_names[SFS_IMPORT_SCRATCH_FILES] = {
    "native-inventory", "native-values", "native-ranges", "native-xattr-names"
};
static int same_directory(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}
/* Both layouts retain the original parents. Reopening the named endpoints
 * alone would miss a repo moved into a replacement input directory. */
static int import_directories(importer *c) {
    const sfs_import_options *o=c->options;
    const sfs_import_scratch *s=c->scratch;
    struct stat input,stage,repo_parent,input_parent,destination_parent;
    if (identity_fd(c,c->root,o->source_identity,0) || identity_fd(c,c->destination,o->destination_identity,1)) return -1;
    if (fstat(c->input,&input) || fstat(c->stage,&stage) ||
        fstatat(c->root,"..",&repo_parent,AT_SYMLINK_NOFOLLOW) ||
        fstatat(c->input,"..",&input_parent,AT_SYMLINK_NOFOLLOW) ||
        fstatat(c->destination,"..",&destination_parent,AT_SYMLINK_NOFOLLOW))
        return fail(c,"io",errno);
    if (!private_directory(&input) || !private_directory(&stage) ||
        !same_directory(&input,&repo_parent) || !same_directory(&stage,&input_parent) ||
        !same_directory(&stage,&destination_parent) ||
        (uint64_t)input.st_ino==o->destination_identity[1] || o->source_identity[1]==o->destination_identity[1])
        return fail(c,"unsafe-path",ESTALE);
    if (s && ((uint64_t)input.st_dev!=s->parent[0] || (uint64_t)input.st_ino!=s->parent[1] ||
        s->repository[0]!=o->source_identity[0] || s->repository[1]!=o->source_identity[1] ||
        s->parent[0]!=s->repository[0] || s->parent[0]!=o->destination_identity[0] || input.st_dev!=stage.st_dev))
        return fail(c,"unsafe-path",ESTALE);
    if (empty_acl(c,c->stage) || empty_acl(c,c->destination)) return -1;
    return empty_acl(c,c->input);
}
static int scratch_stat(importer *c,const struct stat *st,const uint64_t pair[2],int empty) {
    if (!S_ISREG(st->st_mode) || st->st_uid!=geteuid() || (st->st_mode&07777)!=0600 ||
        st->st_nlink!=1 || (empty && st->st_size) || (uint64_t)st->st_dev!=c->scratch->parent[0] ||
        (uint64_t)st->st_dev!=pair[0] || (uint64_t)st->st_ino!=pair[1])
        return fail(c,"unsafe-path",ESTALE);
    return 0;
}
enum scratch_phase { SCRATCH_OPEN, SCRATCH_READY, SCRATCH_BEFORE, SCRATCH_AFTER, SCRATCH_RETURN };
static int scratch_files(importer *c,enum scratch_phase phase) {
    if (import_directories(c)) return -1;
    int *fds[]={&c->inventory,&c->values,&c->ranges,&c->names};
    if (!c->scratch) {
        if (phase!=SCRATCH_OPEN) return 0;
        for (unsigned i=0;i<SFS_IMPORT_SCRATCH_FILES;i++) {
            *fds[i]=openat(c->stage,sfs_import_scratch_names[i],O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
            if (*fds[i]<0) return fail(c,"io",errno);
        }
        return 0;
    }
    if (phase==SCRATCH_OPEN) {
        struct statfs fs;
        if (fstatfs(c->input,&fs)) return fail(c,"io",errno);
        if (!(fs.f_flags&MNT_LOCAL) || (fs.f_flags&MNT_RDONLY) || strcmp(fs.f_fstypename,"apfs"))
            return fail(c,"unsafe-path",ENOTSUP);
        struct stat existing;
        if (!fstatat(c->destination,"image.sfs",&existing,AT_SYMLINK_NOFOLLOW)) return fail(c,"unsafe-path",EEXIST);
        if (errno!=ENOENT) return fail(c,"io",errno);
    }
    for (unsigned i=0;i<SFS_IMPORT_SCRATCH_FILES;i++) {
        const char *name=sfs_import_scratch_names[i];
        const uint64_t *pair=c->scratch->files[i];
        struct stat named,held;
        for (unsigned j=0;j<i;j++)
            if (pair[1]==c->scratch->files[j][1]) return fail(c,"unsafe-path",EINVAL);
        if (fstatat(c->input,name,&named,AT_SYMLINK_NOFOLLOW)) return fail(c,"unsafe-path",errno);
        if (scratch_stat(c,&named,pair,phase<=SCRATCH_READY)) return -1;
        if (phase==SCRATCH_OPEN) {
            *fds[i]=openat(c->input,name,O_RDWR|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
            if (*fds[i]<0) return fail(c,"io",errno);
        }
        if (fstat(*fds[i],&held)) return fail(c,"io",errno);
        if (scratch_stat(c,&held,pair,phase<=SCRATCH_READY) || empty_acl(c,*fds[i])) return -1;
        /* The callback must not change even the contents of a retained inode. */
        if (phase==SCRATCH_BEFORE) c->before[i]=held;
        if (phase==SCRATCH_AFTER && !stable_stat(&c->before[i],&held)) return fail(c,"unsafe-path",ESTALE);
    }
    return 0;
}
static int setup(importer *c) {
    c->root=open_absolute(c,c->options->source); if (c->root<0) return -1;
    c->destination=open_absolute(c,c->options->destination); if (c->destination<0) return -1;
    if (identity_fd(c,c->root,c->options->source_identity,0) || identity_fd(c,c->destination,c->options->destination_identity,1)) return -1;
    c->stage=openat(c->destination,"..",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (c->stage<0) return fail(c,"io",errno);
    c->input=openat(c->root,"..",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (c->input<0) return fail(c,"io",errno);
    if (scratch_files(c,SCRATCH_OPEN) || named_directories(c)) return -1;
    return scratch_files(c,SCRATCH_READY);
}
static void observe(importer *c) {
    struct stat st;
    c->report->observed=0;
    c->report->observed_identity[0]=c->report->observed_identity[1]=0;
    if (!fstatat(c->destination,"image.sfs",&st,AT_SYMLINK_NOFOLLOW)) {
        c->report->observed=1; c->report->observed_identity[0]=(uint64_t)st.st_dev; c->report->observed_identity[1]=(uint64_t)st.st_ino;
    }
}
static int path_record(importer *c,uint64_t index,record *r) {
    if (index>=c->count || index>INT64_MAX/sizeof(*r)) return EINVAL;
    size_t got=0;
    while (got<sizeof(*r)) {
        ssize_t n=pread(c->inventory,(char *)r+got,sizeof(*r)-got,(off_t)(index*sizeof(*r)+got));
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return n<0 ? errno : EIO;
        got+=(size_t)n;
    }
    return 0;
}
/* Best-effort presentation only. The fixed carrier always keeps failed_record
 * and the retained inventory even when allocation of this path fails. */
static void failure_path(importer *c) {
    uint64_t index=c->report->failed_record;
    if (index==NONE || c->inventory<0 || index>=c->count) return;
    size_t length=0; int error=0; record r;
    for (uint64_t at=index;at;) {
        if ((error=path_record(c,at,&r))) break;
        if (r.parent>=at || r.length>255 || length>SIZE_MAX-r.length-1) { error=EOVERFLOW; break; }
        length+=r.length+1; at=r.parent;
    }
    if (error) { c->report->failure_path_error=error; return; }
    if (!length) length=1; else length--;
    char *path=malloc(length+1);
    if (!path) { c->report->failure_path_error=ENOMEM; return; }
    path[length]=0; size_t position=length;
    if (!index) path[0]='.';
    for (uint64_t at=index;at;) {
        if ((error=path_record(c,at,&r))) break;
        if (r.length>position) { error=EINVAL; break; }
        position-=r.length; memcpy(path+position,r.name,r.length); at=r.parent;
        if (at) { if (!position) { error=EINVAL; break; } path[--position]='/'; }
    }
    if (error) { free(path); c->report->failure_path_error=error; return; }
    c->report->failure_path=path; c->report->failure_path_length=length;
}
void sfs_native_import(const sfs_import_options *options,sfs_import_report *report) {
    sfs_native_import_with_scratch(options,NULL,report);
}
void sfs_native_import_with_scratch(const sfs_import_options *options,const sfs_import_scratch *scratch,sfs_import_report *report) {
    memset(report,0,sizeof(*report)); report->failed_record=NONE;
    /* Neither callback may redirect the import by editing the caller's
     * options, path buffers or verification limits. Keep the context live. */
    sfs_import_options fixed=*options;
    sfs_verify_budget budget;
    char local_paths[2*PATH_MAX], *paths=local_paths;
    options=&fixed;
    importer c={.options=options,.report=report,.root=-1,.destination=-1,.stage=-1,.input=-1,.inventory=-1,.values=-1,.ranges=-1,.names=-1,.current=NONE};
    sfs_import_scratch binding;
    if (scratch) { binding=*scratch; c.scratch=&binding; }
    if (options->verification_budget && (!options->verification_budget->raw_cells ||
        !options->verification_budget->metadata_read_bytes || !options->verification_budget->metadata_hash_bytes ||
        !options->verification_budget->checks || !options->verification_budget->auxiliary_bytes ||
        !options->verification_budget->auxiliary_io_bytes)) { fail(&c,"verification-incomplete",EINVAL); goto done; }
    if (options->capacity<16384 || options->capacity%CELL || options->capacity>SFS_IMAGE_MAX || options->capacity>INT64_MAX) { fail(&c,"capacity",EINVAL); goto done; }
    if (!options->source || !options->destination) { fail(&c,"unsafe-path",EINVAL); goto done; }
    size_t src=strlen(options->source)+1, dst=strlen(options->destination)+1;
    if (src>SIZE_MAX-dst) { fail(&c,"representation-limit",EOVERFLOW); goto done; }
    if (src+dst>sizeof(local_paths)) {
        paths=malloc(src+dst);
        if (!paths) { fail(&c,"io",ENOMEM); goto done; }
    }
    memcpy(paths,options->source,src);
    memcpy(paths+src,options->destination,dst);
    fixed.source=paths;
    fixed.destination=paths+src;
    if (fixed.verification_budget) { budget=*fixed.verification_budget; fixed.verification_budget=&budget; }
    if (setup(&c) || inventory(&c) || validate_links(&c)) goto done;
    c.current=NONE;
    if (poll(&c) || named_directories(&c) || scratch_files(&c,SCRATCH_BEFORE)) goto done;
    if (!options->before_create || options->before_create(options->context)) { fail(&c,"publication-unknown",EIO); goto done; }
    if (poll(&c) || named_directories(&c) || scratch_files(&c,SCRATCH_AFTER)) goto done;
    report->creation_attempted=1;
    sfs_metadata_initial root={.mode=S_IFDIR|0700,.uid=geteuid(),.gid=getegid()};
    enum sfs_status status=sfs_image_create_metadata_version(options->destination,"image.sfs",options->capacity,6,&root,&c.image,&report->creation);
    report->original=report->creation; observe(&c);
    if (status!=SFS_OK) { report->existing=status==SFS_EXISTS; core(&c,status); goto done; }
    report->created=1;
    if (named_directories(&c)) goto done;
    if (!report->observed || report->observed_identity[0]!=report->creation.device || report->observed_identity[1]!=report->creation.inode) {
        fail(&c,"publication-unknown",ESTALE); goto done;
    }
    if (populate(&c) || verification_budget(&c) || compare(&c)) goto done;
    if (core(&c,sfs_image_verify(c.image,&report->budget,&report->verify))) goto done;
    if (report->verify.coverage!=SFS_COVERAGE_FULL_REACHABLE) { fail(&c,"verification-incomplete",EIO); goto done; }
    if (named_directories(&c) || compare(&c)) goto done;
    report->verified=1;
    report->close_attempted=1;
    status=sfs_image_close(c.image,&report->close); c.image=NULL;
    if (core(&c,status)) goto done;
    report->reopen_attempted=1;
    status=sfs_image_open_readonly(options->destination,"image.sfs",&c.image,&report->reopen);
    if (core(&c,status)) goto done;
    if (report->reopen.device!=report->commit.device || report->reopen.inode!=report->commit.inode ||
        report->reopen.generation!=report->commit.generation || memcmp(report->reopen.uuid,report->commit.uuid,16) ||
        memcmp(report->reopen.root_digest,report->commit.root_digest,32)) { fail(&c,"publication-unknown",ESTALE); goto done; }
    report->reopen_close_attempted=1;
    status=sfs_image_close(c.image,&report->reopen_close); c.image=NULL;
    if (core(&c,status)) goto done;
    report->candidate_complete=1;
done:
    if (c.image) {
        if (report->original.transaction_active && !report->original.poisoned && !report->import_committed &&
            report->commit.status!=SFS_OUTCOME_UNKNOWN) {
            report->abort_attempted=1; sfs_image_abort(c.image,&report->abort);
        }
        if (report->reopen_attempted) { report->reopen_close_attempted=1; sfs_image_close(c.image,&report->reopen_close); }
        else { report->close_attempted=1; sfs_image_close(c.image,&report->close); }
        c.image=NULL;
    }
    if (c.names>=0) {
        named_directories(&c);
        scratch_files(&c,SCRATCH_RETURN);
    }
    if (c.destination>=0 && report->creation_attempted) {
        observe(&c);
        if (report->candidate_complete && (!report->observed ||
            report->observed_identity[0]!=report->commit.device ||
            report->observed_identity[1]!=report->commit.inode))
            fail(&c,"publication-unknown",ESTALE);
    }
    failure_path(&c);
    if (paths!=local_paths) free(paths);
    free(c.identities);
    free(c.pool);
    close_fd(&c,c.inventory); close_fd(&c,c.values); close_fd(&c,c.ranges); close_fd(&c,c.names);
    close_fd(&c,c.input); close_fd(&c,c.root); close_fd(&c,c.destination); close_fd(&c,c.stage);
    if (report->reason || report->cleanup_error) report->candidate_complete=0;
}
