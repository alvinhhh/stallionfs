// Test-only reader for an operator-authenticated, quiescent image copy.
#include "image.h"
#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { COPY_DIR = 1, UUID, GENERATION, COMMITTED_END, ROOT_DIGEST, RECOVERY,
       VIEW, ID, TRIAL, B_SHA256, ARG_COUNT };
enum { PAYLOAD_LENGTH = 94 };
static const char digits[] = "0123456789abcdef";
static const char image_name[] = "image.sfs";

static int lower_hex(const char *s, size_t length) {
    return strlen(s) == length && strspn(s, digits) == length;
}

static int positive_decimal(const char *s, uint64_t *out) {
    uint64_t value = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return 0;
        unsigned digit = (unsigned)(*s - '0');
        if (value > (UINT64_MAX - digit) / 10) return 0;
        value = value * 10 + digit;
    }
    *out = value;
    return value != 0;
}

static int matches_hex(const uint8_t *bytes, size_t length, const char *hex) {
    for (size_t i = 0; i < length; ++i) {
        if (hex[2*i] != digits[bytes[i] >> 4] ||
            hex[2*i + 1] != digits[bytes[i] & 15]) return 0;
    }
    return 1;
}

// Retain the checked directory as this standalone process's cwd. The image
// API takes a directory path, so "." keeps admission anchored through rename.
static int enter_copy(const char *path, struct stat *file) {
    if (*path != '/') return 0;
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (dir < 0) return 0;

    char physical[PATH_MAX];
    struct stat parent;
    int ok = fstat(dir, &parent) == 0 && parent.st_uid == geteuid() &&
             (parent.st_mode & 07777) == 0700 && fchdir(dir) == 0 &&
             getcwd(physical, sizeof(physical)) && strcmp(path, physical) == 0 &&
             fstatat(dir, image_name, file, AT_SYMLINK_NOFOLLOW) == 0 &&
             S_ISREG(file->st_mode) && file->st_uid == geteuid() &&
             (file->st_mode & 07777) == 0600 && file->st_nlink == 1;
    return close(dir) == 0 && ok;
}

static const char *check_payload(sfs_image *image, sfs_view view, char **argv) {
    static const char name[] = ".stallionfs-persistence-b";
    sfs_entry repo, file;
    if (sfs_image_lookup(image, view, SFS_ROOT_INODE, "repo", 4, &repo, NULL) != SFS_OK ||
        repo.kind != SFS_DIRECTORY) return "recovery repo lookup failed";
    if (sfs_image_lookup(image, view, repo.inode, name, sizeof(name)-1, &file, NULL) != SFS_OK ||
        file.kind != SFS_FILE || file.size != PAYLOAD_LENGTH) return "recovery file mismatch";

    uint8_t data[PAYLOAD_LENGTH], extra, digest[CC_SHA256_DIGEST_LENGTH];
    size_t count;
    if (sfs_image_read(image, view, file.inode, 0, data, sizeof(data), &count, NULL) != SFS_OK ||
        count != sizeof(data)) return "recovery payload read failed";
    if (sfs_image_read(image, view, file.inode, sizeof(data), &extra, 1, &count, NULL) != SFS_OK ||
        count != 0) return "recovery EOF check failed";

    char expected[PAYLOAD_LENGTH + 1];
    if (snprintf(expected, sizeof(expected), "stallionfs-persistence-v1 %s %s B\n",
                 argv[ID], argv[TRIAL]) != PAYLOAD_LENGTH ||
        memcmp(data, expected, sizeof(data)) != 0) return "recovery payload mismatch";
    if (!CC_SHA256(data, sizeof(data), digest) ||
        !matches_hex(digest, sizeof(digest), argv[B_SHA256])) return "recovery SHA-256 mismatch";
    return NULL;
}

static int fail(const char *reason) {
    fprintf(stderr, "%s\n", reason);
    return 1;
}

int main(int argc, char **argv) {
    uint64_t generation, end, expected_view;
    if (argc != ARG_COUNT || !lower_hex(argv[UUID], 32) ||
        !positive_decimal(argv[GENERATION], &generation) ||
        !positive_decimal(argv[COMMITTED_END], &end) || !lower_hex(argv[ROOT_DIGEST], 64) ||
        strncmp(argv[RECOVERY], "recovery-", 9) != 0 || !lower_hex(argv[RECOVERY] + 9, 32) ||
        argv[VIEW][0] == '0' || !positive_decimal(argv[VIEW], &expected_view) ||
        expected_view > SFS_SNAPSHOT_MAX || !lower_hex(argv[ID], 32) ||
        !lower_hex(argv[TRIAL], 32) || !lower_hex(argv[B_SHA256], 64))
        return fail("expected COPY_DIR UUID GENERATION COMMITTED_END ROOT_DIGEST RECOVERY VIEW ID TRIAL B_SHA256");

    struct stat file;
    if (!enter_copy(argv[COPY_DIR], &file)) return fail("invalid copy directory or image");
    sfs_image *image;
    if (sfs_image_open_readonly(".", image_name, &image, NULL) != SFS_OK)
        return fail("read-only image admission failed");

    sfs_image_information info;
    const sfs_result *pin = &info.committed;
    sfs_view view;
    const char *error = NULL;
    if (sfs_image_get_information(image, &info, NULL) != SFS_OK)
        error = "image information unavailable";
    else if (pin->device != (uint64_t)file.st_dev || pin->inode != (uint64_t)file.st_ino ||
             pin->generation != generation || pin->committed_end != end ||
             !matches_hex(pin->uuid, sizeof(pin->uuid), argv[UUID]) ||
             !matches_hex(pin->root_digest, sizeof(pin->root_digest), argv[ROOT_DIGEST]))
        error = "copy identity or committed image pin mismatch";
    else if (sfs_image_snapshot_view(image, argv[RECOVERY], strlen(argv[RECOVERY]), &view, NULL) != SFS_OK ||
             view == 0 || view != expected_view)
        error = "recovery name or view mismatch";
    else
        error = check_payload(image, view, argv);

    if (sfs_image_close(image, NULL) != SFS_OK) return fail("image close failed");
    if (error) return fail(error);
    if (printf("{\"workspace\":\"%s\",\"trial\":\"%s\",\"uuid\":\"%s\","
               "\"generation\":%" PRIu64 ",\"committed_end\":%" PRIu64 ","
               "\"root_digest\":\"%s\",\"recovery\":\"%s\",\"view\":%" PRIu32 ","
               "\"length\":%d,\"sha256\":\"%s\",\"device\":%" PRIu64 ",\"inode\":%" PRIu64 ","
               "\"major\":%" PRIu32 ",\"minor\":%" PRIu32 "}\n",
               argv[ID], argv[TRIAL], argv[UUID], pin->generation, pin->committed_end,
               argv[ROOT_DIGEST], argv[RECOVERY], view, PAYLOAD_LENGTH, argv[B_SHA256],
               pin->device, pin->inode, info.major, info.minor) < 0 || fflush(stdout) != 0)
        return fail("receipt output failed");
    return 0;
}
