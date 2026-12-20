/* Apply after Darwin declares the original symbols, including inode aliases. */
#include <dirent.h>
#include <unistd.h>
#include <sys/xattr.h>

#ifdef WORKLOAD_IMPORT
#include <stdlib.h>
void *workload_malloc(size_t);
void workload_free(void *);
#define malloc workload_malloc
#define free workload_free
#else
#include <time.h>
int workload_clock_gettime(clockid_t, struct timespec *);
#define clock_gettime workload_clock_gettime
#endif

ssize_t workload_pread(int, void *, size_t, off_t);
ssize_t workload_pwrite(int, const void *, size_t, off_t);
struct dirent *workload_readdir(DIR *);
ssize_t workload_fgetxattr(int, const char *, void *, size_t, uint32_t, int);
#define fgetxattr workload_fgetxattr
#define pread workload_pread
#define pwrite workload_pwrite
#define readdir workload_readdir
