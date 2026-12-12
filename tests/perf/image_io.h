/* Apply after Darwin declares the original symbols, including inode aliases. */
#include <dirent.h>
#include <unistd.h>

ssize_t workload_pread(int, void *, size_t, off_t);
ssize_t workload_pwrite(int, const void *, size_t, off_t);
struct dirent *workload_readdir(DIR *);
#define pread workload_pread
#define pwrite workload_pwrite
#define readdir workload_readdir
