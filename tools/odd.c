// File systems that few computers have, for the tests on Linux:
//   cc -shared -fPIC -DSLOW_CLOCK -o odd.so tools/odd.c      (or -DNO_ATTRIBUTES)
//   CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="env LD_PRELOAD=$PWD/odd.so" cargo test
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sys/stat.h>

#ifdef SLOW_CLOCK
// file times change ten times a second (in Linux before 6.13, every few milliseconds)
int statx(int dir, const char *restrict path, int flags, unsigned mask, struct statx *restrict s) {
	int (*real)(int, const char *, int, unsigned, struct statx *) = dlsym(RTLD_NEXT, "statx");
	int r = real(dir, path, flags, mask, s);
	if (r == 0)
		s->stx_mtime.tv_nsec -= s->stx_mtime.tv_nsec % 100000000;
	return r;
}
#endif

#ifdef NO_ATTRIBUTES
// no extended attributes, which is where checksums are kept
int setxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
	errno = ENOTSUP;
	return -1;
}
int fsetxattr(int file, const char *name, const void *value, size_t size, int flags) {
	errno = ENOTSUP;
	return -1;
}
#endif
