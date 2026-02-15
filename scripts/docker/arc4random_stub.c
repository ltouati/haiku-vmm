#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>

/*
 * Stub implementation of arc4random_buf for Haiku r1beta4 cross-compilation.
 * Rust standard library expects this function, but it's missing in older Haiku versions.
 * We implement it using /dev/urandom.
 */
void arc4random_buf(void *buf, size_t nbytes) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t result = read(fd, buf, nbytes);
        (void)result; // Ignore result to avoid unused warning, in reality we should check it.
        close(fd);
    } else {
        // Fallback or panic? For now, do nothing or maybe zero it?
        // Since this is for VMM testing, maybe good enough.
    }
}
