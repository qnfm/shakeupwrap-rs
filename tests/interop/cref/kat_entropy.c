/* Only linked into cref-kat. Replay the key and salt supplied by the test. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include "suw.h"

int __wrap_getentropy(void *buf, size_t len)
{
    const char *path = getenv("SUW_KAT_MATERIAL");
    if (!path || (len != SUW_KEY_SIZE && len != SUW_SALT_SIZE)) {
        errno = EINVAL;
        return -1;
    }
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    long offset = len == SUW_KEY_SIZE ? 0 : SUW_KEY_SIZE;
    int ok = fseek(f, offset, SEEK_SET) == 0 && fread(buf, 1, len, f) == len;
    if (fclose(f) != 0 || !ok) {
        errno = EIO;
        return -1;
    }
    return 0;
}
