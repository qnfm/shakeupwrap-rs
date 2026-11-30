/* CBMC harness: compile the real shim with the pinned header, replacing
 * only the primitive at its call boundary. */
#include "../c_shim/suw_ffi.c"
#include <assert.h>

static KeccakWidth1600_DWrapInstance instance;
static uint8_t key[64];
static unsigned int len, tag, rate, capacity, calls;
static int status;
extern int nondet_int(void);
extern unsigned int nondet_uint(void);

int SHAKE_Wrap_Initialize(KeccakWidth1600_DWrapInstance *d, unsigned int rho,
                          unsigned int c, unsigned int taglen,
                          const unsigned char *k, unsigned int klen)
{
    assert(d == &instance && k == key);
    assert(rho == rate && c == capacity && taglen == tag && klen == len);
    ++calls;
    return status;
}

int main(void)
{
    len = nondet_uint();
    tag = nondet_uint();
    rate = nondet_uint();
    capacity = nondet_uint();
    status = nondet_int();
    int result = suw_dwrap_init(&instance, key, len, tag, rate, capacity);
    assert(result == status);
    assert(calls == 1);
}
