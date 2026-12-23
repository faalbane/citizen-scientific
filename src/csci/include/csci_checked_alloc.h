/* Included automatically by `csci kernel build`, before everything else.
 *
 * On Linux malloc practically never fails, so scientific code rarely checks. Under a task's memory limit it does fail, and
 * in WebAssembly writing through the resulting null pointer does not crash: it silently computes nonsense. With this header
 * a failed allocation ends the kernel on the spot, with an explanation.
 *
 * A kernel that really wants to handle NULL itself is built with -DCSCI_UNCHECKED_ALLOC.
 */
#if !defined(CSCI_UNCHECKED_ALLOC) && !defined(__cplusplus)
#include <stddef.h>

/* Declared by hand: including <stdlib.h> here would fix the feature macros before the kernel can define its own. */
void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void perror(const char *);

static inline void *csci_checked(void *block, size_t size) {
  if (block == NULL && size != 0) {
    perror("csci: this kernel ran out of memory; raise the task's memory limit");
    __builtin_trap();
  }
  return block;
}
static inline void *csci_malloc(size_t size) { return csci_checked(malloc(size), size); }
static inline void *csci_calloc(size_t count, size_t size) { return csci_checked(calloc(count, size), count * size); }
static inline void *csci_realloc(void *block, size_t size) { return csci_checked(realloc(block, size), size); }

#define malloc(size) csci_malloc(size)
#define calloc(count, size) csci_calloc(count, size)
#define realloc(block, size) csci_realloc(block, size)
#endif
