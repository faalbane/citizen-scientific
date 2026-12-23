/* Finds the primes in a range with a segmented sieve of Eratosthenes and prints a summary of them.
 *
 *     sieve LO HI        the range is [LO, HI), with 0 <= LO < HI <= 10^16
 *
 * "sieve 0 100" prints
 *
 *     range 0 100
 *     gap 1 after 2
 *     gap 2 after 3
 *     gap 4 after 7
 *     gap 6 after 23
 *     gap 8 after 89
 *     primes 25
 *     twins 8
 *     first 2
 *     last 97
 *
 * Each `gap` is a record: wider than every earlier gap between neighbouring primes in the range. `twins` counts the
 * pairs of primes (p, p + 2). `first` and `last` are the smallest and the largest prime, or 0 if there is none.
 *
 * Pairs and gaps count only if both of their primes lie in the range. That makes the summary a function of LO and HI
 * alone, and `first` and `last` let merge.c restore what a cut between two ranges has separated.
 *
 * Build: csci kernel build sieve.c -o sieve.wasm
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long u64;

#define MAX_HI 10000000000000000ull /* keeps the primes to sieve with below 10^8, and memory use below 150 MiB */
#define MIN_BLOCK 32768             /* bytes that fit into the fastest cache of almost any CPU */

struct base {
  uint32_t prime;
  uint32_t next; /* index of its next odd multiple, counted from the start of the current block */
};

static u64 primes, twins, first, last, widest;

static _Noreturn void fail(const char *why) {
  fprintf(stderr, "sieve: %s\n", why);
  exit(1);
}

/* Accepts digits and nothing else, unlike strtoull, which lets signs, spaces and trailing garbage through. */
static u64 parse(const char *text) {
  u64 value = 0;
  do {
    if (*text < '0' || *text > '9') fail("LO and HI must be whole numbers");
    value = 10 * value + (u64)(*text - '0');
    if (value > MAX_HI) fail("LO and HI must not exceed 10^16");
  } while (*++text);
  return value;
}

/* The odd primes below root, found by sieving all numbers up to there at once. */
static struct base *find_base(size_t root, size_t *count) {
  unsigned char *composite = calloc(root / 2 + 1, 1); /* composite[i] is about the number 2 i + 1 */
  if (!composite) fail("out of memory");
  for (size_t p = 3; p * p < root; p += 2)
    if (!composite[p / 2])
      for (size_t multiple = p * p; multiple < root; multiple += 2 * p) composite[multiple / 2] = 1;

  *count = 0;
  for (size_t p = 3; p < root; p += 2) *count += !composite[p / 2];
  struct base *base = malloc((*count + 1) * sizeof *base); /* + 1 because malloc(0) may return NULL */
  if (!base) fail("out of memory");
  size_t filled = 0;
  for (size_t p = 3; p < root; p += 2)
    if (!composite[p / 2]) base[filled++] = (struct base){(uint32_t)p, 0};
  free(composite);
  return base;
}

/* Adds a prime to the summary. They must come in ascending order. */
static void found(u64 prime) {
  if (primes == 0) {
    first = prime;
  } else {
    u64 gap = prime - last;
    if (gap == 2) twins++;
    if (gap > widest) {
      widest = gap;
      printf("gap %llu after %llu\n", gap, last);
    }
  }
  last = prime;
  primes++;
}

int main(int argc, char **argv) {
  if (argc != 3) fail("usage: sieve LO HI");
  u64 lo = parse(argv[1]), hi = parse(argv[2]);
  if (lo >= hi) fail("LO must be less than HI");

  /* Every composite number below hi has a prime factor whose square is below hi as well, so one below root. */
  size_t root = 0, count, active = 0;
  while ((u64)root * root < hi) root++;
  struct base *base = find_base(root, &count);
  /* Every block goes through the whole base, however few numbers it holds. So blocks grow along with the base, and the
   * work per number stays the same wherever the range lies. */
  size_t block = root / 8 > MIN_BLOCK ? root / 8 : MIN_BLOCK;
  unsigned char *composite = malloc(block);
  if (!composite) fail("out of memory");

  printf("range %llu %llu\n", lo, hi);
  if (lo <= 2 && 2 < hi) found(2);
  /* All other primes are odd, so go through the odd numbers from lo on, one block at a time. */
  for (u64 start = lo | 1; start < hi; start += 2 * block) {
    size_t size = hi - start < 2 * block ? (size_t)(hi - start + 1) / 2 : block;
    memset(composite, 0, size); /* composite[i] is about the number start + 2 i */
    if (start == 1) composite[0] = 1; /* no prime divides 1, yet it is not a prime */

    /* Smaller primes take care of the multiples of p below its square, so p joins in once its square is in reach. */
    for (; active < count; active++) {
      u64 p = base[active].prime, multiple = p * p;
      if (multiple >= start + 2 * size) break;
      if (multiple < start) {
        multiple = (start + p - 1) / p * p;
        if (multiple % 2 == 0) multiple += p;
      }
      base[active].next = (uint32_t)((multiple - start) / 2);
    }
    for (size_t k = 0; k < active; k++) {
      size_t i = base[k].next, step = base[k].prime; /* p places on is 2 p further, at the next odd multiple */
      for (; i < size; i += step) composite[i] = 1;
      base[k].next = (uint32_t)(i - size);
    }
    for (size_t i = 0; i < size; i++)
      if (!composite[i]) found(start + 2 * i);
  }
  free(composite);
  free(base);
  printf("primes %llu\ntwins %llu\nfirst %llu\nlast %llu\n", primes, twins, first, last);
  if (ferror(stdout) || fclose(stdout) != 0) fail("cannot write the summary");
  return 0;
}
