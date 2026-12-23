/* Joins the summaries of neighbouring ranges into the summary of their union.
 *
 *     merge FILE...        in ascending order, each range starting where the one before it ends
 *
 * Reads the format described in sieve.c and prints, byte for byte, what sieve would have printed for the whole range.
 * Its output is therefore valid input again: merges can be stacked into a tree of any shape, and neither that shape nor
 * the places where the range was cut can influence the answer.
 *
 * Build: csci kernel build merge.c -o merge.wasm
 */
#include <stdio.h>
#include <stdlib.h>

typedef unsigned long long u64;

#define MAX_NUMBER 10000000000000000ull /* the largest HI that sieve accepts, which nothing in a summary exceeds */
/* No two records are equal, and all but the gap from 2 to 3 are even. As no gap below 10^16 is wider than 1132 (OEIS
 * A005250), a genuine summary has fewer than 600 of them. */
#define MAX_GAPS 1024

struct summary {
  u64 lo, hi, primes, twins, first, last;
  size_t gaps;
  struct {
    u64 width, after;
  } gap[MAX_GAPS];
};

static const char *path; /* the file being read, for error messages */

static _Noreturn void refuse(const char *why) {
  fprintf(stderr, "merge: %s: %s\n", path, why);
  exit(1);
}

static _Noreturn void malformed(void) { refuse("not a summary printed by sieve or merge"); }

/* Reads `label`, a number and the character `end`, accepting only the exact form in which sieve prints them. */
static u64 number(FILE *in, const char *label, char end) {
  for (; *label; label++)
    if (getc(in) != *label) malformed();
  u64 value = 0;
  int c, digits = 0;
  for (; (c = getc(in)) >= '0' && c <= '9'; digits++) {
    if (digits > 0 && value == 0) malformed(); /* a leading zero */
    value = 10 * value + (u64)(c - '0');
    if (value > MAX_NUMBER) malformed();
  }
  if (digits == 0 || c != end) malformed();
  return value;
}

static int peek(FILE *in) {
  int c = getc(in);
  ungetc(c, in);
  return c;
}

static u64 widest(const struct summary *s) { return s->gaps ? s->gap[s->gaps - 1].width : 0; }

static void add_gap(struct summary *s, u64 width, u64 after) {
  if (s->gaps == MAX_GAPS) refuse("too many record gaps");
  s->gap[s->gaps].width = width;
  s->gap[s->gaps++].after = after;
}

/* Whether the numbers fit together. This catches damaged and mixed-up files, not lies, which are for the quorum. */
static int plausible(const struct summary *s) {
  if (s->lo >= s->hi) return 0;
  if (s->primes == 0) return !s->twins && !s->first && !s->last && !s->gaps;
  if (s->first < 2 || s->first < s->lo || s->first > s->last || s->last >= s->hi) return 0;
  if (s->primes - 1 > s->last - s->first || s->twins >= s->primes) return 0;
  if (s->primes == 1) return s->first == s->last && !s->gaps;
  if (!s->gaps || s->gap[0].after != s->first) return 0; /* the first gap is always a record */
  u64 record = 0, end = s->first;
  for (size_t i = 0; i < s->gaps; i++) {
    u64 width = s->gap[i].width, after = s->gap[i].after;
    if (width <= record || after < end || after + width > s->last) return 0;
    record = width, end = after + width;
  }
  return 1;
}

static void read_summary(struct summary *s) {
  FILE *in = fopen(path, "r");
  if (!in) refuse("cannot open");
  s->lo = number(in, "range ", ' ');
  s->hi = number(in, "", '\n');
  s->gaps = 0;
  while (peek(in) == 'g') {
    u64 width = number(in, "gap ", ' ');
    add_gap(s, width, number(in, "after ", '\n'));
  }
  s->primes = number(in, "primes ", '\n');
  s->twins = number(in, "twins ", '\n');
  s->first = number(in, "first ", '\n');
  s->last = number(in, "last ", '\n');
  if (getc(in) != EOF || ferror(in) || fclose(in) != 0 || !plausible(s)) malformed();
}

/* Extends `s` by the range right after it. */
static void append(struct summary *s, const struct summary *next) {
  if (s->primes && next->primes) {
    /* The one gap that neither side could see. Ranges without primes leave s->last alone, so it may span many. */
    u64 width = next->first - s->last;
    if (width == 2) s->twins++;
    if (width > widest(s)) add_gap(s, width, s->last);
  }
  for (size_t i = 0; i < next->gaps; i++)
    if (next->gap[i].width > widest(s)) add_gap(s, next->gap[i].width, next->gap[i].after);
  if (!s->primes) s->first = next->first;
  if (next->primes) s->last = next->last;
  s->primes += next->primes;
  s->twins += next->twins;
  s->hi = next->hi;
}

int main(int argc, char **argv) {
  static struct summary whole, next;
  if (argc < 2) {
    fprintf(stderr, "merge: usage: merge FILE...\n");
    return 1;
  }
  path = argv[1];
  read_summary(&whole);
  for (int i = 2; i < argc; i++) {
    path = argv[i];
    read_summary(&next);
    if (next.lo != whole.hi) {
      fprintf(stderr, "merge: %s: starts at %llu, but the range before it ends at %llu\n", path, next.lo, whole.hi);
      return 1;
    }
    append(&whole, &next);
  }

  printf("range %llu %llu\n", whole.lo, whole.hi);
  for (size_t i = 0; i < whole.gaps; i++) printf("gap %llu after %llu\n", whole.gap[i].width, whole.gap[i].after);
  printf("primes %llu\ntwins %llu\nfirst %llu\nlast %llu\n", whole.primes, whole.twins, whole.first, whole.last);
  if (ferror(stdout) || fclose(stdout) != 0) {
    fprintf(stderr, "merge: cannot write the summary\n");
    return 1;
  }
  return 0;
}
