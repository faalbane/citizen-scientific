/* Monte Carlo simulation of the two-dimensional Ising ferromagnet.
 *
 * usage: ising SIZE TEMPERATURE SEED EQUILIBRATION SWEEPS        for example: ising 32 2.2692 1 1000 10000
 *
 * SIZE x SIZE spins of +1 or -1 sit on a square lattice with periodic boundaries, without an external field. Each pair
 * of neighbours adds -1 to the energy if the two spins agree and +1 if they do not. Temperature is in units of J / k_B.
 *
 * The first EQUILIBRATION sweeps are discarded and the next SWEEPS measured. /out/run.txt repeats the parameters, then
 * lists sums over all measured sweeps:
 *
 *   broken_bonds   pairs of neighbours that do not agree (the energy is 2 * broken_bonds - 2 * SIZE * SIZE)
 *   abs_m, m2, m4  |M|, M^2 and M^4, where M is the sum of all spins
 *
 * The sums are exact integers, so runs can be merged later without losing a bit.
 *
 * Build: csci kernel build ising.c -o ising.wasm
 */
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_SIZE = 512, MAX_SITES = MAX_SIZE * MAX_SIZE, MAX_SWEEPS = 1000000000 };
typedef unsigned __int128 u128; /* M^4 can be 2^72. Even MAX_SWEEPS times that is less than 2^102. */

static int sites;
static int8_t spin[MAX_SITES];
static int32_t neighbour[MAX_SITES][4]; /* right, below, left, above */

static double boltzmann[5]; /* boltzmann[a] is the probability of accepting a flip that costs the energy 2a */
static double join_cluster; /* the probability that a cluster grows across a pair of neighbours that agree */

__attribute__((format(printf, 1, 2))) static _Noreturn void die(const char *format, ...) {
  va_list values;
  va_start(values, format);
  fputs("ising: ", stderr);
  vfprintf(stderr, format, values);
  fputc('\n', stderr);
  exit(1);
}

/* The generator xoshiro256** 1.0 of Blackman and Vigna, seeded by splitmix64 as they recommend. */
static uint64_t state[4];

static void seed_generator(uint64_t seed) {
  for (int i = 0; i < 4; i++) {
    uint64_t z = (seed += 0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    state[i] = z ^ (z >> 31);
  }
}

static uint64_t rotate_left(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

static uint64_t random_bits(void) {
  uint64_t result = rotate_left(state[1] * 5, 7) * 9, t = state[1] << 17;
  state[2] ^= state[0];
  state[3] ^= state[1];
  state[1] ^= state[2];
  state[0] ^= state[3];
  state[2] ^= t;
  state[3] = rotate_left(state[3], 45);
  return result;
}

/* Uniform in [0, 1), a multiple of 2^-53. */
static double random_unit(void) { return (double)(random_bits() >> 11) * 0x1p-53; }

/* All spins start up. That is nearly right at low temperatures, and forgotten within some tens of sweeps at any other,
 * or up to 200 on the largest lattice. */
static void build_lattice(int size) {
  sites = size * size;
  for (int y = 0; y < size; y++) {
    for (int x = 0; x < size; x++) {
      int site = y * size + x;
      spin[site] = 1;
      neighbour[site][0] = y * size + (x + 1) % size;
      neighbour[site][1] = (y + 1) % size * size + x;
      neighbour[site][2] = y * size + (x + size - 1) % size;
      neighbour[site][3] = (y + size - 1) % size * size + x;
    }
  }
}

/* Offers every spin in turn a flip, accepted with the Metropolis probability min(1, exp(-cost / T)). */
static void metropolis_pass(void) {
  for (int site = 0; site < sites; site++) {
    const int32_t *near = neighbour[site];
    int half_cost = spin[site] * (spin[near[0]] + spin[near[1]] + spin[near[2]] + spin[near[3]]);
    if (half_cost <= 0 || random_unit() < boltzmann[half_cost]) spin[site] = -spin[site];
  }
}

/* Grows a cluster of equal spins from a random site and flips all of it: one step of Wolff's algorithm. */
static void wolff_step(void) {
  static int32_t pending[MAX_SITES]; /* never overflows: a spin is flipped when it is added, so it is added once */
  int count = 0;
  int32_t site = (int32_t)(random_bits() % (uint64_t)sites); /* favours some sites by less than one part in 2^45 */
  int8_t old = spin[site];
  spin[site] = -old;
  pending[count++] = site;
  while (count > 0) {
    const int32_t *near = neighbour[pending[--count]];
    for (int i = 0; i < 4; i++) {
      if (spin[near[i]] == old && random_unit() < join_cluster) {
        spin[near[i]] = -old;
        pending[count++] = near[i];
      }
    }
  }
}

/* Accepts decimal digits only. strtoull alone would also take " 7", "+7" and even "-7". */
static unsigned long long parse_integer(const char *name, const char *text, unsigned long long low,
                                        unsigned long long high) {
  char *end;
  errno = 0;
  unsigned long long value = strtoull(text, &end, 10);
  if (text[0] < '0' || text[0] > '9' || *end != '\0' || errno != 0 || value < low || value > high)
    die("%s must be a whole number from %llu to %llu, not '%.40s'", name, low, high, text);
  return value;
}

/* Accepts plain decimals such as "2.27": no sign, no exponent, no "inf" or "nan". */
static double parse_temperature(const char *text) {
  char *end;
  double value = strtod(text, &end);
  if (text[strspn(text, "0123456789.")] != '\0' || strlen(text) > 20 || end == text || *end != '\0' || value < 0.1 ||
      value > 10.0)
    die("TEMPERATURE must be a decimal number from 0.1 to 10 with at most 20 characters, not '%.40s'", text);
  return value;
}

static void write_sum(FILE *out, const char *name, u128 sum) {
  char digits[40]; /* 2^128 has 39 */
  char *first = &digits[39];
  *first = '\0';
  do *--first = (char)('0' + (int)(sum % 10));
  while (sum /= 10);
  fprintf(out, "%s %s\n", name, first);
}

int main(int argc, char **argv) {
  if (argc != 6) die("usage: ising SIZE TEMPERATURE SEED EQUILIBRATION SWEEPS");
  /* If SIZE were 2, the left and the right neighbour of a spin would be the same. */
  int size = (int)parse_integer("SIZE", argv[1], 3, MAX_SIZE);
  double temperature = parse_temperature(argv[2]);
  unsigned long long seed = parse_integer("SEED", argv[3], 0, UINT64_MAX);
  int equilibration = (int)parse_integer("EQUILIBRATION", argv[4], 0, MAX_SWEEPS);
  int sweeps = (int)parse_integer("SWEEPS", argv[5], 1, MAX_SWEEPS);

  /* Whether a spin flips is decided by comparing a random number with one of these. If exp() rounded differently on two
     machines, their simulations would sooner or later part for good. It cannot: exp() is compiled into this kernel, and
     WebAssembly leaves no freedom in how the arithmetic it is made of rounds. */
  for (int a = 0; a <= 4; a++) boltzmann[a] = exp(-2.0 * a / temperature);
  join_cluster = 1.0 - exp(-2.0 / temperature);

  seed_generator(seed);
  build_lattice(size);
  u128 broken_bonds = 0, abs_m = 0, m2 = 0, m4 = 0;
  for (int sweep = -equilibration; sweep < sweeps; sweep++) {
    /* Both moves preserve the Boltzmann distribution, and each is good where the other is poor. Near the critical
       temperature single flips take ages to reshape large domains; well above it clusters are only a few spins.
       A sweep is one of each, whatever happens: "repeat until enough spins have flipped" would bias the averages. */
    metropolis_pass();
    wolff_step();
    if (sweep < 0) continue;

    int broken = 0, total = 0;
    for (int site = 0; site < sites; site++) {
      const int32_t *near = neighbour[site];
      broken += (spin[site] != spin[near[0]]) + (spin[site] != spin[near[1]]); /* so each pair is counted once */
      total += spin[site];
    }
    uint64_t square = (uint64_t)((int64_t)total * total);
    broken_bonds += broken;
    abs_m += abs(total);
    m2 += square;
    m4 += (u128)square * square;
  }

  FILE *out = fopen("/out/run.txt", "w");
  if (!out) die("cannot create /out/run.txt");
  fprintf(out, "size %d\ntemperature %s\nseed %llu\nequilibration %d\nsweeps %d\n", size, argv[2], seed, equilibration,
          sweeps);
  write_sum(out, "broken_bonds", broken_bonds);
  write_sum(out, "abs_m", abs_m);
  write_sum(out, "m2", m2);
  write_sum(out, "m4", m4);
  if (ferror(out) || fclose(out) != 0) die("cannot write /out/run.txt");
  return 0;
}
