/* Search for a low-energy fold of a protein in Dill's two-dimensional HP model, by simulated annealing.
 *
 *   fold SEQUENCE SEED SWEEPS        for example: fold HPHPPHHPHPPHPHHPPHPH 0 1000
 *
 * The protein is a chain of hydrophobic (H) and polar (P) residues, each on a site of its own on the square lattice.
 * Its energy is minus the number of contacts: pairs of H on neighbouring sites that are not neighbours in the chain.
 * A sweep tries as many moves as there are residues. The best fold seen goes to /out/fold.txt, in the format that
 * check.c describes and enforces.
 *
 * This is an optimiser, not a sampler. The temperature never settles and moves are not proposed symmetrically, so
 * averages over the folds it passes through would mean nothing.
 *
 * Build: csci kernel build fold.c -o fold.wasm
 */
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Temperatures in units of one contact. At 0.6 the chain is loose, at 0.2 it hardly ever gives up a contact. */
#define HOT 0.6
#define COLD 0.2

/* Site (x, y) is the number 256 * y + x. Sums wrap around, so the lattice has no edges to run into, and 250 residues
 * are too few to reach all the way round and meet each other there. */
typedef uint16_t site;
typedef int16_t step;
enum { MAX_LENGTH = 250, SITES = 65536, RIGHT = 1, UP = 256 };
static const step STEPS[4] = {RIGHT, UP, -RIGHT, -UP};

enum { EMPTY, P, H };
static unsigned char kind[MAX_LENGTH]; /* of each residue: P or H */
static site at[MAX_LENGTH];            /* where each residue is */
static unsigned char grid[SITES];      /* what is on each site: EMPTY, P or H */
static int length, energy;

static _Noreturn void fail(const char *format, ...) {
  va_list values;
  va_start(values, format);
  fputs("fold: ", stderr);
  vfprintf(stderr, format, values);
  fputc('\n', stderr);
  va_end(values);
  exit(2);
}

/* strtoull alone would accept " 7", "-1" and "7abc". */
static uint64_t whole_number(const char *name, const char *text) {
  char *end;
  errno = 0;
  uint64_t value = strtoull(text, &end, 10);
  if (text[0] < '0' || text[0] > '9' || *end != '\0' || errno != 0)
    fail("%s must be a whole number, not '%s'", name, text);
  return value;
}

/* SplitMix64 (Steele, Lea & Flood, 2014). */
static uint64_t random_state;
static uint64_t random_bits(void) {
  uint64_t z = random_state += 0x9e3779b97f4a7c15ull;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
  return z ^ (z >> 31);
}
static int below(int n) { return (int)((random_bits() >> 32) * (uint64_t)n >> 32); }
static double uniform(void) { return (double)(random_bits() >> 11) * 0x1p-53; }

static bool in_chain(int i) { return i >= 0 && i < length; }
static bool adjacent(site a, site b) {
  int distance = abs((step)(a - b));
  return distance == RIGHT || distance == UP;
}
static int hydrophobic_neighbours(site s) {
  int count = 0;
  for (int i = 0; i < 4; i++) count += grid[(site)(s + STEPS[i])] == H;
  return count;
}

/* Put residue i on an empty site and return the site it leaves. This also counts pairs of H that are bonded, not in
 * contact, but their number is the same whenever the chain is whole, so the energy is right as soon as the chain is. */
static site put(int i, site to) {
  site from = at[i];
  grid[from] = EMPTY;
  if (kind[i] == H) energy += hydrophobic_neighbours(from) - hydrophobic_neighbours(to);
  grid[to] = kind[i];
  at[i] = to;
  return from;
}

/* Try one pull move (Lesh, Mitzenmacher & Whitesides, RECOMB 2003):
 *
 *     corner   to              (i-1)---(i)
 *                                       |
 *       (i)---(i+1)     =>      .     (i+1)
 *        |
 *      (i-1)
 *
 * Residue i goes to a free site diagonally across and i-1 to the corner in between, if that is free or where i-1 is
 * already. Each residue behind them takes the place of the one two ahead, but only until the chain is whole again. The
 * same works with i-1 and i+1 swapped. An end of the chain has no neighbour ahead to stay close to, so it can go to any
 * free site two steps away.
 *
 * Such moves lead from every fold to every other. Most of them stay small even in a dense fold, where swinging a whole
 * arm of the chain around would almost always hit something. */
static void try_pull(double temperature) {
  int i = below(length), way = below(2) ? 1 : -1, ahead = i + way, behind = i - way;
  step across, along;
  if (in_chain(ahead)) {
    along = at[ahead] - at[i];
    across = abs(along) == RIGHT ? UP : RIGHT;
    if (below(2)) across = -across;
  } else {
    along = STEPS[below(4)];
    across = STEPS[below(4)];
  }
  site corner = at[i] + across, to = corner + along;
  if (grid[to] != EMPTY) return;
  if (in_chain(behind) && at[behind] != corner && grid[corner] != EMPTY) return;

  site before[MAX_LENGTH]; /* where the residues that move come from */
  int energy_before = energy, j;
  before[i] = put(i, to);
  for (j = behind; in_chain(j) && !adjacent(at[j], at[j + way]); j -= way)
    before[j] = put(j, j == behind ? corner : before[j + 2 * way]);

  /* Metropolis rule: always accept a better fold, and a worse one with probability exp(-increase / temperature). */
  if (energy > energy_before && uniform() >= exp((energy_before - energy) / temperature))
    while (j != i) {
      j += way;
      put(j, before[j]);
    }
}

/* Name the steps after the walk itself: the first one is Right and the first turn is Up. Folds that differ only by a
 * rotation or reflection then get the same name. */
static void spell(const site *fold, char *moves) {
  step right = fold[1] - fold[0], up = 0;
  for (int i = 0; i + 1 < length; i++) {
    step taken = fold[i + 1] - fold[i];
    if (up == 0 && abs(taken) != abs(right)) up = taken;
    moves[i] = taken == right ? 'R' : taken == -right ? 'L' : taken == up ? 'U' : 'D';
  }
  moves[length - 1] = '\0';
}

int main(int argc, char **argv) {
  if (argc != 4) fail("usage: fold SEQUENCE SEED SWEEPS");
  const char *sequence = argv[1];
  size_t letters = strlen(sequence);
  if (letters < 2 || letters > MAX_LENGTH || strspn(sequence, "HP") != letters)
    fail("SEQUENCE must be 2 to %d letters, each H or P", MAX_LENGTH);
  random_state = whole_number("SEED", argv[2]);
  uint64_t sweeps = whole_number("SWEEPS", argv[3]);
  if (sweeps == 0) fail("SWEEPS must be at least 1");

  /* Start from a straight chain. It has no contacts, so its energy is 0. */
  length = (int)letters;
  for (int i = 0; i < length; i++) {
    kind[i] = sequence[i] == 'H' ? H : P;
    at[i] = i * RIGHT;
    grid[at[i]] = kind[i];
  }

  int best_energy = energy;
  site best[MAX_LENGTH];
  memcpy(best, at, sizeof best);
  for (uint64_t sweep = 0; sweep < sweeps; sweep++) {
    double temperature = HOT + (COLD - HOT) * ((double)sweep / (double)sweeps);
    for (int k = 0; k < length; k++) {
      try_pull(temperature);
      if (energy < best_energy) {
        best_energy = energy;
        memcpy(best, at, sizeof best);
      }
    }
  }

  char moves[MAX_LENGTH];
  spell(best, moves);
  FILE *out = fopen("/out/fold.txt", "w");
  if (!out || fprintf(out, "sequence %s\nmoves %s\nenergy %d\n", sequence, moves, best_energy) < 0 || fclose(out) != 0)
    fail("cannot write /out/fold.txt");
  return 0;
}
