/* Decide whether a claimed fold is a real fold of the protein in question, with exactly the energy it claims.
 *
 *   check SEQUENCE        for example: check HPHPPHHPHPPHPHHPPHPH
 *
 * A valid /claim/out/fold.txt consists of these three lines and not one byte more or less:
 *
 *   sequence HPHPPHHPHPPHPHHPPHPH       the protein that was asked for
 *   moves RUULDLULULDDRDLDRRU           the step from each residue to the next: Right, Up, Left or Down
 *   energy -9                           minus the number of contacts: pairs of H on neighbouring sites that are not
 *                                       neighbours in the chain
 *
 * The first step must be R and the first turn U. Of the eight ways to rotate and reflect a fold that allows exactly
 * one, so equal folds are equal files.
 *
 * The claim comes from a stranger. Only the moves can tell us anything new, so only they are interpreted. All the rest
 * is compared with what this program works out for itself: there is no number to parse and no leniency to exploit.
 *
 * This file shares neither code nor method with fold.c, on purpose: a mistake made in both would go unnoticed. fold.c
 * keeps track of a grid, move by move. Here every pair of residues is held against the definition of the model.
 *
 * Build: csci kernel build check.c -o check.wasm
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_LENGTH = 250 };
enum { REJECTED = 1, CANNOT_CHECK = 2 };

static char claim[2 * MAX_LENGTH + 100]; /* more than any valid claim needs, so whatever does not fit is excess */
static size_t claim_size, position;

static _Noreturn void stop(int status, const char *format, ...) {
  va_list values;
  va_start(values, format);
  fputs(status == REJECTED ? "rejected: " : "cannot check: ", stderr);
  vfprintf(stderr, format, values);
  fputc('\n', stderr);
  va_end(values);
  exit(status);
}

/* Step over `text` if that is exactly how the claim continues. */
static bool skip(const char *text) {
  size_t size = strlen(text);
  if (claim_size - position < size || memcmp(claim + position, text, size) != 0) return false;
  position += size;
  return true;
}

int main(int argc, char **argv) {
  if (argc != 2) stop(CANNOT_CHECK, "usage: check SEQUENCE");
  const char *sequence = argv[1];
  size_t letters = strlen(sequence);
  if (letters < 2 || letters > MAX_LENGTH || strspn(sequence, "HP") != letters)
    stop(CANNOT_CHECK, "SEQUENCE must be 2 to %d letters, each H or P", MAX_LENGTH);
  int length = (int)letters;

  FILE *file = fopen("/claim/out/fold.txt", "rb");
  if (!file) stop(REJECTED, "there is no out/fold.txt");
  claim_size = fread(claim, 1, sizeof claim, file);
  if (ferror(file)) stop(CANNOT_CHECK, "out/fold.txt is unreadable");
  fclose(file);

  if (!skip("sequence ") || !skip(sequence) || !skip("\n"))
    stop(REJECTED, "the first line is not the sequence that was asked for");
  if (!skip("moves ")) stop(REJECTED, "the second line is not a list of moves");

  int x[MAX_LENGTH] = {0}, y[MAX_LENGTH] = {0}, contacts = 0;
  bool turned = false;
  for (int i = 1; i < length; i++) {
    const char *allowed = i == 1 ? "R" : turned ? "RULD" : "RU";
    if (position == claim_size || !memchr(allowed, claim[position], strlen(allowed)))
      stop(REJECTED, "move %d of %d is missing or not one of %s", i, length - 1, allowed);
    char move = claim[position++];
    turned = turned || move == 'U';
    x[i] = x[i - 1] + (move == 'R') - (move == 'L');
    y[i] = y[i - 1] + (move == 'U') - (move == 'D');

    for (int j = 0; j < i; j++) {
      int distance = abs(x[i] - x[j]) + abs(y[i] - y[j]);
      if (distance == 0) stop(REJECTED, "residues %d and %d are on the same site", j + 1, i + 1);
      if (distance == 1 && i - j > 1 && sequence[i] == 'H' && sequence[j] == 'H') contacts++;
    }
  }

  char energy[32];
  snprintf(energy, sizeof energy, "\nenergy %d\n", -contacts);
  if (!skip(energy) || position != claim_size)
    stop(REJECTED, "after the %d moves there must be a line 'energy %d' and nothing else", length - 1, -contacts);
  return 0;
}
