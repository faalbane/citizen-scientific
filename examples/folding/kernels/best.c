/* Sum up a search: how many folds of each energy there are, and what the best one looks like.
 *
 *   best        (no arguments; reads every file in /in)
 *
 * The inputs are fold files that check.c has accepted, all for the same sequence. Prints a table and a drawing, and
 * writes the best fold to /out/fold.txt in the same format, so that it can be checked again. If several folds have the
 * lowest energy, the first in alphabetical order wins: the names and the order of the inputs make no difference.
 *
 * Build: csci kernel build best.c -o best.wasm
 */
#include <dirent.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_LENGTH = 250, MAX_FOLDS = 10000 }; /* a task cannot have more input files than that */

struct fold {
  int energy;
  char moves[MAX_LENGTH];
};
static struct fold folds[MAX_FOLDS];
static char sequence[MAX_LENGTH + 1];

static _Noreturn void fail(const char *format, ...) {
  va_list values;
  va_start(values, format);
  fputs("best: ", stderr);
  vfprintf(stderr, format, values);
  fputc('\n', stderr);
  va_end(values);
  exit(1);
}

static int is_input(const struct dirent *entry) { return strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."); }

static void read_fold(const char *name, struct fold *fold) {
  char path[300], found[MAX_LENGTH + 1];
  snprintf(path, sizeof path, "/in/%s", name);
  FILE *file = fopen(path, "r");
  /* No energy takes more than 4 characters. The line break after it shows that the file was not cut short. */
  if (!file || fscanf(file, "sequence %250s moves %249s energy %4d", found, fold->moves, &fold->energy) != 3 ||
      getc(file) != '\n' || getc(file) != EOF)
    fail("%s is not a fold", path);
  fclose(file);
  if (sequence[0] == '\0') strcpy(sequence, found);
  if (strcmp(found, sequence) != 0) fail("%s is a fold of a different sequence", path);
  if (strlen(fold->moves) != strlen(sequence) - 1 || strspn(fold->moves, "RULD") != strlen(fold->moves))
    fail("%s has unusable moves", path);
}

static int compare(const void *left, const void *right) {
  const struct fold *a = left, *b = right;
  if (a->energy != b->energy) return a->energy < b->energy ? -1 : 1;
  return strcmp(a->moves, b->moves);
}

/* Residues are 4 columns or 2 rows apart, which looks about square in a terminal. */
static void draw(const char *moves) {
  static char canvas[2 * MAX_LENGTH][4 * MAX_LENGTH];
  int row[MAX_LENGTH] = {0}, column[MAX_LENGTH] = {0}, length = (int)strlen(sequence), top = 0, bottom = 0, left = 0;
  for (int i = 1; i < length; i++) {
    row[i] = row[i - 1] + 2 * (moves[i - 1] == 'D') - 2 * (moves[i - 1] == 'U');
    column[i] = column[i - 1] + 4 * (moves[i - 1] == 'R') - 4 * (moves[i - 1] == 'L');
    if (row[i] < top) top = row[i];
    if (row[i] > bottom) bottom = row[i];
    if (column[i] < left) left = column[i];
  }

  memset(canvas, ' ', sizeof canvas);
  for (int i = 0; i < length; i++) {
    row[i] -= top;
    column[i] -= left - 1; /* leaves room for the bracket around the first residue */
    canvas[row[i]][column[i]] = sequence[i];
    for (int j = 0; j < i; j++) {
      bool bond = j == i - 1, both_h = sequence[i] == 'H' && sequence[j] == 'H';
      int rows = abs(row[i] - row[j]), columns = abs(column[i] - column[j]);
      if (rows / 2 + columns / 4 != 1 || !(bond || both_h)) continue;
      char *middle = &canvas[(row[i] + row[j]) / 2][(column[i] + column[j]) / 2];
      if (columns == 0)
        *middle = bond ? '|' : ':';
      else
        memset(middle - 1, bond ? '-' : '.', 3);
    }
  }
  canvas[row[0]][column[0] - 1] = '(';
  canvas[row[0]][column[0] + 1] = ')';

  for (int i = 0; i <= bottom - top; i++) {
    int width = sizeof canvas[i];
    while (width > 0 && canvas[i][width - 1] == ' ') width--;
    printf("%.*s\n", width, canvas[i]);
  }
}

int main(int argc, char **argv) {
  if (argc != 1) fail("unexpected argument '%s'", argv[1]);
  struct dirent **files;
  int count = scandir("/in", &files, is_input, alphasort);
  if (count < 1 || count > MAX_FOLDS) fail("expected 1 to %d folds in /in", MAX_FOLDS);
  for (int i = 0; i < count; i++) read_fold(files[i]->d_name, &folds[i]);
  qsort(folds, (size_t)count, sizeof folds[0], compare);
  const struct fold *best = &folds[0];

  printf("Folds of %s\n\n energy  folds  different\n", sequence);
  for (int i = 0; i < count;) {
    int first = i, different = 1;
    while (++i < count && folds[i].energy == folds[first].energy)
      different += strcmp(folds[i].moves, folds[i - 1].moves) != 0;
    printf("%7d %6d %10d\n", folds[first].energy, i - first, different);
  }
  printf("\nThe best of them, starting at the bracket. Dotted lines are contacts.\n\n");
  draw(best->moves);
  if (ferror(stdout) || fclose(stdout) != 0) fail("cannot write the report");

  FILE *out = fopen("/out/fold.txt", "w");
  if (!out || fprintf(out, "sequence %s\nmoves %s\nenergy %d\n", sequence, best->moves, best->energy) < 0 ||
      fclose(out) != 0)
    fail("cannot write /out/fold.txt");
  return 0;
}
