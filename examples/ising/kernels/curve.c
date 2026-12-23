/* Merges Ising simulations into a magnetisation curve and sets it against the exact solution.
 *
 * usage: curve
 *
 * Every file in /in is the /out/run.txt of one ising.c run. All runs must share SIZE, EQUILIBRATION and SWEEPS, and
 * every temperature needs at least two runs with different seeds. Writes
 *
 *   /out/curve.csv  one row per temperature: mean |m| and its standard error, energy per site, Binder cumulant and the
 *                   exact magnetisation of an infinite lattice
 *   /out/curve.svg  the same magnetisations as a chart
 *
 * Build: csci kernel build curve.c -o curve.wasm
 */
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned __int128 u128; /* sums of M^4 do not fit in 64 bits */

enum { MAX_RUNS = 10000 };                        /* as many files as a task can have */
enum { MAX_SIZE = 512, MAX_SWEEPS = 1000000000 }; /* as in ising.c */

struct run {
  double temperature;
  u128 size, seed, equilibration, sweeps, broken_bonds, abs_m, m2, m4;
};

struct point {
  double temperature, abs_m, abs_m_error, energy, binder;
};

__attribute__((format(printf, 1, 2))) static _Noreturn void die(const char *format, ...) {
  va_list values;
  va_start(values, format);
  fputs("curve: ", stderr);
  vfprintf(stderr, format, values);
  fputc('\n', stderr);
  exit(1);
}

/* Reads the line "NAME VALUE" and returns VALUE. Insisting on the line break catches a file that was cut short. */
static const char *read_value(FILE *in, const char *path, const char *name) {
  static char line[128];
  size_t length = strlen(name);
  char *end = fgets(line, sizeof line, in) ? strchr(line, '\n') : NULL;
  if (!end || strncmp(line, name, length) != 0 || line[length] != ' ')
    die("%s: expected the line '%s ...'", path, name);
  *end = '\0';
  return line + length + 1;
}

static u128 read_integer(FILE *in, const char *path, const char *name, u128 low, u128 high) {
  const char *text = read_value(in, path, name);
  size_t digits = strspn(text, "0123456789");
  u128 value = 0;
  for (size_t i = 0; i < digits; i++) value = value * 10 + (u128)(text[i] - '0');
  if (digits == 0 || digits > 38 /* could have overflowed */ || text[digits] != '\0' || value < low || value > high)
    die("%s: %s cannot be '%s'", path, name, text);
  return value;
}

static struct run read_run(const char *path) {
  FILE *in = fopen(path, "r");
  if (!in) die("cannot open %s", path);
  struct run run;
  run.size = read_integer(in, path, "size", 3, MAX_SIZE);
  const char *text = read_value(in, path, "temperature");
  char *end;
  run.temperature = strtod(text, &end);
  if (text[strspn(text, "0123456789.")] != '\0' || end == text || *end != '\0' || run.temperature < 0.1 ||
      run.temperature > 10.0)
    die("%s: temperature cannot be '%s'", path, text);
  run.seed = read_integer(in, path, "seed", 0, UINT64_MAX);
  run.equilibration = read_integer(in, path, "equilibration", 0, MAX_SWEEPS);
  run.sweeps = read_integer(in, path, "sweeps", 1, MAX_SWEEPS);
  /* No configuration has more than two broken bonds per site or a larger |M| than the number of sites. And the mean of
     the squares of some numbers is at least the square of their mean, which is rounded down here. */
  u128 sites = run.size * run.size;
  run.broken_bonds = read_integer(in, path, "broken_bonds", 0, 2 * sites * run.sweeps);
  run.abs_m = read_integer(in, path, "abs_m", 0, sites * run.sweeps);
  run.m2 = read_integer(in, path, "m2", run.abs_m / run.sweeps * run.abs_m, sites * run.abs_m);
  run.m4 = read_integer(in, path, "m4", run.m2 / run.sweeps * run.m2, sites * sites * run.m2);
  if (fgetc(in) != EOF || ferror(in)) die("%s: expected nothing after m4", path);
  fclose(in);
  return run;
}

static int by_temperature_and_seed(const void *a, const void *b) {
  const struct run *x = a, *y = b;
  if (x->temperature != y->temperature) return x->temperature < y->temperature ? -1 : 1;
  return (x->seed > y->seed) - (x->seed < y->seed);
}

/* Reads and sorts all runs. The last digits of a floating-point sum depend on the order of its terms, and that must not
 * depend on what the files happen to be called. */
static int read_runs(struct run *runs) {
  int count = 0;
  DIR *directory = opendir("/in");
  if (!directory) die("there are no runs in /in");
  struct dirent *entry;
  while (errno = 0, (entry = readdir(directory)) != NULL) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
    if (count == MAX_RUNS) die("more than %d runs", MAX_RUNS);
    char path[300];
    snprintf(path, sizeof path, "/in/%s", entry->d_name);
    struct run run = read_run(path);
    runs[count++] = run;
    if (run.size != runs[0].size || run.equilibration != runs[0].equilibration || run.sweeps != runs[0].sweeps)
      die("%s: size, equilibration and sweeps must be the same in all runs", path);
  }
  if (errno != 0) die("cannot list /in");
  closedir(directory);
  if (count == 0) die("there are no runs in /in");
  qsort(runs, (size_t)count, sizeof *runs, by_temperature_and_seed);
  return count;
}

/* Averages `count` runs at one temperature, sorted by seed. */
static struct point average(const struct run *runs, int count) {
  if (count < 2) die("a single run at temperature %g cannot tell how large its error is", runs->temperature);
  u128 broken_bonds = 0, abs_m = 0, m2 = 0, m4 = 0;
  for (int i = 0; i < count; i++) {
    if (i > 0 && runs[i].seed == runs[i - 1].seed) die("two runs at temperature %g share a seed", runs->temperature);
    broken_bonds += runs[i].broken_bonds;
    abs_m += runs[i].abs_m;
    m2 += runs[i].m2;
    m4 += runs[i].m4;
  }
  if (m2 == 0) die("too few sweeps at temperature %g to see any magnetisation", runs->temperature);

  double sites = (double)(runs->size * runs->size), sweeps = (double)runs->sweeps, samples = sweeps * count;
  struct point point = {.temperature = runs->temperature};
  point.abs_m = (double)abs_m / samples / sites;
  point.energy = 2.0 * (double)broken_bonds / samples / sites - 2.0;
  double mean_m2 = (double)m2 / samples, mean_m4 = (double)m4 / samples;
  point.binder = 1.0 - mean_m4 / (3.0 * mean_m2 * mean_m2); /* 2/3 in an ordered magnet, 0 in a disordered one */

  /* Successive sweeps of a run resemble each other, so treating them as independent would make the error look far too
     small. The runs are independent: their scatter gives an honest one. */
  double scatter = 0.0;
  for (int i = 0; i < count; i++) {
    double deviation = (double)runs[i].abs_m / sweeps / sites - point.abs_m;
    scatter += deviation * deviation;
  }
  point.abs_m_error = sqrt(scatter / (count - 1) / count);
  return point;
}

/* The infinite lattice: Onsager's formula for the magnetisation below the critical temperature, zero above it. */
static double exact_magnetisation(double temperature) {
  double x = 1.0 - pow(sinh(2.0 / temperature), -4.0); /* changes sign at the critical temperature */
  return x > 0.0 ? pow(x, 0.125) : 0.0;
}

static FILE *create(const char *path) {
  FILE *out = fopen(path, "w");
  if (!out) die("cannot create %s", path);
  return out;
}

static void finish(FILE *out, const char *path) {
  if (ferror(out) || fclose(out) != 0) die("cannot write %s", path);
}

static void write_table(const struct point *points, int count) {
  FILE *out = create("/out/curve.csv");
  fprintf(out, "temperature,abs_m,abs_m_stderr,energy,binder,exact_m\n");
  for (const struct point *p = points; p < points + count; p++)
    fprintf(out, "%.15g,%.6f,%.6f,%.6f,%.6f,%.6f\n", p->temperature, p->abs_m, p->abs_m_error, p->energy, p->binder,
            exact_magnetisation(p->temperature));
  finish(out, "/out/curve.csv");
}

/* The chart: a plot area inside an image of 720 x 460, and the temperatures at its left and right edge. */
enum { LEFT = 64, RIGHT = 696, TOP = 116, BOTTOM = 404 };
static double coldest, hottest;

static double x_of(double temperature) {
  return LEFT + (RIGHT - LEFT) * (temperature - coldest) / (hottest - coldest);
}
static double y_of(double m) { return BOTTOM - (BOTTOM - TOP) * m; }

static void write_axes(FILE *out) {
  for (int tenths = 0; tenths <= 10; tenths += 2) {
    double m = tenths / 10.0;
    fprintf(out, "<path d='M%d %.1fH%d' stroke='%s'/><text x='%d' y='%.1f' text-anchor='end'>%.1f</text>\n", LEFT,
            y_of(m), RIGHT, tenths == 0 ? "#c2c2c2" : "#e7e7e7", LEFT - 8, y_of(m) + 4, m);
  }
  /* Label the multiples of 1, 2 or 5 times a power of ten, whichever is the widest spacing that gives four or more. */
  double widest = (hottest - coldest) / 4;
  int exponent = (int)floor(log10(widest));
  double step = pow(10.0, exponent);
  step *= widest >= 5 * step ? 5 : widest >= 2 * step ? 2 : 1;
  double first = ceil(coldest / step);
  for (int i = 0; (first + i) * step <= hottest; i++) /* first++ would have no effect if first were beyond 2^53 */
    fprintf(out, "<text x='%.1f' y='%d' text-anchor='middle'>%.*f</text>\n", x_of((first + i) * step), BOTTOM + 20,
            exponent < 0 ? -exponent : 0, (first + i) * step);
  fprintf(out,
          "<text x='%d' y='%d' text-anchor='middle'>temperature (J / k<tspan font-size='10' dy='3'>B</tspan>"
          "<tspan dy='-3'>)</tspan></text>\n"
          "<text transform='translate(24 %d) rotate(-90)' text-anchor='middle'>mean |m| per spin</text>\n",
          (LEFT + RIGHT) / 2, BOTTOM + 42, (TOP + BOTTOM) / 2);
}

static void write_exact_solution(FILE *out) {
  fprintf(out, "<polyline fill='none' stroke='#f47230' stroke-width='2' stroke-linejoin='round' points='");
  for (int x = LEFT; x <= RIGHT; x++) {
    double temperature = coldest + (hottest - coldest) * (x - LEFT) / (RIGHT - LEFT);
    fprintf(out, "%d,%.1f ", x, y_of(exact_magnetisation(temperature)));
  }
  fprintf(out, "'/>\n");
  double critical = 2.0 / log(1.0 + sqrt(2.0)), x = x_of(critical);
  if (x < LEFT || x > RIGHT) return;
  int fits = x < RIGHT - 90; /* is there room for the label on the right? */
  fprintf(out,
          "<path d='M%.1f %dV%d' stroke='#666' stroke-width='1.5' stroke-dasharray='6 4'/>"
          "<text x='%.1f' y='%d' text-anchor='%s'>"
          "T<tspan font-size='10' dy='3'>c</tspan><tspan dy='-3'> = %.4f</tspan></text>\n",
          x, TOP, BOTTOM, fits ? x + 8 : x - 8, TOP + 14, fits ? "start" : "end", critical);
}

static void write_chart(const struct point *points, int count, const struct run *runs, int run_count) {
  double margin = count > 1 ? 0.04 * (points[count - 1].temperature - points[0].temperature) : 0.1;
  coldest = fmax(0.01, points[0].temperature - margin); /* the exact solution divides by the temperature */
  hottest = points[count - 1].temperature + margin;

  FILE *out = create("/out/curve.svg");
  fprintf(out,
          "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 720 460' width='720' height='460' role='img' "
          "font-family='system-ui, -apple-system, \"Segoe UI\", sans-serif' font-size='13' fill='#666'>\n"
          "<title>Magnetisation of the two-dimensional Ising model against temperature</title>\n"
          "<rect width='720' height='460' fill='#fff'/>\n"
          "<text x='24' y='30' font-size='17' font-weight='600' fill='#191919'>"
          "Magnetisation of the two-dimensional Ising model</text>\n"
          "<text x='24' y='50'>%d × %d lattice, %d independent runs of %d sweeps</text>\n"
          "<circle cx='34' cy='72' r='4' fill='#257de0'/>"
          "<text x='52' y='76'>simulation, with ±1 standard error where it is larger than the dot</text>\n"
          "<path d='M24 90h20' stroke='#f47230' stroke-width='2'/>"
          "<text x='52' y='94'>exact solution for an infinite lattice</text>\n",
          (int)runs->size, (int)runs->size, run_count, (int)runs->sweeps);
  write_axes(out);
  write_exact_solution(out);
  for (const struct point *p = points; p < points + count; p++) {
    double x = x_of(p->temperature);
    fprintf(out,
            "<g><title>T = %.15g: |m| = %.4f ± %.4f</title>"
            "<path d='M%.1f %.1fV%.1f' stroke='#257de0' stroke-width='1.5'/>"
            "<circle cx='%.1f' cy='%.1f' r='5' fill='#257de0' stroke='#fff' stroke-width='2'/></g>\n",
            p->temperature, p->abs_m, p->abs_m_error, x, y_of(p->abs_m - p->abs_m_error),
            y_of(p->abs_m + p->abs_m_error), x, y_of(p->abs_m));
  }
  fprintf(out, "</svg>\n");
  finish(out, "/out/curve.svg");
}

int main(int argc, char **argv) {
  if (argc != 1) die("unexpected argument '%.40s'; the runs are read from /in", argv[1]);
  static struct run runs[MAX_RUNS];
  static struct point points[MAX_RUNS / 2];
  int run_count = read_runs(runs), count = 0;
  for (int first = 0, end = 0; first < run_count; first = end) {
    while (end < run_count && runs[end].temperature == runs[first].temperature) end++;
    points[count++] = average(&runs[first], end - first);
  }
  write_table(points, count);
  write_chart(points, count, runs, run_count);
  return 0;
}
