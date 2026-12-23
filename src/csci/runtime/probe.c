/* The csci self-test kernel.
 *
 * Exercises everything that has ever made two computers disagree: transcendental functions, NaN payloads, signed
 * zeros, SIMD lanes, integer edge cases, allocation failure, directory order, clocks and "random" numbers. A machine
 * whose outcome digest differs from csci.runtime.selftest.GOLDEN_PROBE_OUTCOME must not contribute results.
 *
 * Build: csci kernel build probe.c -o probe.wasm -- -msimd128 -DCSCI_UNCHECKED_ALLOC
 */
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef float v4f __attribute__((vector_size(16)));
typedef int32_t v4i __attribute__((vector_size(16)));
typedef double v2d __attribute__((vector_size(16)));

static uint64_t hash = 14695981039346656037ull;

static void mix(const void *data, size_t size) {
  const unsigned char *bytes = data;
  for (size_t i = 0; i < size; i++) hash = (hash ^ bytes[i]) * 1099511628211ull;
}
static void mix_double(double value) { mix(&value, sizeof value); }

static void report(FILE *out, const char *section) {
  printf("%-10s %016llx\n", section, (unsigned long long)hash);
  fprintf(out, "%s=%016llx\n", section, (unsigned long long)hash);
}

int main(int argc, char **argv) {
  uint32_t data[256];
  FILE *in = fopen("/in/data.bin", "rb");
  if (!in || fread(data, sizeof data, 1, in) != 1) return 2;
  fclose(in);
  mkdir("/out/nested", 0755);
  FILE *out = fopen("/out/nested/probe.tmp", "wb");
  if (!out) return 3;

  for (int i = 0; i < argc; i++) mix(argv[i], strlen(argv[i]) + 1);
  const char *variable = getenv("CSCI_PROBE");
  mix(variable, variable ? strlen(variable) : 0);
  report(out, "arguments");

  for (int i = 0; i < 256; i++) {
    double x = (double)data[i] / 4294967296.0 * 40.0 - 20.0, y = (double)data[255 - i] / 4294967296.0;
    mix_double(sin(x)), mix_double(cos(x * 1e5)), mix_double(tan(x)), mix_double(exp(x)), mix_double(log(y + 1e-9));
    mix_double(pow(y + 0.5, x)), mix_double(tgamma(y * 8 + 0.1)), mix_double(erf(x / 7)), mix_double(atan2(x, y));
    mix_double(cbrt(x)), mix_double(hypot(x, y)), mix_double(fma(x, y, -x)), mix_double(remainder(x, y + 0.01));
    float f = (float)x;
    f = sinf(f) * 1.0000001f + expf(-fabsf(f));
    mix(&f, sizeof f);
  }
  report(out, "libm");

  volatile double zero = 0.0, one = 1.0;
  volatile float zerof = 0.0f;
  double infinity = one / zero;
  double nans[] = {zero / zero, infinity - infinity, sqrt(-one), zero * infinity, fmod(one, zero), log(-one), -(zero / zero)};
  mix(nans, sizeof nans);
  float nanf32 = zerof / zerof;
  mix(&nanf32, sizeof nanf32);
  mix_double(fmin(-zero, zero)), mix_double(fmax(-zero, zero)), mix_double(copysign(one, -zero)), mix_double(5e-324 / 2);
  report(out, "nan");

  v4f a = {1.5f, -0.0f, 3e38f, 1e-40f}, b = {zerof, zerof, 10.0f, 0.5f}, quotient = a / b, product = a * b * b;
  v2d c = {infinity, -1e308}, d = {-infinity, -1e308}, sum = c + d;
  v4i e = {INT32_MAX, INT32_MIN, 7, -7}, f = {1, -1, -3, 3}, wrapped = (v4i)((v4f)(e * f) + quotient);
  mix(&quotient, 16), mix(&product, 16), mix(&sum, 16), mix(&wrapped, 16);
  report(out, "simd");

  uint64_t state = 88172645463325252ull;
  for (int i = 0; i < 20000; i++) {
    state ^= state << 13, state ^= state >> 7, state ^= state << 17;
    int64_t numerator = (int64_t)state;
    int32_t divisor = (int32_t)(state >> 33) | 1;
    int64_t parts[] = {numerator / divisor, numerator % divisor, __builtin_clzll(state), __builtin_popcountll(state),
                       (int64_t)((unsigned __int128)state * (state ^ 0x9e3779b97f4a7c15ull) >> 64)};
    mix(parts, sizeof parts);
  }
  report(out, "integer");

  int blocks = 0;
  for (void *block; blocks < 4096 && (block = malloc(1 << 20)); blocks++) memset(block, blocks, 64);
  mix(&blocks, sizeof blocks); /* how much memory a kernel gets is part of the contract */
  report(out, "memory");

  struct timespec before, after, nap = {1, 500000000};
  clock_gettime(CLOCK_REALTIME, &before), nanosleep(&nap, NULL), clock_gettime(CLOCK_REALTIME, &after);
  mix(&before.tv_sec, sizeof before.tv_sec), mix(&after.tv_sec, sizeof after.tv_sec), mix(&after.tv_nsec, sizeof after.tv_nsec);
  report(out, "clock");

  unsigned char entropy[40];
  if (getentropy(entropy, sizeof entropy) != 0) return 4;
  mix(entropy, sizeof entropy);
  report(out, "random");

  const char *names[] = {"zeta", "alpha", "Mid", "beta"};
  for (int i = 0; i < 4; i++) {
    char path[64];
    snprintf(path, sizeof path, "/tmp/%s", names[i]);
    FILE *file = fopen(path, "w");
    if (!file) return 5;
    fprintf(file, "%d", i), fclose(file);
  }
  DIR *directory = opendir("/tmp");
  if (!directory) return 6;
  for (struct dirent *entry; (entry = readdir(directory));) {
    struct stat info;
    char path[300];
    snprintf(path, sizeof path, "/tmp/%s", entry->d_name);
    if (stat(path, &info) != 0) return 7;
    mix(entry->d_name, strlen(entry->d_name)), mix(&info.st_ino, sizeof info.st_ino), mix(&info.st_mtime, sizeof info.st_mtime);
  }
  closedir(directory);
  if (fopen("/in/data.bin", "r+b") != NULL || errno != EROFS) return 8;
  if (access("/etc/passwd", F_OK) == 0) return 9;
  report(out, "files");

  fclose(out);
  return rename("/out/nested/probe.tmp", "/out/probe.txt") == 0 ? 0 : 10;
}
