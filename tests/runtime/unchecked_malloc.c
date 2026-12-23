/* A matrix allocated row by row by someone who, as is normal on Linux, never checks malloc. With too little memory the
 * failed rows all alias address 0 and the sum is wrong, identically on every machine, so no quorum would ever notice. */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
  enum { ROWS = 100, COLUMNS = 131072 };
  double **matrix = malloc(ROWS * sizeof *matrix), sum = 0;
  for (int row = 0; row < ROWS; row++) {
    matrix[row] = malloc(COLUMNS * sizeof **matrix);
    for (int column = 0; column < COLUMNS; column++) matrix[row][column] = row;
  }
  for (int row = 0; row < ROWS; row++) sum += matrix[row][0];
  printf("%.0f\n", sum);
  return 0;
}
