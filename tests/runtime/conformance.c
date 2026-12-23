/* File-system behaviour that real programs rely on. Exits with the line number of the first broken expectation. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define EXPECT(condition) do { if (!(condition)) { printf("line %d: %s (errno %d)\n", __LINE__, #condition, errno); return __LINE__; } } while (0)
#define FAILS_WITH(call, code) do { errno = 0; EXPECT((call) == -1); EXPECT(errno == (code)); } while (0)

static int count(const char *path) {
  DIR *directory = opendir(path);
  int entries = 0;
  if (!directory) return -1;
  while (readdir(directory)) entries++;
  closedir(directory);
  return entries;
}

int main(void) {
  char buffer[64] = {0};
  struct stat info;

  /* inputs are readable and nothing else */
  int fd = open("/in/hello.txt", O_RDONLY);
  EXPECT(fd >= 3);
  EXPECT(read(fd, buffer, 3) == 3 && memcmp(buffer, "hel", 3) == 0);
  EXPECT(lseek(fd, -1, SEEK_END) == 4 && read(fd, buffer, 9) == 1 && buffer[0] == 'o' && read(fd, buffer, 9) == 0);
  EXPECT(pread(fd, buffer, 2, 1) == 2 && buffer[0] == 'e' && lseek(fd, 0, SEEK_CUR) == 5);
  FAILS_WITH(lseek(fd, -1, SEEK_SET), EINVAL);
  FAILS_WITH(write(fd, "x", 1), EBADF);
  EXPECT(fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size == 5 && info.st_mtime == 0);
  EXPECT(close(fd) == 0);
  FAILS_WITH(close(fd), EBADF);
  FAILS_WITH(open("/in/hello.txt", O_WRONLY), EROFS);
  FAILS_WITH(open("/in/hello.txt", O_RDONLY | O_TRUNC), EROFS);
  FAILS_WITH(open("/in/new", O_CREAT | O_WRONLY, 0644), EROFS);
  FAILS_WITH(open("/new", O_CREAT | O_WRONLY, 0644), EROFS);
  FAILS_WITH(unlink("/in/hello.txt"), EROFS);
  FAILS_WITH(mkdir("/x", 0755), EROFS);
  FAILS_WITH(rmdir("/out"), EROFS);
  FAILS_WITH(open("/missing", O_RDONLY), ENOENT);
  FAILS_WITH(open("/in/hello.txt/x", O_RDONLY), ENOTDIR);
  FAILS_WITH(open("/in/hello.txt/", O_RDONLY), ENOTDIR);
  FAILS_WITH(open("/in", O_WRONLY), EISDIR);

  /* no way out */
  FAILS_WITH(stat("/etc/passwd", &info), ENOENT);
  EXPECT(open("../../../../etc/passwd", O_RDONLY) == -1);
  EXPECT(open("/out/../../etc/passwd", O_RDONLY) == -1);
  EXPECT(symlink("/etc", "/out/link") == -1);
  EXPECT(link("/in/hello.txt", "/out/link") == -1);

  /* writing */
  fd = open("/out/a", O_CREAT | O_EXCL | O_RDWR, 0644);
  EXPECT(fd >= 3);
  FAILS_WITH(open("/out/a", O_CREAT | O_EXCL | O_RDWR, 0644), EEXIST);
  EXPECT(write(fd, "0123456789", 10) == 10);
  EXPECT(pwrite(fd, "AB", 2, 4) == 2 && lseek(fd, 0, SEEK_CUR) == 10);
  EXPECT(lseek(fd, 12, SEEK_SET) == 12 && write(fd, "Z", 1) == 1); /* sparse gap reads as zeros */
  EXPECT(pread(fd, buffer, 13, 0) == 13 && memcmp(buffer, "0123AB6789\0\0Z", 13) == 0);
  EXPECT(ftruncate(fd, 5) == 0 && fstat(fd, &info) == 0 && info.st_size == 5);
  EXPECT(close(fd) == 0);
  fd = open("/out/a", O_WRONLY | O_APPEND);
  EXPECT(write(fd, "!", 1) == 1 && lseek(fd, 0, SEEK_SET) == 0 && write(fd, "?", 1) == 1 && close(fd) == 0);
  fd = open("/out/a", O_RDONLY);
  EXPECT(read(fd, buffer, 64) == 7 && memcmp(buffer, "0123A!?", 7) == 0);

  /* an unlinked file lives until its last descriptor closes */
  EXPECT(unlink("/out/a") == 0 && stat("/out/a", &info) == -1);
  EXPECT(pread(fd, buffer, 1, 0) == 1 && buffer[0] == '0' && close(fd) == 0);

  /* directories */
  EXPECT(mkdir("/out/d", 0755) == 0 && mkdir("/out/d/e", 0755) == 0);
  FAILS_WITH(mkdir("/out/d", 0755), EEXIST);
  FAILS_WITH(rmdir("/out/d"), ENOTEMPTY);
  FAILS_WITH(unlink("/out/d"), EISDIR);
  EXPECT(count("/out") == 3); /* . .. d */
  FAILS_WITH(rename("/out/d", "/out/d/e/f"), EINVAL);
  EXPECT(rename("/out/d/e", "/tmp/moved") == 0 && rmdir("/out/d") == 0 && count("/tmp") == 3);
  FAILS_WITH(open("/out/sp ace", O_CREAT | O_WRONLY, 0644), EILSEQ);

  /* rename replaces files and refuses to mix files with directories */
  EXPECT(close(open("/tmp/one", O_CREAT | O_WRONLY, 0644)) == 0 && close(open("/tmp/two", O_CREAT | O_WRONLY, 0644)) == 0);
  EXPECT(rename("/tmp/one", "/tmp/two") == 0 && stat("/tmp/one", &info) == -1);
  FAILS_WITH(rename("/tmp/two", "/tmp/moved"), EISDIR);
  FAILS_WITH(rename("/tmp/moved", "/tmp/two"), ENOTDIR);
  FAILS_WITH(rename("/in/hello.txt", "/out/stolen"), EROFS);
  EXPECT(rmdir("/tmp/moved") == 0 && unlink("/tmp/two") == 0);

  /* stdio are pipes */
  EXPECT(isatty(1) == 0 && read(0, buffer, 1) == 0);
  FAILS_WITH(lseek(1, 0, SEEK_CUR), ESPIPE);
  puts("ok");
  return 0;
}
