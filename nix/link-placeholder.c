/* Loaded into extractors by unblob, see python/unblob/extractors/links.py.
 *
 * If the kernel refuses a hard link with EXDEV, make an empty file instead, write its
 * inode number and both absolute paths to the file descriptor UNBLOB_LINK_LOG, and
 * report success. The content is up to unblob, which checks the paths.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int put_path(char *to, size_t room, const char *path)
{
	char cwd[PATH_MAX];
	int len;

	if (path[0] == '/')
		len = snprintf(to, room, "%s", path);
	else if (getcwd(cwd, sizeof(cwd)))
		len = snprintf(to, room, "%s/%s", cwd, path);
	else
		return -1;
	return len < 0 || (size_t)len >= room ? -1 : len + 1;
}

static int placeholder(const char *from, const char *to)
{
	const char *log = getenv("UNBLOB_LINK_LOG");
	char record[2 * PATH_MAX + 32];
	struct stat st;
	int fd, len, n;

	if (!log)
		goto refused;
	fd = open(to, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	n = fstat(fd, &st);
	close(fd);
	if (n)
		goto remove;

	len = sprintf(record, "%llu", (unsigned long long)st.st_ino) + 1;
	n = put_path(record + len, sizeof(record) - len, from);
	if (n < 0)
		goto remove;
	len += n;
	n = put_path(record + len, sizeof(record) - len, to);
	if (n < 0)
		goto remove;
	len += n;
	if (write(atoi(log), record, len) == len)
		return 0;
remove:
	unlink(to);
refused:
	errno = EXDEV;
	return -1;
}

int link(const char *from, const char *to)
{
	int (*next)(const char *, const char *) = dlsym(RTLD_NEXT, "link");
	int ret = next(from, to);

	return ret && errno == EXDEV ? placeholder(from, to) : ret;
}

int linkat(int from_dir, const char *from, int to_dir, const char *to, int flags)
{
	int (*next)(int, const char *, int, const char *, int) = dlsym(RTLD_NEXT, "linkat");
	int ret = next(from_dir, from, to_dir, to, flags);

	if (ret && errno == EXDEV && (from_dir == AT_FDCWD || from[0] == '/') &&
	    (to_dir == AT_FDCWD || to[0] == '/'))
		return placeholder(from, to);
	return ret;
}
