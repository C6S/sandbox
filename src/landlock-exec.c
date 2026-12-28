/* Runs a command that can't reach abstract unix sockets made outside it:
     landlock-exec COMMAND [ARGS...]

   Those sockets have a name but no path, so no mount hides them; only the
   network namespace bounds them, and a sandbox with net=1 shares the host's.
   Landlock's scope closes that. The command's own abstract sockets, and
   those of its children, keep working.

   sandbox.sh puts this between bwrap and the command. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The kernel's names for these are too new for some <linux/landlock.h>, and
   the syscall numbers are the same on every arch. */
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#define CREATE_RULESET_VERSION (1U << 0)
#define SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#define SCOPE_ABI 6 /* Linux 6.12 */

struct ruleset_attr {
  uint64_t handled_access_fs;
  uint64_t handled_access_net;
  uint64_t scoped;
};

static int fail(const char *what) {
  fprintf(stderr, "landlock-exec: %s: %s\n", what, strerror(errno));
  return 126;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: landlock-exec COMMAND [ARGS...]\n");
    return 2;
  }

  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                     CREATE_RULESET_VERSION);
  if (abi < 0 && errno != ENOSYS && errno != EOPNOTSUPP)
    return fail("landlock version");

  if (abi < SCOPE_ABI) {
    /* As with resource caps: the rest of the sandbox holds, so say it and go
       on. Once the kernel has it, failing to apply it is fatal. */
    fprintf(stderr, "LANDLOCK: needs Linux 6.12 with Landlock enabled; "
                    "the host's abstract unix sockets stay reachable\n");
  } else {
    struct ruleset_attr attr = {.scoped = SCOPE_ABSTRACT_UNIX_SOCKET};
    int fd = syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
    if (fd < 0)
      return fail("landlock ruleset");
    /* bwrap has set it already; Landlock insists on it */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
      return fail("no_new_privs");
    if (syscall(SYS_landlock_restrict_self, fd, 0))
      return fail("landlock restrict");
    close(fd);
  }

  execvp(argv[1], argv + 1);
  fail(argv[1]);
  return errno == ENOENT ? 127 : 126;
}
