#define _GNU_SOURCE
#include <seccomp.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <sys/ioctl.h> /* arch-correct TIOCSTI / TIOCLINUX */
#include <sys/socket.h> /* AF_ALG / AF_VSOCK */
#include <sched.h>     /* arch-correct CLONE_NEWUSER */

/* Fallbacks only if the headers above don't define them; the header
   value is authoritative and per-arch correct where it exists. */
#ifndef TIOCSTI
#define TIOCSTI 0x5412
#endif
#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif

int main(int argc, char **argv) {
  /* "allow-userns" omits the user-namespace/mount rules; any other
     profile name (i.e. "default") gets the full rule set — fail closed. */
  int allow_userns = (argc > 1 && strcmp(argv[1], "allow-userns") == 0);
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
  if (!ctx) return 1;

  /* The filter knows the build arch only, and kills whatever makes a call
     through another ABI: 32-bit programs, and 64-bit ones that try i386's
     int 0x80 or x32. Otherwise every rule would need a twin for them, and
     some can't have one: i386 also makes sockets through socketcall(), whose
     arguments a filter can't see. */
  if (seccomp_attr_set(ctx, SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS))
    return 1;

  const char *deny[] = {
    "add_key", "keyctl", "request_key",
    "bpf", "userfaultfd", "perf_event_open",
    "open_by_handle_at", "name_to_handle_at", "kcmp", "ptrace",
    "process_vm_readv", "process_vm_writev",
    "init_module", "finit_module", "delete_module",
    "kexec_load", "kexec_file_load", "reboot",
    "iopl", "ioperm", "swapon", "swapoff", "acct",
    "settimeofday", "adjtimex", "clock_adjtime",
    "uselib", "personality", "_sysctl", "sysfs", "ustat", "nfsservctl",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    NULL
  };

  for (int i = 0; deny[i]; i++) {
    int nr = seccomp_syscall_resolve_name(deny[i]);
    if (nr != __NR_SCMP_ERROR)
      seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), nr, 0);
  }

  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(ioctl), 1,
                   SCMP_A1(SCMP_CMP_EQ, TIOCSTI));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(ioctl), 1,
                   SCMP_A1(SCMP_CMP_EQ, TIOCLINUX));

  /* Socket families with no use in here: the kernel's crypto API, and
     channels to a hypervisor or VMs. */
  const int families[] = { AF_ALG, AF_VSOCK };
  for (size_t i = 0; i < sizeof families / sizeof *families; i++) {
    int rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), 1,
                              SCMP_A0(SCMP_CMP_EQ, families[i]));
    if (rc < 0) {
      fprintf(stderr, "socket family %d: %s\n", families[i], strerror(-rc));
      return 1;
    }
  }

  if (!allow_userns) {
    /* Block new user namespaces without touching ordinary fork/threads:
       only match calls whose flags request CLONE_NEWUSER. This filters
       arg 0 (flags), which holds for x86_64/aarch64; a few
       arches (e.g. s390) put flags elsewhere, so strict userns blocking
       is only validated on the arches above. */
    seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(clone), 1,
                     SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER));
    seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(unshare), 1,
                     SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER));

    /* clone3 hides its flags in a struct we cannot inspect from seccomp;
       return ENOSYS so libc falls back to clone(), which is filtered. */
    int nr_clone3 = seccomp_syscall_resolve_name("clone3");
    if (nr_clone3 != __NR_SCMP_ERROR)
      seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), nr_clone3, 0);

    const char *mnt[] = {
      "mount", "umount2", "pivot_root", "move_mount", "open_tree",
      "fsopen", "fsconfig", "fsmount", "mount_setattr", NULL
    };

    for (int i = 0; mnt[i]; i++) {
      int nr = seccomp_syscall_resolve_name(mnt[i]);
      if (nr != __NR_SCMP_ERROR)
        seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), nr, 0);
    }
  }

  seccomp_export_bpf(ctx, STDOUT_FILENO);
  seccomp_release(ctx);

  return 0;
}
