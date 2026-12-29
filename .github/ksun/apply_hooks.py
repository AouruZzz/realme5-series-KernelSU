"""Apply anchored KernelSU-Next legacy manual hooks into the isolated C.63 trial tree."""
from pathlib import Path
import re
import sys


CAN_AND_PATH_UMOUNT = """static int can_umount(const struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);

\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
\t\treturn -EINVAL;
\tif (!may_mount())
\t\treturn -EPERM;
\tif (path->dentry != path->mnt->mnt_root)
\t\treturn -EINVAL;
\tif (!check_mnt(mnt))
\t\treturn -EINVAL;
\tif (mnt->mnt.mnt_flags & MNT_LOCKED)
\t\treturn -EINVAL;
\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))
\t\treturn -EPERM;
\treturn 0;
}

int path_umount(struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);
\tint ret;

\tret = can_umount(path, flags);
\tif (!ret)
\t\tret = do_umount(mnt, flags);
\tdput(path->dentry);
\tmntput_no_expire(mnt);
\treturn ret;
}

"""


def replace_once(path: Path, pattern: str, transform, label: str, flags: int = re.MULTILINE) -> None:
    text = path.read_text(encoding="utf-8")
    matches = list(re.finditer(pattern, text, flags))
    if len(matches) != 1:
        raise SystemExit(f"STOP [{label}]: expected 1 match in {path}, found {len(matches)}")
    m = matches[0]
    updated = text[:m.start()] + transform(m.group(0)) + text[m.end():]
    if updated == text:
        raise SystemExit(f"STOP [{label}]: no-op replacement in {path}")
    path.write_text(updated, encoding="utf-8", newline="\n")
    print(f"OK: {label} ({path.name})")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: apply_hooks.py <trial-kernel-tree>")
    root = Path(sys.argv[1]).resolve()
    if not (root / "kernel/reboot.c").is_file():
        raise SystemExit(f"Invalid kernel tree: {root}")

    # 1. kernel/reboot.c — supercall hook before CAP_SYS_BOOT / magic checks
    reboot = root / "kernel/reboot.c"
    replace_once(
        reboot,
        r"^SYSCALL_DEFINE4\(reboot, int, magic1, int, magic2, unsigned int, cmd,\s+void __user \*, arg\)",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);\n"
            "#endif\n\n" + s
        ),
        "reboot.c decl",
    )
    replace_once(
        reboot,
        r"^[ \t]*/\* We only trust the superuser with rebooting the system\. \*/",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n"
            "#endif\n\n" + s
        ),
        "reboot.c hook",
    )

    # 2. fs/exec.c — do_execveat_common passes struct user_arg_ptr* per legacy init.c
    exec_c = root / "fs/exec.c"
    replace_once(
        exec_c,
        r"^static int do_execveat_common\(int fd, struct filename \*filename,",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, "
            "void *argv, void *envp, int *flags);\n"
            "#endif\n\n" + s
        ),
        "exec.c decl",
    )
    replace_once(
        exec_c,
        r"(^static int do_execveat_common\([\s\S]{0,600}?if \(IS_ERR\(filename\)\)\n[ \t]*return PTR_ERR\(filename\);)",
        lambda s: s + "\n\n#ifdef CONFIG_KSU\n\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n#endif",
        "exec.c hook",
    )

    # 3. fs/open.c — SYSCALL_DEFINE3(faccessat)
    open_c = root / "fs/open.c"
    replace_once(
        open_c,
        r"^SYSCALL_DEFINE3\(faccessat, int, dfd, const char __user \*, filename, int, mode\)",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, "
            "int *mode, int *__unused_flags);\n"
            "#endif\n\n" + s
        ),
        "open.c decl",
    )
    replace_once(
        open_c,
        r"^[ \t]*if \(mode & ~S_IRWXO\)[^\n]*\n[ \t]*return -EINVAL;",
        lambda s: s + "\n\n#ifdef CONFIG_KSU\n\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n#endif",
        "open.c hook",
    )

    # 4. fs/read_write.c — vfs_read init.rc proxy hook
    rw_c = root / "fs/read_write.c"
    replace_once(
        rw_c,
        r"^ssize_t vfs_read\(struct file \*file, char __user \*buf, size_t count, loff_t \*pos\)",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr, "
            "size_t *count_ptr, loff_t **pos);\n"
            "#endif\n\n" + s
        ),
        "read_write.c decl",
    )
    replace_once(
        rw_c,
        r"(^ssize_t vfs_read\([\s\S]{0,600}?)([ \t]*ret = rw_verify_area\(READ, file, pos, count\);)",
        lambda s: s.replace(
            "ret = rw_verify_area(READ, file, pos, count);",
            "#ifdef CONFIG_KSU\n\tksu_handle_vfs_read(&file, &buf, &count, &pos);\n#endif\n\tret = rw_verify_area(READ, file, pos, count);",
            1,
        ),
        "read_write.c hook",
    )

    # 5. fs/stat.c — vfs_statx covers newfstatat (native & compat)
    stat_c = root / "fs/stat.c"
    replace_once(
        stat_c,
        r"^int vfs_statx\(int dfd, const char __user \*filename, int flags,",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);\n"
            "#endif\n\n" + s
        ),
        "stat.c decl",
    )
    replace_once(
        stat_c,
        r"^[ \t]*if \(\(flags & ~\(AT_SYMLINK_NOFOLLOW \| AT_NO_AUTOMOUNT \|\s+AT_EMPTY_PATH \| KSTAT_QUERY_FLAGS\)\) != 0\)\n[ \t]*return -EINVAL;",
        lambda s: s + "\n\n#ifdef CONFIG_KSU\n\tksu_handle_stat(&dfd, &filename, &flags);\n#endif",
        "stat.c hook",
    )

    # 6. drivers/input/input.c — keep VENDOR_EDIT oppo_sync_key_event intact
    input_c = root / "drivers/input/input.c"
    replace_once(
        input_c,
        r"^static void input_handle_event\(struct input_dev \*dev,",
        lambda s: (
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);\n"
            "#endif\n\n" + s
        ),
        "input.c decl",
    )
    replace_once(
        input_c,
        r"^#ifdef VENDOR_EDIT\n[ \t]*oppo_sync_key_event\(type, code, value\);\n#endif",
        lambda s: s + "\n\n#ifdef CONFIG_KSU\n\tksu_handle_input_handle_event(&type, &code, &value);\n#endif",
        "input.c hook",
    )

    # 7. fs/namespace.c & fs/internal.h — explicit path_umount backport (skips Kbuild sed)
    replace_once(
        root / "fs/namespace.c",
        r"^static bool is_mnt_ns_file\(struct dentry \*dentry\)",
        lambda s: CAN_AND_PATH_UMOUNT + s,
        "namespace.c path_umount",
    )
    replace_once(
        root / "fs/internal.h",
        r"^extern void __init mnt_init\(void\);",
        lambda s: s + "\nint path_umount(struct path *path, int flags);",
        "internal.h path_umount",
    )

    # 8. drivers/Makefile & drivers/Kconfig
    replace_once(
        root / "drivers/Makefile",
        r"^obj-\$\(CONFIG_QIHOO\)[ \t]+\+= qihoo/\n#endif /\* VENDOR_EDIT \*/",
        lambda s: s + "\n\nobj-$(CONFIG_KSU)\t\t+= kernelsu/",
        "drivers/Makefile",
    )
    replace_once(
        root / "drivers/Kconfig",
        r'^source "drivers/nfc/p73-spi/Kconfig"\n\nendmenu',
        lambda s: 'source "drivers/nfc/p73-spi/Kconfig"\n\nsource "drivers/kernelsu/Kconfig"\n\nendmenu',
        "drivers/Kconfig",
    )


if __name__ == "__main__":
    main()