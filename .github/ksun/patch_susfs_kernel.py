"""Apply SUSFS v1.5.5 kernel patches onto RMX2030 C.63 msm-4.14 with ABI guards."""
from pathlib import Path
import re
import subprocess
import sys


def replace_once(text: str, pattern: str, replacement, label: str) -> str:
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        raise SystemExit(f"STOP [susfs-kernel {label}]: expected 1 match, found {len(matches)}")
    m = matches[0]
    new = replacement(m) if callable(replacement) else replacement
    return text[:m.start()] + new + text[m.end():]


def git_apply_chunk(cwd: Path, chunk: str, label: str) -> None:
    res = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        input=chunk.encode("utf-8"),
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise SystemExit(f"STOP [susfs-kernel git apply {label}]:\n{err}")


PRCTL_BRIDGE = """
#ifdef CONFIG_KSU_SUSFS
int ksu_susfs_handle_prctl(unsigned long cmd, unsigned long arg3,
			   unsigned long arg4, unsigned long arg5)
{
	int error = 0;

	if (current_uid().val != 0)
		return 1;

	switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_sus_path)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_add_sus_path((struct st_susfs_sus_path __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	case CMD_SUSFS_ADD_SUS_MOUNT:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_sus_mount)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_add_sus_mount((struct st_susfs_sus_mount __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_ADD_SUS_KSTAT:
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_sus_kstat)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_add_sus_kstat((struct st_susfs_sus_kstat __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	case CMD_SUSFS_UPDATE_SUS_KSTAT:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_sus_kstat)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_update_sus_kstat((struct st_susfs_sus_kstat __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
	case CMD_SUSFS_ADD_TRY_UMOUNT:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_try_umount)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_add_try_umount((struct st_susfs_try_umount __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	case CMD_SUSFS_RUN_UMOUNT_FOR_CURRENT_MNT_NS: {
		extern void susfs_run_try_umount_for_current_mnt_ns(void);

		susfs_run_try_umount_for_current_mnt_ns();
		if (arg5 && access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error))) {
			if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
				SUSFS_LOGE("copy_to_user() failed\\n");
		}
		return 0;
	}
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	case CMD_SUSFS_SET_UNAME:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_uname)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_set_uname((struct st_susfs_uname __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	case CMD_SUSFS_ENABLE_LOG:
		if (arg3 != 0 && arg3 != 1)
			return 0;
		susfs_set_log(arg3 != 0);
		if (arg5 && access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error))) {
			if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
				SUSFS_LOGE("copy_to_user() failed\\n");
		}
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
		if (!access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_set_cmdline_or_bootconfig((char __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	case CMD_SUSFS_ADD_OPEN_REDIRECT:
		if (!access_ok(VERIFY_READ, (void __user *)arg3, sizeof(struct st_susfs_open_redirect)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = susfs_add_open_redirect((struct st_susfs_open_redirect __user *)arg3);
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
#endif
	case CMD_SUSFS_SHOW_VERSION: {
		size_t vlen = strlen(SUSFS_VERSION) + 1;

		if (!access_ok(VERIFY_WRITE, (void __user *)arg3, vlen) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = copy_to_user((void __user *)arg3, SUSFS_VERSION, vlen) ? -EFAULT : 0;
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	}
	case CMD_SUSFS_SHOW_ENABLED_FEATURES: {
		u64 enabled_features = 0;

		if (!access_ok(VERIFY_WRITE, (void __user *)arg3, sizeof(enabled_features)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
		enabled_features |= (1ULL << 0);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
		enabled_features |= (1ULL << 1);
#endif
#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT
		enabled_features |= (1ULL << 2);
#endif
#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT
		enabled_features |= (1ULL << 3);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
		enabled_features |= (1ULL << 4);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_OVERLAYFS
		enabled_features |= (1ULL << 5);
#endif
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
		enabled_features |= (1ULL << 6);
#endif
#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT
		enabled_features |= (1ULL << 7);
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
		enabled_features |= (1ULL << 8);
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
		enabled_features |= (1ULL << 9);
#endif
#ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
		enabled_features |= (1ULL << 10);
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
		enabled_features |= (1ULL << 11);
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
		enabled_features |= (1ULL << 12);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_SU
		enabled_features |= (1ULL << 13);
#endif
#ifdef CONFIG_KSU_SUSFS_HAS_MAGIC_MOUNT
		enabled_features |= (1ULL << 14);
#endif
		error = copy_to_user((void __user *)arg3, &enabled_features, sizeof(enabled_features)) ? -EFAULT : 0;
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	}
	case CMD_SUSFS_SHOW_VARIANT: {
		size_t vlen = strlen(SUSFS_VARIANT) + 1;

		if (!access_ok(VERIFY_WRITE, (void __user *)arg3, vlen) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = copy_to_user((void __user *)arg3, SUSFS_VARIANT, vlen) ? -EFAULT : 0;
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	}
	case CMD_SUSFS_SHOW_SUS_SU_WORKING_MODE: {
		int mode = SUS_SU_DISABLED;

		if (!access_ok(VERIFY_WRITE, (void __user *)arg3, sizeof(mode)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = copy_to_user((void __user *)arg3, &mode, sizeof(mode)) ? -EFAULT : 0;
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	}
	case CMD_SUSFS_IS_SUS_SU_READY: {
		bool ready = false;

		if (!access_ok(VERIFY_WRITE, (void __user *)arg3, sizeof(ready)) ||
		    !access_ok(VERIFY_WRITE, (void __user *)arg5, sizeof(error)))
			return 0;
		error = copy_to_user((void __user *)arg3, &ready, sizeof(ready)) ? -EFAULT : 0;
		if (copy_to_user((void __user *)arg5, &error, sizeof(error)))
			SUSFS_LOGE("copy_to_user() failed\\n");
		return 0;
	}
	default:
		return 1;
	}
}
#endif
"""


def patch_c63_hunks(kdir: Path) -> None:
    # 1. fs/dcache.c #1
    p = kdir / "fs/dcache.c"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r'(^#include "internal\.h"\n#include "mount\.h")',
        lambda m: "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n#include <linux/susfs_def.h>\n#endif\n\n" + m.group(1),
        "dcache.c include",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 2. fs/namei.c #4 (4.14.117 may_create_in_sticky takes dentry*, inode*)
    p = kdir / "fs/namei.c"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r"(^static int may_create_in_sticky\(struct dentry \* const dir,\n[ \t]*struct inode \* const inode\)\n\{\n)",
        lambda m: (
            m.group(1)
            + "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
            + "\tif (unlikely(inode->i_state & INODE_STATE_SUS_PATH) &&\n"
            + "\t    likely(current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC))\n"
            + "\t\treturn -ENOENT;\n"
            + "#endif\n\n"
        ),
        "namei.c may_create_in_sticky",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 3. fs/namespace.c #1 (preserve VENDOR_EDIT oppo includes)
    p = kdir / "fs/namespace.c"
    t = p.read_text(encoding="utf-8")
    t = replace_once(
        t,
        r"(^#include <linux/sched/task\.h>)",
        lambda m: (
            m.group(1)
            + "\n#if defined(CONFIG_KSU_SUSFS_SUS_MOUNT) || defined(CONFIG_KSU_SUSFS_TRY_UMOUNT)\n"
            + "#include <linux/susfs_def.h>\n"
            + "#endif"
        ),
        "namespace.c include",
    )
    ns_decls = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "extern bool susfs_is_current_ksu_domain(void);\n"
        "extern bool susfs_is_current_zygote_domain(void);\n\n"
        "static DEFINE_IDA(susfs_mnt_id_ida);\n"
        "static DEFINE_IDA(susfs_mnt_group_ida);\n"
        "static int susfs_mnt_id_start = DEFAULT_SUS_MNT_ID;\n"
        "static int susfs_mnt_group_start = DEFAULT_SUS_MNT_GROUP_ID;\n\n"
        "#define CL_ZYGOTE_COPY_MNT_NS BIT(24)\n"
        "#define CL_COPY_MNT_NS BIT(25)\n"
        "#endif\n\n"
        "#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT\n"
        "extern void susfs_auto_add_sus_ksu_default_mount(const char __user *to_pathname);\n"
        "bool susfs_is_auto_add_sus_ksu_default_mount_enabled = true;\n"
        "#endif\n"
        "#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT\n"
        "extern int susfs_auto_add_sus_bind_mount(const char *pathname, struct path *path_target);\n"
        "bool susfs_is_auto_add_sus_bind_mount_enabled = true;\n"
        "#endif\n"
        "#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT\n"
        "extern void susfs_auto_add_try_umount_for_bind_mount(struct path *path);\n"
        "bool susfs_is_auto_add_try_umount_for_bind_mount_enabled = true;\n"
        "#endif\n\n"
    )
    t = replace_once(
        t,
        r"(^/\* Maximum number of mounts in a mount namespace \*/)",
        lambda m: ns_decls + m.group(1),
        "namespace.c decls",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 4. fs/notify/fdinfo.c #4 (IS_ERR(dpath) fix + C.63 mask/ignored_mask)
    p = kdir / "fs/notify/fdinfo.c"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r'([ \t]*u32 mask = mark->mask & IN_ALL_EVENTS;\n)'
        r'([ \t]*seq_printf\(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        r'[ \t]*inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
        r'[ \t]*mask, mark->ignored_mask\);)',
        lambda m: (
            m.group(1)
            + "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
            + "\t\tif (likely(current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC) &&\n"
            + "\t\t    unlikely(inode->i_state & INODE_STATE_SUS_KSTAT)) {\n"
            + "\t\t\tstruct path path;\n"
            + "\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n"
            + "\t\t\tchar *dpath;\n\n"
            + "\t\t\tif (!pathname)\n"
            + "\t\t\t\tgoto out_seq_printf;\n"
            + "\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
            + "\t\t\tif (IS_ERR(dpath) || kern_path(dpath, 0, &path)) {\n"
            + "\t\t\t\tkfree(pathname);\n"
            + "\t\t\t\tgoto out_seq_printf;\n"
            + "\t\t\t}\n"
            + '\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
            + "\t\t\t\t   inode_mark->wd, path.dentry->d_inode->i_ino,\n"
            + "\t\t\t\t   path.dentry->d_inode->i_sb->s_dev, mask, mark->ignored_mask);\n"
            + "\t\t\tshow_mark_fhandle(m, path.dentry->d_inode);\n"
            + "\t\t\tseq_putc(m, '\\n');\n"
            + "\t\t\tiput(inode);\n"
            + "\t\t\tpath_put(&path);\n"
            + "\t\t\tkfree(pathname);\n"
            + "\t\t\treturn;\n"
            + "\t\t}\n"
            + "out_seq_printf:\n"
            + "#endif\n"
            + m.group(2)
        ),
        "fdinfo.c inotify_fdinfo",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 5. fs/proc/task_mmu.c #1
    p = kdir / "fs/proc/task_mmu.c"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r"(^#include <linux/mm_inline\.h>)",
        lambda m: m.group(1) + "\n#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n#include <linux/susfs_def.h>\n#endif",
        "task_mmu.c include",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 6. fs/readdir.c (all 4 actors; 4.14.117 lacks verify_dirent_name)
    p = kdir / "fs/readdir.c"
    t = p.read_text(encoding="utf-8")
    hook = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "\tif (likely(current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC) &&\n"
        "\t    susfs_sus_ino_for_filldir64(ino))\n"
        "\t\treturn 0;\n"
        "#endif\n"
    )
    t = replace_once(t, r"(^#include <linux/uaccess\.h>)", lambda m: m.group(1) + "\n#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n#include <linux/susfs_def.h>\nextern int susfs_sus_ino_for_filldir64(unsigned long ino);\n#endif", "readdir.c include")
    t = replace_once(t, r"(^static int filldir\(struct dir_context \*ctx,[\s\S]*?sizeof\(long\)\);\n+)([ \t]*buf->error = -EINVAL;)", lambda m: m.group(1) + hook + m.group(2), "readdir.c filldir")
    t = replace_once(t, r"(^static int filldir64\(struct dir_context \*ctx,[\s\S]*?sizeof\(u64\)\);\n+)([ \t]*buf->error = -EINVAL;)", lambda m: m.group(1) + hook + m.group(2), "readdir.c filldir64")
    t = replace_once(t, r"(^static int compat_fillonedir\(struct dir_context \*ctx,[\s\S]*?if \(buf->result\)\n[ \t]*return -EINVAL;\n)", lambda m: m.group(1) + hook, "readdir.c compat_fillonedir")
    t = replace_once(t, r"(^static int compat_filldir\(struct dir_context \*ctx,[\s\S]*?if \(reclen > buf->count\)\n[ \t]*return -EINVAL;\n)([ \t]*d_ino = ino;)", lambda m: m.group(1) + hook + m.group(2), "readdir.c compat_filldir")
    p.write_text(t, encoding="utf-8", newline="\n")

    # 7. include/linux/mount.h (append-only, hidden from genksyms)
    p = kdir / "include/linux/mount.h"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r"(^struct vfsmount \{[\s\S]*?[ \t]*void \*data;\n)(\} __randomize_layout;)",
        lambda m: (
            m.group(1)
            + "#if defined(CONFIG_KSU_SUSFS) && !defined(__GENKSYMS__)\n"
            + "\tu64 susfs_mnt_id_backup;\n"
            + "#endif\n"
            + m.group(2)
        ),
        "mount.h vfsmount",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 8. include/linux/sched.h (append-only after fixed-size arm64 thread_struct, hidden from genksyms)
    p = kdir / "include/linux/sched.h"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r"(^[ \t]*\* Do not put anything below here!\n[ \t]*\*/\n)(\};)",
        lambda m: (
            m.group(1)
            + "#if defined(CONFIG_KSU_SUSFS) && !defined(__GENKSYMS__)\n"
            + "\tu64 susfs_task_state;\n"
            + "\tu64 susfs_last_fake_mnt_id;\n"
            + "#endif\n"
            + m.group(2)
        ),
        "sched.h task_struct",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 9. kernel/sys.c prctl(0xDEADBEEF) UID-0 bridge for ksu_susfs userspace tool
    p = kdir / "kernel/sys.c"
    t = replace_once(
        p.read_text(encoding="utf-8"),
        r"(^SYSCALL_DEFINE5\(prctl,[\s\S]*?long error;\n+)([ \t]*error = security_task_prctl\()",
        lambda m: (
            m.group(1)
            + "#ifdef CONFIG_KSU_SUSFS\n"
            + "\tif (unlikely(option == 0xDEADBEEF && current_uid().val == 0)) {\n"
            + "\t\textern int ksu_susfs_handle_prctl(unsigned long cmd, unsigned long arg3,\n"
            + "\t\t\t\t\t\t  unsigned long arg4, unsigned long arg5);\n"
            + "\t\tif (!ksu_susfs_handle_prctl(arg2, arg3, arg4, arg5))\n"
            + "\t\t\treturn 0;\n"
            + "\t}\n"
            + "#endif\n\n"
            + m.group(2)
        ),
        "sys.c prctl bridge",
    )
    p.write_text(t, encoding="utf-8", newline="\n")

    # 10. fs/statfs.c (hide SUSFS mount.h include/body from genksyms to keep vfs_statfs CRC)
    p = kdir / "fs/statfs.c"
    t = p.read_text(encoding="utf-8")
    t, n = re.subn(
        r"^#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT$",
        "#if defined(CONFIG_KSU_SUSFS_SUS_MOUNT) && !defined(__GENKSYMS__)",
        t,
        flags=re.MULTILINE,
    )
    if n != 3:
        raise SystemExit(f"STOP [susfs-kernel statfs.c genksyms]: expected 3 matches, found {n}")
    p.write_text(t, encoding="utf-8", newline="\n")


def main() -> None:
    if len(sys.argv) not in (3, 4):
        raise SystemExit("Usage: patch_susfs_kernel.py <kernel-dir> <susfs-dir> [susfs.h]")
    kdir = Path(sys.argv[1]).resolve()
    sdir = Path(sys.argv[2]).resolve()
    susfs_h = Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else Path(__file__).resolve().parent / "susfs.h"

    # Copy SUSFS sources (skip sus_su.c/sus_su.h: unsupported on non-GKI)
    susfs_c_src = (sdir / "kernel_patches/fs/susfs.c").read_text(encoding="utf-8")
    (kdir / "fs/susfs.c").write_text(susfs_c_src.rstrip() + "\n" + PRCTL_BRIDGE.lstrip("\n"), encoding="utf-8", newline="\n")
    (kdir / "include/linux/susfs_def.h").write_text(
        (sdir / "kernel_patches/include/linux/susfs_def.h").read_text(encoding="utf-8").replace("<linux/bits.h>", "<linux/bitops.h>"),
        encoding="utf-8",
        newline="\n",
    )
    (kdir / "include/linux/susfs.h").write_text(susfs_h.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")

    # Split 50_add_susfs_in_kernel-4.14.patch by file and skip/override only failing hunks
    skip_files = {"include/linux/mount.h", "include/linux/sched.h", "fs/readdir.c"}
    skip_hunks = {
        ("fs/dcache.c", 1),
        ("fs/namei.c", 4),
        ("fs/namespace.c", 1),
        ("fs/notify/fdinfo.c", 4),
        ("fs/proc/task_mmu.c", 1),
    }
    patch_text = (sdir / "kernel_patches/50_add_susfs_in_kernel-4.14.patch").read_text(encoding="utf-8")
    sections = re.split(r"(?=^diff --git )", patch_text, flags=re.MULTILINE)
    applied = 0
    for sec in sections:
        m = re.match(r"diff --git a/(\S+) ", sec)
        if not m:
            continue
        rel = m.group(1)
        if rel in skip_files:
            continue
        parts = re.split(r"(?=^@@ )", sec, flags=re.MULTILINE)
        hdr, hunks = parts[0], parts[1:]
        kept = [h for idx, h in enumerate(hunks, 1) if (rel, idx) not in skip_hunks]
        if kept:
            git_apply_chunk(kdir, hdr + "".join(kept), rel)
            applied += len(kept)

    patch_c63_hunks(kdir)
    print(f"OK: applied SUSFS v1.5.5 kernel patch ({applied} upstream hunks + 9 C.63/ABI hunks)")


if __name__ == "__main__":
    main()