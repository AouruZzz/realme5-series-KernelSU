"""Port SUSFS v1.5.5 integration hooks into KernelSU-Next legacy (aff55cb1)."""
from pathlib import Path
import re
import sys


def replace_once(text: str, pattern: str, replacement, label: str) -> str:
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        raise SystemExit(f"STOP [ksun-susfs {label}]: expected 1 match, found {len(matches)}")
    m = matches[0]
    new = replacement(m) if callable(replacement) else replacement
    return text[:m.start()] + new + text[m.end():]


SUSFS_KCONFIG = """
menu "KernelSU - SUSFS"
config KSU_SUSFS
	bool "KernelSU addon - SUSFS"
	depends on KSU
	default y
	help
	  Patch and Enable SUSFS to kernel with KernelSU.

config KSU_SUSFS_HAS_MAGIC_MOUNT
	bool "Say yes if KernelSU uses magic mount"
	depends on KSU_SUSFS
	default y
	help
	  Enable auto hide helpers for magic mount workdir paths.

config KSU_SUSFS_SUS_PATH
	bool "Enable to hide suspicious path"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SUS_MOUNT
	bool "Enable to hide suspicious mounts"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT
	bool "Auto add KSU default mounts to sus_mount"
	depends on KSU_SUSFS_SUS_MOUNT
	default y

config KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT
	bool "Auto add bind mounts to sus_mount"
	depends on KSU_SUSFS_SUS_MOUNT
	default y

config KSU_SUSFS_SUS_KSTAT
	bool "Enable to spoof suspicious kstat"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SUS_OVERLAYFS
	bool "Enable to spoof overlayfs kstat/kstatfs"
	depends on KSU_SUSFS
	default n

config KSU_SUSFS_TRY_UMOUNT
	bool "Enable SUSFS try_umount list"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT
	bool "Auto add bind mounts to try_umount"
	depends on KSU_SUSFS_TRY_UMOUNT
	default y

config KSU_SUSFS_SPOOF_UNAME
	bool "Enable to spoof uname"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_ENABLE_LOG
	bool "Enable susfs kernel log"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
	bool "Hide ksu and susfs symbols from /proc/kallsyms"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	bool "Spoof /proc/cmdline or /proc/bootconfig"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_OPEN_REDIRECT
	bool "Redirect open() for configured target path"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SUS_SU
	bool "Enable SUS-SU (deprecated for non-GKI)"
	depends on KSU_SUSFS
	default n

endmenu

endmenu"""


def patch_kconfig(root: Path) -> None:
    p = root / "kernel/Kconfig"
    text = p.read_text(encoding="utf-8")
    if "config KSU_SUSFS" in text:
        return
    text = replace_once(text, r"^endmenu[ \t]*$", SUSFS_KCONFIG, "Kconfig endmenu")
    p.write_text(text, encoding="utf-8", newline="\n")


def patch_init(root: Path) -> None:
    p = root / "kernel/core/init.c"
    text = p.read_text(encoding="utf-8")
    if "susfs_init();" in text:
        return
    text = replace_once(
        text,
        r'(^#include "[^"]+"\s*$)',
        lambda m: "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n" + m.group(1),
        "init.c include (first local header)",
    )
    text = replace_once(
        text,
        r"(^[ \t]*ksu_feature_init\(\);)",
        lambda m: m.group(1) + "\n#ifdef CONFIG_KSU_SUSFS\n\tsusfs_init();\n#endif",
        "init.c susfs_init()",
    )
    p.write_text(text, encoding="utf-8", newline="\n")


def patch_selinux(root: Path) -> None:
    p = root / "kernel/selinux/selinux.c"
    text = p.read_text(encoding="utf-8")
    if "susfs_is_current_ksu_domain" in text:
        return
    text = text.rstrip() + (
        "\n\n#ifdef CONFIG_KSU_SUSFS\n"
        "bool susfs_is_current_ksu_domain(void)\n"
        "{\n"
        "\treturn is_ksu_domain();\n"
        "}\n\n"
        "bool susfs_is_current_zygote_domain(void)\n"
        "{\n"
        "\treturn is_zygote(current_cred());\n"
        "}\n"
        "#endif\n"
    )
    p.write_text(text, encoding="utf-8", newline="\n")


def patch_kernel_umount(root: Path) -> None:
    p = root / "kernel/feature/kernel_umount.c"
    text = p.read_text(encoding="utf-8")
    if "ksu_try_umount(" in text:
        return
    text = replace_once(
        text,
        r'(^#include "[^"]+"\s*$)',
        lambda m: "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n" + m.group(1),
        "kernel_umount.c include",
    )
    helper = (
        "\n\n#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT\n"
        "void ksu_try_umount(const char *mnt, bool check_mnt, int flags, uid_t uid)\n"
        "{\n"
        "\tstruct path path;\n"
        "\tint err = kern_path(mnt, 0, &path);\n\n"
        "\tif (err)\n"
        "\t\treturn;\n"
        "\tif (check_mnt && path.dentry != path.mnt->mnt_root) {\n"
        "\t\tpath_put(&path);\n"
        "\t\treturn;\n"
        "\t}\n"
        "\tksu_umount_mnt(mnt, &path, flags);\n"
        "}\n"
        "#endif"
    )
    text = replace_once(
        text,
        r"(^[ \t]*ksu_umount_mnt\(mnt, &path, flags\);\n\})",
        lambda m: m.group(1) + helper,
        "kernel_umount.c ksu_try_umount",
    )
    text = replace_once(
        text,
        r"(^[ \t]*down_read\(&mount_list_lock\);)",
        lambda m: (
            "#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT\n"
            "\tsusfs_try_umount(0);\n"
            "#endif\n"
            + m.group(1)
        ),
        "kernel_umount.c susfs_try_umount hook",
    )
    # Pastikan susfs_try_umount(0) tetap jalan walau ksu_module_mounted == false
    _ug_old = "\tif (!ksu_module_mounted) {\n\t\treturn 0;\n\t}\n"
    _ug_new = "#ifndef CONFIG_KSU_SUSFS_TRY_UMOUNT\n" + _ug_old + "#endif\n"
    if _ug_new not in text:
        if text.count(_ug_old) != 1:
            raise SystemExit(f"STOP [kernel_umount.c]: expected 1 ksu_module_mounted gate, found {text.count(_ug_old)}")
        text = text.replace(_ug_old, _ug_new, 1)
    p.write_text(text, encoding="utf-8", newline="\n")


def patch_setuid_hook(root: Path) -> None:
    p = root / "kernel/hook/setuid_hook.c"
    text = p.read_text(encoding="utf-8")
    if "TASK_STRUCT_NON_ROOT_USER_APP_PROC" in text:
        return
    text = replace_once(
        text,
        r'(^#include "policy/allowlist\.h")',
        lambda m: (
            "#ifdef CONFIG_KSU_SUSFS\n"
            "#include <linux/susfs_def.h>\n"
            '#include "selinux/selinux.h"\n'
            "#endif\n"
            + m.group(1)
        ),
        "setuid_hook.c include",
    )
    # Mark non-root app processes spawned from zygote (covers multi-user and isolated apps).
    mark_block = (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (is_zygote(current_cred()) && (new_uid % 100000) >= 10000) {\n"
        "\t\t\ttask_lock(current);\n"
        "\t\t\tcurrent->susfs_task_state |= TASK_STRUCT_NON_ROOT_USER_APP_PROC;\n"
        "\t\t\ttask_unlock(current);\n"
        "\t\t}\n"
        "#endif\n"
    )
    text = replace_once(
        text,
        r"(^[ \t]*\} else \{\n#ifdef KSU_KPROBES_HOOK\n[ \t]*ksu_clear_task_tracepoint_flag_if_needed\(current\);\n#endif\n)",
        lambda m: m.group(1) + mark_block,
        "setuid_hook.c mark non-root app proc",
    )
    p.write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: patch_ksun_susfs.py <ksun-src-dir>")
    root = Path(sys.argv[1]).resolve()
    # Replace only the first local #include match in init.c and kernel_umount.c
    def patch_first_local_include(rel: str, inc_block: str) -> None:
        p = root / rel
        t = p.read_text(encoding="utf-8")
        if "susfs.h" in t:
            return
        m = re.search(r'^#include "[^"]+"\s*$', t, re.MULTILINE)
        if not m:
            raise SystemExit(f"STOP [ksun-susfs {rel}]: no local #include found")
        p.write_text(t[:m.start()] + inc_block + t[m.start():], encoding="utf-8", newline="\n")

    patch_kconfig(root)
    patch_first_local_include("kernel/core/init.c", "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n")
    p_init = root / "kernel/core/init.c"
    t_init = p_init.read_text(encoding="utf-8")
    if "susfs_init();" not in t_init:
        t_init = replace_once(
            t_init,
            r"(^[ \t]*ksu_feature_init\(\);)",
            lambda m: m.group(1) + "\n#ifdef CONFIG_KSU_SUSFS\n\tsusfs_init();\n#endif",
            "init.c susfs_init()",
        )
        p_init.write_text(t_init, encoding="utf-8", newline="\n")

    patch_selinux(root)
    patch_first_local_include("kernel/feature/kernel_umount.c", "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n")
    p_um = root / "kernel/feature/kernel_umount.c"
    t_um = p_um.read_text(encoding="utf-8")
    if "ksu_try_umount(" not in t_um:
        helper = (
            "\n\n#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT\n"
            "extern bool susfs_is_mnt_devname_ksu(struct path *path);\n\n"
            "void ksu_try_umount(const char *mnt, bool check_mnt, int flags, uid_t uid)\n"
            "{\n"
            "\tstruct path path;\n"
            "\tint err = kern_path(mnt, 0, &path);\n\n"
            "\tif (err)\n"
            "\t\treturn;\n"
            "\tif (path.dentry != path.mnt->mnt_root) {\n"
            "\t\tpath_put(&path);\n"
            "\t\treturn;\n"
            "\t}\n"
            "\tif (check_mnt && !susfs_is_mnt_devname_ksu(&path)) {\n"
            "\t\tpath_put(&path);\n"
            "\t\treturn;\n"
            "\t}\n"
            "\tksu_umount_mnt(mnt, &path, flags);\n"
            "}\n\n"
            "void susfs_try_umount_all(uid_t uid)\n"
            "{\n"
            "\tsusfs_try_umount(uid);\n"
            "\tksu_try_umount(\"/system\", true, 0, uid);\n"
            "\tksu_try_umount(\"/system_ext\", true, 0, uid);\n"
            "\tksu_try_umount(\"/vendor\", true, 0, uid);\n"
            "\tksu_try_umount(\"/product\", true, 0, uid);\n"
            "\tksu_try_umount(\"/odm\", true, 0, uid);\n"
            "\tksu_try_umount(\"/data/adb/modules\", false, MNT_DETACH, uid);\n"
            "\tksu_try_umount(\"/debug_ramdisk\", true, MNT_DETACH, uid);\n"
            "}\n"
            "#endif"
        )
        t_um = replace_once(
            t_um,
            r"(^[ \t]*ksu_umount_mnt\(mnt, &path, flags\);\n\})",
            lambda m: m.group(1) + helper,
            "kernel_umount.c ksu_try_umount",
        )
        t_um = replace_once(
            t_um,
            r"(^[ \t]*down_read\(&mount_list_lock\);)",
            lambda m: "#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT\n\tsusfs_try_umount(0);\n#endif\n" + m.group(1),
            "kernel_umount.c susfs_try_umount hook",
        )
        # Pastikan susfs_try_umount(0) tetap jalan walau ksu_module_mounted == false
        _ug_old = "\tif (!ksu_module_mounted) {\n\t\treturn 0;\n\t}\n"
        _ug_new = "#ifndef CONFIG_KSU_SUSFS_TRY_UMOUNT\n" + _ug_old + "#endif\n"
        if _ug_new not in t_um:
            if t_um.count(_ug_old) != 1:
                raise SystemExit(f"STOP [kernel_umount.c]: expected 1 ksu_module_mounted gate, found {t_um.count(_ug_old)}")
            t_um = t_um.replace(_ug_old, _ug_new, 1)
        p_um.write_text(t_um, encoding="utf-8", newline="\n")

    patch_setuid_hook(root)
    print("OK: patched KernelSU-Next legacy for SUSFS v1.5.5")


if __name__ == "__main__":
    main()