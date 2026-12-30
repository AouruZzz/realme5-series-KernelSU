"""Preserve caller session_keyring for FBE writes and discard partial 0-byte allowlist."""
from pathlib import Path
import re
import sys


def replace_once(text: str, pattern: str, replacement, label: str) -> str:
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        raise SystemExit(f"STOP [allowlist {label}]: expected 1 match, found {len(matches)}")
    m = matches[0]
    new = replacement(m) if callable(replacement) else replacement
    return text[:m.start()] + new + text[m.end():]


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: patch_allowlist.py <ksun-src-dir>")
    p = Path(sys.argv[1]).resolve() / "kernel/policy/allowlist.c"
    text = p.read_text(encoding="utf-8")

    # 1. Include <linux/key.h> for key_get()/key_put()
    if "#include <linux/key.h>" not in text:
        if re.search(r"^#include <linux/cred\.h>[ \t]*$", text, re.MULTILINE):
            text = replace_once(
                text,
                r"^#include <linux/cred\.h>[ \t]*$",
                "#include <linux/cred.h>\n#include <linux/key.h>",
                "include key.h after cred.h",
            )
        else:
            text = replace_once(
                text,
                r"^#include <linux/fs\.h>[ \t]*$",
                "#include <linux/fs.h>\n#include <linux/key.h>",
                "include key.h after fs.h",
            )

    # 2. Keep caller's (init's) session_keyring in a temporary copy of ksu_cred
    open_pat = (
        r"(^static void do_persistent_allow_list\(struct callback_head \*_cb\)\n"
        r"\{\n"
        r"[ \t]*u32 magic = FILE_MAGIC;\n"
        r"[ \t]*u32 version = FILE_FORMAT_VERSION;\n"
        r"[ \t]*struct perm_data \*p = NULL;\n"
        r"[ \t]*loff_t off = 0;\n"
        r"[ \t]*int i;\n+)"
        r"[ \t]*const struct cred \*saved = override_creds\(ksu_cred\);\n"
        r"[ \t]*struct file \*fp =\n"
        r"[ \t]*filp_open\(KERNEL_SU_ALLOWLIST, O_WRONLY \| O_CREAT \| O_TRUNC, 0644\);"
    )
    open_new = (
        "\tstruct file *fp;\n"
        "\tconst struct cred *saved;\n"
        "#ifdef CONFIG_KEYS\n"
        "\tstruct cred *tmp_cred = NULL;\n"
        "\tstruct key *caller_ses = key_get(current_cred()->session_keyring);\n"
        "#endif\n\n"
        "\tsaved = override_creds(ksu_cred);\n"
        "#ifdef CONFIG_KEYS\n"
        "\tif (caller_ses && ksu_cred->session_keyring != caller_ses) {\n"
        "\t\ttmp_cred = prepare_creds();\n"
        "\t\tif (tmp_cred) {\n"
        "\t\t\tkey_put(tmp_cred->session_keyring);\n"
        "\t\t\ttmp_cred->session_keyring = caller_ses;\n"
        "\t\t\tcaller_ses = NULL;\n"
        "\t\t\trevert_creds(saved);\n"
        "\t\t\tsaved = override_creds(tmp_cred);\n"
        "\t\t}\n"
        "\t}\n"
        "\tkey_put(caller_ses);\n"
        "#endif\n"
        "\tfp = filp_open(KERNEL_SU_ALLOWLIST, O_WRONLY | O_CREAT | O_TRUNC, 0644);"
    )
    text = replace_once(text, open_pat, lambda m: m.group(1) + open_new, "open with caller keyring")

    # 3. Discard truncated 0-byte file if writing magic or version fails
    magic_pat = (
        r'([ \t]*if \(ksu_kernel_write_compat\(fp, &magic, sizeof\(magic\), &off\) !=\n'
        r'[ \t]*sizeof\(magic\)\) \{\n'
        r'[ \t]*pr_err\("save_allow_list write magic failed\.\\n"\);\n)'
        r'[ \t]*goto close_file;'
    )
    text = replace_once(
        text,
        magic_pat,
        lambda m: (
            m.group(1)
            + "\t\tfilp_close(fp, 0);\n"
            + "\t\tallowlist_discard_partial_file(KERNEL_SU_ALLOWLIST);\n"
            + "\t\tgoto out;"
        ),
        "discard on magic write failure",
    )

    version_pat = (
        r'([ \t]*if \(ksu_kernel_write_compat\(fp, &version, sizeof\(version\), &off\) !=\n'
        r'[ \t]*sizeof\(version\)\) \{\n'
        r'[ \t]*pr_err\("save_allow_list write version failed\.\\n"\);\n)'
        r'[ \t]*goto close_file;'
    )
    text = replace_once(
        text,
        version_pat,
        lambda m: (
            m.group(1)
            + "\t\tfilp_close(fp, 0);\n"
            + "\t\tallowlist_discard_partial_file(KERNEL_SU_ALLOWLIST);\n"
            + "\t\tgoto out;"
        ),
        "discard on version write failure",
    )

    # 4. Drop unused close_file label, log success, and release tmp_cred
    out_pat = (
        r"[ \t]*mutex_unlock\(&ksu_uid_policy_mutex\);\n+"
        r"close_file:\n"
        r"[ \t]*filp_close\(fp, 0\);\n"
        r"out:\n"
        r"[ \t]*revert_creds\(saved\);\n"
        r"[ \t]*kfree\(_cb\);"
    )
    out_new = (
        "\tmutex_unlock(&ksu_uid_policy_mutex);\n"
        "#ifdef CONFIG_KEYS\n"
        '\tpr_info("save_allow_list done (keyring_attached=%d)\\n", tmp_cred != NULL);\n'
        "#else\n"
        '\tpr_info("save_allow_list done\\n");\n'
        "#endif\n"
        "\tfilp_close(fp, 0);\n"
        "out:\n"
        "\trevert_creds(saved);\n"
        "#ifdef CONFIG_KEYS\n"
        "\tif (tmp_cred)\n"
        "\t\tput_cred(tmp_cred);\n"
        "#endif\n"
        "\tkfree(_cb);"
    )
    text = replace_once(text, out_pat, out_new, "cleanup and log")

    p.write_text(text, encoding="utf-8", newline="\n")
    print("OK: patched allowlist.c (caller session_keyring + discard partial header)")


if __name__ == "__main__":
    main()