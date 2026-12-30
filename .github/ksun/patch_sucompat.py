"""Work around legacy sucompat.c passing struct user_arg_ptr* as const char*const* to sulog."""
from pathlib import Path
import sys


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: patch_sucompat.py <ksun-src-dir>")
    p = Path(sys.argv[1]).resolve() / "kernel/feature/sucompat.c"
    text = p.read_text(encoding="utf-8")
    old = "ksu_sulog_capture_root_execve_kern(filename->name, sucompat_argv, GFP_KERNEL)"
    new = "ksu_sulog_capture_root_execve_kern(filename->name, NULL, GFP_KERNEL)"
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"STOP [sucompat sulog]: expected 1 match in {p}, found {count}")
    p.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    print("OK: patched sucompat.c sulog argv -> NULL")


if __name__ == "__main__":
    main()