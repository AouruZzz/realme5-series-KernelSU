"""Replace Linux 4.16+ __poll_t and EPOLL* symbols in legacy uid_policy.c for 4.14.117."""
from pathlib import Path
import sys


REPLACEMENTS = (
    (
        "wake_up_interruptible_poll(&policy_wait, EPOLLIN | EPOLLRDNORM);",
        "wake_up_interruptible_poll(&policy_wait, POLLIN | POLLRDNORM);",
    ),
    (
        "static __poll_t uid_policy_poll(struct file *file, poll_table *wait)",
        "static unsigned int uid_policy_poll(struct file *file, poll_table *wait)",
    ),
    (
        "return uid_policy_reader_ready(reader) ? EPOLLIN | EPOLLRDNORM : 0;",
        "return uid_policy_reader_ready(reader) ? POLLIN | POLLRDNORM : 0;",
    ),
)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: patch_uid_policy.py <ksun-src-dir>")
    p = Path(sys.argv[1]).resolve() / "kernel/policy/uid_policy.c"
    text = p.read_text(encoding="utf-8")
    for old, new in REPLACEMENTS:
        count = text.count(old)
        if count != 1:
            raise SystemExit(f"STOP [uid_policy 4.14]: expected 1 match for {old!r}, found {count}")
        text = text.replace(old, new, 1)
    p.write_text(text, encoding="utf-8", newline="\n")
    print("OK: patched uid_policy.c for Linux 4.14 poll API")


if __name__ == "__main__":
    main()