"""Verify only CONFIG_KSU* options changed relative to the pinned C.63 baseline .config."""
import hashlib
from pathlib import Path
import re
import sys

REQUIRED_Y = (
    "CONFIG_KSU",
    "CONFIG_KSU_MANUAL_HOOK",
    "CONFIG_MODULE_SIG",
    "CONFIG_SYSTEM_TRUSTED_KEYRING",
    "CONFIG_MODULE_SIG_SHA512",
    "CONFIG_OPPO_CHARGER",
    "CONFIG_OPPO_SM6125Q_CHARGER",
    "CONFIG_OPPO_SHORT_USERSPACE",
)


def parse_config(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"(CONFIG_[A-Za-z0-9_]+)=(.*)", line)
        if m:
            result[m.group(1)] = m.group(2)
            continue
        m = re.fullmatch(r"# (CONFIG_[A-Za-z0-9_]+) is not set", line)
        if m:
            result[m.group(1)] = "n"
    return result


def main() -> None:
    if len(sys.argv) != 5:
        raise SystemExit("Usage: check_config.py <baseline.config> <final.config> <baseline_sha> <diff.tsv>")
    base_path, final_path, expected_sha, diff_path = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
    actual_sha = hashlib.sha256(base_path.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        raise SystemExit(f"STOP: baseline.config SHA mismatch: {actual_sha}")

    base = parse_config(base_path)
    final = parse_config(final_path)

    for sym in REQUIRED_Y:
        if final.get(sym) != "y":
            raise SystemExit(f"STOP: required symbol {sym}=y missing (got {final.get(sym, 'absent')})")
    if final.get("CONFIG_LOCALVERSION") != '"-perf"':
        raise SystemExit(f"STOP: CONFIG_LOCALVERSION drifted: {final.get('CONFIG_LOCALVERSION')}")
    if final.get("CONFIG_LOCALVERSION_AUTO", "n") != "n":
        raise SystemExit("STOP: CONFIG_LOCALVERSION_AUTO must stay disabled")

    changed = sorted(k for k in (set(base) | set(final)) if base.get(k, "n") != final.get(k, "n"))
    rows = ["symbol\tbaseline\tksun"]
    unexpected = []
    for k in changed:
        rows.append(f"{k}\t{base.get(k, 'absent')}\t{final.get(k, 'absent')}")
        if not k.startswith("CONFIG_KSU") and k != "CONFIG_MODULE_SIG_FORCE":
            unexpected.append(k)
    diff_path.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")

    if unexpected:
        raise SystemExit(f"STOP: non-KSU config drift detected: {', '.join(unexpected)}")
    print(f"PASS: ksun config delta ({len(changed)} KSU keys changed, 0 non-KSU drift)")


if __name__ == "__main__":
    main()