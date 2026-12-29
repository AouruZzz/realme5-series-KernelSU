"""RMX2030 C.63 only. Local validation and RAM image generation, no device I/O."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import zlib

PAGE = 4096
LIMIT = 64 * 1024 * 1024
ORIGINAL = "a0568c585b202210636e768a6a991cbfae5c4fd0e0f949a4e3b8e43e0bb8ac22"
BASE = "b7de172836d75faf88f11a724748be78b9b6f8762e89131626c7ad1214b0a4a5"
OVERLAY = "ff3fc812e0f585afc53c60e16502a2a2f11ad05f60c9d2437559bdd228d276bb"
DT = "trinket-19743.dtb"
DTO = "trinket-idp-overlay-19743.dtbo"
REPORTS = ["inode-layout.txt", "inode-summary.md", "trust-summary.md",
           "shipping-audit.md", "rtic-audit.md", "dt-verify.log"]
GATES = ["api28", "dwarf632", "imports927", "vendor-cert", "sig-force", "dt19743"]
MODE_PREFIX = {"abi-combined": "C63", "ksun-c63": "C63K"}
KIT = Path(__file__).resolve().parent


def check(ok, why):
    if not ok:
        raise SystemExit("STOP: " + why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    check(0 < path.stat().st_size <= LIMIT, "size: " + str(path))
    return path.read_bytes()


def unpack_gzip(data):
    check(data[:3] == b"\x1f\x8b\x08", "gzip required")
    stream = zlib.decompressobj(31)
    raw = stream.decompress(data, LIMIT + 1)
    check(stream.eof and len(raw) <= LIMIT, "truncated or oversized gzip")
    return raw, stream.unused_data


def kernel(data, tag):
    raw, tail = unpack_gzip(data)
    check(not tail, "unexpected appended bytes in CI Image.gz")
    check(raw[56:60] == b"ARM\x64" and raw[:2] == b"MZ", "ARM64 EFI header")
    offset, size, flags = struct.unpack_from("<QQQ", raw, 8)
    check(offset == 524288 and flags == 10 and size >= len(raw), "ARM64 layout")
    banner = re.findall(rb"Linux version 4\.14\.117-perf\+ [^\0\n]+", raw)
    check(len(set(banner)) == 1 and (" #" + tag + " SMP PREEMPT ").encode() in banner[0],
          "unexpected release or run ID")
    return raw


def evidence(files):
    layout = files["inode-layout.txt"].decode()
    for obj in ("fs/inode.o", "kernel/futex.o"):
        check(any(row.startswith(obj + " ") and "'size': 632" in row for row in layout.splitlines()),
              "DWARF " + obj)
    check(b"38 modules 927/927" in files["inode-summary.md"], "vendor CRC imports")
    check(b"CONFIG_MODULE_SIG_FORCE=y" in files["trust-summary.md"] and
          b"f94f76f375cf200f88c5e72aaba5d8e4d939401f4859b7d004847831a7f23588" in files["trust-summary.md"],
          "vendor trust")
    check(files["shipping-audit.md"].count(b"| PASS |") >= 8 and
          b"| FAIL |" not in files["shipping-audit.md"], "shipping API audit")
    check(sha(files[DT]) == BASE and sha(files[DTO]) == OVERLAY, "DTB or DTBO mismatch")


def stage(out, dest):
    # Invoked only after the workflow's object-level DWARF and certificate checks.
    boot = out / "arch/arm64/boot"
    files = {name: read(out / "diagnostics" / name) for name in REPORTS}
    files.update({name: read(boot / "dts/19631" / name) for name in (DT, DTO)})
    files["Image.gz"] = read(boot / "Image.gz")
    mode = os.environ.get("BUILD_MODE", "abi-combined")
    check(mode in MODE_PREFIX, "unsupported build mode: " + mode)
    tag = MODE_PREFIX[mode] + "-" + os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
    kernel(files["Image.gz"], tag)
    evidence(files)
    if (out / "rtic_mp.dtb").exists():
        check(b"rtic_mp.dtb binding to Image | PASS" in files["rtic-audit.md"], "RTIC audit")
        files["rtic_mp.dtb"] = read(out / "rtic_mp.dtb")
    manifest = dict(mode=mode, commit=os.environ["GITHUB_SHA"], tag=tag,
                    gates=GATES, sha256={k: sha(v) for k, v in files.items()})
    dest.mkdir()
    for name, data in files.items():
        (dest / name).write_bytes(data)
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def split_fdt(data):
    result = []
    while data:
        check(len(data) >= 40 and data[:4] == bytes.fromhex("d00dfeed"), "DTB magic")
        length = int.from_bytes(data[4:8], "big")
        check(40 <= length <= len(data), "DTB length")
        result.append(data[:length])
        data = data[length:]
    return result


def parse(blob):
    check(blob[:8] == b"ANDROID!" and len(blob) <= LIMIT, "boot magic or size")
    n, _, ram, _, second, _, _, page, version = struct.unpack_from("<9I", blob, 8)
    check((ram, second, page, version) == (0, 0, PAGE, 1), "C.63 v1 layout")
    check(struct.unpack_from("<IQI", blob, 1632) == (0, 0, 1648), "v1 extension")
    end = PAGE + n
    check(n > 0 and len(blob) == end + (-end % PAGE) and not any(blob[end:]), "page padding")
    payload = blob[PAGE:end]
    expected = hashlib.sha1(payload + struct.pack("<4I", n, 0, 0, 0)).digest()
    check(blob[576:608] == expected + bytes(12), "v1 image ID")
    raw, tail = unpack_gzip(payload)
    return payload[:n-len(tail)], raw, split_fdt(tail)


def pack(header, compressed, trees):
    payload = compressed + b"".join(trees)
    h = bytearray(header)
    struct.pack_into("<I", h, 8, len(payload))
    h[576:596] = hashlib.sha1(payload + struct.pack("<4I", len(payload), 0, 0, 0)).digest()
    return bytes(h) + payload + bytes(-len(payload) % PAGE)


def reference(path):
    b = read(path)
    if b[:2] == b"\x1f\x8b":
        b, rest = unpack_gzip(b)
        check(not rest, "extra data after original gzip")
    check(len(b) == LIMIT and sha(b) == ORIGINAL, "expected exact unpatched RMX2030 C.63 partition")
    base = b[:13455360]
    compressed, raw, trees = parse(base)
    check(len(trees) == 5 and sha(trees[2]) == BASE and len(trees[-1]) == 173, "C.63 DTB order")
    check(pack(b[:PAGE], compressed, trees) == base, "original no-op roundtrip")
    print("PASS: pinned C.63 original, v1 roundtrip and five source DTBs")
    return b[:PAGE], compressed, trees


def check_rtic(tree, template, raw):
    # The pinned 173-byte vendor FDT stores root MP_DATA at bytes 92..143.
    check(len(tree) == 173 and tree[:92] == template[:92] and tree[144:] == template[144:],
          "unexpected RTIC FDT schema")
    addr, off, size, digest = struct.unpack_from("<QQI32s", tree, 92)
    check(addr - off == 0xffffff8008080000 and 44 <= size <= len(raw)-off and
          raw[off:].startswith(b"--==!!!RTIC MP!!!==--\0") and
          hashlib.sha256(raw[off:off+size]).digest() == digest, "stale RTIC binding")


def verify(blob, header, original_gzip, raw, trees):
    compressed, extracted, actual = parse(blob)
    check(blob[:8] == header[:8] and blob[12:576] == header[12:576]
          and blob[596:PAGE] == header[596:], "changed header fields or command line")
    check(compressed[:10] == original_gzip[:10] and extracted == raw, "gzip header or Image")
    check(actual == trees, "appended DTB order or contents")
    print("PASS: v1, 4096, SHA-1 ID, gzip, Image, padding and ordered FDTs")
    for index, tree in enumerate(actual):
        print("DTB", index, len(tree), sha(tree))
    print("SHA256", sha(blob))


def local(args):
    header, compressed, trees = reference(args.original)
    if args.command == "reference":
        return
    meta = json.loads(read(KIT / "manifest.json"))
    check(meta["mode"] in MODE_PREFIX and meta["gates"] == GATES, "unexpected kit")
    check(re.fullmatch(MODE_PREFIX[meta["mode"]] + r"-\d+-\d+", meta["tag"]) and meta["tag"] == args.tag,
          "copy the tag from the successful GitHub run")
    names = set(REPORTS + [DT, DTO, "Image.gz"])
    if "rtic_mp.dtb" in meta["sha256"]:
        names.add("rtic_mp.dtb")
    check(set(meta["sha256"]) == names, "unexpected manifest")
    files = {name: read(KIT / name) for name in names}
    check(all(sha(data) == meta["sha256"][name] for name, data in files.items()), "kit SHA-256")
    evidence(files)
    raw = kernel(files["Image.gz"], args.tag)
    check(trees[2] == files[DT], "project 19743 index 2")
    if "rtic_mp.dtb" in files:
        # Never silently downgrade a kit containing a bad fifth FDT.
        check_rtic(files["rtic_mp.dtb"], trees[4], raw)
        trees[4] = files["rtic_mp.dtb"]
        print("RAM: four hardware DTBs + verified RTIC FDT")
    else:
        audit = files["rtic-audit.md"].decode().splitlines()
        absent = ("| RTIC audit | INCOMPLETE |", "| Image MP markers | 0 |",
                  "| rtic_mp.o in final link map | MISSING |",
                  "| rtic_mp.o on disk | MISSING |", "| rtic_mp.dts | MISSING |",
                  "| rtic_mp.dtb binding to Image | MISSING |")
        check(all(row in audit for row in absent), "inconsistent RTIC audit for option A")
        check(not (KIT / "rtic_mp.dtb").exists() and b"--==!!!RTIC MP!!!==--" not in raw,
              "unexpected RTIC data for option A")
        trees = trees[:4]
        print("OPTION A / RAM ONLY: 19632, 19631, 19743, generic. RTIC FDT omitted. Never flash.")
    print("Commit", meta["commit"], "expected uname -v prefix #" + args.tag)
    path = Path("boot-test.img")
    if args.command == "pack":
        # Normalize only the gzip header. Keep the exact deflate stream and CRC trailer.
        z = files["Image.gz"]
        check(z[3] == 0 and z[8] == compressed[8], "unexpected gzip flags/compression level")
        blob = pack(header, compressed[:10] + z[10:], trees)
        verify(blob, header, compressed, raw, trees)
        with path.open("xb") as f:
            f.write(blob)
    verify(read(path), header, compressed, raw, trees)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    ci = sub.add_parser("stage", help="GitHub Actions only")
    ci.add_argument("out", type=Path)
    ci.add_argument("dest", type=Path)
    for name in ("reference", "pack", "verify"):
        cmd = sub.add_parser(name)
        cmd.add_argument("original", type=Path)
        if name != "reference":
            cmd.add_argument("--tag", required=True)
    args = parser.parse_args()
    if args.command == "stage":
        stage(args.out, args.dest)
    else:
        local(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, struct.error, zlib.error) as exc:
        raise SystemExit("STOP: " + str(exc))
