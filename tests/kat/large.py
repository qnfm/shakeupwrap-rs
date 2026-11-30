"""Streaming salted-format KATs for the 2 MiB through 2 GiB boundaries."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


CHUNK = 1 << 22
SIZES = [(1 << n) + d for n in range(21, 32) for d in range(-8, 2)
         if (1 << n) + d not in (CHUNK, CHUNK + 1)]  # already in fast suite
BLOCK = bytes(range(251)) * 4096


def extend_plain(f, length):
    offset = f.seek(0, os.SEEK_END)
    while offset < length:
        start = offset % len(BLOCK)
        offset += f.write(BLOCK[start:start + length - offset])
    f.seek(0)


def encrypt(binary, key, plain, wire, env):
    plain.seek(0)
    with wire.open("wb") as out:
        subprocess.run([binary, "-e", "-k", key], stdin=plain, stdout=out,
                       env=env, check=True)


def compare_output(args, source, expected, env):
    source.seek(0)
    with subprocess.Popen(args, stdin=source, stdout=subprocess.PIPE, env=env) as proc:
        try:
            subprocess.run(["cmp", "-", expected], stdin=proc.stdout, check=True)
        finally:
            proc.stdout.close()
        if proc.wait():
            raise RuntimeError(f"{args[0]} failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--generate", action="store_true", help="print candidate digests")
    parser.add_argument("--replay", action="store_true", help="also check random-key CLI encryption")
    args = parser.parse_args()
    fixture = Path(__file__).with_name("large-vectors.txt")
    if not args.generate:
        rows = [line.split() for line in fixture.read_text().splitlines()]
        if [int(n) for n, _ in rows] != SIZES:
            raise ValueError("unexpected large KAT coverage")
        expected = dict(rows)
    # Keep at most one plaintext and one ciphertext on disk. Use a disk-backed
    # TMPDIR on hosts where /tmp is a small tmpfs.
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        wire, key, material = (work / name for name in ("wire", "key", "material"))
        env = {**os.environ, "SUW_KAT_MATERIAL": str(material)}
        fixed = bytes(range(64)) + bytes(range(128, 160))
        with (work / "plain").open("w+b") as plain:
            for n in SIZES:
                extend_plain(plain, n)
                material.write_bytes(fixed)
                encrypt(args.reference, key, plain, wire, env)
                if wire.stat().st_size != 32 + n + 64 * ((n + CHUNK - 1) // CHUNK):
                    raise ValueError(f"{n}: invalid wire length")
                with wire.open("rb") as source:
                    if key.read_bytes() != fixed[:64] or source.read(32) != fixed[64:]:
                        raise ValueError(f"{n}: wrong test key or salt")
                    source.seek(0)
                    digest = hashlib.sha256()
                    while block := source.read(1 << 20):
                        digest.update(block)
                    answer = digest.hexdigest()
                    if not args.generate and answer != expected[str(n)]:
                        raise ValueError(f"{n}: wrong ciphertext digest {answer}")
                    compare_output([args.cli, "-d", "-k", key], source, plain.name, env)
                key.unlink()
                if args.replay:
                    encrypt(args.cli, key, plain, wire, env)
                    with wire.open("rb") as source:
                        material.write_bytes(key.read_bytes() + source.read(32))
                    key.unlink()
                    compare_output([args.reference, "-e", "-k", key], plain, wire, env)
                    key.unlink()
                if args.generate:
                    print(n, answer, flush=True)
    if not args.generate:
        print(f"{len(SIZES)} large KATs through {max(SIZES)} bytes passed")


if __name__ == "__main__":
    main()
