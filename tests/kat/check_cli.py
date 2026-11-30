"""Exercise the unmodified Rust CLI with the frozen salted-format vectors."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys


def check(rust, reference, work):
    fixed_key, fixed_salt = bytes(range(64)), bytes(range(128, 160))
    material = work / "material"
    env = {**os.environ, "SUW_KAT_MATERIAL": str(material)}
    cases = Path(__file__).with_name("vectors.txt").read_text().splitlines()
    sizes = []
    for row in cases:
        length, expected = row.split()
        n = int(length)
        sizes.append(n)
        plain = (bytes(range(251)) * ((n + 250) // 251))[:n]

        def replay(key, salt, name):
            material.write_bytes(key + salt)
            return subprocess.run(
                [reference, "-e", "-k", work / f"{n}-{name}.key"],
                input=plain, stdout=subprocess.PIPE, check=True, env=env,
            ).stdout

        wire = replay(fixed_key, fixed_salt, "fixed")
        actual = wire.hex() if n < 32 else hashlib.sha256(wire).hexdigest()
        if actual != expected:
            raise SystemExit(f"{n}: C reference does not match frozen ciphertext")
        keyfile = work / f"{n}-decrypt.key"
        keyfile.write_bytes(fixed_key)
        decoded = subprocess.run([rust, "-d", "-k", keyfile], input=wire,
                                 stdout=subprocess.PIPE, check=True).stdout
        if decoded != plain:
            raise SystemExit(f"{n}: Rust CLI did not decrypt the known answer")

        # Production encryption chooses fresh entropy. Replay that material in
        # the KAT-checked reference rather than modifying the Rust executable.
        keyfile = work / f"{n}-encrypt.key"
        encrypted = subprocess.run([rust, "-e", "-k", keyfile], input=plain,
                                   stdout=subprocess.PIPE, check=True).stdout
        key = keyfile.read_bytes()
        if len(key) != len(fixed_key) or len(encrypted) != len(wire):
            raise SystemExit(f"{n}: wrong Rust key or ciphertext length")
        if encrypted != replay(key, encrypted[:32], "replay"):
            raise SystemExit(f"{n}: Rust CLI encryption differs from reference")
    expected_sizes = [*range(18), *((1 << n) + d for n in range(5, 21) for d in range(-8, 2)),
                      4194304, 4194305]
    if sizes != expected_sizes:
        raise SystemExit(f"unexpected KAT coverage: {sizes}")
    print(f"{len(sizes)} Rust CLI known-answer decryptions and encryption replays OK")


if __name__ == "__main__":
    check(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
