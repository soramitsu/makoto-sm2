"""Compare stock Iroha SM2 verification, key parsing and identity hashing with Makoto."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def records(data):
    at = 0
    while at < len(data):
        start = at
        for _ in range(3):
            n = int.from_bytes(data[at:at + 2], "big")
            at += 2 + n
        at += 34
        if at > len(data):
            raise ValueError("truncated Rust result")
        yield data[start:at]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--iroha-crypto-rlib", type=Path, required=True,
                        help="SM-enabled iroha_crypto built from the corresponding Iroha tree")
    args = parser.parse_args()
    kamotsu = args.kamotsu.resolve(strict=True)
    dep = args.iroha_crypto_rlib.resolve(strict=True)
    with tempfile.TemporaryDirectory() as name:
        reference = Path(name) / "reference"
        subprocess.run(["rustc", "--edition=2024", "-L", f"dependency={dep.parent}",
                        "--extern", f"iroha_crypto={dep}", HERE / "reference.rs", "-o", reference], check=True)
        data = subprocess.check_output([reference])
    vectors = list(records(data))
    if sum(row[-33] for row in vectors) != 32:
        raise ValueError("unexpected number of original valid signatures")
    subprocess.run([kamotsu, "--package", HERE, "build"], check=True)
    subprocess.run([HERE / "target/debug/sm2_vectors"], input=data,
                   env={**os.environ, "PATH": ""}, check=True)
    print(f"Matched all {len(vectors)} Rust records, including 32 valid signatures.")


if __name__ == "__main__":
    main()
