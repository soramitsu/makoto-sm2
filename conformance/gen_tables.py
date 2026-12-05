"""Generate or check the arithmetic constants at the end of src/sm2_verify.mkt.

Field elements are four little-endian 64-bit words in Montgomery form
(x 2^256 mod p). GEN_ODD holds the odd multiples 1, 3, ..., 127 of the
generator as affine Montgomery (x, y) for width-8 NAF. Without arguments the
declarations are printed; with --check every declaration is compared.
"""
import re
import sys
from pathlib import Path

P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = P - 3
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
R = 2**256


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k, p):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def words(v):
    return [(v >> (64 * i)) & (2**64 - 1) for i in range(4)]


def mont(v):
    return words(v * R % P)


def const(name, values):
    body = ", ".join(hex(v) for v in values)
    return f"const {name}: [u64; {len(values)}] = [{body}];"


def tables():
    g = (GX, GY)
    assert (GY * GY - GX**3 - A * GX - B) % P == 0 and mul(N, g) is None
    assert P % 2**64 == 2**64 - 1  # -1/p = 1 modulo 2^64
    out = [
        const("MODULUS", words(P)),
        const("ORDER", words(N)),
        const("FIELD_ORDER_GAP", words(P - N)),
        const("R2", words(R * R % P)),
        const("ONE", mont(1)),
        const("CURVE_B", mont(B)),
    ]
    odd = []
    twice = add(g, g)
    point = g
    for _ in range(64):
        odd += mont(point[0]) + mont(point[1])
        point = add(point, twice)
    out.append(const("GEN_ODD", odd))
    return out


def main():
    out = tables()
    if sys.argv[1:] != ["--check"]:
        print("\n".join(out))
        return
    text = Path(__file__).resolve().parent.parent.joinpath("src/sm2_verify.mkt").read_text()
    for line in out:
        name = line.split(":")[0].split()[1]
        found = re.search(rf"const {name}: \[u64; (\d+)\] = \[([^\]]*)\];", text)
        if not found:
            raise SystemExit(f"{name} is missing from src/sm2_verify.mkt")
        values = [int(v, 0) for v in found.group(2).replace(",", " ").split()]
        expected = [int(v, 0) for v in line.split("= [")[1].rstrip("];").split(", ")]
        if values != expected:
            raise SystemExit(f"{name} differs from the generated table")
    print(f"{len(out)} tables match")


if __name__ == "__main__":
    main()
