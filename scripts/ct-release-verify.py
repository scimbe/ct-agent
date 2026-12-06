#!/usr/bin/env python3
# ct-release-verify: verify the hybrid signature (Ed25519 AND ML-DSA-65) of a ct-agent
# release manifest. Standard library only, verification only (no secret is ever handled).
#
#   ct-release-verify.py MANIFEST SIGNATURE PUBKEY_HEX [PUBKEY_HEX...]
#
# MANIFEST is release-manifest.hybrid, SIGNATURE release-manifest.hybrid.sig (hex of
# alg(1) | Ed25519(64) | ML-DSA-65(3309)), each PUBKEY_HEX a pinned release key (hex of
# alg(1) | Ed25519(32) | ML-DSA-65(1952)). Exit 0 if both halves verify under one of the
# keys, 1 if not, 2 on a usage or format error.
#
# This is the installer's own check: it does not run the binary it is about to install.
# The same statement is verified by ct-agent (native/src/wrap/release.rs, libcrux) from
# then on; scripts/tests/test-release-verify.sh holds the two against each other.
# ML-DSA-65 as in FIPS 204 (ML-DSA.Verify with a context string), Ed25519 as in RFC 8032.
import hashlib
import sys

FRAME_DOMAIN = b"ct-hybrid-sig-v1"
FINGERPRINT_DOMAIN = b"ct-hybrid-pk-v1"
RELEASE_DOMAIN = b"ct-agent-release-manifest-v1"
ALG_HYBRID = 1

# ---------------------------------------------------------------------- ML-DSA-65 (FIPS 204)
Q = 8380417
D = 13
K, L = 6, 5
TAU = 49
CTILDE = 48
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = 196
OMEGA = 55
PK_LEN = 32 + K * 320
SIG_LEN = CTILDE + L * 640 + OMEGA + K


def _brv8(x):
    return int("{:08b}".format(x)[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(256)]


def _ntt(a):
    a = list(a)
    k, ln = 0, 128
    while ln >= 1:
        for start in range(0, 256, 2 * ln):
            k += 1
            z = ZETAS[k]
            for j in range(start, start + ln):
                t = z * a[j + ln] % Q
                a[j + ln] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        ln //= 2
    return a


def _intt(a):
    a = list(a)
    k, ln = 256, 1
    while ln < 256:
        for start in range(0, 256, 2 * ln):
            k -= 1
            z = -ZETAS[k]
            for j in range(start, start + ln):
                t = a[j]
                a[j] = (t + a[j + ln]) % Q
                a[j + ln] = z * (t - a[j + ln]) % Q
        ln *= 2
    return [x * 8347681 % Q for x in a]


def _bits(data, width, count):
    value = int.from_bytes(data, "little")
    mask = (1 << width) - 1
    return [(value >> (width * i)) & mask for i in range(count)]


def _rej_ntt_poly(seed):
    out, n = [], 1024
    while True:
        stream = hashlib.shake_128(seed).digest(n)
        out = []
        for i in range(0, n - 2, 3):
            c = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if c < Q:
                out.append(c)
                if len(out) == 256:
                    return out
        n *= 2


def _sample_in_ball(ctilde):
    n = 512
    while True:
        stream = hashlib.shake_256(ctilde).digest(n)
        signs = int.from_bytes(stream[:8], "little")
        c, pos, short = [0] * 256, 8, False
        for i in range(256 - TAU, 256):
            while True:
                if pos >= n:
                    short = True
                    break
                j = stream[pos]
                pos += 1
                if j <= i:
                    break
            if short:
                break
            c[i] = c[j]
            c[j] = Q - 1 if signs & 1 else 1
            signs >>= 1
        if not short:
            return c
        n *= 2


def _use_hint(h, r):
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * GAMMA2)
    if h:
        return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16
    return r1


def mldsa65_verify(pk, message, context, sig):
    if len(pk) != PK_LEN or len(sig) != SIG_LEN or len(context) > 255:
        return False
    rho = pk[:32]
    t1 = [_bits(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(K)]
    ctilde = sig[:CTILDE]
    z = []
    for i in range(L):
        packed = sig[CTILDE + 640 * i:CTILDE + 640 * (i + 1)]
        z.append([GAMMA1 - v for v in _bits(packed, 20, 256)])
    if any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
        return False
    y = sig[CTILDE + 640 * L:]
    hints, index = [[0] * 256 for _ in range(K)], 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return False
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return False
            hints[i][y[index]] = 1
            index += 1
    if any(y[i] for i in range(index, OMEGA)):
        return False

    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + bytes([0, len(context)]) + context + message).digest(64)
    c_hat = _ntt(_sample_in_ball(ctilde))
    z_hat = [_ntt([c % Q for c in poly]) for poly in z]
    w1 = bytearray()
    for i in range(K):
        acc = [0] * 256
        for s in range(L):
            a = _rej_ntt_poly(rho + bytes([s, i]))
            zs = z_hat[s]
            for n in range(256):
                acc[n] += a[n] * zs[n]
        t_hat = _ntt([(c << D) % Q for c in t1[i]])
        w = _intt([(acc[n] - c_hat[n] * t_hat[n]) % Q for n in range(256)])
        packed = 0
        for n in range(256):
            packed |= _use_hint(hints[i][n], w[n]) << (4 * n)
        w1 += packed.to_bytes(128, "little")
    return hashlib.shake_256(mu + bytes(w1)).digest(CTILDE) == ctilde


# ------------------------------------------------------------------------ Ed25519 (RFC 8032)
P = 2 ** 255 - 19
ORDER = 2 ** 252 + 27742317777372353535851937790883648493
D_ED = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _pt_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D_ED % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _pt_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _pt_add(q, p)
        p = _pt_add(p, p)
        s >>= 1
    return q


def _pt_eq(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _pt_decode(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D_ED * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
BASE = _pt_decode(_GY.to_bytes(32, "little"))


def ed25519_verify(pk, message, sig):
    if len(pk) != 32 or len(sig) != 64:
        return False
    a, r = _pt_decode(pk), _pt_decode(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= ORDER:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + message).digest(), "little") % ORDER
    return _pt_eq(_pt_mul(s, BASE), _pt_add(r, _pt_mul(h, a)))


# ------------------------------------------------------------------- the hybrid signature
def _var(b):
    return len(b).to_bytes(4, "little") + b


def hybrid_verify(pubkey, domain, message, signature):
    """Both halves over the same framed message (ct_common::ctwrap::hybrid_sig)."""
    if len(pubkey) != 1 + 32 + PK_LEN or len(signature) != 1 + 64 + SIG_LEN:
        return False
    if pubkey[0] != ALG_HYBRID or signature[0] != ALG_HYBRID:
        return False
    fingerprint = hashlib.sha256(_var(FINGERPRINT_DOMAIN) + pubkey).digest()
    framed = _var(FRAME_DOMAIN) + bytes([pubkey[0]]) + fingerprint + _var(domain) + _var(message)
    ed = ed25519_verify(pubkey[1:33], framed, signature[1:65])
    pq = mldsa65_verify(pubkey[33:], framed, FRAME_DOMAIN, signature[65:])
    return ed and pq


def main(argv):
    if len(argv) < 4:
        sys.stderr.write("usage: ct-release-verify.py MANIFEST SIGNATURE PUBKEY_HEX [PUBKEY_HEX...]\n")
        return 2
    try:
        with open(argv[1], "rb") as f:
            manifest = f.read()
        with open(argv[2], "rb") as f:
            signature = bytes.fromhex(f.read().decode("ascii").strip())
        keys = [bytes.fromhex(k.strip()) for k in argv[3:]]
    except (OSError, ValueError) as e:
        sys.stderr.write("ct-release-verify: %s\n" % e)
        return 2
    if any(hybrid_verify(key, RELEASE_DOMAIN, manifest, signature) for key in keys):
        return 0
    sys.stderr.write("ct-release-verify: not signed (Ed25519 and ML-DSA-65) by a pinned release key\n")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
