#!/usr/bin/env python3
"""Independent reference for src/lmots.rs: RFC 8554 LM-OTS,
LMOTS_SHA256_N32_W8, using only hashlib.

Written from the RFC text (Algorithms 0, 1, 3, 4a, 4b and Appendix A),
not from the Rust module, so the Rust known-answer test checks two
implementations against each other. The I, SEED and C derivations are this
crate's choices (see the Rust module docs) and are mirrored here.

    python3 integrations/lmots_ref.py            # print the KAT values
"""
import hashlib
import struct

N, W, P, LS = 32, 8, 34, 0
TYPE = 4
D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"


def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def u32(x):
    return struct.pack(">I", x)


def u16(x):
    return struct.pack(">H", x)


def u8(x):
    return struct.pack(">B", x)


def coef(s, i, w):
    # RFC 8554 section 3.1.3
    return (2**w - 1) & (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(s):
    total = 0
    for i in range(N * 8 // W):
        total += (2**W - 1) - coef(s, i, W)
    return u16(total << LS)


def derive(seed):
    ident = H(b"self-auth-dtn lmots I", seed)[:16]
    secret_seed = H(b"self-auth-dtn lmots SEED", seed)
    return ident, 0, secret_seed


def x_elem(ident, q, secret_seed, i):
    return H(ident, u32(q), u16(i), u8(0xFF), secret_seed)  # Appendix A


def keygen(seed):
    ident, q, ss = derive(seed)
    ys = []
    for i in range(P):
        tmp = x_elem(ident, q, ss, i)
        for j in range(2**W - 1):
            tmp = H(ident, u32(q), u16(i), u8(j), tmp)
        ys.append(tmp)
    k = H(ident, u32(q), D_PBLC, *ys)
    return u32(TYPE) + ident + u32(q) + k


def sign(seed, msg):
    ident, q, ss = derive(seed)
    c = H(b"self-auth-dtn lmots C", ss, msg)
    qh = H(ident, u32(q), D_MESG, c, msg)
    digits = qh + cksm(qh)
    out = [u32(TYPE), c]
    for i in range(P):
        a = coef(digits, i, W)
        tmp = x_elem(ident, q, ss, i)
        for j in range(a):
            tmp = H(ident, u32(q), u16(i), u8(j), tmp)
        out.append(tmp)
    return b"".join(out)


def verify(pk, msg, sig):
    if len(pk) != 56 or pk[:4] != u32(TYPE) or len(sig) != 4 + N + P * N:
        return False
    ident, q, k = pk[4:20], struct.unpack(">I", pk[20:24])[0], pk[24:]
    c = sig[4 : 4 + N]
    qh = H(ident, u32(q), D_MESG, c, msg)
    digits = qh + cksm(qh)
    zs = []
    for i in range(P):
        a = coef(digits, i, W)
        tmp = sig[4 + N + i * N : 4 + N + (i + 1) * N]
        for j in range(a, 2**W - 1):
            tmp = H(ident, u32(q), u16(i), u8(j), tmp)
        zs.append(tmp)
    return H(ident, u32(q), D_PBLC, *zs) == k


if __name__ == "__main__":
    seed = bytes([0x42]) * 32
    msg = b"self-auth-dtn KAT"
    pk = keygen(seed)
    sig = sign(seed, msg)
    assert verify(pk, msg, sig)
    assert not verify(pk, msg + b"!", sig)
    print("pk      ", pk.hex())
    print("sha384(sig)", hashlib.sha384(sig).hexdigest())
