/* bsgs.c — baby-step/giant-step discrete log on a short-Weierstrass curve
 *           y^2 = x^3 + a*x + b  over GF(p), p < 2^63.
 *
 * Built for CTF EC-DLP challenges where p is up to ~64 bits (sqrt(p) ~ 2^32
 * is too slow in Python but fine in C).  Verified on:
 *   p=241089471078013, a=0, b=7, P=(57718729795076,22478316955113),
 *   Q=(37503023403318,141576497851358) -> n=200748284731242  (48 s, 2^24 baby)
 *   synthetic k=12345 -> 12345  (regression for the off-by-one bug below)
 *
 * Usage:  ./bsgs <p> <a> <b> <Gx> <Gy> <Qx> <Qy> [m_bits]
 *   m_bits defaults to 24 (covers group order < 2^48).  Raise it for larger p.
 *
 * Build:  gcc -O2 -o bsgs bsgs.c
 *
 * History: the first version stored hj = j+1 in the baby table but then
 * computed n = i*m + (hj-1), which returned n-1 for every input; nP != Q was
 * the only symptom.  Always verify n*P == Q before trusting the output.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned __int128 u128;
typedef uint64_t u64;

static u64 P;
static u64 A;
static u64 B;
static u64 mod(u128 x) { return (u64)(x % P); }
static u64 addmod(u64 a, u64 b) { u128 s = (u128)a + b; if (s >= P) s -= P; return (u64)s; }
static u64 submod(u64 a, u64 b) { return a >= b ? a - b : (u64)((u128)a + P - b); }
static u64 mulmod(u64 a, u64 b) { return mod((u128)a * b); }

static u64 invmod(u64 a) {
    __int128 t = 0, newt = 1;
    u64 r = P, newr = a;
    while (newr) {
        u64 q = r / newr;
        __int128 tmp = t - (__int128)q * newt;
        t = newt; newt = tmp;
        u64 tr = r - q * newr;
        r = newr; newr = tr;
    }
    if (t < 0) t += P;
    return (u64)t;
}

typedef struct { u64 x, y; int inf; } Pt;

static Pt padd(Pt X, Pt Y) {
    if (X.inf) return Y;
    if (Y.inf) return X;
    u64 lam;
    if (X.x == Y.x) {
        if ((X.y + Y.y) % P == 0) { Pt O = {0, 0, 1}; return O; }
        /* doubling: lam = (3x^2 + a) / 2y */
        u64 num = addmod(mulmod(3, mulmod(X.x, X.x)), A);
        lam = mulmod(num, invmod(addmod(Y.y, Y.y)));
    } else {
        lam = mulmod(submod(Y.y, X.y), invmod(submod(Y.x, X.x)));
    }
    u64 x3 = submod(submod(mulmod(lam, lam), X.x), Y.x);
    u64 y3 = submod(mulmod(lam, submod(X.x, x3)), X.y);
    Pt R = {x3, y3, 0};
    return R;
}
static Pt pneg(Pt X) { if (X.inf) return X; Pt R = {X.x, submod(0, X.y), 0}; return R; }

static u64 *hx, *hy;
static uint32_t *hj;
static size_t HS;

static inline uint64_t hsh(u64 x) {
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL; x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL; x ^= x >> 33;
    return x;
}

int main(int argc, char **argv) {
    if (argc < 8) {
        fprintf(stderr, "usage: %s <p> <a> <b> <Gx> <Gy> <Qx> <Qy> [m_bits]\n", argv[0]);
        return 2;
    }
    P = strtoull(argv[1], 0, 10);
    A = strtoull(argv[2], 0, 10);
    B = strtoull(argv[3], 0, 10);
    Pt G = {strtoull(argv[4], 0, 10), strtoull(argv[5], 0, 10), 0};
    Pt Q = {strtoull(argv[6], 0, 10), strtoull(argv[7], 0, 10), 0};
    int bits = (argc > 8) ? atoi(argv[8]) : 24;
    u64 m = 1ULL << bits;

    HS = (size_t)1 << (bits + 1);
    hx = calloc(HS, sizeof(u64));
    hy = calloc(HS, sizeof(u64));
    hj = calloc(HS, sizeof(uint32_t));
    if (!hx || !hy || !hj) { fprintf(stderr, "alloc failed\n"); return 1; }

    Pt cur = G;
    for (u64 j = 1; j <= m; j++) {
        if (!cur.inf) {
            size_t h = hsh(cur.x) & (HS - 1);
            while (hj[h]) {
                if (hx[h] == cur.x && hy[h] == cur.y) break;
                h = (h + 1) & (HS - 1);
            }
            if (!hj[h]) { hx[h] = cur.x; hy[h] = cur.y; hj[h] = (uint32_t)j; }
        }
        cur = padd(cur, G);            /* cur == (j+1)G */
        if ((j & 0xFFFFFF) == 0) fprintf(stderr, "baby %llu\n", (unsigned long long)j);
    }

    Pt mG = padd(cur, pneg(G));        /* m*G */
    Pt R = Q;
    for (u64 i = 0; i <= m; i++) {
        if (!R.inf) {
            size_t h = hsh(R.x) & (HS - 1);
            while (hj[h]) {
                if (hx[h] == R.x && hy[h] == R.y) {
                    u64 n = i * m + (u64)hj[h];   /* scalar of the baby entry */
                    printf("n=%llu\n", (unsigned long long)n);
                    return 0;
                }
                h = (h + 1) & (HS - 1);
            }
        }
        R = padd(R, pneg(mG));
        if ((i & 0xFFFFF) == 0 && i) fprintf(stderr, "giant %llu\n", (unsigned long long)i);
    }
    printf("not found\n");
    return 1;
}
