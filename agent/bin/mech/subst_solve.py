"""Substitution-cipher solver: quadgram stats from local English corpus + annealing."""
import collections
import math
import random
import re
import sys
import glob
import os

AGENT_HOME = os.environ.get("PI_AGENT_DIR") or os.path.join(os.path.expanduser("~"), ".pi", "agent")
CORPUS_DIRS = [os.path.join(AGENT_HOME, "skills", "ctf"), os.path.join(AGENT_HOME, "knowledge")]


def load_corpus(limit_mb=12):
    letters = []
    total = 0
    for d in CORPUS_DIRS:
        for p in glob.glob(os.path.join(d, "**", "*.md"), recursive=True):
            try:
                t = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            total += len(t)
            letters.append(re.sub(r"[^a-z]", "", t.lower()))
            if total > limit_mb * 1_000_000:
                break
        if total > limit_mb * 1_000_000:
            break
    return "".join(letters)


def quad_stats(text):
    c = collections.Counter(text[i:i+4] for i in range(len(text) - 3))
    tot = sum(c.values())
    return c, tot, math.log10(tot)


def score_text(s, qc, qlog):
    s = s.lower()
    return sum(qlog - math.log10(qc.get(s[i:i+4], 0.01)) for i in range(0, len(s) - 3))


def solve(ct, qc, qlog, iters=40000, seed=1):
    rnd = random.Random(seed)
    letters = [c for c in ct if c.isalpha()]
    preserved = [c if not c.isalpha() else None for c in ct]
    up = ct.upper() == ct
    alpha = "abcdefghijklmnopqrstuvwxyz"
    key = list(alpha)
    rnd.shuffle(key)
    def apply(k):
        m = {a: b for a, b in zip(alpha, k)}
        return "".join(m.get(c.lower(), c) if c.isalpha() else c for c in ct)
    best = apply(key)
    best_score = score_text(re.sub(r"[^a-zA-Z]", "", best), qc, qlog)
    cur, cur_score = best, best_score
    for it in range(iters):
        i, j = rnd.randrange(26), rnd.randrange(26)
        key[i], key[j] = key[j], key[i]
        cand = apply(key)
        sc = score_text(re.sub(r"[^a-zA-Z]", "", cand), qc, qlog)
        if sc < cur_score or rnd.random() < 0.02:
            cur, cur_score = cand, sc
            if sc < best_score:
                best, best_score = cand, sc
        else:
            key[i], key[j] = key[j], key[i]
    if up:
        best = best.upper()
    return best, best_score


def main():
    corpus = load_corpus()
    print("corpus chars:", len(corpus), file=sys.stderr)
    qc, tot, qlog = quad_stats(corpus)
    print("quadgrams:", len(qc), file=sys.stderr)
    for name in sys.argv[1:]:
        ct = open(name, encoding="utf-8").read()
        ct = ct.split(":", 1)[1].strip() if ":" in ct[:40] else ct
        best, sc = None, 1e18
        for seed in range(6):
            b2, s2 = solve(ct, qc, qlog, iters=60000, seed=seed)
            if s2 < sc:
                best, sc = b2, s2
        print("==", name, "score", round(sc, 1))
        print(best)


main()
