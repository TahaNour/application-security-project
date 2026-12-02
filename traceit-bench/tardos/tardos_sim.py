#!/usr/bin/env python3
"""
Reference simulation of a Tardos fingerprinting code (C-S3.3, SEC-FING-01).

Written in Python BEFORE the Java implementation, to fix the parameters and the
accusation threshold Z with a Monte-Carlo calibration:

  * code length m = 1024, at most c0 = 3 colluders, n <= 100 users,
    target probability of accusing a given innocent eps1 = 1e-3;
  * biases p_i drawn from the arcsine density f(p) ~ 1 / sqrt(p (1 - p)), truncated to
    [t, 1 - t] with t = 1 / (300 c0)  (Tardos 2003);
  * symmetric score of Skoric et al. (2008): for each position where the pirate copy
    has y_i, a user with the same symbol gains sqrt(q/p) (q = 1 - p for the symbol's
    probability p), a user with the other symbol loses sqrt(p/q);
  * Z = empirical (1 - eps1) quantile of at least 100 000 innocent scores, then checked
    on an independent hold-out set of the same size;
  * detection rate (at least one colluder above Z, no innocent accused) for several
    collusion strategies that respect the marking assumption.

eps1 = 1e-3 PER USER still means that, with ~100 users, about 1 - (1 - 1e-3)^97 = 9 %
of campaigns accuse at least one innocent. The team's documents mean eps1 per CAMPAIGN:
the code length of the cahier des charges, l = ceil(pi^2 c0^2 ln(n / eps1)) = 1023, and
the verification of SEC-FING-03 ("1 000 enquetes d'innocents -> aucune accusation").
The script therefore also computes the CAMPAIGN-WIDE threshold Z_campaign for eps1 / n
per user (union bound: at most eps1 for the whole campaign); it is the one to use. Its tail quantile is beyond what 100 000 draws can estimate, so it uses
the Gaussian approximation N(0, m) with a 10 % safety margin, checked on the hold-out set.

Usage:  python tardos_sim.py [--m 1024] [--c 3] [--n 100] [--eps 1e-3]
                             [--innocents 100000] [--seed 2026] [--out results.json]
Needs numpy. Results are written as JSON (default: ../target/tardos-results.json).
"""
import argparse
import json
import math
import os
import time

import numpy as np

STRATEGIES = ("majority", "minority", "interleave", "all-ones", "all-zeros")


def biases(rng, m, c0):
    """Arcsine-distributed biases truncated to [t, 1 - t], t = 1 / (300 c0)."""
    t = 1.0 / (300 * c0)
    t_prime = math.asin(math.sqrt(t))
    r = rng.uniform(t_prime, math.pi / 2 - t_prime, size=m)
    return np.sin(r) ** 2


def codewords(rng, p, users):
    """users x m binary matrix, X[j, i] = 1 with probability p[i]."""
    return (rng.random((users, p.size)) < p).astype(np.int8)


def pirate_copy(rng, colluders, strategy):
    """Pirate word built under the marking assumption: where all colluders agree,
    the pirate must output that symbol; elsewhere the strategy decides."""
    ones = colluders.sum(axis=0)
    c = colluders.shape[0]
    undetectable = (ones == 0) | (ones == c)
    if strategy == "majority":
        y = (2 * ones > c).astype(np.int8)
    elif strategy == "minority":
        y = (2 * ones < c).astype(np.int8)
    elif strategy == "interleave":
        pick = rng.integers(0, c, size=colluders.shape[1])
        y = colluders[pick, np.arange(colluders.shape[1])]
    elif strategy == "all-ones":
        y = np.ones(colluders.shape[1], dtype=np.int8)
    elif strategy == "all-zeros":
        y = np.zeros(colluders.shape[1], dtype=np.int8)
    else:
        raise ValueError(strategy)
    y = np.where(undetectable, colluders[0], y)  # forced positions
    return y.astype(np.int8)


def scores(x, y, p):
    """Symmetric Tardos (Skoric) score of every row of x against the pirate word y."""
    g1 = np.sqrt((1 - p) / p)   # gain when x = y = 1
    g0 = np.sqrt(p / (1 - p))   # gain when x = y = 0
    # y = 1: +g1 if x = 1, -g0 if x = 0 ; y = 0: +g0 if x = 0, -g1 if x = 1
    plus = np.where(y == 1, g1, g0)
    minus = np.where(y == 1, -g0, -g1)
    agree = (x == y)
    return np.where(agree, plus, minus).sum(axis=1)


def innocent_scores(rng, m, c0, total, batch, strategy):
    """Scores of `total` innocent users, each trial with fresh biases and colluders."""
    out = []
    while sum(len(s) for s in out) < total:
        p = biases(rng, m, c0)
        y = pirate_copy(rng, codewords(rng, p, c0), strategy)
        out.append(scores(codewords(rng, p, batch), y, p))
    return np.concatenate(out)[:total]


def normal_quantile(q):
    """Inverse of the standard normal CDF (Acklam's rational approximation, |error| < 1.2e-9)."""
    a = [-3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00]
    b = [-5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01]
    c = [-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
         -2.549732539343734e+00, 4.374664141464968e+00, 2.938163982698783e+00]
    d = [7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e+00, 3.754408661907416e+00]
    if q > 1 - 0.02425:
        t = math.sqrt(-2 * math.log(1 - q))
        return -(((((c[0] * t + c[1]) * t + c[2]) * t + c[3]) * t + c[4]) * t + c[5]) /             ((((d[0] * t + d[1]) * t + d[2]) * t + d[3]) * t + 1)
    if q < 0.02425:
        return -normal_quantile(1 - q)
    t = q - 0.5
    r = t * t
    return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * t /         (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--m", type=int, default=1024)
    ap.add_argument("--c", type=int, default=3)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--eps", type=float, default=1e-3)
    ap.add_argument("--innocents", type=int, default=100_000)
    ap.add_argument("--trials", type=int, default=2000, help="collusion trials per strategy for the detection rate")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "target", "tardos-results.json"))
    a = ap.parse_args()
    if a.n > 100 or a.c > a.n:
        ap.error("this calibration covers n <= 100 users and c <= n")

    rng = np.random.default_rng(a.seed)
    started = time.time()

    # 1. Calibration of Z on >= 100 000 innocent scores (pirate built by majority vote,
    #    the innocent score distribution barely depends on the strategy).
    calibration = innocent_scores(rng, a.m, a.c, a.innocents, 1000, "majority")
    z = float(np.quantile(calibration, 1 - a.eps))
    z_gauss = math.sqrt(a.m) * normal_quantile(1 - a.eps)  # innocent score ~ N(0, m)
    z_campaign = 1.10 * math.sqrt(a.m) * normal_quantile(1 - a.eps / a.n)

    # 2. Hold-out check of the false accusation probability, per strategy.
    holdout = {}
    holdout_campaign = {}
    for s in STRATEGIES:
        h = innocent_scores(rng, a.m, a.c, a.innocents // len(STRATEGIES), 1000, s)
        holdout[s] = float((h > z).mean())
        holdout_campaign[s] = float((h > z_campaign).mean())

    # 3. Detection: n users, c0 of them collude; success = at least one colluder above Z;
    #    also count trials where an innocent is accused.
    detection = {}
    for s in STRATEGIES:
        caught = framed = caught_campaign = framed_campaign = 0
        for _ in range(a.trials):
            p = biases(rng, a.m, a.c)
            x = codewords(rng, p, a.n)
            colluders = rng.choice(a.n, size=a.c, replace=False)
            y = pirate_copy(rng, x[colluders], s)
            sc = scores(x, y, p)
            accused = sc > z
            innocent_mask = np.ones(a.n, dtype=bool)
            innocent_mask[colluders] = False
            caught += bool(accused[colluders].any())
            framed += bool(accused[innocent_mask].any())
            strict = sc > z_campaign
            caught_campaign += bool(strict[colluders].any())
            framed_campaign += bool(strict[innocent_mask].any())
        detection[s] = {"caught": caught / a.trials, "anyInnocentAccused": framed / a.trials,
                        "caughtCampaignZ": caught_campaign / a.trials,
                        "anyInnocentAccusedCampaignZ": framed_campaign / a.trials}

    result = {
        "parameters": {"m": a.m, "c0": a.c, "n": a.n, "eps1": a.eps, "cutoff_t": 1 / (300 * a.c),
                       "innocentDraws": a.innocents, "collusionTrials": a.trials, "seed": a.seed},
        "threshold": {"Z_empirical": round(z, 3), "Z_gaussian_approx": round(z_gauss, 3),
                      "Z_campaign": round(z_campaign, 3)},
        "falseAccusationHoldout": holdout,
        "falseAccusationHoldoutCampaignZ": holdout_campaign,
        "detection": detection,
        "seconds": round(time.time() - started, 1),
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(f"Tardos m={a.m} c0={a.c} n={a.n} eps1={a.eps}  ({result['seconds']} s)")
    print(f"  Z per user     (empirical {1 - a.eps:.3%} quantile of {a.innocents} innocents) = {z:.2f}"
          f"   [Gaussian approximation {z_gauss:.2f}]")
    print(f"  Z per campaign (eps1/n per user, Gaussian + 10 % margin)              = {z_campaign:.2f}")
    print("  strategy     | Z per user: innocent>Z  caught  campaign framed | Z campaign: innocent>Z  caught  campaign framed")
    for s in STRATEGIES:
        d = detection[s]
        print(f"  {s:<12} | {holdout[s]:>21.5f} {d['caught']:>7.4f} {d['anyInnocentAccused']:>16.4f} |"
              f" {holdout_campaign[s]:>21.5f} {d['caughtCampaignZ']:>7.4f} {d['anyInnocentAccusedCampaignZ']:>16.4f}")
    print(f"  results written to {os.path.abspath(a.out)}")


if __name__ == "__main__":
    main()
