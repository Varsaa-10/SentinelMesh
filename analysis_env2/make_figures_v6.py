"""Figures 2-4 of the v6 manuscript, drawn from results_env2/ at tag env2-results-v1."""
import csv, ast, sys
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RES = Path(sys.argv[1])          # results_env2 folder
OUT = Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
INK, MUTED, GRID = "#222222", "#555555", "#e4e4e0"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": MUTED,
                     "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
                     "axes.spines.top": False, "axes.spines.right": False})

# ---------------- Figure 2: false alarms per 1,000 benign actions ----------------
caps = {}   # env -> list of (total, infra, actions)
for r in csv.DictReader(open(RES / "P2_false_alarms.csv")):
    if r["rule_title"] != "TOTAL":
        continue
    env = r["env"]
    pc_tot = dict(x.split(":") for x in r["per_capture"].split("; "))
    pc_rate = dict(x.split(":") for x in r["capture_rates_per_1k_actions"].split("; "))
    caps[env] = {"total": pc_tot, "rate": pc_rate, "infra": int(r["infrastructure_total"]),
                 "rate_infra": float(r["infrastructure_total"]) / float(r["benign_actions"]) * 1000,
                 "rate_other": float(r["non_infrastructure_rate_per_1k_actions"]),
                 "rate_total": float(r["rate_per_1k_actions"])}
fig, ax = plt.subplots(figsize=(4.6, 2.9))
envs = ["E1", "E2", "E3"]; w = 0.36
for i, e in enumerate(envs):
    c = caps[e]
    ax.bar(i - w/2 - 0.01, c["rate_other"], w, color=BLUE, edgecolor="white", linewidth=1.5)
    ax.text(i - w/2 - 0.01, c["rate_other"] * 1.12, f"{c['rate_other']:.0f}", ha="center", va="bottom", fontsize=7.5, color=INK)
    if c["infra"] > 0:
        ax.bar(i + w/2 + 0.01, c["rate_infra"], w, color=ORANGE, edgecolor="white", linewidth=1.5)
        ax.text(i + w/2 + 0.01, c["rate_infra"] * 1.12, f"{c['rate_infra']:,.0f}", ha="center", va="bottom", fontsize=7.5, color=INK)
    else:
        ax.text(i + w/2 + 0.01, 12, "none", ha="center", va="bottom", fontsize=7.5, color=MUTED)
ax.set_yscale("log"); ax.set_ylim(10, 60000)
ax.set_xticks(range(3)); ax.set_xticklabels(["E1 (Docker)", "E2 (Docker)", "E3 (Podman)"])
ax.set_ylabel("False alarms per 1,000 benign actions\n(log scale)")
ax.yaxis.grid(True, color=GRID, linewidth=0.6); ax.set_axisbelow(True)
from matplotlib.patches import Patch
ax.legend(handles=[Patch(color=BLUE, label="Rule alerts on workload activity"),
                   Patch(color=ORANGE, label="Container runtime and gateway DNS")],
          frameon=False, fontsize=7.5, loc="upper left")
fig.tight_layout(); fig.savefig(OUT / "fig2_false_alarms.pdf"); fig.savefig(OUT / "fig2_false_alarms.png", dpi=200)

# ---------------- Figure 3: retrieval top-1 with 95% intervals ----------------
rows = {}
for r in csv.DictReader(open(RES / "P3_metrics.csv")):
    if r["row_set"] != "PRIMARY" or r["filter"] != "all_rows" or r["env"] != "POOLED":
        continue
    if r["track"] == "A" and r["form"] != "raw":
        continue
    lo, hi = ast.literal_eval(r["P@1_ci95"])
    rows[(r["track"], r["kb"], r["method"])] = (float(r["P@1"]), lo, hi)
spec_A = [("DAHR (ours), all rules", ("A", "K_ALL", "dahr"), True),
          ("BM25, all rules", ("A", "K_ALL", "bm25"), False),
          ("DAHR (ours), targeted rules", ("A", "K_DESIGNATED", "dahr"), True),
          ("BM25, targeted rules", ("A", "K_DESIGNATED", "bm25"), False),
          ("ATTACK-BERT, windowed", ("A", "K_ALL", "attack_bert_windowed"), False),
          ("ATTACK-BERT", ("A", "K_ALL", "attack_bert"), False),
          ("TRAM, same-family match", ("A", "K_ALL", "tram_parent_all"), False),
          ("TRAM, exact match", ("A", "K_ALL", "tram_exact_all"), False)]
spec_B = [("DAHR (ours)", ("B", "mitre", "dahr"), True),
          ("BM25", ("B", "mitre", "bm25"), False),
          ("ATTACK-BERT, windowed", ("B", "mitre", "attack_bert_windowed"), False),
          ("ATTACK-BERT", ("B", "mitre", "attack_bert"), False),
          ("TRAM, same-family match", ("B", "mitre", "tram_parent_all"), False),
          ("TRAM, exact match", ("B", "mitre", "tram_exact_all"), False)]
fig, axes = plt.subplots(1, 2, figsize=(7.4, 3.3), layout="constrained")
for ax, spec, title in ((axes[0], spec_A, "a  Track A, with detector knowledge"),
                        (axes[1], spec_B, "b  Track B, without it")):
    for j, (lab, key, ours) in enumerate(spec):
        v, lo, hi = rows[key]; y = len(spec) - 1 - j; col = ORANGE if ours else BLUE
        ax.plot([lo * 100, hi * 100], [y, y], color=col, linewidth=2, solid_capstyle="round", alpha=0.55)
        ax.plot(v * 100, y, "o", color=col, markersize=7, markeredgecolor="white", markeredgewidth=1.2)
        ax.text(124, y, f"{v*100:.1f}%", va="center", ha="right", fontsize=7.5, color=INK)
    ax.set_yticks(range(len(spec))); ax.set_yticklabels([s[0] for s in spec][::-1])
    ax.set_xlim(0, 125); ax.set_xticks([0, 25, 50, 75, 100]); ax.set_xlabel("Top-1 accuracy, pooled (%)")
    ax.xaxis.grid(True, color=GRID, linewidth=0.6); ax.set_axisbelow(True)
    ax.set_title(title, fontsize=8.5, color=INK, loc="left")
    ax.spines["left"].set_visible(False); ax.tick_params(axis="y", length=0)
fig.get_layout_engine().set(wspace=0.08)
fig.savefig(OUT / "fig3_retrieval.pdf"); fig.savefig(OUT / "fig3_retrieval.png", dpi=200)

# ---------------- Figure 4: reliability of the frozen calibrator ----------------
bins = {"K_ALL": [], "K_DESIGNATED": []}
for r in csv.DictReader(open(RES / "P6_reliability_bins.csv")):
    if r["env"] == "POOLED" and int(r["n"]) > 0:
        bins[r["kb_name"]].append((float(r["mean_conf"]), float(r["accuracy"]), int(r["n"])))
fig, ax = plt.subplots(figsize=(3.4, 3.2))
ax.plot([0, 1], [0, 1], color=MUTED, linewidth=0.8, linestyle=(0, (3, 3)))
ax.text(0.64, 0.665, "perfect calibration", rotation=24, fontsize=7, color=MUTED)
for kb, col, lab in (("K_ALL", ORANGE, "All deployed rules"), ("K_DESIGNATED", BLUE, "Targeted rules only")):
    pts = bins[kb]
    ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=[30 + 1.2 * p[2] ** 0.8 for p in pts], color=col,
               edgecolor="white", linewidth=1.2, label=lab, zorder=3)
    for x, y, n in pts:
        ax.annotate(f"n={n}", (x, y), xytext=(-6, 9 if y < 0.9 else -14), textcoords="offset points", fontsize=6.5, color=INK, ha="right")
ax.set_xlim(0.5, 1.02); ax.set_ylim(-0.03, 1.03)
ax.set_xlabel("Mean calibrated confidence in bin"); ax.set_ylabel("Top-1 accuracy in bin")
ax.grid(True, color=GRID, linewidth=0.6); ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=7.5, loc="upper left", markerscale=0.45)
fig.tight_layout(); fig.savefig(OUT / "fig4_reliability.pdf"); fig.savefig(OUT / "fig4_reliability.png", dpi=200)
print("done")
