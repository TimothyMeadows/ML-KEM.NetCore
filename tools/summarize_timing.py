"""Summarize class distributions and Welch statistics without excluding observations."""
import csv
import math
import statistics
import sys
from collections import defaultdict

for csv_path in sys.argv[1:]:
    groups = defaultdict(lambda: ([], []))
    with open(csv_path, newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            key = row["parameter_set"], row["comparison"]
            groups[key][int(row["class"])].append(int(row["ticks"]))
    print(csv_path)
    for (profile, experiment), (a, b) in groups.items():
        aa = statistics.mean(a)
        bb = statistics.mean(b)
        standard_error = math.sqrt(statistics.variance(a) / len(a) + statistics.variance(b) / len(b))
        t = (aa - bb) / standard_error if standard_error else float("nan")
        print(f"{profile} {experiment}: n={len(a)}/{len(b)}, mean={aa:.1f}/{bb:.1f}, "
              f"median={statistics.median(a):.1f}/{statistics.median(b):.1f}, Welch t={t:+.2f}")
