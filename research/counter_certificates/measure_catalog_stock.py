"""Read Linux process-tree high-water marks of one locally owned stock verifier/prover."""

from pathlib import Path
import json
import os
from time import monotonic, sleep


TICK = os.sysconf("SC_CLK_TCK")


def sample(pid):
    root = Path("/proc")/str(pid)
    try:
        name = (root/"comm").read_text().strip()
        fields = (root/"stat").read_text().rsplit(")",1)[1].split()
        data = (root/"status").read_text()
        rss = peak = 0
        for line in data.splitlines():
            if line.startswith("VmRSS:"): rss = int(line.split()[1])
            elif line.startswith("VmHWM:"): peak = int(line.split()[1])
        children = (root/"task"/str(pid)/"children").read_text().split()
        return dict(name=name,cpu_s=(int(fields[11])+int(fields[12]))/TICK,
                    rss_kib=rss,max_rss_kib=peak), [int(v) for v in children]
    except (FileNotFoundError, ProcessLookupError):
        return None, []


def observe(pid, alive, *, interval, observations=None):
    known = {pid}
    totals = {}
    peak_sum = 0
    last_save = -60
    start = monotonic()
    while True:
        seen = set()
        todo = list(known)
        current = 0
        while todo:
            p = todo.pop()
            if p in seen: continue
            seen.add(p)
            row,children = sample(p)
            if row is None: continue
            todo.extend(children)
            known.update(children)
            name = row["name"]
            prev = totals.get(p)
            if prev is not None and prev["name"] == name:
                row["max_rss_kib"] = max(row["max_rss_kib"], prev["max_rss_kib"])
            totals[p] = row
            current += row["rss_kib"]
        peak_sum = max(peak_sum, current)
        elapsed = monotonic()-start
        running = alive()
        if observations and (elapsed-last_save>=30 or not running):
            with observations.open("a") as out:
                out.write(json.dumps(dict(elapsed_s=elapsed,processes=totals,peak_sum_rss_kib=peak_sum))+"\n")
            last_save = elapsed
        if not running: break
        sleep(interval)
    guests = [row for row in totals.values() if row["name"] == "r0vm"]
    return dict(r0vm_peak_hwm_kib=max((r["max_rss_kib"] for r in guests),default=None),
                r0vm_sampled_cpu_s=sum(r["cpu_s"] for r in guests), sampled_tree_peak_rss_kib=peak_sum,
                sample_interval_s=interval)
