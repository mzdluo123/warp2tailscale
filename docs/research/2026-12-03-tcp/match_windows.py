"""Compare 10-second download windows at similar measured outer-IP sending rates."""
import functools
import json
from pathlib import Path


def windows(trial):
    samples = trial["samples"]
    outer = trial["outer"]["tx_10s_ipbytes_large_missing"]
    # The first window includes connection setup. The last partial window
    # has no corresponding ten-second outer counter.
    result = []
    for i in range(1, len(outer)):
        previous, current = samples[i-1], samples[i]
        received = (current[1] - previous[1]) * 8e-6 / (current[0] - previous[0])
        sent = outer[i][0] * 8e-6 / 10
        if outer[i][0] and outer[i][1]:
            result.append((sent, received, i))
    return sorted(result)


def match(default, small):
    a, b = windows(default), windows(small)

    @functools.cache
    def choose(i, j):
        if i == len(a) or j == len(b):
            return 0, 0.0, ()
        alternatives = [choose(i+1, j), choose(i, j+1)]
        difference = abs(a[i][0] - b[j][0])
        if difference <= 1.0:
            count, cost, pairs = choose(i+1, j+1)
            alternatives.append((count+1, cost+difference, ((i, j),) + pairs))
        return min(alternatives, key=lambda choice: (-choice[0], choice[1]))

    _, _, pairs = choose(0, 0)
    return [{"default": a[i], "small": b[j]} for i, j in pairs]


if __name__ == "__main__":
    trials = json.loads(Path(__file__).with_name("trials.json").read_text())
    by_name = {v["name"]: v for v in trials}
    print(json.dumps({f"{a}/{b}": match(by_name[a], by_name[b])
                      for a, b in [("winP1", "winP2"), ("winP4", "winP3")]}))
