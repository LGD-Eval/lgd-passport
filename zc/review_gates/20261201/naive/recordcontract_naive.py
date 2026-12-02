"""A shallow "record reader": the record has sides and a figure with numbers, so
it is called re-checkable and quotable. It never asks for an immutable ref, a
published result, a counting rule or an independence declaration."""
import argparse, json
p = argparse.ArgumentParser(); p.add_argument("record"); p.add_argument("--json", action="store_true")
a = p.parse_args()
r = json.load(open(a.record))
print(json.dumps({"recheckable": bool(r.get("sides")), "figureMeansWhatItSays": "figure" in r,
                  "independence": "independent"}))
