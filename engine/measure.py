"""Measures the checks instead of claiming them.

The practice target proves that each weakness makes its checks fail. It also shares the assumptions of
the engine: a refusal is a 401, an unknown address is a 404, the same request gets the same body. A real
deployment breaks each of these. So every weakness is played again behind each condition of
training.ADVERSE, and each verdict is counted against what was expected:

    hit         the weakness is open and its check failed
    miss        the weakness is open and its check held: a false negative
    false       nothing is open there and the check failed: a false positive
    quiet       nothing is open there and the check held
    unsettled   the check gave no verdict: it said a limit, or it was not played

The counts feed the level of proof. A failure is called proven only when its check was never wrong
here: test_codes.py refuses a code declared proven in observed.json whose check failed once where nothing
was open. The rate of each check is kept beside its counts, and the console shows it in the catalogue.

Run: python3 measure.py [--write] [--only condition,...] [--real]
--write keeps the counts in engine/measured.json, where the tests, the console and the README read them.
--real plays the product signatures on the real instances of lab/real.json (see real.py). It needs Docker.
"""
import concurrent.futures
import datetime
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import campaign  # noqa: E402
import training  # noqa: E402
from engine import core  # noqa: E402

MEASURED = os.path.join(HERE, "engine", "measured.json")
GUIDE = campaign.guide()
KEYS = {(tag, text["en"]): key for tag, group in GUIDE["groups"].items() for key, text in group["checks"].items()}
OUTCOMES = ("hit", "miss", "false", "quiet", "unsettled")
CONDITIONS = {"none": "the practice target as it is", **training.ADVERSE}


def play(weak, adverse):
    """One campaign on a practice target with these weaknesses, behind these conditions. Returns its result."""
    practice, server = training.start(weak, adverse=adverse)
    try:
        with tempfile.TemporaryDirectory() as folder:
            files = {"user": practice.mint(), "other": practice.mint("bob", audience=training.OTHER),
                     "tenant": practice.mint("carol", tenant=training.OTHER_TENANT),
                     "ingest": practice.mint("dave", roles=training.INGEST_ROLES),
                     "probes": training.practice_probes(), "injection": training.practice_injection()}
            for name, text in files.items():
                with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
                    f.write(text)
            at = {name: os.path.join(folder, name) for name in files}
            target = training.target_of(practice, at["user"], at["other"], at["tenant"], probes_file=at["probes"],
                                        ingest_file=at["ingest"], injection_file=at["injection"])
            run = core.Run(target, campaign.catalogue(), GUIDE, list(campaign.LAYERS))
            run.client.gap = 0
            run.play("discover", say=lambda text: None)
            run.play("checks", say=lambda text: None)
            return run.result("self")
    finally:
        server.shutdown()
        server.server_close()


def judged(result):
    """What a campaign said of each check: failed, held, and the groups where it said a limit."""
    failed = {(v["finding"], KEYS[v["finding"], v["name"]]) for v in result["verdicts"] if not v["ok"]}
    held = {(v["finding"], KEYS[v["finding"], v["name"]]) for v in result["verdicts"] if v["ok"]}
    return failed, held - failed, {row["finding"] for row in result["limits"]}


def count(weak, adverse, every):
    """The outcome of each check of the catalogue for one weakness behind one condition, and the codes
    its failures were said with."""
    result = play([weak] if weak else [], adverse)
    failed, held, _ = judged(result)
    expected = training.EXPECTED.get(weak, set())
    out = {}
    for check in every:
        if check in expected:
            out[check] = "hit" if check in failed else "miss" if check in held else "unsettled"
        else:
            out[check] = "false" if check in failed else "quiet" if check in held else "unsettled"
    codes = {}
    for verdict in result["verdicts"]:
        if not verdict["ok"] and verdict.get("observed"):
            codes.setdefault((verdict["finding"], KEYS[verdict["finding"], verdict["name"]]), set()).add(verdict["observed"]["code"])
    return out, codes


def measure(conditions):
    """Every weakness, and the hardened target, behind each condition. Returns the counts by check."""
    every = sorted({pair for pairs in training.EXPECTED.values() for pair in pairs}
                   | {(tag, key) for tag, group in GUIDE["groups"].items() for key in group["checks"]})
    jobs = [(weak, condition) for condition in conditions for weak in ["", *training.EXPECTED]]
    counts = {f"{tag}/{key}": {c: dict.fromkeys(OUTCOMES, 0) for c in conditions} for tag, key in every}
    said = {}
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        played = pool.map(lambda job: count(job[0], [] if job[1] == "none" else [job[1]], every), jobs)
        for (weak, condition), (outcomes, codes) in zip(jobs, played):
            for (tag, key), outcome in outcomes.items():
                counts[f"{tag}/{key}"][condition][outcome] += 1
            for (tag, key), found in codes.items():
                said.setdefault(f"{tag}/{key}", set()).update(found)
    # A name of the guide that no check ever judges (a limit, a control) says nothing here.
    judged_once = {name: by for name, by in counts.items()
                   if any(by[c][o] for c in conditions for o in ("hit", "miss", "false", "quiet"))}
    return judged_once, len(jobs), {name: sorted(said.get(name, ())) for name in judged_once}


def rates(checks, codes, conditions):
    """For each check: its counts over every condition, its two rates, and the codes its failures carry.
    falseRate: failed where nothing was open, of the times it judged there. missRate: held where the
    weakness was open, of the times it judged there. None when it never judged such a case."""
    out = {}
    for name, by in checks.items():
        total = {o: sum(by[c][o] for c in conditions) for o in OUTCOMES}
        closed, opened = total["false"] + total["quiet"], total["hit"] + total["miss"]
        out[name] = {"total": total, "falseRate": round(total["false"] / closed, 4) if closed else None,
                     "missRate": round(total["miss"] / opened, 4) if opened else None, "codes": codes[name]}
    return out


def totals(checks, conditions):
    return {c: {o: sum(by[c][o] for by in checks.values()) for o in OUTCOMES} for c in conditions}


def wrong(checks, conditions):
    """The checks that were wrong at least once, with where."""
    rows = []
    for name, by in sorted(checks.items()):
        for condition in conditions:
            if by[condition]["false"] or by[condition]["miss"]:
                rows.append((name, condition, by[condition]["false"], by[condition]["miss"], by[condition]["unsettled"]))
    return rows


def main():
    args, write, real, only = sys.argv[1:], False, False, list(CONDITIONS)
    while args:
        arg = args.pop(0)
        if arg == "--write":
            write = True
        elif arg == "--real":
            real = True
        elif arg == "--only" and args:
            only = [c for c in args.pop(0).split(",") if c in CONDITIONS]
        else:
            raise SystemExit(__doc__)
    if real:
        import real as instances
        found = instances.play()
        instances.show(found)
        if write:
            keep({"real": found})
        return
    checks, runs, codes = measure(only)
    summary = totals(checks, only)
    print(f"{runs} campaigns, {len(checks)} checks.\n")
    print(f"{'condition':<16}" + "".join(f"{o:>11}" for o in OUTCOMES))
    for condition in only:
        print(f"{condition:<16}" + "".join(f"{summary[condition][o]:>11}" for o in OUTCOMES))
    rows = wrong(checks, only)
    print("\nWrong at least once:" if rows else "\nNo check was wrong.")
    for name, condition, false, miss, unsettled in rows:
        print(f"  {name:<34} {condition:<15} false {false:<3} miss {miss:<3} unsettled {unsettled}")
    if write:
        keep({"played": datetime.date.today().isoformat(), "campaigns": runs, "conditions": {c: CONDITIONS[c] for c in only},
              "summary": summary, "rates": rates(checks, codes, only), "checks": checks})


def keep(part):
    """Writes what was measured beside what was measured before: the two measures are played apart."""
    kept = core.read_json(MEASURED) if os.path.exists(MEASURED) else {}
    kept = {"about": "What measure.py counted. hit: open and failed. miss: open and held, a false negative. false: "
                     "nothing open and failed, a false positive. quiet: nothing open and held. unsettled: no verdict, a "
                     "limit was said or the check was not played. real: the product signatures, on real instances.",
            **{k: v for k, v in kept.items() if k != "about"}, **part}
    with open(MEASURED, "w", encoding="utf-8") as f:
        json.dump(kept, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"\nKept in {os.path.relpath(MEASURED, HERE)}")


if __name__ == "__main__":
    main()
