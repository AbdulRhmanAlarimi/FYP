#!/usr/bin/env python3
"""Measure IntelliRASP detection per AS-XX using the on-device alerts.jsonl.

A session counts as detected only when the app itself saved a RASP response
with action alert, block, or terminate (RULE or ML). The script runs benign,
per-scenario, and mixed sessions, excludes debugger/APK-tampering attacks and
environment-baseline responses, then writes confusion matrices and metrics.

Run only through the wrapper:
    ML/collector/eval_rasp --quick
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import secrets
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone

import collect
import journey
import report_html
from attacks_qais import ATTACKS, run_attack

PKG = collect.PKG
HERE = os.path.dirname(os.path.abspath(__file__))
APPIUM_URLS = (
    os.getenv("APPIUM_STATUS_URL", "http://127.0.0.1:4723/status"),
    "http://127.0.0.1:4723/wd/hub/status",
)
DETECT_ACTIONS = {"alert", "block", "terminate"}
BASELINE_RULES_DEFAULT = "AS07,EMULATOR,AS09,ROOT"
EXCLUDED_ATTACKS_DEFAULT = "debugger,apk_tamper,apk_tampering,tamper_apk,emulator,root"
EXCLUDED_SCENARIOS_DEFAULT = "AS-06"
SCENARIOS = [
    ("AS-01", "injection", "Injection (SQL / input)"),
    ("AS-02", "unauthorized_component", "Unauthorized Android component access"),
    ("AS-03", "network", "Network / MITM / API tampering"),
    ("AS-04", "deep_link", "Malicious deep links"),
    ("AS-05", "compromised_runtime", "Compromised runtime (root / emulator)"),
    ("AS-06", "insecure_storage", "Insecure storage / logging / clipboard"),
    ("AS-07", "webview_xss", "WebView XSS / external file injection"),
    ("AS-08", "weak_auth", "Weak authentication / broken authorization"),
]
SCENARIO_BY_ID = {sid: (sid, cls, desc) for sid, cls, desc in SCENARIOS}
SCENARIO_BY_CLASS = {cls: (sid, cls, desc) for sid, cls, desc in SCENARIOS}


@dataclass
class Spec:
    phase: str
    scenario: str
    description: str
    label: str
    seed: int
    kind: str
    attack_class: str = ""
    func: object = None
    mode: str = ""


def parse_args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--benign", type=int, default=6, help="benign baseline sessions (default 6)")
    p.add_argument("--per-scenario", type=int, default=1,
                   help="attack sessions per AS (default 1; 0 = every eligible variant once)")
    p.add_argument("--mixed", type=int, default=8, help="mixed benign/attack sessions (default 8)")
    p.add_argument("--mixed-attack-ratio", type=float, default=0.5,
                   help="fraction of attack sessions in the mixed phase (default 0.5)")
    p.add_argument("--scenarios", default="", help="comma list of AS-01,... or attack classes")
    p.add_argument("--mode", choices=["genuine", "direct", "both"], default="both",
                   help="attack mode; both alternates genuine/direct per session")
    p.add_argument("--seed", type=int, default=secrets.randbelow(2**31),
                   help="base random seed (default: random per run, so sessions are unseen)")
    p.add_argument("--settle", type=float, default=3.0,
                   help="seconds to wait after a session before reading alerts (default 3)")
    p.add_argument("--signup-rate", type=float, default=0.15,
                   help="benign journey signup probability (default 0.15)")
    p.add_argument("--baseline-rules", default=BASELINE_RULES_DEFAULT,
                   help="RULE ids ignored as environment/excluded baseline (default AS07,EMULATOR,AS09,ROOT)")
    p.add_argument("--exclude-attacks", default=EXCLUDED_ATTACKS_DEFAULT,
                   help="substrings of attack function names to exclude (default excludes debugger, APK-tamper and the emulator/root runtime scenario)")
    p.add_argument("--exclude-scenarios", default=EXCLUDED_SCENARIOS_DEFAULT,
                   help="comma list of AS-XX scenarios to exclude from the run (default: AS-06)")
    p.add_argument("--session-retries", type=int, default=3,
                   help="retries for a failed Appium/ADB session (default 3)")
    p.add_argument("--final-retries", type=int, default=2,
                   help="extra full passes over any session that is still invalid (default 2)")
    p.add_argument("--out", default=os.path.join(HERE, "..", "results", "rasp_performance"),
                   help="output directory")
    p.add_argument("--quick", action="store_true",
                   help="short preset: 2 benign, 1 per scenario, 4 mixed")
    p.add_argument("--list", action="store_true", help="list eligible scenarios and attacks")
    p.add_argument("--dry-run", action="store_true", help="print the session plan and exit")
    args = p.parse_args()
    if args.quick:
        args.benign = 2
        args.per_scenario = 1
        args.mixed = 4
    args.baseline_ids = {
        item.strip() for item in args.baseline_rules.split(",") if item.strip()
    }
    args.exclude_terms = [
        item.strip().lower() for item in args.exclude_attacks.split(",") if item.strip()
    ]
    args.exclude_scenario_ids = {
        item.strip().upper()
        for item in args.exclude_scenarios.split(",")
        if item.strip()
    }
    return args


def _run(cmd, timeout=30, check=False):
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        result = subprocess.CompletedProcess(
            cmd, 124, "", f"command timed out after {timeout}s",
        )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} failed: {(result.stderr or result.stdout).strip()}"
        )
    return result


def adb_online():
    result = _run(["adb", "devices"], timeout=10)
    return any(
        len(parts := line.split()) >= 2 and parts[1] == "device"
        for line in result.stdout.splitlines()
    )


def adb_recover():
    """Bring ADB/device back after a transient disconnect (emulator under load)."""
    _run(["adb", "wait-for-device"], timeout=20)
    if adb_online():
        return
    _run(["adb", "kill-server"], timeout=15)
    _run(["adb", "start-server"], timeout=30)
    _run(["adb", "wait-for-device"], timeout=90)
    # One more nudge: reconnect the transport if the device is still offline.
    if not adb_online():
        _run(["adb", "reconnect", "offline"], timeout=20)
        _run(["adb", "wait-for-device"], timeout=60)


def appium_online():
    for url in APPIUM_URLS:
        try:
            with urllib.request.urlopen(url, timeout=4) as response:
                if 200 <= response.status < 300:
                    return True
        except (urllib.error.URLError, OSError, TimeoutError):
            continue
    return False


def app_installed():
    result = _run(["adb", "shell", "pm", "path", PKG], timeout=20)
    return result.returncode == 0 and "package:" in result.stdout


def app_debuggable():
    result = _run(["adb", "shell", "run-as", PKG, "true"], timeout=20)
    return result.returncode == 0


def grant_storage_permissions():
    """The statements feature needs external-storage access.

    On modern emulator images a fresh install has READ/WRITE_EXTERNAL_STORAGE
    denied at runtime, so ViewStatement cannot read a statement file and the
    AS-06/AS-07 scenarios would be silently unobservable. Grant the permissions
    the manifest already declares before evaluating anything.
    """
    if not adb_online():
        return
    for permission in ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"):
        _run(["adb", "shell", "pm", "grant", PKG, f"android.permission.{permission}"],
             timeout=15)
        _run(["adb", "shell", "appops", "set", PKG, permission, "allow"], timeout=15)


def check_environment(args):
    problems = []
    if not adb_online():
        adb_recover()
    if not adb_online():
        problems.append("no adb device/emulator online")
    if not appium_online():
        problems.append("Appium is not responding on 127.0.0.1:4723")
    if adb_online() and not app_installed():
        problems.append(f"{PKG} is not installed")
    if adb_online() and app_installed() and not app_debuggable():
        problems.append(
            f"{PKG} is not debuggable (run-as fails); install a debug build "
            "or every session will have no alerts"
        )
    if adb_online() and app_installed():
        grant_storage_permissions()
    if problems:
        for problem in problems:
            print(f"!! {problem}", file=sys.stderr)
        if not args.dry_run:
            raise SystemExit("Environment is not ready; start the emulator/Appium first.")


def eligible_attack_funcs(cls, exclude_terms):
    funcs = []
    for func in ATTACKS[cls]:
        name = func.__name__.lower()
        if any(term in name for term in exclude_terms):
            continue
        funcs.append(func)
    return funcs


def eligible_scenarios(args):
    selected = []
    if args.scenarios.strip():
        for token in [x.strip() for x in args.scenarios.split(",") if x.strip()]:
            item = SCENARIO_BY_ID.get(token.upper()) or SCENARIO_BY_CLASS.get(token)
            if not item:
                valid = ", ".join(SCENARIO_BY_ID) + " or " + ", ".join(SCENARIO_BY_CLASS)
                raise SystemExit(f"unknown scenario {token!r}; use one of: {valid}")
            if item not in selected:
                selected.append(item)
    else:
        selected = SCENARIOS[:]
    result = []
    for sid, cls, desc in selected:
        if sid in args.exclude_scenario_ids:
            print(f"!! skipping {sid}: scenario excluded")
            continue
        funcs = eligible_attack_funcs(cls, args.exclude_terms)
        if funcs:
            result.append((sid, cls, desc, funcs))
        else:
            print(f"!! skipping {sid}: all attack variants are excluded")
    if not result:
        raise SystemExit("no eligible scenarios/attacks remain")
    return result


def list_scenarios(scenarios, exclude_terms):
    for sid, cls, desc, funcs in scenarios:
        print(f"{sid}  {cls:24s} {desc}")
        for func in funcs:
            print(f"       - {func.__name__}")
        excluded = [
            f.__name__ for f in ATTACKS[cls]
            if any(term in f.__name__.lower() for term in exclude_terms)
        ]
        for name in excluded:
            print(f"       x {name} (excluded)")


def choose_funcs(pool, n, rng):
    if n <= 0:
        funcs = list(pool)
        rng.shuffle(funcs)
        return funcs
    deck = []
    while len(deck) < n:
        block = list(pool)
        rng.shuffle(block)
        deck.extend(block)
    return deck[:n]


def build_plan(args, scenarios):
    rng = random.Random(args.seed)
    plan = []
    counter = {"seed": args.seed}

    def next_seed():
        value = counter["seed"]
        counter["seed"] += 1
        return value

    for _ in range(max(0, args.benign)):
        plan.append(Spec(
            phase="baseline", scenario="BENIGN", description="Normal user session",
            label="benign", seed=next_seed(), kind="journey",
        ))

    for sid, cls, desc, funcs in scenarios:
        for i, func in enumerate(choose_funcs(funcs, args.per_scenario, rng)):
            mode = args.mode
            if mode == "both":
                mode = "genuine" if i % 2 == 0 else "direct"
            plan.append(Spec(
                phase="scenario", scenario=sid, description=desc,
                label="attack", seed=next_seed(), kind="attack",
                attack_class=cls, func=func, mode=mode,
            ))

    n_mixed = max(0, args.mixed)
    if n_mixed:
        ratio = min(max(args.mixed_attack_ratio, 0.0), 1.0)
        n_attack = int(round(n_mixed * ratio))
        if n_mixed and n_attack == 0:
            n_attack = 1
        if n_attack == n_mixed and n_mixed > 1:
            n_attack = n_mixed - 1
        labels = ["attack"] * n_attack + ["benign"] * (n_mixed - n_attack)
        rng.shuffle(labels)
        mixed_attack_i = 0
        for label in labels:
            if label == "benign":
                plan.append(Spec(
                    phase="mixed", scenario="MIXED", description="Mixed workload benign",
                    label="benign", seed=next_seed(), kind="journey",
                ))
                continue
            sid, cls, desc, funcs = rng.choice(scenarios)
            func = rng.choice(funcs)
            mode = args.mode
            if mode == "both":
                mode = "genuine" if mixed_attack_i % 2 == 0 else "direct"
            mixed_attack_i += 1
            plan.append(Spec(
                phase="mixed", scenario=sid, description=f"Mixed workload: {desc}",
                label="attack", seed=next_seed(), kind="attack",
                attack_class=cls, func=func, mode=mode,
            ))
    return plan


def prepare_session():
    """Reset the app to a clean pre-login state, tolerating transient ADB hiccups."""
    if not adb_online():
        adb_recover()
    stop = _run(["adb", "shell", "am", "force-stop", PKG], timeout=20)
    if stop.returncode != 0:
        # Seen when the emulator briefly drops while a heavy attack runs.
        adb_recover()
        stop = _run(["adb", "shell", "am", "force-stop", PKG], timeout=20)
    if stop.returncode != 0:
        _run(["adb", "shell", "pkill", "-f", PKG], timeout=15)
    _run(["adb", "logcat", "-c"], timeout=20)
    _run(["adb", "shell", "rm", "-rf", "/sdcard/xbin"], timeout=20)
    _run(["adb", "shell", "rm", "-f", "/sdcard/Statements_dinesh.html"], timeout=20)
    clear_alerts()


def clear_alerts():
    """Delete files/alerts.jsonl so the next session only sees its own responses."""
    for _ in range(2):
        result = _run(
            ["adb", "shell", "run-as", PKG, "rm", "-f", "files/alerts.jsonl"],
            timeout=20,
        )
        message = (result.stderr or result.stdout or "").strip()
        if result.returncode == 0 or "No such file" in message or not message:
            return
        adb_recover()
    _run(
        ["adb", "shell", "run-as", PKG, "sh", "-c", ": > files/alerts.jsonl"],
        timeout=20,
    )
    check = _run(
        ["adb", "exec-out", "run-as", PKG, "cat", "files/alerts.jsonl"], timeout=20,
    )
    if check.returncode == 0 and check.stdout.strip():
        raise RuntimeError("could not clear on-device alerts.jsonl")


def read_alerts():
    result = _run(
        ["adb", "exec-out", "run-as", PKG, "cat", "files/alerts.jsonl"], timeout=30,
    )
    if result.returncode != 0:
        message = (result.stderr or result.stdout or "").strip()
        if "No such file" in message or not message:
            return []
        fallback = _run(
            ["adb", "shell", "run-as", PKG, "cat", "files/alerts.jsonl"], timeout=30,
        )
        if fallback.returncode != 0:
            if "No such file" in (fallback.stderr or ""):
                return []
            raise RuntimeError(f"could not read on-device alerts.jsonl: "
                               f"{(fallback.stderr or fallback.stdout).strip()}")
        result = fallback
    alerts = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        alerts.append(alert)
    return alerts


def summarize(alerts, baseline_ids):
    actions = []
    for alert in alerts:
        action = str(alert.get("action") or "").lower()
        if action not in DETECT_ACTIONS:
            continue
        item = dict(alert)
        item["action"] = action
        item["source"] = str(item.get("source") or "").upper()
        item["rule"] = str(item.get("rule") or "")
        reason = str(item.get("reason") or "").lower()
        baseline = item["rule"] in baseline_ids
        # AS07 normally fires a "debuggable build" alert on every launch, which
        # is an environment baseline. A genuine "debugger attached" termination
        # is a real detection and must not be excluded alongside it.
        if item["rule"] == "AS07" and "attached" in reason:
            baseline = False
        item["baseline"] = baseline
        actions.append(item)
    detected = [a for a in actions if not a["baseline"]]
    return {
        "responses": actions,
        "n_responses": len(actions),
        "n_excluded": len(actions) - len(detected),
        "n_detected": len(detected),
        "detected": bool(detected),
        "detected_rule": any(a["source"] == "RULE" for a in detected),
        "detected_ml": any(a["source"] == "ML" for a in detected),
    }


def run_session(spec, args):
    record = {
        "session_id": f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S}_{spec.seed}",
        "phase": spec.phase,
        "scenario": spec.scenario,
        "description": spec.description,
        "label": spec.label,
        "attack_class": spec.attack_class,
        "attack_name": "benign_journey" if spec.kind == "journey" else spec.func.__name__,
        "mode": spec.mode,
        "seed": spec.seed,
        "valid": True,
        "error": "",
        "started_at": "",
        "ended_at": "",
        "responses": [],
        "n_responses": 0,
        "n_excluded": 0,
        "n_detected": 0,
        "detected": False,
        "detected_rule": False,
        "detected_ml": False,
    }
    try:
        prepare_session()
        record["started_at"] = datetime.now(timezone.utc).isoformat()
        if spec.kind == "journey":
            journey.start_journey(spec.seed, signup_rate=args.signup_rate)
        else:
            result = run_attack(spec.attack_class, spec.func, spec.seed, spec.mode)
            if isinstance(result, dict) and result.get("attack"):
                record["attack_name"] = result["attack"]
        if args.settle > 0:
            time.sleep(args.settle)
        record["ended_at"] = datetime.now(timezone.utc).isoformat()
        summary = summarize(read_alerts(), args.baseline_ids)
        record.update(summary)
    except Exception as exc:
        record["valid"] = False
        record["error"] = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
    finally:
        if not record["ended_at"]:
            record["ended_at"] = datetime.now(timezone.utc).isoformat()
    state = "DETECTED" if record["detected"] else ("SKIP" if not record["valid"] else "clean")
    print(
        f"  {record['session_id']} {record['scenario']:5s} "
        f"{record['attack_name']:36s} mode={record['mode'] or '-':7s} "
        f"responses={record['n_responses']:2d} excluded={record['n_excluded']:2d} "
        f"{state}"
    )
    return record


def recover_for_retry():
    """Reset the app/device before retrying a failed session."""
    try:
        if not adb_online():
            adb_recover()
        _run(["adb", "shell", "am", "force-stop", PKG], timeout=20)
    except Exception:
        pass
    time.sleep(2)


def run_session_with_retries(spec, args):
    attempts = max(1, args.session_retries + 1)
    record = None
    for attempt in range(1, attempts + 1):
        attempt_spec = spec
        if attempt > 1:
            # New seed so a deterministic UI/login failure cannot repeat forever.
            attempt_spec = replace(spec, seed=spec.seed + 100003 * (attempt - 1))
            print(
                f"  retry {attempt}/{attempts} for {spec.scenario} "
                f"seed={attempt_spec.seed}"
            )
            recover_for_retry()
        record = run_session(attempt_spec, args)
        record["attempt"] = attempt
        if record["valid"] or attempt == attempts:
            return record
        time.sleep(2)
    return record


def safe_div(num, den):
    return (num / den) if den else 0.0


def evaluate(group, description, positives, negatives):
    positives = [s for s in positives if s["valid"]]
    negatives = [s for s in negatives if s["valid"]]
    tp = sum(1 for s in positives if s["detected"])
    fn = len(positives) - tp
    fp = sum(1 for s in negatives if s["detected"])
    tn = len(negatives) - fp
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    return {
        "group": group,
        "description": description,
        "n_attack": len(positives),
        "n_benign": len(negatives),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": safe_div(tp + tn, tp + fp + tn + fn),
        "fpr": safe_div(fp, fp + tn),
        "recall": recall,
        "precision": precision,
        "f1": safe_div(2 * precision * recall, precision + recall),
        "matrix": [[tn, fp], [fn, tp]],
    }


def build_metrics(sessions, scenarios):
    valid = [s for s in sessions if s["valid"]]
    baseline = [s for s in valid if s["phase"] == "baseline" and s["label"] == "benign"]
    scenario_attacks = [
        s for s in valid if s["phase"] == "scenario" and s["label"] == "attack"
    ]
    mixed = [s for s in valid if s["phase"] == "mixed"]
    mixed_attacks = [s for s in mixed if s["label"] == "attack"]
    mixed_benign = [s for s in mixed if s["label"] == "benign"]

    rows = []
    for sid, _, desc, _ in scenarios:
        positives = [s for s in scenario_attacks if s["scenario"] == sid]
        if positives:
            rows.append(evaluate(sid, desc, positives, baseline))
    if scenario_attacks:
        rows.append(evaluate(
            "GENERAL", "All AS-XX attack sessions pooled", scenario_attacks, baseline,
        ))
    if mixed:
        rows.append(evaluate(
            "MIXED", "Interleaved benign and attack workload", mixed_attacks, mixed_benign,
        ))
    if valid:
        rows.append(evaluate(
            "ALL", "Every attack session vs every benign session",
            [s for s in valid if s["label"] == "attack"],
            [s for s in valid if s["label"] == "benign"],
        ))

    per_attack_groups = {}
    for session in scenario_attacks:
        key = (session["scenario"], session["attack_name"])
        per_attack_groups.setdefault(key, []).append(session)
    per_attack = []
    for (sid, attack_name), positives in sorted(per_attack_groups.items()):
        per_attack.append(evaluate(f"{sid}/{attack_name}", attack_name, positives, baseline))
    return rows, per_attack, baseline, valid


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def write_json(path, payload):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)


def write_metrics_csv(path, rows):
    fields = [
        "group", "description", "n_attack", "n_benign",
        "tp", "fp", "tn", "fn",
        "accuracy", "fpr", "recall", "precision", "f1",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row[key] for key in fields})


def write_sessions_csv(path, sessions):
    fields = [
        "session_id", "phase", "scenario", "description", "label",
        "attack_class", "attack_name", "mode", "seed", "valid", "error",
        "started_at", "ended_at", "n_responses", "n_excluded", "n_detected",
        "detected", "detected_rule", "detected_ml", "attempt",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for session in sessions:
            writer.writerow({key: session.get(key, "") for key in fields})


def write_responses_csv(path, sessions):
    fields = [
        "session_id", "scenario", "label", "attack_class", "attack_name",
        "time", "action", "source", "rule", "reason", "baseline",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for session in sessions:
            for response in session.get("responses") or []:
                writer.writerow({
                    "session_id": session["session_id"],
                    "scenario": session["scenario"],
                    "label": session["label"],
                    "attack_class": session["attack_class"],
                    "attack_name": session["attack_name"],
                    "time": response.get("time", ""),
                    "action": response.get("action", ""),
                    "source": response.get("source", ""),
                    "rule": response.get("rule", ""),
                    "reason": response.get("reason", ""),
                    "baseline": bool(response.get("baseline")),
                })


def pct(value):
    return f"{value * 100:5.1f}%"


def render_report(meta, rows):
    lines = [
        "IntelliRASP on-device performance report",
        "========================================",
        f"generated_at      : {meta['generated_at']}",
        f"response_source   : on-device files/alerts.jsonl (RaspResponse)",
        f"detection_actions : {', '.join(sorted(DETECT_ACTIONS))}",
        f"baseline_rules    : {', '.join(sorted(meta['baseline_rules'])) or 'none'}",
        f"excluded_attacks  : {', '.join(meta['excluded_attacks']) or 'none'}",
        f"sessions          : {meta['n_sessions']} total, {meta['n_valid']} valid, "
        f"{meta['n_invalid']} skipped",
    ]
    for warning in meta["warnings"]:
        lines.append(f"WARNING           : {warning}")
    lines.extend([
        "",
        f"{'group':10s} {'TP':>4s} {'FP':>4s} {'TN':>4s} {'FN':>4s}  "
        f"{'Acc':>7s} {'FPR':>7s} {'Recall':>7s} {'Prec':>7s} {'F1':>7s}",
        "-" * 84,
    ])
    for row in rows:
        lines.append(
            f"{row['group']:10s} {row['tp']:4d} {row['fp']:4d} {row['tn']:4d} {row['fn']:4d}  "
            f"{pct(row['accuracy'])} {pct(row['fpr'])} {pct(row['recall'])} "
            f"{pct(row['precision'])} {pct(row['f1'])}"
        )
        lines.append(
            f"           matrix rows=true benign/attack, cols=pred benign/attack: "
            f"{row['matrix']}"
        )
    return "\n".join(lines)


def build_warnings(sessions, rows, scenarios, args):
    warnings = []
    valid = [s for s in sessions if s["valid"]]
    valid_benign = [s for s in valid if s["label"] == "benign"]
    valid_attacks = [s for s in valid if s["label"] == "attack"]
    if sessions and len(valid) / len(sessions) < 0.8:
        warnings.append(
            f"only {len(valid)}/{len(sessions)} sessions were valid; metrics are incomplete"
        )
    if len(valid_benign) < 2:
        warnings.append(
            f"only {len(valid_benign)} valid benign session(s); FPR is not meaningful"
        )
    if not valid_attacks:
        warnings.append("no valid attack sessions were scored")
    scored = {row["group"] for row in rows}
    missing = [
        sid for sid, _, _, _ in scenarios
        if sid not in scored
    ]
    if missing:
        warnings.append("scenarios without valid attack sessions: " + ", ".join(missing))
    if args.baseline_ids:
        warnings.append(
            "baseline responses excluded by rule: " + ", ".join(sorted(args.baseline_ids))
        )
    return warnings


def main():
    args = parse_args()
    scenarios = eligible_scenarios(args)
    if args.list:
        list_scenarios(scenarios, args.exclude_terms)
        return
    plan = build_plan(args, scenarios)
    print(
        f">> plan: {len(plan)} sessions = "
        f"{sum(1 for s in plan if s.phase == 'baseline')} benign + "
        f"{sum(1 for s in plan if s.phase == 'scenario')} AS attacks + "
        f"{sum(1 for s in plan if s.phase == 'mixed')} mixed"
    )
    print(f">> response source: on-device alerts.jsonl via run-as")
    print(
        f">> baseline rules excluded: "
        f"{', '.join(sorted(args.baseline_ids)) or 'none'}"
    )
    if args.dry_run:
        for spec in plan:
            name = "benign_journey" if spec.kind == "journey" else spec.func.__name__
            print(
                f"  {spec.phase:8s} {spec.scenario:5s} {spec.label:6s} "
                f"{name:36s} mode={spec.mode or '-':7s} seed={spec.seed}"
            )
        return

    check_environment(args)
    ensure_dir(args.out)
    sessions = []
    total = len(plan)
    for index, spec in enumerate(plan, 1):
        print(f"---------- session {index}/{total} {spec.phase} {spec.scenario} ----------")
        sessions.append(run_session_with_retries(spec, args))

    for round_no in range(1, max(0, args.final_retries) + 1):
        failed = [i for i, session in enumerate(sessions) if not session["valid"]]
        if not failed:
            break
        print(
            f">> final retry round {round_no}/{args.final_retries}: "
            f"{len(failed)} session(s) still invalid"
        )
        recover_for_retry()
        for i in failed:
            retry_spec = replace(plan[i], seed=plan[i].seed + 7919 * round_no)
            print(
                f"---------- retry {retry_spec.phase} {retry_spec.scenario} "
                f"(was session {i + 1}/{total}) ----------"
            )
            sessions[i] = run_session_with_retries(retry_spec, args)

    rows, per_attack, baseline, valid = build_metrics(sessions, scenarios)
    warnings = build_warnings(sessions, rows, scenarios, args)
    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "response_source": "on-device files/alerts.jsonl",
        "detection_actions": sorted(DETECT_ACTIONS),
        "baseline_rules": sorted(args.baseline_ids),
        "excluded_attacks": args.exclude_terms,
        "base_seed": args.seed,
        "mode": args.mode,
        "n_sessions": len(sessions),
        "n_valid": len(valid),
        "n_invalid": len(sessions) - len(valid),
        "benign_sessions": len(baseline),
        "warnings": warnings,
    }

    write_sessions_csv(os.path.join(args.out, "sessions.csv"), sessions)
    write_responses_csv(os.path.join(args.out, "responses.csv"), sessions)
    write_metrics_csv(os.path.join(args.out, "metrics_per_scenario.csv"), rows)
    write_metrics_csv(os.path.join(args.out, "metrics_per_attack.csv"), per_attack)
    write_json(os.path.join(args.out, "confusion_matrices.json"), {
        "meta": meta,
        "groups": {row["group"]: row for row in rows},
        "per_attack": per_attack,
    })
    report = render_report(meta, rows)
    with open(os.path.join(args.out, "report.txt"), "w", encoding="utf-8") as f:
        f.write(report + "\n")
    print("\n" + report)
    print(f"\n>> wrote {args.out}/sessions.csv")
    print(f">> wrote {args.out}/responses.csv")
    print(f">> wrote {args.out}/metrics_per_scenario.csv")
    print(f">> wrote {args.out}/metrics_per_attack.csv")
    print(f">> wrote {args.out}/confusion_matrices.json")
    print(f">> wrote {args.out}/report.txt")
    try:
        html_path = report_html.generate(args.out)
        print(f">> wrote {html_path}")
    except Exception as exc:
        print(f"!! HTML report generation failed: {exc}")


if __name__ == "__main__":
    if os.getenv("EVAL_RASP_WRAPPER") != "1":
        raise SystemExit("Run this evaluation through ML/collector/eval_rasp")
    main()
