"""Check a password policy against a baseline standard.

Usage: python3 main.py sample-policy.json
The JSON policy holds: name, min_length, require_uppercase,
require_lowercase, require_digit, require_symbol, max_age_days,
lockout_threshold, history_count. Baseline standard: minimum
length 12, uppercase/lowercase/digit/symbol all required, maximum
age 90 days or less, lockout after 5 or fewer failed attempts,
at least 5 remembered passwords. Missing settings fail the check.
Verdict: COMPLIANT only when every check passes.
"""
import argparse, json, sys

STANDARD = {
    "min_length": 12,
    "max_age_days": 90,
    "lockout_threshold": 5,
    "history_count": 5,
}

def check_policy(policy):
    checks = []
    length = policy.get("min_length")
    checks.append(("Minimum length",
                   isinstance(length, int) and length >= STANDARD["min_length"],
                   f"{length} (standard: at least {STANDARD['min_length']})"))
    for key, label in (("require_uppercase", "Uppercase letter required"),
                       ("require_lowercase", "Lowercase letter required"),
                       ("require_digit", "Digit required"),
                       ("require_symbol", "Symbol required")):
        value = policy.get(key)
        checks.append((label, value is True,
                       "required" if value is True else "not required"))
    age = policy.get("max_age_days")
    checks.append(("Maximum password age",
                   isinstance(age, int) and 0 < age <= STANDARD["max_age_days"],
                   f"{age} days (standard: {STANDARD['max_age_days']} days or less)"))
    lockout = policy.get("lockout_threshold")
    checks.append(("Account lockout",
                   isinstance(lockout, int) and 0 < lockout <= STANDARD["lockout_threshold"],
                   f"after {lockout} failed attempt(s) (standard: {STANDARD['lockout_threshold']} or fewer)"))
    history = policy.get("history_count")
    checks.append(("Password history",
                   isinstance(history, int) and history >= STANDARD["history_count"],
                   f"{history} remembered (standard: at least {STANDARD['history_count']})"))
    return checks

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    args = parser.parse_args(argv)
    with open(args.path, encoding="utf-8") as f:
        policy = json.load(f)
    checks = check_policy(policy)
    print(f"Password policy: {policy.get('name', '(unnamed)')}")
    passed = 0
    for label, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'} - {label}: {detail}")
        passed += ok
    failed = len(checks) - passed
    print(f"{passed} of {len(checks)} checks passed.")
    if failed == 0:
        print("Verdict: COMPLIANT - policy meets the baseline standard.")
    else:
        print(f"Verdict: NON-COMPLIANT - fix {failed} failing check(s).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
