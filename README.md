# password-policy-compliance-checker

Check a password policy (JSON) against a baseline standard: minimum length 12, uppercase/lowercase/digit/symbol all required, maximum age 90 days or less, lockout after 5 or fewer failed attempts, at least 5 remembered passwords — each check is reported PASS or FAIL, with a COMPLIANT verdict only when every check passes. Missing settings fail the check instead of being silently skipped.

Sample input is included (sample-policy.json with eight settings, four of which fail the standard).

## How to run

```sh
python3 main.py sample-policy.json
```

## Example output

```
Password policy: Company password policy (sample)
FAIL - Minimum length: 10 (standard: at least 12)
PASS - Uppercase letter required: required
PASS - Lowercase letter required: required
PASS - Digit required: required
FAIL - Symbol required: not required
FAIL - Maximum password age: 120 days (standard: 90 days or less)
PASS - Account lockout: after 3 failed attempt(s) (standard: 5 or fewer)
FAIL - Password history: 3 remembered (standard: at least 5)
4 of 8 checks passed.
Verdict: NON-COMPLIANT - fix 4 failing check(s).
```

Standard library only. Run the tests with `python3 -m unittest discover`.
