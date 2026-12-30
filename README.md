# PurpleOps

**Prove that a security fix really worked.**

A closed ticket does not prove a hole is closed. PurpleOps repeats the original
attack before and after the fix, and tells you if the bug is really gone or only
hidden. You get a signed report that a client or an auditor can check.

It runs on your own machine, uses no AI, and talks only to the system you test.

![Part of a report: one bug and five retests, from Not fixed to Proven fixed](https://raw.githubusercontent.com/JoshiAbhishek866/PurpleOps/main/docs/report.png)

## See it work in a minute

You need Python 3.10 or newer.

```
pip install https://github.com/JoshiAbhishek866/PurpleOps/archive/refs/heads/main.zip
purpleops demo
```

The demo retests one bug through five attempts at fixing it, on a small shop that only
runs on your machine. If your shell cannot find `purpleops`, use `python -m purpleops`.

## Fixes that are not fixes

| What happened | What PurpleOps says |
|---|---|
| The ticket was closed, but nothing was deployed | `NOT_FIXED` |
| Only the reported endpoint was patched | `PARTIAL` |
| The attack is blocked, and so is a customer called O'Brien | `BREAKS_USERS` |
| A firewall stops the attack, but the code behind it still has the bug | `MITIGATED` |
| A firewall, a CAPTCHA or a cache answered, so the code itself was not tested | `INCONCLUSIVE` |
| The site is down, shows a maintenance page, or your login has expired | `INCONCLUSIVE` |
| The attack worked before, fails now, and normal users still get through | `PROVEN` |

Any doubt gives `INCONCLUSIVE`, never `PROVEN`, and the result says what to do about it.

## Use it on your own system

**Only test systems you own or have written permission to test.** PurpleOps refuses
any host that is not in `ALLOWED_TARGETS`.

**1. Describe the bug** in a small file, for example `findings/APP-014.yaml`:

```yaml
id: APP-014
title: SQL injection in product search
severity: High

attack:
  path: /search?q=' OR '1'='1
  vulnerable_if: {body_contains: INTERNAL price list}   # text that only shows when the attack works

related:                                                # other endpoints that may have the same bug
  - path: /api/search?q=' OR '1'='1

good_traffic:                                           # what real users do, and what they should see
  - path: /search?q=mouse
    expect: {body_contains: Wireless mouse}
```

Logins, passwords, POST requests, header checks and more are in
[Writing a finding](https://github.com/JoshiAbhishek866/PurpleOps/blob/main/docs/findings.md).

Do you use Burp Suite? Choose *Save selected items* or *Report selected issues* (XML), and
`purpleops import burp-export.xml` writes a draft for each finding. Logins are left out.

**2. Capture** how the system behaves before the fix:

```
export ALLOWED_TARGETS=staging.example.com          # PowerShell: $env:ALLOWED_TARGETS = "staging.example.com"
purpleops capture findings --target https://staging.example.com
```

Is the fix already live? If you saved the original request in Burp, its answer is your proof:
`purpleops capture findings --from burp-export.xml`. The report says where it came from.

**3. Deploy the fix, then verify:**

```
purpleops verify findings --target https://staging.example.com --env staging
```

If there is a firewall in front, add `--origin https://10.0.0.5` to test the application
behind it as well.

You get `proofs/closure.html` to share, `closure.csv` for a tracker, and one evidence
file per retest. If a fix fails, fix it and run `verify` again: earlier rounds stay in
the report.

[`examples/juice-shop`](https://github.com/JoshiAbhishek866/PurpleOps/tree/main/examples/juice-shop)
has three findings for [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/),
a shop that is broken on purpose, so you can practise safely.

## Signed evidence

```
purpleops keygen                                          # once
purpleops check proofs --public-key auditor.pub           # anyone, any time
```

Your client needs only your public key to check that the results are yours and that
nothing was edited or removed. Send the public key separately from the report.

## Keep fixes fixed

Run the same check on every deploy with GitHub Actions. It fails the build if a bug
comes back, and shows the results on the summary page of the run.

```yaml
- uses: JoshiAbhishek866/PurpleOps@main
  with:
    target: https://staging.example.com
    allowed-targets: staging.example.com
  env:
    TOKEN: ${{ secrets.TOKEN }}   # only if your findings need a login
```

Commit your `findings` and `proofs` folders, because the check compares with the capture
from before the fix. Use a private repository: findings describe real weaknesses.

Exit codes: 0 all proven, 1 a problem was found, 2 inconclusive or not tested, 3 could not run.

## Limits

- It tests the requests you list, not every way to exploit a bug.
- If the data your check looks for is deleted between the two runs, a live bug can look
  fixed. The report says so when this is possible, and `fixed_if` rules it out.
- If a fix has reached only some of your servers, a few tries can miss the others. Raise `--repeat`.
- It handles HTTP requests one at a time. Bugs that need several steps, a browser, or
  another protocol are not supported yet.
- Firewalls are recognised by their block pages and by a change in who answers. One that
  copies the application's own answers can only be seen with `--origin`.
- A signature shows who made the evidence and that it has not changed. It cannot show
  that the person ran the test honestly.
- It is evidence for a retest, not a certificate or an audit opinion.

## Where it came from

PurpleOps began as an AI platform with a red team agent and a blue team agent working
together. That version is on hold in the
[`old-platform`](https://github.com/JoshiAbhishek866/PurpleOps/tree/old-platform) branch.
Its API runs, but its campaign engine was never finished, and its website shows sample data
and sample claims.

To run the tests: `pip install . pytest`, then `python -m pytest`.

## License

MIT
