# PurpleOps

**Prove that a security fix really worked.**

A closed ticket does not prove a hole is closed. PurpleOps repeats the original
attack before and after the fix, tries it on related endpoints, checks that normal
users still get through, and writes signed evidence that anyone can check.

It works with findings from any tester or scanner, runs on your own machine, uses
no AI, and sends nothing anywhere except the system you are testing.

## See it work in a minute

You need Python 3.10 or newer.

```bash
pip install git+https://github.com/JoshiAbhishek866/PurpleOps.git
purpleops demo
```

The demo retests one bug through five attempts at fixing it, on a small shop that
only runs on your machine:

```
1. Ticket marked done, nothing deployed   NOT_FIXED
2. Only the reported endpoint patched     PARTIAL
3. Firewall blocks every quote mark       BREAKS_USERS
4. Firewall blocks this attack pattern    MITIGATED
5. Query fixed properly in the code       PROVEN
```

Then open `purpleops-demo/closure.html` to see the report.

## Use it on a real audit

**Only test systems you own or have written permission to test.** PurpleOps refuses
any host that is not in `ALLOWED_TARGETS`.

| Step | Bash | PowerShell |
|---|---|---|
| Allow the target | `export ALLOWED_TARGETS=staging.example.com` | `$env:ALLOWED_TARGETS = "staging.example.com"` |
| Set a login, if needed | `export TOKEN=...` | `$env:TOKEN = "..."` |

1. **Import** findings from Burp Suite. Use *Save selected items* or *Report selected issues* (XML).
   ```
   purpleops import burp-export.xml
   ```
   This writes one draft per finding. Open each one and replace every `FILL_ME_IN`.
   Cookies and tokens are left out, and you are told which variables to set instead.

2. **Capture** how the system behaves before the fix.
   ```
   purpleops capture findings --target https://staging.example.com
   ```

3. Deploy the fixes, then **verify**.
   ```
   purpleops verify findings --target https://staging.example.com --env staging
   ```
   Add `--origin https://10.0.0.5` to also test the application behind the firewall.

You get `proofs/closure.html` to share, `closure.csv` for a tracker, and one evidence
file per retest round. If a fix fails, fix it and run `verify` again: earlier rounds
stay in the report.

[`examples/juice-shop`](examples/juice-shop) has two findings for
[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), including one that needs a login.

## What the results mean

| Result | Meaning |
|---|---|
| `PROVEN` | The attack worked before, fails now, and normal users still get through |
| `NOT_FIXED` | The attack still works |
| `PARTIAL` | The reported request is fixed, but a related endpoint is not |
| `BREAKS_USERS` | The attack is stopped, but so are normal users |
| `MITIGATED` | A firewall hides the bug. The application is still vulnerable |
| `INCONCLUSIVE` | Not enough evidence. Do not close the finding |
| `NOT_TESTED` | The finding is still a draft, or could not be run |

Any doubt gives `INCONCLUSIVE`, never `PROVEN`. That includes a site that is down, a
rate limit, an expired login, and a maintenance page that answers 200.

## Signed evidence

```
purpleops keygen                                          # once
purpleops check proofs --public-key auditor.pub           # anyone, any time
```

Your client needs only your public key to check that the results are yours and that
nothing was edited or removed. Send the public key separately from the report.

## Keep fixes fixed

Run the same check on every deploy with GitHub Actions. It fails the build if a bug
comes back. Use a private repository, because findings describe real weaknesses.

```yaml
- uses: JoshiAbhishek866/PurpleOps@main
  with:
    target: https://staging.example.com
    allowed-targets: staging.example.com
```

Exit codes: 0 all proven, 1 a problem was found, 2 inconclusive or not tested, 3 could not run.

## Limits

- It tests the requests you list, not every way to exploit a bug.
- If the data your check looks for is deleted between the two runs, a live bug can look
  fixed. The report warns you when this is possible.
- It handles HTTP requests one at a time. Bugs that need several steps, a browser, or
  another protocol are not supported yet.
- A signature shows who made the evidence and that it has not changed. It cannot show
  that the person ran the test honestly.
- It is evidence for a retest, not a certificate or an audit opinion.

## Also in this repository

`src/`, `frontend/`, `admin/` and `infrastructure/` hold the earlier purple-teaming
platform. Its API runs, but its campaign engine was never finished and its dashboard
shows sample data. It is on hold. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

To run every test: `pip install -r requirements.txt`, then `python -m pytest`.

## License

MIT
