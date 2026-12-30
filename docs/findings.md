# Writing a finding

One YAML file per bug. It says how to repeat the attack, and what normal users do.

| Field | What it is |
|---|---|
| `id`, `title` | Required |
| `severity`, `cwe`, `cve`, `cvss` | Optional. Shown in the report |
| `attack` | The reported request, and how to tell that it worked |
| `related` | The same attack on other endpoints. Uses the checks of `attack` unless it has its own |
| `good_traffic` | Normal requests that must keep working. At least one has to look at the page, not only at the status |
| `secrets` | Environment variables that may be used anywhere in a request. See [Logins and passwords](#logins-and-passwords) |

## Requests

| Field | What it is |
|---|---|
| `path` | Required. Sent exactly as you write it, including `../` and `%2f` |
| `name` | Shown in the report |
| `method` | `GET` if you leave it out. Anything that could change data also needs `--allow-writes` |
| `params`, `headers` | Name and value pairs |
| `json`, `form` or `body` | Use one of them. `body` is sent as it is |

## Checks

All conditions you give must hold.

| Condition | Example | Is true when |
|---|---|---|
| `status` | `200` or `[200, 201]` | the status is one of these |
| `body_contains` | `Wireless mouse`, or a list | the page has all of these texts |
| `body_regex` | `"balance": \d+` | the page matches |
| `header_regex` | `{Location: "^https://evil"}` | the header is there and matches. Upper and lower case are the same |
| `header_missing` | `[X-Frame-Options, Content-Security-Policy]` | at least one of these is missing |

| Where | What it means |
|---|---|
| `vulnerable_if` in `attack` and `related` | The attack worked |
| `expect` in `good_traffic` | The normal request worked. If you leave it out, any 200 will do |
| `fixed_if` in `attack` and `related` | Optional: what the right refusal looks like. If the attack fails in any other way, the result is `INCONCLUSIVE` |

`fixed_if` makes a proof stronger. It rules out an expired session, deleted data and other
reasons why an attack can fail without a fix.

## Logins and passwords

Never type a login into a finding. In a header, write `${NAME}`, and set `NAME` as an
environment variable. Names are in capitals.

To use a secret in the address or the body, also list it under `secrets`. Once a finding has
that list, only the names on it are filled in. The rest is sent as written, because attacks
can contain text like `${IFS}`.

The values never end up in the evidence or the report. If the target itself needs a login,
use `--target https://user:password@staging.example.com`. That login is left out too.

If the attack needs a login, one normal request must use the same login. Otherwise an expired
login would look like a fix.

## Examples

Any user can read another user's order:

```yaml
id: APP-021
title: Any customer can read another customer's order
attack:
  path: /api/orders/1001
  headers: {Authorization: "Bearer ${TOKEN}"}
  vulnerable_if: {status: 200, body_contains: other.customer@example.com}
  fixed_if: {status: [403, 404]}
good_traffic:
  - path: /api/orders/1002        # the tester's own order, same login
    headers: {Authorization: "Bearer ${TOKEN}"}
    expect: {status: 200, body_contains: tester@example.com}
```

A login form that can be bypassed:

```yaml
id: APP-022
title: SQL injection in the login form
secrets: [PASSWORD]
attack:
  method: POST
  path: /login
  json: {email: "' OR 1=1--", password: x}
  vulnerable_if: {body_contains: access_token}
  fixed_if: {status: 401}
good_traffic:
  - method: POST
    path: /login
    json: {email: tester@example.com, password: "${PASSWORD}"}
    expect: {body_contains: access_token}
```

A link that can send people to any website:

```yaml
id: APP-023
title: Open redirect after login
attack:
  path: /go?to=https://evil.example
  vulnerable_if: {header_regex: {Location: "^https://evil"}}
good_traffic:
  - path: /go?to=/account
    expect: {status: 302, header_regex: {Location: "/account$"}}
```

Security headers that were never set:

```yaml
id: APP-024
title: Pages can be framed by other websites
severity: Low
attack:
  path: /
  vulnerable_if: {header_missing: [X-Frame-Options, Content-Security-Policy]}
good_traffic:
  - path: /
    expect: {body_contains: Welcome}
```

A gateway in front of the application is meant to stop the attack. Name it, and its answer counts:

```yaml
id: APP-025
title: Internal API can be called without a key
attack:
  path: /internal/users
  vulnerable_if: {status: 200}
  fixed_if: {status: 401, header_regex: {Server: kong}}
good_traffic:
  - path: /status
    expect: {body_contains: ok}
```

## Changing a finding later

You can correct the title and add related endpoints, normal requests or `fixed_if` at any
time. If you change the attack or its check, capture again on a version that still has the bug.
