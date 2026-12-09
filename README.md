> **Moved.** This guard is now `sortie` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# sortie

**`ORDER BY` restricted to an allowlisted column — a blind-SQLi ordering oracle proven blocked both ways in CI.**

A bound parameter (`?`) can stand in for a *value* but never for an SQL
**identifier**, so `ORDER BY ?` is impossible and developers fall back to
`f"ORDER BY {col}"`. That is injectable: an attacker supplies a `CASE` expression
over a subquery and reads a secret **one bit at a time** by watching the row order
flip — a blind-SQLi oracle — and arbitrary subqueries are accepted as the sort
key. Because identifiers can't be parameterized, the only fix is an **allowlist**.
`sortie` runs the oracle against real `sqlite3`, then shows the allowlist refusing
it — on every push.

```
order_unsafe(db, "CASE WHEN (SELECT pw FROM secret) > 'm' THEN -id ELSE id END")
      secret 'zsecret' ─► bob first   |   secret 'asecret' ─► alice first   → ORDER LEAKS A BIT (the risk)
order_unsafe(db, "(SELECT pw FROM secret)")   ─► accepted as sort key        → INJECTION LIVE (the risk)
order_safe(db, "<that payload>", "ASC", {id,name})  ─► InvalidOrdering        → BLOCKED
order_safe(db, "name", "DESC", {id,name})           ─► ['bob','alice']        → OK
```

## How it works

[`sortie.py`](sortie.py):

- **`order_safe(db, col, direction, allowed)`** — the column must be a member of
  the `allowed` set you defined, and the direction must be exactly `ASC` or
  `DESC`; anything else raises `InvalidOrdering`. Only then is the (now
  developer-owned) identifier placed in the query.
- **`order_unsafe`** — interpolates `col`/`direction` straight into the SQL,
  included only to demonstrate the oracle.

## Run it

Requires Docker.

```bash
bash tests/run_order.sh
```

Expected tail:

```
 sortie ORDER BY allowlist: 7 passed, 0 failed
```

## Layout

```
sortie.py            order_safe (column + direction allowlist) + order_unsafe (the demo)
tests/test_sortie.py the two-way proof (ORDER BY oracle leaks a secret bit + subquery accepted, then allowlist blocks; sorts correctly)
tests/run_order.sh   runs it in a pinned Python image against real sqlite3
.github/workflows/   CI: the ORDER BY proof + shellcheck
```

## Limits (what this does and does not prove)

- **Identifiers need an allowlist, not escaping.** Values go through bound
  parameters (companion `conduit`/`quarry` repos); table names, column names and
  sort direction cannot be bound, so map user input to a fixed set of known-good
  identifiers. Never quote-escape your way around this.
- **Same rule for LIMIT/OFFSET and dynamic table names.** Cast LIMIT/OFFSET to
  int and allowlist any other identifier the client gets to choose.
- **Keep the error generic to the client.** `InvalidOrdering` is for your logs;
  return a flat "invalid sort" so you don't echo the attacker's probe back.
- **`order_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
