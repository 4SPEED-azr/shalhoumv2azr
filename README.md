# shalhoumv2azr 5.0.0

A standalone Python license/expiry check with fail-closed multi-source time validation.

No license server is required, and the package uses only the Python standard library (no third-party dependencies).

## Install from GitHub

```bash
python -m pip install "git+https://github.com/4SPEED-azr/shalhoumv2azr.git"
```

Or install a checked-out clone:

```bash
python -m pip install .
```

## Use

```python
import shalhoumv2azr

shalhoumv2azr.check("2027-06-09")
```

To handle a denial without exiting the process:

```python
if not shalhoumv2azr.check("2027-06-09", exit_on_fail=False):
    raise SystemExit(1)
```

No environment variables or keys are needed.

## Expiry date

`expiry_date` must be a `YYYY-MM-DD` UTC calendar date. The license stays valid
through the end of that day in UTC and is rejected starting the next UTC day.

## Three-source time validation

Before accepting the expiry date, the client requires all of the following:

1. Python's local clock (`time.time()` checked against `datetime.now()`; both use the same operating-system clock).
2. A valid HTTPS `Date` header from Google.
3. A valid HTTPS `Date` header from Cloudflare.

The two external clocks must agree within 15 seconds. The local clock must agree with each external source within 60 seconds. A failed request, missing/invalid `Date` header, HTTP error, insecure redirect, or excessive disagreement rejects execution. There is no one-source fallback and no offline grace period.

The tolerances account for HTTP `Date` header resolution and network delay. These sources are not mathematically perfect or infallible. An HTTP `Date` header is trusted through normal HTTPS certificate validation; it is not itself a cryptographic time attestation.

## API

- `check(expiry_date, exit_on_fail=True, show_info=True)` — validate the trusted time and expiry date. Returns `True` on success; on failure prints a reason and raises `SystemExit(1)` unless `exit_on_fail=False` (then returns `False`).
- `lock(expiry_date, **kwargs)` — alias for `check`.
- `verify_time_sources(timeout=6.0)` — returns a dict with `ok`, `reason`, and the raw source times.
- `get_real_time(timeout=6.0)` — returns trusted Unix time, or `None` if validation fails.
- `get_device_id()` — returns a stable local device identifier.

## Important limitations

A Python package distributed to users can be inspected or modified. Local checks are a deterrent, not an unbreakable security boundary. An attacker who can edit the package or patch Python can bypass a local check. If you need a stronger guarantee, keep final authorization decisions on a server you control.
