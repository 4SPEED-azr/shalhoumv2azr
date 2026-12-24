"""shalhoumv2azr v5.0.0

Standalone date-based license check with multi-source time validation.

- No license server is required.
- Python's local clock is checked against two independent HTTPS Date headers.
- Any time source failure, insecure redirect, or excessive disagreement denies execution.
- Uses only the Python standard library (no third-party dependencies).

Security model:
- The trusted time is the consensus of two independent HTTPS Date headers
  (Google and Cloudflare), compared against the local Python clock.
- Expiry is evaluated in UTC against that trusted time.
- There is no offline fallback: if either external source or the local clock
  fails validation, execution is denied.

Limitations:
- A Python package distributed to users can be inspected or modified.
  Local checks are a deterrent, not an unbreakable security boundary.
"""

import email.utils
import hashlib
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
import uuid
from datetime import date, datetime, timezone
from urllib.parse import urlparse

__version__ = "5.0.0"
__author__ = "shlhom, azr"
__all__ = [
    "check",
    "lock",
    "get_real_time",
    "get_device_id",
    "verify_time_sources",
]

# Two independent HTTPS providers. Both must be reachable and return valid
# HTTP Date headers. Do not change these to plain HTTP URLs.
TIME_URL_1 = "https://www.google.com/generate_204"
TIME_URL_2 = "https://www.cloudflare.com/"

CONNECT_TIMEOUT = 4.0
READ_TIMEOUT = 6.0

# HTTP Date headers have one-second resolution and requests have network delay.
# A small tolerance is necessary; this is not permission to ignore a failed source.
MAX_PYTHON_CLOCK_DIFFERENCE = 2.0
MAX_EXTERNAL_CLOCK_DIFFERENCE = 15.0
MAX_LOCAL_CLOCK_SKEW = 60.0
MAX_CLOCK_JUMP_DURING_CHECK = 5.0


class _ClockCheckError(Exception):
    """A required clock source failed validation."""


def _gid():
    """Keep the v3 device-ID algorithm for compatibility with existing IDs."""
    try:
        raw = "|".join(
            [
                str(uuid.getnode()),
                socket.gethostname(),
                os.environ.get("USER", "user"),
            ]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    except Exception:
        return hashlib.sha256(b"shlhom-fallback").hexdigest()[:32]


def get_device_id():
    return _gid()


def _python_clock():
    """Read the local clock through two Python standard-library interfaces."""
    t_time = time.time()
    t_datetime = datetime.now(timezone.utc).timestamp()

    if not isinstance(t_time, (int, float)) or not isinstance(t_datetime, (int, float)):
        raise _ClockCheckError("python_clock_invalid")
    if abs(t_time - t_datetime) > MAX_PYTHON_CLOCK_DIFFERENCE:
        raise _ClockCheckError("python_clock_disagreement")
    if t_time <= 0:
        raise _ClockCheckError("python_clock_invalid")
    return (t_time + t_datetime) / 2.0


def _fetch_https_date(url, timeout):
    """Fetch an HTTPS Date header and return its Unix timestamp."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise _ClockCheckError("time_url_must_use_https")

    request = urllib.request.Request(
        url,
        method="HEAD",
        headers={
            "Cache-Control": "no-cache, no-store, max-age=0",
            "Pragma": "no-cache",
            "User-Agent": f"shalhoumv2azr/{__version__}",
        },
    )

    try:
        context = ssl.create_default_context()
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            # Redirects are allowed only when the final destination remains HTTPS.
            final_url = urlparse(response.geturl())
            if final_url.scheme != "https":
                raise _ClockCheckError("time_source_redirected_to_http")

            status = response.status
            if status < 200 or status >= 400:
                raise _ClockCheckError("time_source_http_error")

            date_header = response.headers.get("Date")
            if not date_header:
                raise _ClockCheckError("time_source_missing_date")

            parsed_date = email.utils.parsedate_to_datetime(date_header)
            if parsed_date.tzinfo is None:
                parsed_date = parsed_date.replace(tzinfo=timezone.utc)
            timestamp = parsed_date.timestamp()
            if timestamp <= 0:
                raise _ClockCheckError("time_source_invalid_date")
            return timestamp

    except _ClockCheckError:
        raise
    except urllib.error.HTTPError as exc:
        # An error status is never accepted, even if it carries a Date header.
        raise _ClockCheckError("time_source_http_error") from exc
    except Exception as exc:
        raise _ClockCheckError("time_source_unavailable") from exc


def verify_time_sources(timeout=READ_TIMEOUT):
    """Require Python time + both external HTTPS time sources to agree.

    The two external sources must agree with each other, and the local Python
    clock must be within MAX_LOCAL_CLOCK_SKEW of both. Failure of any source
    returns ok=False. The function never silently falls back to one source.
    """
    try:
        wall_before = _python_clock()
    except _ClockCheckError as exc:
        return {"ok": False, "reason": str(exc)}

    mono_before = time.monotonic()

    try:
        external_1 = _fetch_https_date(TIME_URL_1, timeout)
        external_2 = _fetch_https_date(TIME_URL_2, timeout)
        wall_after = _python_clock()
        mono_after = time.monotonic()

        wall_elapsed = wall_after - wall_before
        mono_elapsed = mono_after - mono_before
        if abs(wall_elapsed - mono_elapsed) > MAX_CLOCK_JUMP_DURING_CHECK:
            raise _ClockCheckError("system_clock_changed_during_check")

        if abs(external_1 - external_2) > MAX_EXTERNAL_CLOCK_DIFFERENCE:
            raise _ClockCheckError("external_clocks_disagree")

        local_midpoint = (wall_before + wall_after) / 2.0
        if abs(local_midpoint - external_1) > MAX_LOCAL_CLOCK_SKEW:
            raise _ClockCheckError("python_clock_mismatch")
        if abs(local_midpoint - external_2) > MAX_LOCAL_CLOCK_SKEW:
            raise _ClockCheckError("python_clock_mismatch")

        # Both external services passed and agree. Their midpoint is the
        # reference time used to evaluate the expiry date.
        trusted_time = (external_1 + external_2) / 2.0
        return {
            "ok": True,
            "reason": "ok",
            "python_time": local_midpoint,
            "external_time_1": external_1,
            "external_time_2": external_2,
            "trusted_time": trusted_time,
        }

    except _ClockCheckError as exc:
        return {"ok": False, "reason": str(exc)}
    except Exception:
        return {"ok": False, "reason": "time_validation_error"}


def get_real_time(timeout=READ_TIMEOUT):
    """Return the validated external-time consensus, or None on any failure."""
    result = verify_time_sources(timeout=timeout)
    return result.get("trusted_time") if result.get("ok") else None


def _valid_expiry_date(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
        return parsed.strftime("%Y-%m-%d") == value
    except ValueError:
        return False


def _print(message, show_info):
    if show_info:
        print(message)


def check(expiry_date, exit_on_fail=True, show_info=True):
    """Fail-closed license check bounded by an expiry date.

    The expiry date is interpreted as a UTC calendar date and is valid
    through the end of that day. All time sources must pass; there is no
    offline or server fallback.
    """
    if not _valid_expiry_date(expiry_date):
        _print(f"X Invalid expiry date: {expiry_date}", show_info)
        if exit_on_fail:
            raise SystemExit(1)
        return False

    clock_result = verify_time_sources()
    if not clock_result.get("ok"):
        reason = clock_result.get("reason", "time_validation_failed")
        _print(f"X Time validation failed: {reason}", show_info)
        if exit_on_fail:
            raise SystemExit(1)
        return False

    trusted_time = clock_result["trusted_time"]
    current_day = datetime.fromtimestamp(trusted_time, tz=timezone.utc).date()
    expiry_day = date.fromisoformat(expiry_date)

    if current_day > expiry_day:
        _print(
            f"X License expired on: {expiry_date} (current date: {current_day.isoformat()})",
            show_info,
        )
        if exit_on_fail:
            raise SystemExit(1)
        return False

    _print(f"OK License valid until: {expiry_date} (verified time)", show_info)
    return True


def lock(expiry_date, **kwargs):
    return check(expiry_date, **kwargs)


if __name__ == "__main__":
    print(f"shalhoumv2azr v{__version__}")
    print(f"Device ID: {get_device_id()}")
