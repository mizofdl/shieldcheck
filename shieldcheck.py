#!/usr/bin/env python3
"""ShieldCheck: a small defensive web security header checker."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


REQUIRED_HEADERS = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "points": 20,
        "why": "Enforces HTTPS for future visits.",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "points": 25,
        "why": "Reduces the impact of XSS and injection bugs.",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "points": 15,
        "why": "Helps prevent clickjacking.",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "points": 10,
        "why": "Stops browsers from MIME-sniffing responses.",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "points": 10,
        "why": "Limits sensitive URL leakage through referrers.",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "points": 10,
        "why": "Restricts powerful browser features.",
    },
    "cross-origin-opener-policy": {
        "name": "Cross-Origin-Opener-Policy",
        "points": 10,
        "why": "Improves cross-origin isolation protections.",
    },
}


@dataclass(frozen=True)
class HeaderFinding:
    header: str
    present: bool
    value: str | None
    points: int
    why: str


def normalize_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if not parsed.scheme:
        return f"https://{raw_url}"
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    return raw_url


def fetch_headers(url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    request = Request(
        url,
        method="GET",
        headers={"User-Agent": "ShieldCheck/1.0 (+defensive-security-audit)"},
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            headers = {key.lower(): value for key, value in response.headers.items()}
            return response.status, headers, response.geturl()
    except HTTPError as error:
        headers = {key.lower(): value for key, value in error.headers.items()}
        return error.code, headers, url
    except URLError as error:
        raise RuntimeError(f"Could not reach target: {error.reason}") from error


def evaluate_headers(headers: dict[str, str]) -> list[HeaderFinding]:
    findings: list[HeaderFinding] = []
    for key, metadata in REQUIRED_HEADERS.items():
        value = headers.get(key)
        findings.append(
            HeaderFinding(
                header=metadata["name"],
                present=value is not None,
                value=value,
                points=metadata["points"] if value is not None else 0,
                why=metadata["why"],
            )
        )
    return findings


def grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_url(raw_url: str, timeout: float) -> dict[str, object]:
    url = normalize_url(raw_url)
    status, headers, final_url = fetch_headers(url, timeout)
    findings = evaluate_headers(headers)
    score = sum(finding.points for finding in findings)
    missing = [finding.header for finding in findings if not finding.present]

    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "score": score,
        "grade": grade(score),
        "missing_headers": missing,
        "findings": [finding.__dict__ for finding in findings],
    }


def print_text_report(results: Iterable[dict[str, object]]) -> None:
    for result in results:
        print(f"\nTarget: {result['url']}")
        print(f"Final URL: {result['final_url']}")
        print(f"HTTP status: {result['status']}")
        print(f"Score: {result['score']}/100 ({result['grade']})")

        missing = result["missing_headers"]
        if missing:
            print("Missing headers:")
            for header in missing:
                print(f"  - {header}")
        else:
            print("Missing headers: none")

        print("Findings:")
        for finding in result["findings"]:
            state = "OK" if finding["present"] else "Missing"
            print(f"  - {finding['header']}: {state}")
            if finding["present"]:
                print(f"    Value: {finding['value']}")
            print(f"    Why: {finding['why']}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check defensive HTTP security headers for one or more URLs."
    )
    parser.add_argument("urls", nargs="+", help="Target URL(s), for example example.com")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON instead of a text report.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Request timeout in seconds. Default: 8",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    results = []
    exit_code = 0

    for raw_url in args.urls:
        try:
            results.append(audit_url(raw_url, args.timeout))
        except (RuntimeError, ValueError) as error:
            exit_code = 1
            results.append({"url": raw_url, "error": str(error)})

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        successful_results = [result for result in results if "error" not in result]
        print_text_report(successful_results)
        for result in results:
            if "error" in result:
                print(f"\nTarget: {result['url']}")
                print(f"Error: {result['error']}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
