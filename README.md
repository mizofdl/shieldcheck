# ShieldCheck

ShieldCheck is a small defensive cybersecurity CLI that checks whether a website
sets important HTTP security headers.

It is designed for learning, portfolio projects, and basic self-audits of sites
you own or have permission to test.

## What It Checks

- Strict-Transport-Security
- Content-Security-Policy
- X-Frame-Options
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- Cross-Origin-Opener-Policy

## Usage

```bash
python shieldcheck.py example.com
```

Check multiple targets:

```bash
python shieldcheck.py example.com https://github.com
```

Print JSON:

```bash
python shieldcheck.py example.com --json
```

## Example Output

```text
Target: https://example.com
Final URL: https://example.com
HTTP status: 200
Score: 35/100 (F)
Missing headers:
  - Content-Security-Policy
  - Permissions-Policy
```

## Safety Notes

Use this tool only on websites you own or are allowed to assess. ShieldCheck
performs normal HTTP requests and does not exploit vulnerabilities.

## License

MIT
