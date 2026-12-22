# BCS Detections

A request says it's from Googlebot. The same address claims two other crawler identities within ten minutes and asks for a configuration file. Which part warrants a closer look?

These [Brown Cyber Services](https://browncyber.com) Sigma rules flag changes in crawler identity, requests for sensitive files, and signs of Vite development server probes. I developed them from traffic on my disclosed honeypots and tested all five against 4,733 requests over 16 days.

## Using the rules

1. Map your web logs to the Sigma `webserver` fields `cs-user-agent`, `c-ip`, `cs-uri-stem`, and `cs-uri-query`. Check how your proxy records client addresses.
2. Load the base crawler rule alongside the rotation rule. Rotation requires a backend that supports Sigma `value_count` correlations.
3. Review matches against your normal traffic before enabling alerts. Treat the base rule as context. A crawler name alone is weak evidence of who sent a request.

## Rules

| Rule | Level | What matched |
| --- | --- | --- |
| [Crawler identification](rules/web/web_ai_crawler_ua.yml) | Informational | A user-agent string claims to be a known AI or search crawler. |
| [Crawler rotation](rules/web/web_ai_crawler_ua_rotation.yml) | Medium | One client address presents at least three distinct matching user-agent strings in ten minutes. |
| [Crawler requesting sensitive files](rules/web/web_ai_crawler_ua_secret_files.yml) | High | A claimed crawler requests a path such as `/.env` or `/.git/config`. |
| [Vite file-read probe](rules/web/web_vite_devserver_file_read_probe.yml) | Medium | Query strings associated with CVE-2025-30208, CVE-2025-31125, or CVE-2025-31486 appear in a request. |
| [Vite probe targeting sensitive files](rules/web/web_vite_devserver_file_read_secrets.yml) | High | A matching request targets a sensitive path or the Vite filesystem prefix. |

For a rotation match, compare the paths and timing across the client address. A shared proxy can combine several legitimate clients. For a sensitive path, check the response status, size, and application logs before concluding that the request returned a file.

## What I observed

I compiled the five rules to SQL with pySigma's SQLite backend and ran them against requests collected from 23 October through 7 November 2026.

- **14 sources triggered the rotation rule.** I had already labeled the eight busiest as scanners. Seven of those eight used the same public cloud network.
- **103 requests matched the crawler rule for sensitive files.** Of the 70 claiming to be Googlebot, 39 came from other networks. The remaining 31 predated network logging, so I couldn't verify their origin.
- **Both Vite rules matched every bypass attempt I identified in the sample.** Some requests also claimed crawler identities, including Bravebot, Qwenbot, and Amazonbot.

I found no false positives in this sample. I observed Googlebot from only seven addresses, so this result says little about how often a busy production site will see legitimate rotation.

## Reproduce the regression tests

The [test runner](tests/run_tests.py) checks the compiled rules against [synthetic requests](tests/samples.jsonl). The cases specify expected matches and misses. They exercise the rule logic independently of the original honeypot data.

The [GitHub Actions workflow](.github/workflows/check.yml) runs these checks on pushes and pull requests with Python 3.12.

```sh
pip install "sigma-cli==4.0.0" "pysigma-backend-sqlite==2.1.1"
sigma check --fail-on-issues --fail-on-error -x escaped_wildcard rules/
python tests/run_tests.py
```

## Known limits

- **One crawler can use several user-agent strings.** Googlebot alone has several strings (desktop, smartphone, image), so one Googlebot address could reach three. If that's noisy for you, raise the threshold to 4 or pull the crawler name into its own field at ingest and count that.
- **Shared addresses.** A corporate proxy, carrier NAT or serverless platform can put several real clients behind one address.
- **The crawler list is a snapshot.** New AI crawlers appear every month. [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) is a good source for additions.
- **The Vite rules escape `?` on purpose.** In Sigma, `?` is a one-character wildcard. Unescaped, `raw??` would match "drawing". The tests fail if an escape is removed.

## Background

[Agent Weather, October 2026](https://browncyber.com/research/uqscan-one-pipeline.html) describes the observations behind the crawler rules. Corrections and false-positive reports are welcome as issues or by [email](mailto:research@browncyber.com).

## Maintainer

Daniel F. Brown · [Brown Cyber Services](https://browncyber.com) · [Contributing](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md)

## License

[Detection Rule License 1.1](LICENSE.md). Keep the `author` field and a link back to this repo when you share or alert on these rules.
