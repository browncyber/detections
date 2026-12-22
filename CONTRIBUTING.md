# Contributing to BCS Detections

For a false positive or missed detection, open an issue with the rule ID, backend, field mapping, and expected result. Use a synthetic log entry. Remove real hostnames, client identifiers, tokens, and query values. Report security issues [privately](SECURITY.md).

## Changing a rule

Explain what an analyst should investigate after a match and when the same behavior could be legitimate. Mention any required correlation support or field normalization. Keep the existing author and license information intact.

Add positive and negative examples to [the synthetic samples](tests/samples.jsonl). For correlations, include cases on both sides of the threshold and time window. Distinguish test fixtures from observations in real logs.

## Checking the change

Run these commands in a clean Python environment from the repository root.

```sh
pip install "sigma-cli==4.0.0" "pysigma-backend-sqlite==2.1.1"
sigma check --fail-on-issues --fail-on-error -x escaped_wildcard rules/
python tests/run_tests.py
```

Include the results and any backend-specific limitations in your pull request.
