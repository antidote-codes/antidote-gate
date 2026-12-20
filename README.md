# antidote-gate

The client of [Antidote](https://app.antidote.codes/gate)'s CI gate: on every pull request or
merge request, it asks Antidote whether the change introduces a practice the best teams already
fixed, and turns the answer into a required check.

- **Standard library only**, Python 3.9 or later. No dependency to audit.
- **No detection rule inside.** It collects the change with git, sends it, and reports the
  verdict: the rules live on Antidote's side and evolve without a new client.
- **Only the change is judged.** Base and changed versions are checked with the same rules;
  debt already in the code is reported, never blocking.

## Install

```sh
pip install antidote-gate
# or, without installing:
pipx run antidote-gate --help
```

## Set it up

Create a gate token for the repository on [app.antidote.codes/gate](https://app.antidote.codes/gate)
(it is not an agent token: it can only check that repository), store it as the CI secret
`ANTIDOTE_TOKEN`, then copy the job the page gives you. For GitHub Actions it looks like:

```yaml
jobs:
  gate:
    name: antidote/gate
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: Antidote gate
        env:
          ANTIDOTE_TOKEN: ${{ secrets.ANTIDOTE_TOKEN }}
        run: pipx run --spec "antidote-gate==0.1.3" antidote-gate
```

Fetch the history (`fetch-depth: 0` on GitHub, `GIT_DEPTH: 0` on GitLab): the base must be in
the checkout. Start in observe mode (the default): the check reports what would have blocked
and always passes, until `.antidote/policy.yml` says `mode: enforce`.

## Usage

```
antidote-gate [--base REF] [--ci auto|github|gitlab|local] [--repository OWNER/NAME]
              [--json FILE] [--sarif FILE] [--codequality FILE]
              [--report-only] [--from-json FILE]
```

Environment: `ANTIDOTE_TOKEN` (a gate token), `ANTIDOTE_URL` (default
`https://app.antidote.codes`; https only, http for localhost).

Run it on your machine before the CI does, on a branch:

```sh
export ANTIDOTE_TOKEN=atd_…
antidote-gate --base origin/main --repository your-org/your-repo
```

### Which commits

- GitHub `pull_request`: the checkout is the synthetic merge commit; the base is its first
  parent. `merge_group`: the event's `base_sha`. `push`: the event's `before`.
- GitLab merge request pipelines: `CI_MERGE_REQUEST_DIFF_BASE_SHA`; merged results pipelines:
  the merge commit's first parent.
- `--base REF` anywhere: the merge base of REF and `HEAD`. Locally the default is `origin/main`.

### Outputs

A summary on standard output; on GitHub, annotations on the changed lines and the job's step
summary. `--json` (the full answer), `--sarif` (SARIF 2.1.0, for code scanning) and
`--codequality` (GitLab Code Quality).

### Exit status

| Verdict | Exit |
| ------- | ---- |
| PASS, WARN | 0 |
| FAIL | 1 |
| ERROR | 2 |

Always 0 in observe mode and with `--report-only`.

## What is sent

The files the change touches, in both versions, and the dependency manifests; after a
dependency change, the other files a rule depends on. Gzip-compressed, over HTTPS, with the
token. See [SECURITY.md](SECURITY.md).

## Contributing

Questions, bug reports and pull requests:
[issues](https://github.com/antidote-codes/antidote-gate/issues). Vulnerabilities: privately,
see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Antidote SA. The client is free software; the Antidote service it talks to
needs an Antidote account and its gate token.
