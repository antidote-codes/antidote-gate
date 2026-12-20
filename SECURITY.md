# Security

Report a vulnerability privately with GitHub's **Report a vulnerability** button on this
repository's Security tab, not in a public issue. We answer within five working days.

What the client sends, and to whom: the files a change touches, in their base and changed
versions, and the project's dependency manifests, gzip-compressed, over HTTPS only, to
`ANTIDOTE_URL` (default https://app.antidote.codes), with the CI token in an `Authorization`
header. Antidote never stores the files' contents; the token's owner may see a private history
of their calls (paths, content digests, verdicts). The client holds no detection rule and
needs no dependency outside Python's standard library.
