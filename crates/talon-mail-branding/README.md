# talon-mail-branding

Server-side email signatures, disclaimers and external-sender banners for
Talon Mail: one tenant rule set, one MIME message in, one branded MIME message out.

The crate is standalone until the root workspace lands: its `Cargo.toml` carries
an empty `[workspace]` table.

## The ordering law

A signature or banner injected **after** DKIM signing breaks the signature. The
branding therefore renders before the MTA signs, and the proof is a test in both
directions (`tests/ordering.rs`):

1. render, then sign: the DKIM signature verifies;
2. sign, then render: it does not.

On Stalwart the DATA-stage system Sieve script and the milter facility both run
before the queue signs the message, so the hook sits there.

## Use

```sh
talon-mail-branding render \
  --message input.eml \
  --rules tenant-rules.json \
  --attributes attributes.json \
  --verdict verdict.json \
  --region AU \
  --out branded.eml
```

- `--rules`: the versioned tenant document (signature, banner and disclaimer
  rules plus templates).
- `--attributes`: a JSON object of placeholder values (`name`, `title`, `phone`,
  `office`, `company`, ...). Unknown placeholders in a template are refused; a
  known placeholder with no value renders empty.
- `--verdict`: the SPF/DKIM/DMARC verdict (`pass`, `fail`, ...), used by banner
  rules.
- `--region`: selects a regional disclaimer.

The command prints a JSON summary of the selection and of the notes (for example
that a signed message received a new MIME part instead of an edit).

## What the renderer does

- Appends the signature, prepends the banner and appends the disclaimer in the
  text and HTML bodies; multipart/alternative is handled.
- Decodes quoted-printable and base64, re-encodes on output, and stays UTF-8.
- Keeps attachments and inline parts, and turns template images into cid parts.
- Never rewrites a signed payload: an S/MIME or PGP-signed message is wrapped in
  a new multipart/mixed (the original stays byte-identical and keeps its two-part
  multipart/signed structure), and an encrypted message is left unchanged; both
  are reported with their scheme.

## Tests

`cargo test` covers the rule set, the verdict, the MIME helpers, the fixtures
(plain, HTML, alternative, S/MIME signed, PGP signed, PGP encrypted, S/MIME
enveloped, UTF-8, cid image, evidence headers), the CLI, and the ordering proof in
both directions.
