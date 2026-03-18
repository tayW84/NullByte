# NullByte

This repository now contains a **defensive** command-line utility for auditing
local input-validation rules and deriving a blacklist of characters your own
application rejects. It is intentionally scoped to local rule evaluation rather
than probing live services.

## Tool

`character_policy_auditor.py` evaluates candidate characters against one or more
user-supplied validation rules:

- explicit allowlists
- explicit blocklists
- a single-character allow regex
- minimum and maximum Unicode codepoints
- built-in presets such as `printable`, `punctuation`, and `shell-meta`

## Example

```bash
python3 character_policy_auditor.py \
  --preset printable \
  --allow-regex '[A-Za-z0-9 _.-]' \
  --format text
```

Example JSON output:

```bash
python3 character_policy_auditor.py \
  --charset 'abc$%' \
  --allowlist 'abc' \
  --format json
```

## Tests

```bash
python3 -m unittest discover -s tests
```
