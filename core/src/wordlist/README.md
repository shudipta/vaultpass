# Bundled word lists

These files are third-party data embedded into the core library with
`include_str!`. Their licenses and attribution are in the repository-root
[`NOTICE`](../../../NOTICE) file:

- `common_passwords.txt`: SecLists (MIT, Copyright (c) 2018 Daniel Miessler).
- `eff_large.txt`: EFF Large Wordlist (CC BY 3.0 US, Electronic Frontier Foundation).

`eff_large.txt` must stay one word per line with no header (the generator
reads every non-empty line as a word); `common_passwords.txt` ignores lines
starting with `#`.
