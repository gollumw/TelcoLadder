# policy-name-drift

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** The PCRF installs the predefined rule `gold-pass-std`; the PGW-C activates `Gold-Pass-Std` followed by a NUL byte on N4. Everything else matches.

**What it proves.** The two names differ only in case and a trailing NUL (C6), and nothing was linked by name.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

8 frames. Regenerate with `python3 make.py`.
