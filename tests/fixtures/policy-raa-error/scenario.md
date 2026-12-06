# policy-raa-error

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** A RAR installing `gaming-detect` is answered with Result-Code 5002 (unknown session id) from the base table.

**What it proves.** A rejection at the policy hop (C2); the rule is not counted as decided-and-not-pushed (C1), because it was never accepted.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

10 frames. Regenerate with `python3 make.py`.
