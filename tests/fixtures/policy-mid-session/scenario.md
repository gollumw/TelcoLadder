# policy-mid-session

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** The capture starts with a CCR-U and a rule report, then a RAR removes a rule installed before the capture began; the PGW-C deactivates it on N4.

**What it proves.** No finding: a rule whose install is not in the capture is not an inconsistency.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

10 frames. Regenerate with `python3 make.py`.
