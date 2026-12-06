# policy-rule-not-pushed

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** Like the normal capture until a RAR installs a new dynamic rule `gaming-detect`. The PCEF answers success. The PFCP session is in the capture and no Modification follows.

**What it proves.** Decided and acknowledged at the policy hop, never programmed on the user plane (C1).

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

10 frames. Regenerate with `python3 make.py`.
