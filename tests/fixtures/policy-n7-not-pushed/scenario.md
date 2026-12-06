# policy-n7-not-pushed

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** An update response installs `PccRule3` naming `GAMING_APP_01`; the PFCP session is in the capture and the SMF sends nothing more before the deletion.

**What it proves.** Decided over N7, never programmed over N4 (C1).

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

8 frames. Regenerate with `python3 make.py`.
