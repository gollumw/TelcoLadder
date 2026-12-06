# policy-pfcp-rejected

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** A RAR installs `gaming-detect`, naming the application `GAMING_APP_01`. The PGW-C sends a PFCP Modification creating a PDR for it; the PGW-U answers cause 73 with a Failed Rule ID and an Offending IE. The PGW-C then reports the rule INACTIVE with Rule-Failure-Code 14 in a CCR-U.

**What it proves.** A rejection at the PFCP hop (C2) and an inactive report with a failure code (C3), both naming the same application.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

14 frames. Regenerate with `python3 make.py`.
