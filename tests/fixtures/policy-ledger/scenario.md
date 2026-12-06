# policy-ledger

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** A RAR removes a rule that was never installed; a RAR re-installs `video-streaming-std` with exactly the content already installed; a RAR removes `gold-pass-std` and the following PFCP Modification does not deactivate it.

**What it proves.** Three ledger inconsistencies (C5). The session starts inside the capture, which is what makes the first one a finding.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

16 frames. Regenerate with `python3 make.py`.
