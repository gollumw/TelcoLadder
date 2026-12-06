# policy-unanswered-decision

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** A RAR installs `gaming-detect` and gets no RAA. The PFCP session is in the capture and nothing follows on N4.

**What it proves.** One C4 and no C1: a decision nobody acknowledged is not 'acknowledged but not pushed'.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

9 frames. Regenerate with `python3 make.py`.
