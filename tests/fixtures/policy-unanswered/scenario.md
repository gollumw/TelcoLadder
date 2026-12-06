# policy-unanswered

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** A RAR removing the predefined rule gets no RAA; a PFCP Modification deactivating it gets no response.

**What it proves.** Two requests with no answer in the capture (C4). It cannot say whether the answers were lost in the network or only missing from the capture.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

10 frames. Regenerate with `python3 make.py`.
