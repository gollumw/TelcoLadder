# policy-ambiguous-join

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** The normal Gx session plus two PFCP sessions open at the same time for the same UE address and APN.

**What it proves.** The policy session is not paired with either PFCP session; the ambiguity is reported and nothing about enforcement is claimed.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

16 frames. Regenerate with `python3 make.py`.
