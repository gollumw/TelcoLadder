# policy-n7-n4-normal

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** N7 and N4: the SMF creates an SM policy association; the PCF decides two PCC rules (application ids `video-streaming-std` and `VOIP_APP_01`, one with a flow description); the SMF programs the UPF with the same ids and flow description; an update removes a rule and the SMF removes the PDR; the association is deleted.

**What it proves.** The 5G chain with every hop accepted; rules link to N4 by Application ID.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

12 frames. Regenerate with `python3 make.py`.
