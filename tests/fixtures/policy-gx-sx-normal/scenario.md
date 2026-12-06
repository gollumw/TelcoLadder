# policy-gx-sx-normal

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** Gx and Sx only (no GTPv2-C). CCR-I answered with three rules - `video-streaming-std` (dynamic, with a flow description), `gold-pass-std` (predefined) and `voip-detect` (dynamic, naming the application `VOIP_APP_01`). The PGW-C programs the PGW-U with the same flow description, the same application id and an Activate Predefined Rules carrying the same name. A RAR removes the predefined rule, the PGW-C deactivates it on N4, CCR-T and the PFCP deletion close the session.

**What it proves.** The policy chain with every hop accepted and every rule linked to N4 by evidence the wire states. The join of the Gx session to the PFCP session is by UE address and APN.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

12 frames. Regenerate with `python3 make.py`.
