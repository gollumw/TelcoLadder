# policy-cca-error

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** The PCRF answers the initial CCR with an Experimental-Result-Code (DIAMETER_ERROR_BEARER_NOT_AUTHORIZED) and no rules. No PFCP in the capture.

**What it proves.** A rejection at the first hop, looked up in the 3GPP Experimental-Result table; and that no PFCP session in the capture is reported as not visible, never as a missing push.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

2 frames. Regenerate with `python3 make.py`.
