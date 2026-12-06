# policy-n7-name-drift

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** The PCF names the application `video-streaming-std`; the SMF programs the UPF with `Video-Streaming-Std`.

**What it proves.** A name that differs only in case between N7 and N4 (C6).

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

6 frames. Regenerate with `python3 make.py`.
