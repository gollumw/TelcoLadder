# policy-sd-adc

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** Sd: the PCRF sends a TDF-Session-Request installing one ADC rule naming `ADC_APP_01`, then another removing it. Both are answered.

**What it proves.** Sd is recognised and the ADC rule is in the ledger. There is no N4 here, so enforcement is not visible.

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

4 frames. Regenerate with `python3 make.py`.
