# policy-n7-inactive

Synthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test network 001/01; every name is invented.

**What is in it.** The SMF reports `PccRule2` INACTIVE with failure code UNK_RULE_ID in an update; a later update names an association the PCF answers 404.

**What it proves.** An inactive report (C3) from `ruleReports`, and a rejection at the N7 hop (C2).

**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about timing: the gaps are chosen, not measured.

10 frames. Regenerate with `python3 make.py`.
