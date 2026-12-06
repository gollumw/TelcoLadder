#!/usr/bin/env python3
"""Regenerate `capture.pcap` and `scenario.md`. The scenario lives in `../policy-common/scenarios.py`."""

import importlib.util
from pathlib import Path

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("policy_scenarios", HERE.parent / "policy-common" / "scenarios.py")
scenarios = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scenarios)

if __name__ == "__main__":
    scenarios.write("policy-unanswered-decision", HERE)
