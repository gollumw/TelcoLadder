"""Application mapping: do the names the core provisions exist in the DPI's own list?

Once the signalling is proven healthy (`policychain`), the next question is whether the names the
PCRF / PCF / PGW-C hand over - predefined rule names, rule bases, ADC rule names, application
identifiers - are names the enforcing DPI actually defines. This module compares them with a list
the user writes from their DPI's configuration. **No vendor format is parsed or assumed**: it is a
YAML or CSV file with three columns, read locally.

```yaml
applications:
  - name: video-streaming-std      # the name as the core provisions it
    kind: predefined-rule          # predefined-rule | rule-base | pcc-rule | adc | tdf-app | pfcp-app-id | any
    dpi: StreamingVideo            # the DPI's own application name (free text, shown only)
```

| Code | Finding |
|---|---|
| A1 | provisioned in the capture, no entry with that name |
| A2 | not byte-equal to an entry, but equal after a *named* normalisation (case, surrounding whitespace, trailing NUL, `-` `_` `.` as one separator). Never an edit-distance guess |
| A3 | byte-equal to an entry, but provisioned as another kind than the entry says |
| A4 | in the list, never provisioned *in this capture* - a capture covers the sessions it holds, not the network |
| A5 | an A1 / A2 / A3 identifier that is also named by a rejection (C2 / C3): the mismatch demonstrably matters |
| A6 | the identifier holds a control or non-ASCII byte, shown escaped |

A dynamic PCC rule's own name is not compared: its definition travels with it, so the enforcing side
does not need to know it beforehand. What it must know are the names that carry no definition.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from telcoladder.i18n import _
from telcoladder.policychain import (
    SEPARATORS,
    Observed,
    PolicyReport,
    escape,
    has_unusual_bytes,
    match_after_normalising,
)

KINDS = ("predefined-rule", "rule-base", "pcc-rule", "adc", "tdf-app", "pfcp-app-id", "any")

#: An application identifier is the same thing whether the core sends it on Gx / Sd / N7 or the SMF
#: programs it on N4, so a list entry of either kind satisfies an observation of the other.
_SAME_KIND = {frozenset({"tdf-app", "pfcp-app-id"})}

APPMAP_VERSION = 1


class AppListError(ValueError):
    """The list file is unusable. `problems` holds every reason, each with its line number."""

    def __init__(self, path: Path, problems: list[str]) -> None:
        super().__init__("\n".join(f"{path}: {p}" for p in problems))
        self.problems = problems


@dataclass(frozen=True)
class Entry:
    name: bytes
    kind: str
    dpi: str
    line: int

    @property
    def text(self) -> str:
        return escape(self.name)


def _compatible(entry_kind: str, observed_kind: str) -> bool:
    return (entry_kind == "any" or observed_kind == "unknown" or entry_kind == observed_kind
            or frozenset({entry_kind, observed_kind}) in _SAME_KIND)


# ── loading ──────────────────────────────────────────────────────────


def _rows_yaml(text: str) -> tuple[list[tuple[int, dict[str, Any]]], list[str]]:
    problems: list[str] = []

    class Loader(yaml.SafeLoader):
        pass

    def construct(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[str, Any]:
        mapping = loader.construct_mapping(node, deep=True)
        mapping["__line__"] = node.start_mark.line + 1
        return mapping

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct)
    try:
        doc = yaml.load(text, Loader=Loader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}: " if mark else ""
        return [], [where + _("not valid YAML ({reason})").format(reason=str(getattr(exc, "problem", exc)))]
    items = doc.get("applications") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return [], [_("line 1: expected a top-level `applications:` list")]
    rows: list[tuple[int, dict[str, Any]]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            problems.append(_("entry {index} is not a mapping with name / kind / dpi").format(index=index + 1))
            continue
        rows.append((int(item.pop("__line__", index + 1)), item))
    return rows, problems


def _rows_csv(text: str) -> tuple[list[tuple[int, dict[str, Any]]], list[str]]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    problems: list[str] = []
    if reader.fieldnames is None or "name" not in reader.fieldnames:
        return [], [_("line 1: the header must contain a `name` column (columns: name, kind, dpi)")]
    rows: list[tuple[int, dict[str, Any]]] = []
    for row in reader:
        if None in row:
            problems.append(_("line {line}: more values than header columns").format(line=reader.line_num))
            continue
        rows.append((reader.line_num, row))
    return rows, problems


def load_list(path: Path) -> list[Entry]:
    """Read and validate an application list. Every problem is reported, each with its line number."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise AppListError(path, [_("cannot read the file ({reason})").format(reason=exc)]) from exc
    return load_text(path, text)


def load_text(path: Path | str, text: str) -> list[Entry]:
    """Validate an application list already read into memory (`path` only names it and picks the format
    by its extension). The browser hands the list it read in the page to this same function."""
    path = Path(path)
    text = text.removeprefix("\ufeff")
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        rows, problems = _rows_yaml(text)
    elif suffix == ".csv":
        rows, problems = _rows_csv(text)
    else:
        raise AppListError(path, [_("the extension must be .yaml, .yml or .csv")])

    entries: list[Entry] = []
    seen: dict[tuple[bytes, str], int] = {}
    for line, row in rows:
        name = row.get("name")
        kind = str(row.get("kind") or "any").strip()
        dpi = str(row.get("dpi") or "")
        if not isinstance(name, str) or name == "":
            problems.append(_("line {line}: `name` is missing or empty").format(line=line))
            continue
        if kind not in KINDS:
            problems.append(_("line {line}: kind {kind!r} is not one of {kinds}").format(
                line=line, kind=kind, kinds=", ".join(KINDS)))
            continue
        key = (name.encode("utf-8"), kind)
        if key in seen:
            problems.append(_("line {line}: {name!r} as {kind} is already listed on line {first}").format(
                line=line, name=name, kind=kind, first=seen[key]))
            continue
        seen[key] = line
        entries.append(Entry(key[0], kind, dpi, line))
    if problems:
        raise AppListError(path, problems)
    return entries


# ── comparison ───────────────────────────────────────────────────────


@dataclass
class Identifier:
    observed: Observed
    verdict: str
    """`ok`, `A1`, `A2` or `A3`."""
    flags: list[str] = field(default_factory=list)
    """`A5` and / or `A6`."""
    entry: Entry | None = None
    normalised_by: list[str] = field(default_factory=list)
    also: list[Entry] = field(default_factory=list)
    kinds_listed: list[str] = field(default_factory=list)


@dataclass
class AppMapping:
    source: str
    entries: list[Entry]
    identifiers: list[Identifier]
    not_seen: list[Entry]

    def findings(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for ident in self.identifiers:
            for code in ([ident.verdict] if ident.verdict != "ok" else []) + ident.flags:
                out.append({"code": code, "identifier": escape(ident.observed.name), "kind": ident.observed.kind,
                            "hops": ident.observed.hops, "first_frame": ident.observed.frames[0],
                            "sessions": len(ident.observed.sessions), "session_ids": ident.observed.sessions,
                            "summary": self.summary(code, ident)})
        for entry in self.not_seen:
            out.append({"code": "A4", "identifier": entry.text, "kind": entry.kind, "list_line": entry.line,
                        "summary": _("{name} ({kind}, line {line}) is in the list and was not seen in this capture").format(
                            name=entry.text, kind=entry.kind, line=entry.line)})
        return sorted(out, key=lambda f: (f["code"], f.get("first_frame", 0), f["identifier"]))

    def summary(self, code: str, ident: Identifier) -> str:
        name = escape(ident.observed.name)
        if code == "A1":
            return _("{name} ({kind}) is provisioned but has no entry in the list").format(name=name, kind=ident.observed.kind)
        if code == "A2":
            assert ident.entry is not None
            return _("{name} is not in the list, but equals {entry} after: {how}").format(
                name=name, entry=ident.entry.text, how=", ".join(_(h) for h in ident.normalised_by))
        if code == "A3":
            return _("{name} is provisioned as {kind} but listed as {listed}").format(
                name=name, kind=ident.observed.kind, listed=", ".join(ident.kinds_listed))
        if code == "A5":
            return _("{name} is also named by a rejection ({codes})").format(
                name=name, codes=", ".join(ident.observed.rejected_in))
        return _("{name} contains a control or non-ASCII byte").format(name=name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "appmap_version": APPMAP_VERSION,
            "list": {"source": self.source, "entries": len(self.entries)},
            "findings": self.findings(),
            "identifiers": [{
                "name": escape(i.observed.name), "kind": i.observed.kind, "hops": i.observed.hops,
                "first_frame": i.observed.frames[0], "frames": i.observed.frames,
                "sessions": len(i.observed.sessions), "session_ids": i.observed.sessions,
                "verdict": i.verdict, "flags": i.flags,
                "matched_entry": ({"name": i.entry.text, "kind": i.entry.kind, "dpi": i.entry.dpi, "line": i.entry.line}
                                  if i.entry else None),
                "normalised_by": i.normalised_by,
            } for i in self.identifiers],
            "not_seen_in_capture": [{"name": e.text, "kind": e.kind, "dpi": e.dpi, "line": e.line} for e in self.not_seen],
        }

    def render_text(self) -> list[str]:
        lines = [_("Application mapping against {source} ({count} entries)").format(
            source=self.source, count=len(self.entries))]
        if not self.identifiers:
            lines.append("  " + _("no application identifier was provisioned in this capture"))
        for i in self.identifiers:
            tags = " ".join([i.verdict] + i.flags) if (i.verdict != "ok" or i.flags) else "ok"
            where = ", ".join(i.observed.hops)
            lines.append(f"  {escape(i.observed.name)} ({i.observed.kind}; {where}; f{i.observed.frames[0]}): {tags}")
            if i.entry is not None and i.verdict == "A2":
                lines.append("    " + _("nearest entry {entry} ({how})").format(
                    entry=i.entry.text, how=", ".join(_(h) for h in i.normalised_by)))
            elif i.entry is not None and i.verdict == "ok" and i.entry.dpi:
                lines.append("    " + _("DPI application: {dpi}").format(dpi=i.entry.dpi))
        for e in self.not_seen:
            lines.append("  " + _("A4 {name} ({kind}, line {line}): not seen in this capture").format(
                name=e.text, kind=e.kind, line=e.line))
        return lines


def _merged(observed: list[Observed]) -> list[Observed]:
    """One entry per application identifier: the same name seen as a TDF application identifier or N7
    appId and again as a PFCP Application ID is one identifier on two hops, not two findings."""
    out: list[Observed] = []
    apps: dict[bytes, Observed] = {}
    for obs in observed:
        if obs.kind not in ("tdf-app", "pfcp-app-id"):
            out.append(obs)
            continue
        first = apps.get(obs.name)
        if first is None:
            apps[obs.name] = Observed(obs.kind, obs.name, list(obs.hops), list(obs.frames), list(obs.sessions),
                                      list(obs.rejected_in))
            out.append(apps[obs.name])
            continue
        if obs.kind == "tdf-app":
            first.kind = "tdf-app"
        first.hops += [h for h in obs.hops if h not in first.hops]
        first.frames = sorted(set(first.frames) | set(obs.frames))
        first.sessions += [x for x in obs.sessions if x not in first.sessions]
        first.rejected_in += [c for c in obs.rejected_in if c not in first.rejected_in]
    return out


def compare(entries: list[Entry], report: PolicyReport, *, source: str) -> AppMapping:
    identifiers: list[Identifier] = []
    matched_lines: set[int] = set()
    for obs in _merged(report.observed):
        same_name = [e for e in entries if e.name == obs.name]
        compatible = [e for e in same_name if _compatible(e.kind, obs.kind)]
        if compatible:
            ident = Identifier(obs, "ok", entry=compatible[0])
            matched_lines.update(e.line for e in compatible)
        elif same_name:
            ident = Identifier(obs, "A3", entry=same_name[0], kinds_listed=[e.kind for e in same_name])
            matched_lines.update(e.line for e in same_name)
        else:
            near: list[tuple[Entry, list[str]]] = []
            for e in sorted(entries, key=lambda x: (x.name, x.kind)):
                how = match_after_normalising(obs.name, e.name, extra=[SEPARATORS])
                if how and _compatible(e.kind, obs.kind):
                    near.append((e, how))
            if near:
                ident = Identifier(obs, "A2", entry=near[0][0], normalised_by=near[0][1],
                                   also=[e for e, _how in near[1:]])
                matched_lines.update(e.line for e, _how in near)
            else:
                ident = Identifier(obs, "A1")
        if ident.verdict in ("A1", "A2", "A3") and obs.rejected_in:
            ident.flags.append("A5")
        if has_unusual_bytes(obs.name):
            ident.flags.append("A6")
        identifiers.append(ident)
    not_seen = [e for e in entries if e.line not in matched_lines]
    return AppMapping(source, entries, identifiers, not_seen)


__all__ = ["AppListError", "AppMapping", "Entry", "KINDS", "compare", "load_list"]
