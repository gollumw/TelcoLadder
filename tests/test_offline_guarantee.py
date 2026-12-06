"""The troubleshooting functions run on the user's machine and reach nothing else.

Operators commonly forbid sending network data to AI or cloud services. This pins what can be pinned
by looking at the code - and no more than that (the user guide says exactly this and nothing beyond it):

* no engine module imports a library that can open an outbound connection;
* the three policy modules import only the standard library, PyYAML and this package;
* the built browser bundle names no absolute URL that it loads (the `/api/` calls are local).

Each check has a positive control: the scanner is shown to flag a sample that breaks the rule, so
"found nothing" means something.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PACKAGE = REPO / "telcoladder"

#: Modules that can reach another machine.
_NETWORK = frozenset({
    "urllib.request", "urllib3", "http.client", "socket", "ssl", "requests", "httpx", "aiohttp", "ftplib",
    "smtplib", "poplib", "imaplib", "telnetlib", "xmlrpc.client", "websockets", "websocket", "paramiko",
    "anthropic", "openai",
})


def _imports(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found |= {f"{node.module}.{alias.name}" for alias in node.names}
    return found


def _network_imports(source: str) -> set[str]:
    return {name for name in _imports(source)
            if name in _NETWORK or any(name.startswith(f"{n}.") for n in _NETWORK)}


def test_the_scanner_flags_a_module_that_would_phone_home():
    assert _network_imports("import socket\n") == {"socket"}
    assert "urllib.request" in _network_imports("from urllib.request import urlopen\n")
    assert "http.client" in _network_imports("from http import client\n")
    assert "http.client" in _network_imports("import http.client\n")
    assert _network_imports("import json, subprocess\n") == set()


def test_no_engine_module_imports_a_library_that_can_open_a_connection():
    paths = sorted(PACKAGE.rglob("*.py"))
    assert len(paths) > 60
    offenders = {str(p.relative_to(REPO)): sorted(_network_imports(p.read_text(encoding="utf-8")))
                 for p in paths if _network_imports(p.read_text(encoding="utf-8"))}
    assert offenders == {}, offenders


def test_the_policy_modules_import_only_the_standard_library_yaml_and_this_package():
    stdlib = set(sys.stdlib_module_names)
    for name in ("policychain.py", "policyreport.py", "appmap.py", "policyview.py"):
        for module in _imports((PACKAGE / name).read_text(encoding="utf-8")):
            top = module.split(".")[0]
            assert top in stdlib or top in ("telcoladder", "yaml", "__future__"), (name, module)


_LOADS_REMOTE = re.compile(
    r"""(?:fetch|import)\s*\(\s*["'`]https?://"""      # fetch("http…") / import("http…")
    r"""|(?:src|href)\s*=\s*["']https?://"""           # <script src="http…"> <link href="http…">
    r"""|url\(\s*["']?https?://"""                     # CSS url(http…)
    r"""|@import\s+["']https?://""",
    re.I)


def test_the_remote_loading_pattern_matches_what_it_is_meant_to_catch():
    for sample in ('fetch("https://x.example/a")', "<script src='http://x/a.js'>", "background:url(https://x/a.png)",
                   '@import "https://x/a.css"', "import('https://x/a.js')"):
        assert _LOADS_REMOTE.search(sample), sample
    for sample in ('fetch("/api/x")', 'xmlns="http://www.w3.org/2000/svg"', "href=\"#top\""):
        assert not _LOADS_REMOTE.search(sample), sample


def test_the_browser_bundle_loads_nothing_from_outside():
    files = [p for p in (PACKAGE / "static").iterdir() if p.suffix in (".js", ".css", ".html")]
    assert {p.name for p in files} >= {"app.js", "app.css"}
    for path in files:
        match = _LOADS_REMOTE.search(path.read_text(encoding="utf-8"))
        assert match is None, (path.name, match and match.group(0))
    # The page the server returns is built in web.py: it must not pull anything remote either.
    assert _LOADS_REMOTE.search((PACKAGE / "web.py").read_text(encoding="utf-8")) is None


def test_the_server_binds_to_the_loopback_address_by_default():
    from telcoladder.web import DEFAULT_HOST

    assert DEFAULT_HOST == "127.0.0.1"


def test_the_application_list_is_read_in_the_page_and_goes_only_to_the_local_api():
    web = REPO / "web" / "src"
    sources = {p.name: p.read_text(encoding="utf-8") for p in
               (web / "components" / "ApplicationsView.tsx", web / "data" / "usePolicy.ts", web / "data" / "apiSource.ts")}
    # read in the page, not by a server-side path
    assert "file.text()" in sources["ApplicationsView.tsx"]
    # the only place the list leaves the page is one relative request to this server's own API
    assert "postForm<AppMapJson & { ready: boolean }>(`/api/${need()}/appmap`" in sources["apiSource.ts"]
    for name, text in sources.items():
        assert re.search(r"https?://", text) is None, name
    # and the server keeps it in memory: policyview never opens, writes or deletes a file
    code = (PACKAGE / "policyview.py").read_text(encoding="utf-8")
    for call in ("open(", "write_text", "write_bytes", "mkdir", "unlink", "shutil"):
        assert call not in code, call
