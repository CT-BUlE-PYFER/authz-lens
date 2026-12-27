"""Core analysis: authorization-gate detection for WordPress plugin code.

Four rules are implemented:

AUTHZ_NO_GATE         state-changing AJAX / admin-post handler with no
                      authorization check at all (no capability, no nonce).
AUTHZ_NONCE_ONLY      handler that verifies a nonce but never checks a
                      capability. A nonce proves *intent*, not *permission*.
AUTHZ_ROLE_CONFUSION  current_user_can()/user_can() called with a role name
                      ("subscriber", "administrator", ...) instead of a
                      capability name. Roles are not capabilities.
REDIRECT_NO_EXIT      header('Location: ...') / wp_redirect() not followed by
                      exit/die/return, so the request keeps executing.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .tokenizer import Token, tokenize, unquote

ROLE_NAMES = {
    "administrator", "editor", "author", "contributor", "subscriber",
    "super_admin", "super-admin", "shop_manager", "shop_worker", "customer",
    "shop_customer", "subscriber+", "admin",
}

CAP_FUNCS = {"current_user_can", "user_can", "is_super_admin"}
NONCE_FUNCS = {"wp_verify_nonce", "check_ajax_referer", "check_admin_referer"}
# wp_create_nonce just *creates* a nonce - it is not a check.
NONCE_FUNC_PREFIXES = ("wp_verify_nonce", "check_ajax_referer", "check_admin_referer")

SINK_CATEGORIES: Dict[str, Tuple[str, ...]] = {
    "option": ("update_option", "add_option", "delete_option",
               "update_site_option", "delete_site_option", "add_site_option"),
    "meta": ("update_post_meta", "add_post_meta", "delete_post_meta",
             "update_user_meta", "add_user_meta", "delete_user_meta",
             "update_term_meta", "update_comment_meta"),
    "content": ("wp_insert_post", "wp_update_post", "wp_delete_post",
                "wp_update_post", "wp_update_user", "wp_delete_user",
                "wp_set_password", "set_user_role", "wp_create_user",
                "wp_set_post_terms", "wp_set_object_terms"),
    "transient": ("set_transient", "delete_transient", "set_site_transient"),
    "file": ("file_put_contents", "unlink", "move_uploaded_file", "copy",
             "rename", "mkdir", "rmdir", "fopen", "wp_handle_upload"),
    "exec": ("shell_exec", "exec", "system", "passthru", "popen", "eval",
             "assert", "extract"),
    "db": ("update_option",),  # placeholder replaced below
}
SINK_NAME_MAP: Dict[str, str] = {}
for _cat, _names in SINK_CATEGORIES.items():
    if _cat == "db":
        continue
    for _n in _names:
        SINK_NAME_MAP[_n] = _cat

WPDB_METHODS = {"query", "insert", "update", "delete", "replace"}
SQL_WRITE_RE = re.compile(r"\b(INSERT|UPDATE|DELETE|TRUNCATE|REPLACE|DROP)\b", re.I)

AUTHZ_RULES = ("AUTHZ_NO_GATE", "AUTHZ_NONCE_ONLY", "AUTHZ_ROLE_CONFUSION")
REDIRECT_RULE = "REDIRECT_NO_EXIT"

SKIP_EXT = {".min.js"}


# ---------------------------------------------------------------------------
# token helpers
# ---------------------------------------------------------------------------

def _match(toks: Sequence[Token], i: int) -> int:
    """Given index i of an opening bracket, return matching close index."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    op = toks[i].text
    close = pairs.get(op)
    if not close:
        return -1
    depth = 0
    for k in range(i, len(toks)):
        t = toks[k].text
        if t == op:
            depth += 1
        elif t == close:
            depth -= 1
            if depth == 0:
                return k
    return -1


def _split_args(toks: Sequence[Token], lp: int, rp: int) -> List[Tuple[int, int]]:
    args: List[Tuple[int, int]] = []
    depth = 0
    start = lp + 1
    for k in range(lp + 1, rp):
        t = toks[k].text
        if t in "([{":
            depth += 1
        elif t in ")]}":
            depth -= 1
        elif t == "," and depth == 0:
            args.append((start, k))
            start = k + 1
    if start < rp:
        args.append((start, rp))
    return args


def _single_str(toks: Sequence[Token], span: Tuple[int, int]) -> Optional[str]:
    s, e = span
    if e - s == 1 and toks[s].kind == "str":
        return unquote(toks[s].text)
    return None


def _call_arg_str(toks: Sequence[Token], lp: int, idx: int = 0) -> Optional[str]:
    rp = _match(toks, lp)
    if rp < 0:
        return None
    args = _split_args(toks, lp, rp)
    if idx < len(args):
        return _single_str(toks, args[idx])
    return None


# ---------------------------------------------------------------------------
# structures
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    plugin: str
    file: str
    line: int
    rule: str
    hook: str = ""
    handler: str = ""
    access: str = ""            # public | subscriber | unknown
    sinks: List[str] = field(default_factory=list)
    gates: List[str] = field(default_factory=list)
    snippet: str = ""
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "plugin": self.plugin, "file": self.file, "line": self.line,
            "rule": self.rule, "hook": self.hook, "handler": self.handler,
            "access": self.access, "sinks": self.sinks, "gates": self.gates,
            "snippet": self.snippet, "note": self.note,
        }


@dataclass
class FileInfo:
    rel: str
    toks: List[Token]


@dataclass
class FuncBody:
    rel: str
    name: str
    bs: int   # index of '{'
    be: int   # index of matching '}'
    line: int


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------

def _find_functions(fi: FileInfo) -> List[FuncBody]:
    toks = fi.toks
    out: List[FuncBody] = []
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        if t.kind == "id" and t.text.lower() == "function":
            j = i + 1
            if j < n and toks[j].text == "&":
                j += 1
            name = None
            if j < n and toks[j].kind == "id":
                name = toks[j].text
                j += 1
            if j < n and toks[j].text == "(":
                rp = _match(toks, j)
                if rp > 0:
                    k = rp + 1
                    # closure "use (...)"
                    if (k + 1 < n and toks[k].kind == "id"
                            and toks[k].text.lower() == "use"
                            and toks[k + 1].text == "("):
                        rp2 = _match(toks, k + 1)
                        if rp2 > 0:
                            k = rp2 + 1
                    # skip return type / attributes until '{'
                    guard = 0
                    while k < n and toks[k].text != "{" and guard < 40:
                        if toks[k].text == ";":
                            k = -1
                            break
                        k += 1
                        guard += 1
                    if k > 0 and k < n and toks[k].text == "{":
                        be = _match(toks, k)
                        if be > 0 and name:
                            out.append(FuncBody(fi.rel, name, k, be, t.line))
                            i = be + 1
                            continue
        i += 1
    return out


@dataclass
class HookReg:
    hook: str
    access: str                 # public | subscriber
    kind: str                   # func | method | closure
    target: str                 # function/method name or ""
    rel: str                    # file (for closure body)
    bs: int = -1
    be: int = -1
    line: int = 0


def _classify_hook(hook: str) -> Optional[str]:
    h = hook.lower()
    if h.startswith("wp_ajax_nopriv_"):
        return "public"
    if h.startswith("wp_ajax_"):
        return "subscriber"
    if h.startswith("admin_post_nopriv_"):
        return "public"
    if h.startswith("admin_post_"):
        return "subscriber"
    return None


def _parse_callback(toks: Sequence[Token], span: Tuple[int, int],
                    rel: str) -> Optional[Tuple[str, str, int, int]]:
    """Return (kind, target, bs, be) for a callback argument span."""
    s, e = span
    if e <= s:
        return None
    first = toks[s]
    # plain function name
    if e - s == 1 and first.kind == "str":
        name = unquote(first.text)
        return ("func", name.split("::")[-1], -1, -1)
    # array( ... ) or [ ... ]
    if first.text.lower() == "array" and s + 1 < e and toks[s + 1].text == "(":
        rp = _match(toks, s + 1)
        if rp > 0:
            strs = [unquote(toks[k].text) for k in range(s + 2, rp)
                    if toks[k].kind == "str"]
            if strs:
                return ("method", strs[-1].split("::")[-1], -1, -1)
    if first.text == "[":
        rp = _match(toks, s)
        if rp > 0:
            strs = [unquote(toks[k].text) for k in range(s + 1, rp)
                    if toks[k].kind == "str"]
            if strs:
                return ("method", strs[-1].split("::")[-1], -1, -1)
    # closure: function (...) use (...) { ... }
    if first.kind == "id" and first.text.lower() in ("function", "static", "fn"):
        k = s
        while k < e and toks[k].text != "(" and toks[k].text != "{":
            k += 1
        if k < e and toks[k].text == "(":
            rp = _match(toks, k)
            if rp > 0:
                if first.text.lower() == "fn" and toks[rp + 1].text == "=>":
                    # arrow function: body is expression up to span end
                    return ("closure", "", rp + 2, e)
                k = rp + 1
        if k < e and toks[k].text == "use":
            if k + 1 < e and toks[k + 1].text == "(":
                rp2 = _match(toks, k + 1)
                if rp2 > 0:
                    k = rp2 + 1
        while k < e and toks[k].text != "{":
            k += 1
        if k < e and toks[k].text == "{":
            be = _match(toks, k)
            if be > 0:
                return ("closure", "", k, min(be, e - 1))
    return None


def _parse_hooks(fi: FileInfo) -> List[HookReg]:
    toks = fi.toks
    out: List[HookReg] = []
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        if t.kind == "id" and t.text.lower() in ("add_action", "add_filter") \
                and i + 1 < n and toks[i + 1].text == "(":
            rp = _match(toks, i + 1)
            if rp < 0:
                i += 1
                continue
            args = _split_args(toks, i + 1, rp)
            if len(args) >= 2:
                hook = _single_str(toks, args[0])
                if hook:
                    access = _classify_hook(hook)
                    if access:
                        cb = _parse_callback(toks, args[1], fi.rel)
                        if cb:
                            kind, target, bs, be = cb
                            out.append(HookReg(hook, access, kind, target,
                                               fi.rel, bs, be, t.line))
        i += 1
    return out


# ---------------------------------------------------------------------------
# body analysis
# ---------------------------------------------------------------------------

def _body_features(toks: Sequence[Token], bs: int, be: int) -> dict:
    caps: set = set()
    nonce: set = set()
    role_confusion = False
    cap_dynamic = False
    logged_in = False
    sinks: List[str] = []
    sink_cats: set = set()
    redirects: List[Tuple[int, int]] = []  # (line, rp) call close index
    roles_access = False
    uses_input = False
    has_call_names: set = set()

    # pre-pass: variables that hold a role name (assigned from ->roles or
    # from a *role* helper) - used to spot role-as-capability confusion when
    # the capability argument is a variable.
    role_vars: set = set()
    for k in range(bs + 1, min(be - 2, len(toks))):
        if toks[k].kind == "var" and toks[k + 1].text == "=" \
                and toks[k + 2].text != "=":
            j = k + 2
            end = min(be, k + 48)
            while j < end and toks[j].text != ";":
                j += 1
            rhs = " ".join(x.text.lower() for x in toks[k + 2:j])
            if "roles" in rhs or "role" in rhs:
                role_vars.add(toks[k].text.lower())

    k = bs + 1
    while k < be:
        t = toks[k]
        if t.kind == "var":
            low = t.text.lower()
            if low in ("$_post", "$_get", "$_request", "$_cookie", "$_files"):
                uses_input = True
            if t.text == "$wpdb" and k + 3 < be and toks[k + 1].text == "->" \
                    and toks[k + 2].kind == "id":
                meth = toks[k + 2].text.lower()
                if meth in WPDB_METHODS and k + 3 < be and toks[k + 3].text == "(":
                    rp = _match(toks, k + 3)
                    if rp > 0:
                        argtxt = " ".join(x.text for x in toks[k + 4:rp])
                        if meth == "query" and SQL_WRITE_RE.search(argtxt):
                            sinks.append("$wpdb->query(write)")
                            sink_cats.add("db")
                        elif meth != "query":
                            sinks.append("$wpdb->" + meth)
                            sink_cats.add("db")
            k += 1
            continue
        if t.kind == "id":
            name = t.text
            low = name.lower()
            if low in ("current_user_can", "user_can") and k + 1 < be and toks[k + 1].text == "(":
                rp = _match(toks, k + 1)
                if rp > 0:
                    args = _split_args(toks, k + 1, rp)
                    if low == "user_can" and len(args) >= 2:
                        caparg = args[1]
                    elif args:
                        caparg = args[0]
                    else:
                        caparg = None
                    if caparg:
                        sval = _single_str(toks, caparg)
                        if sval is not None:
                            if sval.lower() in ROLE_NAMES:
                                role_confusion = True
                            else:
                                caps.add(sval)
                        elif (caparg[1] - caparg[0] == 1
                              and toks[caparg[0]].kind == "var"
                              and (toks[caparg[0]].text.lower() in role_vars
                                   or "role" in toks[caparg[0]].text.lower())):
                            role_confusion = True
                        else:
                            cap_dynamic = True
                k += 1
                continue
            if low == "is_super_admin":
                caps.add("is_super_admin")
            elif low == "is_user_logged_in":
                logged_in = True
            elif low in NONCE_FUNCS:
                nonce.add(low)
            elif low == "header" and k + 1 < be and toks[k + 1].text == "(":
                rp = _match(toks, k + 1)
                if rp > 0:
                    argtxt = " ".join(x.text for x in toks[k + 2:rp])
                    if re.search(r"location", argtxt, re.I):
                        redirects.append((t.line, rp))
            elif low in ("wp_redirect", "wp_safe_redirect") and k + 1 < be and toks[k + 1].text == "(":
                rp = _match(toks, k + 1)
                if rp > 0:
                    redirects.append((t.line, rp))
            elif low in SINK_NAME_MAP:
                sinks.append(name)
                sink_cats.add(SINK_NAME_MAP[low])
            else:
                has_call_names.add(low)
            # $wpdb->roles detection (get_userdata()->roles)
        if t.kind == "id" and t.text == "roles":
            roles_access = True
        k += 1

    return {
        "caps": caps, "nonce": nonce, "role_confusion": role_confusion,
        "cap_dynamic": cap_dynamic, "logged_in": logged_in,
        "sinks": sinks, "sink_cats": sink_cats, "redirects": redirects,
        "roles_access": roles_access, "uses_input": uses_input,
        "calls": has_call_names,
    }


def _snippet(toks: Sequence[Token], bs: int, be: int, limit: int = 34) -> str:
    body = toks[bs:min(be + 1, bs + limit + 1)]
    txt = " ".join(x.text for x in body)
    txt = re.sub(r"\s+", " ", txt)
    if be - bs > limit:
        txt += " ..."
    return txt[:400]


def _redirect_no_exit(fi: FileInfo) -> List[Tuple[int, str]]:
    toks = fi.toks
    out: List[Tuple[int, str]] = []
    n = len(toks)
    for k in range(n):
        t = toks[k]
        rp = -1
        if t.kind == "id" and t.text.lower() == "header" and k + 1 < n and toks[k + 1].text == "(":
            rp = _match(toks, k + 1)
            if rp > 0:
                argtxt = " ".join(x.text for x in toks[k + 2:rp])
                if not re.search(r"location", argtxt, re.I):
                    rp = -1
        elif t.kind == "id" and t.text.lower() in ("wp_redirect", "wp_safe_redirect") \
                and k + 1 < n and toks[k + 1].text == "(":
            rp = _match(toks, k + 1)
        if rp <= 0:
            continue
        j = rp + 1
        if j < n and toks[j].text == ";":
            j += 1
        nxt = toks[j].text.lower() if j < n else ""
        if nxt in ("exit", "die", "return"):
            continue
        if nxt == "}":
            # statement is last in a block. If that block is a function/class
            # body and immediately followed by nothing meaningful, execution
            # still continues after the redirect returns to the caller.
            pass
        snippet = " ".join(x.text for x in toks[k:min(n, rp + 6)])[:200]
        out.append((t.line, snippet))
    return out


# ---------------------------------------------------------------------------
# plugin scan
# ---------------------------------------------------------------------------

VENDOR_DIRS = {"vendor", "node_modules", "freemius", ".git"}


def iter_php_files(plugin_dir: str, exclude_vendor: bool = True) -> Iterable[str]:
    for root, dirs, files in os.walk(plugin_dir):
        if exclude_vendor:
            parts = {p.lower() for p in root.replace("\\", "/").split("/")}
            if parts & VENDOR_DIRS or "freemius" in root.lower():
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d.lower() not in VENDOR_DIRS]
        for fn in files:
            if fn.lower().endswith(".php"):
                yield os.path.join(root, fn)


_FAST_FILTER = re.compile(
    r"wp_ajax|admin_post|add_action|add_filter|wp_redirect|wp_safe_redirect|header\s*\(",
    re.I,
)


def _read(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return ""
    if b"\x00" in raw[:4096]:
        return ""
    return raw.decode("utf-8", errors="ignore")


def scan_plugin(plugin_dir: str, plugin_name: Optional[str] = None) -> Tuple[List[Finding], dict]:
    plugin_name = plugin_name or os.path.basename(plugin_dir.rstrip("\\/"))
    findings: List[Finding] = []
    stats = {"plugin": plugin_name, "php_files": 0, "files_scanned": 0,
             "handlers": 0, "guarded": 0, "hits": 0}

    infos: List[FileInfo] = []
    for path in iter_php_files(plugin_dir):
        stats["php_files"] += 1
        src = _read(path)
        if not src or not _FAST_FILTER.search(src):
            continue
        rel = os.path.relpath(path, plugin_dir)
        toks = tokenize(src)
        stats["files_scanned"] += 1
        infos.append(FileInfo(rel, toks))

    # per-file index: funcs + hooks
    all_bodies: Dict[str, List[FuncBody]] = {}
    hooks: List[HookReg] = []
    for fi in infos:
        for fb in _find_functions(fi):
            all_bodies.setdefault(fb.name.lower(), []).append(fb)
        hooks.extend(_parse_hooks(fi))

    tokmap = {fi.rel: fi.toks for fi in infos}

    # guard function sets (one level of indirection)
    guard_cap: set = set()
    guard_nonce: set = set()
    for name, bodies in all_bodies.items():
        for fb in bodies:
            f = _body_features(tokmap[fb.rel], fb.bs, fb.be)
            if f["caps"] or f["cap_dynamic"] or f["role_confusion"]:
                guard_cap.add(name)
            if f["nonce"]:
                guard_nonce.add(name)

    # ---- handler verdicts -------------------------------------------
    for h in hooks:
        stats["handlers"] += 1
        bodies: List[Tuple[str, int, int]] = []
        if h.kind == "closure":
            bodies.append((h.rel, h.bs, h.be))
        else:
            for fb in all_bodies.get(h.target.lower(), []):
                bodies.append((fb.rel, fb.bs, fb.be))
        for rel, bs, be in bodies:
            toks = tokmap[rel]
            if bs < 0 or be < 0 or be >= len(toks):
                continue
            f = _body_features(toks, bs, be)
            if not f["sinks"]:
                continue
            ind_cap = bool(f["calls"] & guard_cap)
            ind_nonce = bool(f["calls"] & guard_nonce)
            has_cap = bool(f["caps"]) or f["cap_dynamic"] or ind_cap
            has_nonce = bool(f["nonce"]) or ind_nonce

            gates = []
            if f["caps"]:
                gates.append("cap:" + ",".join(sorted(f["caps"])))
            if f["cap_dynamic"]:
                gates.append("cap:$dynamic")
            if ind_cap:
                gates.append("cap:via helper")
            if f["role_confusion"]:
                gates.append("role-as-cap")
            if f["nonce"]:
                gates.append("nonce:" + ",".join(sorted(f["nonce"])))
            if ind_nonce:
                gates.append("nonce:via helper")
            if f["logged_in"]:
                gates.append("is_user_logged_in")

            if has_cap:
                stats["guarded"] += 1
                continue

            rule = None
            if f["role_confusion"]:
                rule = "AUTHZ_ROLE_CONFUSION"
            elif has_nonce:
                rule = "AUTHZ_NONCE_ONLY"
            else:
                rule = "AUTHZ_NO_GATE"

            sev_seed = "public" if h.access == "public" else "subscriber"
            findings.append(Finding(
                plugin=plugin_name, file=rel, line=h.line, rule=rule,
                hook=h.hook, handler=(h.target or "(closure)"), access=h.access,
                sinks=sorted(set(f["sinks"])), gates=gates,
                snippet=_snippet(toks, bs, be),
                note=sev_seed,
            ))
            stats["hits"] += 1

    # ---- redirect without exit --------------------------------------
    for fi in infos:
        for line, snip in _redirect_no_exit(fi):
            findings.append(Finding(
                plugin=plugin_name, file=fi.rel, line=line, rule=REDIRECT_RULE,
                snippet=snip, note="redirect without exit/die/return",
            ))
            stats["hits"] += 1

    return findings, stats