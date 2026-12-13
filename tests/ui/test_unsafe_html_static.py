"""Static check: the UI has exactly one place that may render raw HTML.

Rule (CLAUDE.md, src/ui/app.py, src/ui/style.py): the only unsafe_allow_html
is `st.markdown(CSS, unsafe_allow_html=True)` in `style.apply_style()`, and
CSS is a string literal or an f-string that reads only names defined in
style.py. Alert, report and chat data never reach HTML.

The source of every module under src/ui is parsed with `ast` (never
imported), so the check also covers code paths no other test runs.
"""

import ast
from pathlib import Path

from ui import style

UI_DIR = Path(style.__file__).parent
STYLE_FILE = UI_DIR / "style.py"


def ui_modules() -> list[tuple[Path, ast.Module]]:
    files = sorted(UI_DIR.rglob("*.py"))
    assert files, f"no Python file found under {UI_DIR}"
    return [(path, ast.parse(path.read_text(encoding="utf-8"), str(path))) for path in files]


def where(path: Path, node: ast.AST) -> str:
    return f"{path.relative_to(UI_DIR.parent.parent)}:{getattr(node, 'lineno', '?')}"


def dotted(node: ast.expr) -> str:
    """'st.markdown' for st.markdown, '' for anything that is not a dotted name."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def unsafe_html_calls(path: Path, tree: ast.Module) -> list[tuple[str, ast.Call]]:
    """Every call that passes, or may pass, unsafe_allow_html with a value other than False.

    Besides the keyword, this catches the flag given positionally
    (`st.markdown(text, True)`) and hidden in *args / **kwargs expansion.
    """
    hits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        streamlit_call = name.split(".")[0] in ("st", "streamlit")
        hit = False
        for keyword in node.keywords:
            if keyword.arg == "unsafe_allow_html":
                value = keyword.value
                hit |= not (isinstance(value, ast.Constant) and value.value is False)
            elif keyword.arg is None:
                # **kwargs could hide the flag: refuse it in any Streamlit call,
                # and any expanded dict that names the flag.
                hit |= streamlit_call or "unsafe_allow_html" in ast.unparse(keyword.value)
        # Positional flag: markdown(body, unsafe_allow_html) / caption(body, unsafe_allow_html),
        # whatever the module or alias prefix.
        hit |= name.split(".")[-1] in ("markdown", "caption") and len(node.args) >= 2
        # *args could hide the flag in any Streamlit call.
        hit |= streamlit_call and any(isinstance(arg, ast.Starred) for arg in node.args)
        if hit:
            hits.append((where(path, node), node))
    return hits


def enclosing_function(tree: ast.Module, target: ast.AST) -> str | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and any(
            child is target for child in ast.walk(node)
        ):
            return node.name
    return None


def test_only_apply_style_uses_unsafe_allow_html() -> None:
    hits = [
        (path, tree, place, call)
        for path, tree in ui_modules()
        for place, call in unsafe_html_calls(path, tree)
    ]
    listing = "\n".join(f"  {place}: {ast.unparse(call)}" for _, _, place, call in hits)
    assert len(hits) == 1, (
        f"expected exactly 1 unsafe_allow_html call, found {len(hits)}:\n{listing}"
    )

    path, tree, place, call = hits[0]
    assert path == STYLE_FILE, f"unsafe_allow_html outside style.py:\n{listing}"
    assert enclosing_function(tree, call) == "apply_style", f"not inside apply_style:\n{listing}"
    assert dotted(call.func) == "st.markdown", f"not st.markdown:\n{listing}"
    assert len(call.args) == 1, f"st.markdown must get only CSS:\n{listing}"
    first = call.args[0]
    assert isinstance(first, ast.Name) and first.id == "CSS", f"argument is not CSS: {place}"
    assert [k.arg for k in call.keywords] == ["unsafe_allow_html"], f"extra keywords: {place}"


def test_css_is_a_single_module_level_string_constant() -> None:
    tree = ast.parse(STYLE_FILE.read_text(encoding="utf-8"), str(STYLE_FILE))
    module_level = [
        node
        for node in tree.body
        if isinstance(node, ast.Assign | ast.AnnAssign)
        and any(
            isinstance(t, ast.Name) and t.id == "CSS"
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target])
        )
    ]
    assert len(module_level) == 1, "CSS must be assigned exactly once at module level"
    value = module_level[0].value
    assert value is not None
    place = where(STYLE_FILE, module_level[0])
    # A string literal, or an f-string (JoinedStr). No .format(), no concatenation,
    # no call that returns the whole stylesheet.
    assert isinstance(value, ast.Constant | ast.JoinedStr), f"CSS is not a literal: {place}"
    if isinstance(value, ast.Constant):
        assert isinstance(value.value, str), f"CSS is not a string: {place}"
    # On origin/dev CSS is an f-string filled from the palette and style helpers.
    # That is safe only while every name it reads is defined in style.py itself,
    # so no alert, report or chat value can ever reach the stylesheet.
    defined = {
        target.id
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    } | {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    loaded = {
        node.id
        for node in ast.walk(value)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }
    assert loaded <= defined, f"CSS reads names not defined in style.py: {loaded - defined}"
    # CSS is bound only once in the whole file (no +=, no nested re-binding).
    stores = [
        where(STYLE_FILE, node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id == "CSS" and isinstance(node.ctx, ast.Store)
    ]
    assert len(stores) == 1, f"CSS is bound more than once: {stores}"
    assert isinstance(style.CSS, str)


def test_style_imports_no_data_module() -> None:
    """style.py may import only streamlit and the standard library (no ui data)."""
    tree = ast.parse(STYLE_FILE.read_text(encoding="utf-8"), str(STYLE_FILE))
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or ".")
    allowed = {"streamlit", "typing", "__future__"}
    assert set(imported) <= allowed, f"unexpected imports in style.py: {set(imported) - allowed}"


def test_no_raw_html_components_in_ui() -> None:
    offenders = []
    for path, tree in ui_modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = dotted(node.func)
                if name.endswith(".html") or name == "html":
                    offenders.append(f"{where(path, node)}: {ast.unparse(node)}")
            elif isinstance(node, ast.Import | ast.ImportFrom):
                module = node.module if isinstance(node, ast.ImportFrom) else ""
                names = [alias.name for alias in node.names]
                # `from streamlit import markdown` would hide the call name from the
                # other checks (st.markdown -> markdown is still caught, an alias is not).
                hidden = module == "streamlit" and any(
                    item in ("markdown", "caption", "html") for item in names
                )
                if hidden or any("components" in item for item in [module or "", *names]):
                    offenders.append(f"{where(path, node)}: {ast.unparse(node)}")
            elif isinstance(node, ast.Attribute) and node.attr == "components":
                offenders.append(f"{where(path, node)}: {ast.unparse(node)}")
    assert not offenders, "raw HTML rendering in the UI:\n" + "\n".join(offenders)
