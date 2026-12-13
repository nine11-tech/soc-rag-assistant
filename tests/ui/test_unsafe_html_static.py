"""Static check: the UI has exactly one place that may render raw HTML.

The only approved call selects one prebuilt stylesheet in style.apply_style().
Alert, report and chat data never reach HTML.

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
    approved = ast.parse(
        'st.markdown(STYLESHEETS.get(theme, STYLESHEETS["dark"]), unsafe_allow_html=True)',
        mode="eval",
    ).body
    assert ast.dump(call) == ast.dump(approved), f"unexpected stylesheet call: {place}"


def test_css_is_a_single_module_level_string_constant() -> None:
    tree = ast.parse(STYLE_FILE.read_text(encoding="utf-8"), str(STYLE_FILE))
    bindings: dict[str, ast.expr | ast.FunctionDef] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                bindings[target.id] = node.value
        elif isinstance(node, ast.FunctionDef):
            bindings[node.name] = node

    checked: set[str] = set()

    def check_binding(name: str, source: ast.AST) -> None:
        if name in checked:
            return
        assert name in bindings, (
            f"non-static stylesheet dependency {name}: {where(STYLE_FILE, source)}"
        )
        binding = bindings[name]
        checked.add(name)
        if isinstance(binding, ast.FunctionDef):
            # These helpers take explicit inputs from the static expressions being checked.
            args = binding.args
            assert not (args.defaults or args.kw_defaults or binding.decorator_list), (
                f"unexpected stylesheet helper signature: {where(STYLE_FILE, binding)}"
            )
            nodes = [node for stmt in binding.body for node in ast.walk(stmt)]
            local_names = {arg.arg for arg in args.posonlyargs + args.args}
        else:
            stores = [
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.Name)
                and node.id == name
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ]
            assert len(stores) == 1, f"{name} must be bound once: {where(STYLE_FILE, binding)}"
            nodes = list(ast.walk(binding))
            local_names = set()
        local_names.update(
            node.id
            for node in nodes
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
        )
        for node in nodes:
            place = where(STYLE_FILE, node)
            if isinstance(node, ast.Call):
                callee = node.func
                if dotted(callee) == "base64.b64encode":
                    continue
                if isinstance(callee, ast.Name):
                    assert isinstance(bindings.get(callee.id), ast.FunctionDef), (
                        f"unexpected stylesheet function: {place}"
                    )
                else:
                    assert isinstance(callee, ast.Attribute) and callee.attr in {
                        "append",
                        "decode",
                        "encode",
                        "format",
                        "items",
                        "join",
                    }, f"unexpected stylesheet call: {place}"
            elif isinstance(node, ast.Attribute):
                assert dotted(node) == "base64.b64encode" or node.attr in {
                    "append",
                    "decode",
                    "encode",
                    "format",
                    "items",
                    "join",
                }, f"unexpected stylesheet attribute: {place}"
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id == "base64":
                    # Only the encoder may reference the module.
                    assert all(
                        isinstance(parent, ast.Attribute) and dotted(parent) == "base64.b64encode"
                        for parent in nodes
                        if node in ast.iter_child_nodes(parent)
                    ), f"unexpected base64 use: {place}"
                elif node.id not in local_names:
                    check_binding(node.id, node)
            else:
                assert isinstance(
                    node,
                    (
                        ast.Assign,
                        ast.Expr,
                        ast.For,
                        ast.Return,
                        ast.BinOp,
                        ast.Add,
                        ast.Compare,
                        ast.Eq,
                        ast.IfExp,
                        ast.Constant,
                        ast.JoinedStr,
                        ast.FormattedValue,
                        ast.Subscript,
                        ast.Dict,
                        ast.DictComp,
                        ast.GeneratorExp,
                        ast.comprehension,
                        ast.List,
                        ast.Tuple,
                        ast.Name,
                        ast.Load,
                        ast.Store,
                    ),
                ), f"unexpected stylesheet syntax: {place}"

    for name in ("CSS", "STYLESHEETS"):
        check_binding(name, tree)
    assert isinstance(style.CSS, str)
    assert set(style.STYLESHEETS) == {"dark", "light"}
    assert all(isinstance(sheet, str) for sheet in style.STYLESHEETS.values())


def test_style_imports_no_data_module() -> None:
    offenders = []
    for path, tree in ui_modules():
        # base64 is used only to inline bundled icons as data URIs in CSS.
        allowed = {"streamlit", "typing", "__future__", "base64"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported = {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported = {node.module or "."}
            else:
                continue
            forbidden = imported - allowed if path == STYLE_FILE else imported & {"base64"}
            if forbidden:
                offenders.append(f"{where(path, node)}: {sorted(forbidden)}")
    assert not offenders, "unexpected UI imports:\n" + "\n".join(offenders)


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
