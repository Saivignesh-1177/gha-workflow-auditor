"""Read a workflow quickly and keep the line each value came from.

PyYAML ships two readers. The one written in Python spent most of this tool's run time; the compiled one (libyaml) gives
the same tree many times faster. Where PyYAML was built without it, the Python reader is used and only the speed differs.
"""
import yaml

_Base = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_T = "tag:yaml.org,2002:"
_STR, _MAP, _SEQ, _MERGE = _T + "str", _T + "map", _T + "seq", _T + "merge"


class Map(dict):
    """A dict that knows where its values start: at[key] = (line, True when the text begins on the next line)."""
    __slots__ = ("at",)


class Seq(list):
    __slots__ = ("at",)


def _spot(node):
    return node.start_mark.line + 1, node.id == "scalar" and node.style in ("|", ">")


def load(raw: str):
    try:
        return _load(_Base, raw)
    except yaml.YAMLError:
        # The two readers differ on a few odd inputs, e.g. "\\uD800". What one refuses, the other gets to try, so a
        # file is never skipped only because the faster reader is stricter.
        if _Base is yaml.SafeLoader:
            raise
        return _load(yaml.SafeLoader, raw)


def _load(reader, raw):
    loader = reader(raw)
    try:
        node = loader.get_single_node()
        return None if node is None else _build(loader, node, {})
    finally:
        loader.dispose()


def _build(loader, node, seen):
    tag = node.tag
    if tag == _STR:
        return node.value
    known = seen.get(id(node))   # an alias points at the node it repeats, and may point at its own parent
    if known is not None:
        return known
    if tag == _MAP and node.id == "mapping":
        out = seen[id(node)] = Map()
        out.at = {}
        if any(k.tag == _MERGE for k, _ in node.value):
            loader.flatten_mapping(node)
        for k, v in node.value:
            key = k.value if k.tag == _STR else loader.construct_object(k, deep=True)
            try:
                out[key] = _build(loader, v, seen)
            except TypeError:
                raise yaml.constructor.ConstructorError(None, None, "found unhashable key", k.start_mark) from None
            out.at[key] = _spot(v)
        return out
    if tag == _SEQ and node.id == "sequence":
        out = seen[id(node)] = Seq()
        out.at = []
        for v in node.value:
            out.append(_build(loader, v, seen))
            out.at.append(_spot(v))
        return out
    return loader.construct_object(node, deep=True)


def line_of(holder, key, offset: int = 0) -> int:
    """The line of holder[key], or of the character at `offset` inside it. 1 when the position is not known."""
    at = getattr(holder, "at", None)
    if at is None:
        return 1
    try:
        line, below = at[key]
    except (KeyError, IndexError, TypeError):
        return 1
    if not below:
        return line
    text = holder[key]
    return line + 1 + (text.count("\n", 0, offset) if isinstance(text, str) else 0)
