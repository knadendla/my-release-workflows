"""Markdown <-> Atlassian Document Format (Jira's rich text), for the subset the stories use:
headings, paragraphs, bullet and numbered lists, tables, code blocks, links, `code` and **bold**."""
import re

INLINE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)|`([^`]+)`|\*\*([^*]+)\*\*")


def inline(text: str) -> list[dict]:
    out, pos = [], 0
    for m in INLINE.finditer(text):
        if m.start() > pos:
            out.append({"type": "text", "text": text[pos:m.start()]})
        if m.group(1):
            label = m.group(1).strip("`")
            out.append({"type": "text", "text": label, "marks": [{"type": "link", "attrs": {"href": m.group(2)}}]
                        + ([{"type": "code"}] if m.group(1).startswith("`") else [])})
        elif m.group(3):
            out.append({"type": "text", "text": m.group(3), "marks": [{"type": "code"}]})
        else:
            out.append({"type": "text", "text": m.group(4), "marks": [{"type": "strong"}]})
        pos = m.end()
    if pos < len(text):
        out.append({"type": "text", "text": text[pos:]})
    return [n for n in out if n["text"]] or [{"type": "text", "text": " "}]


def para(text):
    return {"type": "paragraph", "content": inline(text)}


def md_to_adf(md: str) -> dict:
    blocks, lines, i = [], md.splitlines(), 0
    buf = []

    def flush():
        if buf:
            blocks.append(para(" ".join(s.strip() for s in buf)))
            buf.clear()

    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            flush()
            lang, code = line[3:].strip() or None, []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                code.append(lines[i]); i += 1
            node = {"type": "codeBlock", "content": [{"type": "text", "text": "\n".join(code) or " "}]}
            if lang:
                node["attrs"] = {"language": lang}
            blocks.append(node)
        elif line.startswith("<!--"):
            flush()
        elif m := re.match(r"^(#{1,6})\s+(.*)", line):
            flush()
            blocks.append({"type": "heading", "attrs": {"level": min(len(m.group(1)) + 1, 6)},
                           "content": inline(m.group(2))})
        elif line.startswith("|"):
            flush()
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            i -= 1
            width = max(len(r) for r in rows)
            blocks.append({"type": "table", "content": [
                {"type": "tableRow", "content": [
                    {"type": "tableHeader" if n == 0 else "tableCell",
                     "content": [para(r[c] if c < len(r) else "")]} for c in range(width)]}
                for n, r in enumerate(rows)]})
        elif re.match(r"^\s*([-*]|\d+\.)\s+", line):
            flush()
            ordered = bool(re.match(r"^\s*\d+\.", line))
            items = []
            while i < len(lines) and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                text = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i])
                i += 1
                while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() \
                        and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                    text += " " + lines[i].strip(); i += 1
                items.append({"type": "listItem", "content": [para(text)]})
            i -= 1
            blocks.append({"type": "orderedList" if ordered else "bulletList", "content": items})
        elif not line.strip():
            flush()
        else:
            buf.append(line.rstrip("  ").rstrip())
            if line.endswith("  "):
                flush()
        i += 1
    flush()
    return {"type": "doc", "version": 1, "content": blocks}
