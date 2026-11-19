#!/usr/bin/env python3
"""Independent reference for Darwood's engine (ADR-0028): the words a reader sees on a page,
in order, found with Python's own HTML parser (html.parser), not NOVA's code.

    webref.py <file.html> <file.page>    compare the page's words with the reference's

Prints IDENTICAL or the first difference. Scripts, styles and the head are not shown; nor
are elements hidden with the `hidden` attribute or `display:none` / `visibility:hidden`
(inline, or by a simple `.class`, `#id` or tag rule in a <style> element). Form fields'
values and alt texts are not words of the page text, so both sides leave them out."""
import html.parser
import re
import sys

HIDDEN_TAGS = {"script", "style", "template", "svg", "math", "head", "object", "embed", "canvas",
               "audio", "video", "map", "dialog", "noembed", "datalist", "title", "textarea",
               "select", "option", "button", "iframe"}
VOID = {"br", "img", "input", "hr", "meta", "link", "base", "area", "col", "embed", "source", "track", "wbr", "param", "keygen"}
INLINE = {"b", "i", "em", "strong", "a", "code", "span", "font", "u", "small", "big", "q", "cite", "tt", "kbd", "samp", "var", "sub", "sup", "s", "strike", "mark", "abbr", "label", "time"}
HIDE = re.compile(r"(display\s*:\s*none|visibility\s*:\s*hidden)", re.I)


class Ref(html.parser.HTMLParser):
    def __init__(self, css):
        super().__init__(convert_charrefs=True)
        self.stack, self.words, self.css = [], [], css

    def hidden(self, tag, attrs):
        a = dict(attrs)
        if tag in HIDDEN_TAGS or "hidden" in a or HIDE.search(a.get("style") or ""):
            return True
        classes = (a.get("class") or "").split()
        return tag in self.css["tags"] or (a.get("id") in self.css["ids"]) or any(c in self.css["classes"] for c in classes)

    def handle_starttag(self, tag, attrs):
        if tag not in INLINE:
            self.words.append(" ")
        if tag in VOID:
            return
        self.stack.append((tag, self.hidden(tag, attrs)))

    def handle_endtag(self, tag):
        if tag not in INLINE:
            self.words.append(" ")
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                if tag not in INLINE:
                    del self.stack[i:]
                else:
                    del self.stack[i]
                return

    def handle_data(self, data):
        if any(h for _, h in self.stack):
            return
        self.words.append(data)


def css_rules(text):
    rules = {"tags": set(), "classes": set(), "ids": set()}
    for block in re.findall(r"<style[^>]*>(.*?)</style>", text, re.S | re.I):
        block = re.sub(r"/\*.*?\*/", "", block, flags=re.S)
        block = re.sub(r"@[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", block)
        for sel, decl in re.findall(r"([^{}]+)\{([^}]*)\}", block):
            if not HIDE.search(decl):
                continue
            for one in sel.split(","):
                one = one.strip()
                if not one or re.search(r"[\s:\[>+~*]", one):
                    continue
                if one.startswith("."):
                    rules["classes"].add(one[1:])
                elif one.startswith("#"):
                    rules["ids"].add(one[1:])
                elif "." not in one and one.lower() not in ("html", "body"):
                    rules["tags"].add(one.lower())
    return rules


def page_words(page):
    text = []
    for line in page.split("\n"):
        f = line.split("\t")
        if f[0] == "T":
            text.append(f[3])
        elif f[0] in ("P", "LI", "H", "ROW", "PRE", "QUOTE", "BR", "IMG", "HR"):
            text.append(" ")
    # Darwood's own markers: table cell separators, [descriptions] of pictures, buttons and
    # frames, and the quotation marks it puts around <q>.
    t = re.sub(r"\[[^\]]*\]", " ", "".join(text))
    return [w for w in t.split() if w != "|"]


def main():
    raw = open(sys.argv[1], "rb").read()
    m = re.search(rb"charset=[\"']?([A-Za-z0-9_-]+)", raw[:4096])
    enc = (m.group(1).decode() if m else "utf-8").lower()
    text = raw.decode("cp1252" if enc in ("iso-8859-1", "latin1", "windows-1252") else "utf-8", "replace")
    r = Ref(css_rules(text))
    r.feed(text)
    # The same bracket rule on both sides (page text can hold brackets too).
    want = re.sub(r"\[[^\]]*\]", " ", "".join(r.words).replace("\xa0", " ")).split()
    want = [w for w in want if w != "|"]
    got = page_words(open(sys.argv[2], encoding="utf-8").read())
    if got == want:
        print(f"IDENTICAL ({len(got)} words)")
        return 0
    i = next((k for k in range(min(len(got), len(want))) if got[k] != want[k]), min(len(got), len(want)))
    print(f"DIFFERENT at word {i}: darwood {got[i:i + 6]} reference {want[i:i + 6]}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
