"""Section 3.9 of the write-up (how the lemmas add up for the non-interactive protocol): inserts docgen/fs_section.md after section 3.8."""
import re, sys
root = sys.argv[1]; text = open(root + "/research/foldlog/docgen/fs_section.md").read()
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--FS-->\n" + text + "<!--/FS-->\n\n"
if "<!--/FS-->" in s: s = re.sub(r"<!--FS-->.*?<!--/FS-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "<!--/SHARE-->\n\n"; assert s.count(anchor) == 1, "run share_section.py first"
    s = s.replace(anchor, anchor + block)
open(p, "w").write(s); print("section 3.9 written (%d lines)" % text.count("\n"))
