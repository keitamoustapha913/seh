"""Display-only reflow. No text is removed or used as controller input.

Positions are mapped to the unwrapped, already sanitized document, so a resize
cannot turn a visual offset into a different review subject.
"""
from bisect import bisect_right
from dataclasses import dataclass
import re
from prompt_toolkit.utils import get_cwidth


@dataclass(frozen=True)
class Reflow:
    text: str
    offsets: tuple = ()  # raw positions before inserted display-only breaks
    ends: tuple = ()     # cumulative inserted character counts
    visual_starts: tuple = ()

    def visual(self, raw):
        n=bisect_right(self.offsets,raw)
        return raw+(self.ends[n-1] if n else 0)

    def raw(self, visual):
        n=bisect_right(self.visual_starts,visual)
        if not n:return visual
        start=self.visual_starts[n-1]
        length=self.ends[n-1]-(self.ends[n-2] if n>1 else 0)
        if visual<start+length:return self.offsets[n-1]
        return visual-self.ends[n-1]


def reflow(text, width):
    """Wrap at word boundaries when possible; retain all input characters.

    Untrusted quote continuations retain the quote marker, even for a long
    unbroken word. Exact source remains available in the underlying record.
    """
    width=max(8,width)
    pieces=[];offsets=[];ends=[];starts=[];extra=0;pos=0
    for line in text.splitlines(keepends=True):
        content=line[:-1] if line.endswith('\n') else line
        newline=line.endswith('\n')
        if get_cwidth(content)<=width:
            pieces.append(line);pos+=len(line);continue
        prefix='│ ' if content.startswith('│ ') else '  '
        col=0;start=pos
        def brk():
            nonlocal col,extra
            value='\n'+prefix
            offsets.append(pos);starts.append(pos+extra);extra+=len(value);ends.append(extra)
            pieces.append(value);col=get_cwidth(prefix)
        for match in re.finditer(r'\s+|\S+',content):
            token=match.group();n=get_cwidth(token)
            if not token.isspace() and col>get_cwidth(prefix) and col+n>width and n<=width-get_cwidth(prefix):brk()
            if col+n<=width:
                pieces.append(token);pos+=len(token);col+=n
            else:
                for c in token:
                    w=get_cwidth(c)
                    if col+w>width:brk()
                    pieces.append(c);pos+=1;col+=w
        assert pos==start+len(content)
        if newline:pieces.append('\n');pos+=1
    return Reflow(''.join(pieces),tuple(offsets),tuple(ends),tuple(starts))


def fit(text,width):
    """Single-line chrome only; never truncate reviewed body content."""
    if get_cwidth(text)<=width:return text
    out=[];n=0
    for c in text:
        w=get_cwidth(c)
        if n+w>max(0,width-1):break
        out.append(c);n+=w
    return ''.join(out)+'…'
