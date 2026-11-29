"""Alpine (apk) package version comparison, following apk-tools' rules.

A version is  <digits>(.<digits>)*[letter](_<suffix>[digits])*[~<hash>][-r<digits>], e.g. 1.2.3a_rc1-r2.
Ordering, part by part:
  - numbers: the first numerically; later ones numerically too, unless either starts with 0, then as decimal
    fractions, digit by digit (1.02 < 1.1, 1.010 > 1.01); a version with more number parts is newer (1.2.1 > 1.2)
  - a letter after the numbers is newer than none (1.2a > 1.2)
  - suffixes: _alpha < _beta < _pre < _rc < (no suffix) < _cvs < _svn < _git < _hg < _p, then their number
  - the ~hash part is ignored, then the -r revision (none = r0)
Versions that do not match this form are compared as plain strings (and `valid()` is False for them).
Checked against `apk version -t` on Alpine 3.21 (every installed package against its secdb fixes, plus edge
cases); known difference: zero-only fractions such as 1.0 vs 1.00, which real package versions do not use.
"""
import functools
import re

_RE = re.compile(r"^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-fA-F]+)?(?:-r(\d+))?$")
_SUFFIX_RANK = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _parse(v):
    m = _RE.match(v or "")
    if not m:
        return None
    nums = m.group(1).split(".")
    sufs = []
    for s in re.findall(r"_([a-z]+)(\d*)", m.group(3)):
        sufs.append((_SUFFIX_RANK[s[0]], int(s[1] or 0)))
    return nums, m.group(2), sufs, int(m.group(4) or 0)


def valid(v):
    return _parse(v) is not None


def _cmp(a, b):
    return (a > b) - (a < b)


def _cmp_num(i, x, y):
    if i > 0 and (x.startswith("0") or y.startswith("0")):
        # fractional comparison: digit by digit; when one is a prefix of the other, the longer is newer
        # (apk: 1.010 > 1.01)
        return _cmp(x, y)
    return _cmp(int(x), int(y))


def compare(a, b):
    """-1 if a < b, 0 if equal, 1 if a > b."""
    pa, pb = _parse(a), _parse(b)
    if pa is None or pb is None:
        return _cmp(a or "", b or "")
    (na, la, sa, ra), (nb, lb, sb, rb) = pa, pb
    for i in range(min(len(na), len(nb))):
        c = _cmp_num(i, na[i], nb[i])
        if c:
            return c
    if len(na) != len(nb):
        return 1 if len(na) > len(nb) else -1
    c = _cmp(la, lb)
    if c:
        return c
    for i in range(max(len(sa), len(sb))):
        c = _cmp(sa[i] if i < len(sa) else (0, 0), sb[i] if i < len(sb) else (0, 0))
        if c:
            return c
    return _cmp(ra, rb)


key = functools.cmp_to_key(compare)
