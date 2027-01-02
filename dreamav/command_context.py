"""Conservative recognition of *single*, non-executing shell statements.

Not a trust decision. Keep compound statements, expansions and unknown verbs
visible to the detectors. Never invoke a shell to resolve an argument.
"""
from __future__ import annotations

import re

_OUTPUT = frozenset(['write-host', 'write-output', 'write-verbose', 'write-debug', 'write-information', 'out-host', 'echo', 'get-help'])
_PREVIEW = frozenset(['clear-disk', 'format-volume', 'remove-partition', 'remove-item', 'remove-ciminstance', 'remove-wmiobject', 'stop-process', 'stop-service', 'set-service', 'set-netfirewallprofile', 'clear-eventlog', 'remove-itemproperty', 'set-itemproperty'])
_SOURCE = frozenset(['get-childitem', 'get-item', 'get-process', 'get-ciminstance', 'get-wmiobject', 'get-service', 'get-disk', 'get-volume', 'get-partition', 'gci', 'gi', 'gps', 'gcim', 'gwmi'])
_LITERAL = re.compile(r''' '(?:[^']|'')*' | "[^"`]*" ''', re.VERBOSE)
_WHATIF = re.compile(r'(?i)(?:^|\s)-whatif(?::\$true)?(?=\s|$)')
_PS_HOST = re.compile(r'''(?ix)^ (?:"(?:[^"\r\n]*[\\/])?(?:pwsh|powershell)(?:\.exe)?"|
                                (?:[^\s"]*[\\/])?(?:pwsh|powershell)(?:\.exe)?)
                          (?:\s+-(?:noprofile|nop|nologo|noninteractive))*\s+-(?:command|c)\s+''')


def ps_display_or_preview(line: str) -> bool:
    """Only suppress literal output or a supported, explicitly previewed action."""
    if not line or any(c in line for c in ('`', '$(', '\n', '\r')):
        return False
    # Replace quoted values with a token, not whitespace: a quoted switch
    # isn't an option and adjacent quoted text must not create a new option.
    plain = _LITERAL.sub('~', line).strip().lower()
    if not plain or any(c in plain for c in "\"';{}()&<>#"):
        return False
    parts = plain.split('|')
    if not all(p.strip() for p in parts):
        return False
    last = parts[-1].split(None, 1)[0]
    if last in _OUTPUT:
        return len(parts) == 1
    if last not in _PREVIEW or not _WHATIF.search(parts[-1]):
        return False
    if parts[-1].count('-whatif') != 1:
        return False
    return all(p.split(None, 1)[0] in _SOURCE for p in parts[:-1])


def command_evidence(command: str) -> str:
    """Keep the host and its flags; remove only unambiguous display/preview text."""
    text = str(command or '').strip()
    if not text:
        return ''
    host = _PS_HOST.match(text)
    if host:
        body = text[host.end():].strip()
        if len(body) >= 2 and body[0] == body[-1] == '"' and body.count('"') == 2:
            body = body[1:-1]
        if ps_display_or_preview(body):
            return text[:host.end()].rstrip()
    elif re.match(r'(?i)^@?(?:echo(?:[.:]|\s)|rem\s|::)', text):
        if not any(c in text for c in '&|<>^\r\n;()`%'):
            return ''
    elif ps_display_or_preview(text):
        return ''
    # Quoted Windows image paths have a closing quote between .exe and the
    # first argument. Do not globally strip quotes inside command arguments.
    return re.sub(r'(?i)^"([^"\r\n]+\.exe)"(?=\s)', r'\1', text, count=1)
