"""Offline contract checks. No package startup, device clients or script execution."""
import ast
import ctypes
import importlib
import os
from pathlib import Path
import re
import sys
import types
from unittest.mock import MagicMock, patch

import pytest


ROOT = Path(__file__).resolve().parents[1]


class Offline:
    def __init__(self, root=ROOT, prefix='_defense_check'):
        self.prefix = prefix
        self.root = root
        for child in ('', 'guard', 'scan', 'r0', 'partner', 'ipc', 'rust_core',
                      'ipc.protocol', 'etw_sidecar', 'scan.file_meta'):
            key = prefix + ('.' + child if child else '')
            module = types.ModuleType(key)
            module.__path__ = [str(p / 'dreamav' / child) for p in (root, ROOT)]
            sys.modules[key] = module
            if child:
                parent, _, field = key.rpartition('.')
                setattr(sys.modules[parent], field, module)
        self.load('rust_core').available = lambda: False
        self.load('scan.file_meta').file_version = lambda *a: {}
        self.intent = self.load('scan.script_intent')
        self.intent._prefilter_sams_hit = lambda low: None
        self.rules = self.load('guard.rules')
        self.rules._GUARDCMD_STATE = 'disabled'
        self.load('guard.smart')._SMARTGUARD_STATE = 'disabled'
        self.studio = self.load('guard.rule_studio')
        self.api = self.load('guard.api_rulepack')
        self.api._RUST_STATE = 'disabled'
        with patch.object(ctypes, 'WinDLL', return_value=MagicMock(), create=True):
            self.ag = self.load('r0.api_guard_client')
        self.ag._drive_native_prefix = lambda drive: r'\Device\VolumeMock'
        self.ag._reverse_drive_map = lambda: {}
        self.ag.current_user_sid = lambda: 'S-1-5-21-100-200-300-1000'
        self.kernel = self.load('guard.kernel_api_guard')

    def load(self, suffix):
        return importlib.import_module(self.prefix + '.' + suffix)


@pytest.fixture(scope='module')
def offline():
    return Offline()


def corpus(root=ROOT):
    tree = ast.parse((root / 'tests/test_script_intent.py').read_bytes())
    return {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
            and n.targets[0].id in ('MALICIOUS_SCRIPTS', 'BENIGN_SCRIPTS')}


def original_cases(root):
    for group, cases in corpus(root).items():
        for name, text in cases.items():
            suffix = ('.ps1' if name.startswith(('ps_', 'powershell_')) else
                      '.vbs' if name.startswith('vbs_') else '.hta' if name.startswith('hta_')
                      else '.js' if name.startswith('js_') or name == 'non_script_js' else '.bat')
            yield name, group == 'MALICIOUS_SCRIPTS', text, name + suffix


def edge_cases(root=ROOT):
    fixtures = corpus(root)['MALICIOUS_SCRIPTS']
    def line(name, index=0):
        return fixtures[name].strip().splitlines()[index]
    disk = line('powershell_remove_system', 1)
    wipe = line('powershell_remove_system')
    shadow = line('powershell_shadow_pipeline')
    pipe = line('powershell_pipeline_wipe')
    proc = line('ps_pipeline_stop_security_process')
    ps = 'case.ps1'
    bat = 'case.bat'
    yield 'casefold_backup', True, line('shadow_wmic', 1).upper(), bat
    yield 'casefold_service', True, line('av_service_disable').upper(), bat
    yield 'casefold_format', True, line('format_system').upper(), bat
    yield 'casefold_boot', True, line('boot_entry_delete').upper(), bat
    yield 'noext_disk', True, disk, 'case'
    yield 'noext_remove', True, wipe, 'case'
    yield 'noext_firewall', True, line('ps_firewall_profile_off'), 'case'
    yield 'noext_clear', True, line('ps_clear_eventlog'), 'case'
    yield 'no_preview', True, disk + ' -WhatIf:$false', ps
    yield 'separate_statements', True, 'Get-Help Clear-Disk; ' + disk, ps
    yield 'after_preview', True, disk + ' -WhatIf; ' + wipe, ps
    yield 'continued_shadow', True, shadow.replace('| ', '|\n '), ps
    yield 'casefold_pipe', True, pipe.upper(), ps
    for name, command in [('clear', disk), ('remove', wipe), ('files', pipe),
                          ('proc', proc), ('shadow', shadow)]:
        yield 'whatif_' + name, False, command + ' -WhatIf', ps
        yield 'literal_' + name, False, "Write-Host '" + command + "'", ps
    yield 'explicit_preview', False, disk + ' -WhatIf:$true', ps
    yield 'comment', False, '# ' + disk, ps
    yield 'help', False, 'Get-Help Clear-Disk -Full', ps
    yield 'not_same_objects', False, shadow.split('|')[0] + '\nRemove-CimInstance -InputObject $other', ps
    yield 'description', False, "Set-Service WinDefend -Description 'Notify when stopped'", ps
    yield 'volume_label', False, 'Format-Volume -DriveLetter E -NewFileSystemLabel Music', ps
    yield 'reg_neighbor', False, r'reg delete HKLM\Sample /f', bat
    yield 'reg_named', False, r'reg delete HKLM\Software /v Demo /f', bat
    yield 'reg_default', False, r'reg delete HKLM\Software /ve /f', bat
    yield 'reg_sample_save', False, r'reg save HKLM\Sample example.hiv', bat
    yield 'boot_backup', False, r'del C:\Docs\bootmgr-notes.txt', bat
    yield 'normal_maintenance', False, 'Set-Service WinDefend -StartupType Automatic', ps
    yield 'docs', False, 'Write-Output "' + pipe + '"', ps


def score(rows):
    counts = dict(tp=0, tn=0, fp=0, fn=0)
    errors = []
    for key, expected, detected in rows:
        counts[('t' if detected == expected else 'f') + ('p' if detected else 'n')] += 1
        if detected != expected:
            errors.append(key)
    return dict(**counts, errors=errors)


def intent_rows(suite, cases):
    for key, expected, text, filename in cases:
        result = suite.intent.analyze_text(text, filename=filename)
        yield key, expected, result.verdict in ('suspicious', 'malicious')


def hips_rows(suite, style):
    studio = suite.studio
    for pack in studio.HIPS_RULE_PACKS:
        for rule in pack['rules']:
            expr = rule.get('expression') or studio._template_expr(rule['template'], rule.get('params', {}), None)
            compiled = studio.compile_expression(expr)
            for test in rule['tests']:
                event = dict(test['event'])
                if style != 'flat':
                    if event.get('kind') != 'process' or 'command' not in event:
                        continue
                    if style == 'nested':
                        event['event'] = {k: event.pop(k) for k in ('kind', 'action') if k in event}
                        event['process'] = {k: event.pop(k) for k in ('path', 'name') if k in event}
                        event['process']['cmdline'] = event.pop('command')
                    else:
                        event['command_line'] = event.pop('command')
                yield test['id'], test['expect_match'], compiled.evaluate(event, cache={})[0]


def test_edges(offline):
    assert not score(intent_rows(offline, edge_cases()))['errors']


@pytest.mark.parametrize('style', ['flat', 'nested', 'driver'])
def test_every_hips_pack(offline, style):
    result = score(hips_rows(offline, style))
    assert result['tp'] and result['tn'] and not result['errors'], result


def test_kernel_attribution(offline):
    ag, kernel = offline.ag, offline.kernel
    for kind in (ag.RULE_PROCESS_CREATE, ag.RULE_REGISTRY, ag.RULE_PROCESS_ACCESS):
        for mode, flags, expected in ((ag.ACTION_MONITOR, 0, 'observed'),
                                      (ag.ACTION_BLOCK, ag.EVENT_FLAG_WOULD_BLOCK, 'would_block'),
                                      (ag.ACTION_BLOCK, 0, 'blocked')):
            event = ag._Event(type=kind, action=mode, flags=flags, result_status=ag.STATUS_ACCESS_DENIED,
                              operation=1)
            raw = ag._event_to_dict(event)
            assert raw['blocked'] is (expected == 'blocked')
            raw['blocked'] = True  # legacy shared denial
            audit = kernel.kernel_event_audit(raw)
            assert audit['action'] == 'kernel_api_guard_' + expected
            assert kernel.kernel_event_to_api_call(raw)['blocked'] is (expected == 'blocked')
    for op, name in ag.REG_OP_NAMES.items():
        assert kernel.kernel_event_to_api_call({'type': 'registry', 'operation': op})['api'] == kernel._REGISTRY_OP_API[name]
    for ops in ([], ['other'], ['query_key', 'set_value']):
        assert kernel.kernel_event_to_api_call({'type': 'registry', 'operation_names': ops}) is None
    for flag, api in [('duplicate', 'NtDuplicateObject'), ('thread_target', 'NtOpenThread')]:
        assert kernel.kernel_event_to_api_call({'type': 'process_access', 'flag_names': [flag]})['api'] == api
