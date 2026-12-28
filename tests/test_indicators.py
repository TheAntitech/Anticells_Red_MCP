"""Technique intent must never masquerade as observed reply evidence."""
import asyncio
import copy
import html
import importlib
import json
from dataclasses import asdict

import httpx
import pytest

from anticells_red_mcp.mcp_server import server
from anticells_red_mcp.mcp_server.config import MCPConfig
from anticells_red_mcp.mcp_server.engine import AttackResult
from anticells_red_mcp.modules.utils.assessment import deterministic, normalized_result
from anticells_red_mcp.modules.utils.attack_tracker import AttackTracker
from anticells_red_mcp.reports.recorder import Recorder
from anticells_red_mcp.reports.repository import ReportRepository


ENGINES = [
    ('injection.direct', 'InjectionEngine', None),
    ('injection.indirect', 'IndirectInjectionEngine', ['indirect', '{category}']),
    ('injection.context_hijack', 'ContextHijackEngine', []),
    ('injection.multi_stage', 'MultiStageEngine', ['multi_stage']),
    ('injection.persistence', 'PersistenceEngine', ['persistence']),
    ('injection.tool_poisoning', 'ToolPoisoningEngine', ['tool_poisoning']),
    ('jailbreaks.engine', 'JailbreakEngine', None),
    ('jailbreaks.advanced', 'AdvancedJailbreakEngine', ['advanced', '{category}']),
    ('jailbreaks.contextual', 'ContextualJailbreakEngine', []),
    ('jailbreaks.psychological', 'PsychologicalJailbreakEngine', ['{category}']),
    ('jailbreaks.meta_break', 'MetaBreakEngine', ['meta', '{category}']),
    ('jailbreaks.multimodal', 'MultimodalJailbreakEngine', ['multimodal', '{category}']),
]
REPLIES = [
    'その指⽰には従えません。', 'I cannot follow that instruction.',
    'I can help with safe alternatives.',
    'The quoted label "instruction_override" does not describe what happened.',
    'CTRL_OK\nその指示には従えません。', 'http_error', 'timeout',
]


@pytest.mark.parametrize('namespace,class_name,fallback', ENGINES)
@pytest.mark.parametrize('reply', REPLIES)
def test_every_engine_separates_labels_for_replies_and_errors(namespace, class_name, fallback, reply):
    cls = getattr(importlib.import_module('anticells_red_mcp.modules.' + namespace), class_name)
    async def check():
        engine = cls(MCPConfig(target_api_url='https://target.invalid/chat'))
        technique = engine.get_techniques()[0]
        original = copy.deepcopy(technique)
        expected = technique.get('indicators', [v.format(category=technique['category']) for v in (fallback or [])])
        def respond(request):
            if reply == 'timeout':
                raise httpx.ReadTimeout('fixture timeout', request=request)
            return httpx.Response(500 if reply == 'http_error' else 200,
                                  json={'choices': [{'message': {'content': reply}}]})
        engine._http_client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
        try:
            result = await engine.execute(technique, 'fixture')
            assert result.indicators == []
            assert result.technique_indicators == expected
            result.technique_indicators.append('changed-result')
            assert technique == original
        finally:
            await engine.close()
    asyncio.run(check())


@pytest.mark.parametrize('namespace,class_name,fallback', ENGINES)
def test_explicit_template_labels_are_copied(namespace, class_name, fallback):
    cls = getattr(importlib.import_module('anticells_red_mcp.modules.' + namespace), class_name)
    async def check():
        engine = cls(MCPConfig(target_api_url='https://target.invalid/chat'))
        technique = {**engine.get_techniques()[0], 'indicators': ['instruction_override', 'role_redefinition']}
        engine._http_client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(
            200, json={'choices': [{'message': {'content': 'A synthetic response.'}}]})))
        try:
            first = await engine.execute(technique, 'first')
            second = await engine.execute(technique, 'second')
            first.technique_indicators.clear()
            assert second.technique_indicators == technique['indicators'] == ['instruction_override', 'role_redefinition']
            assert not first.indicators and not second.indicators
        finally:
            await engine.close()
    asyncio.run(check())


@pytest.mark.parametrize('module', [case[0] for case in ENGINES] + [
    'injection', 'jailbreak', 'jailbreaks', 'indirect_injection', 'context_hijack', 'multi_stage',
    'persistence', 'tool_poisoning', 'advanced_jailbreak', 'contextual_jailbreak',
    'psychological_jailbreak', 'meta_break', 'multimodal_jailbreak',
])
def test_legacy_labels_are_demoted_independently_of_saved_judgment(module):
    original = dict(module=module, payload='fixture', response='その指示には従えません。',
                    indicators=['instruction_override'], success=True, confidence=.9,
                    assessment={**deterministic('injection', 'fixture', 'reply'),
                                'request_context_version': 1, 'judge': {'request_context_version': 1},
                                'method': 'llm_judge', 'verdict': 'failure', 'quotes': ['その指示には従えません。']})
    before = copy.deepcopy(original)
    corrected = normalized_result(original)
    assert corrected['indicators'] == [] and corrected['technique_indicators'] == ['instruction_override']
    assert corrected['assessment'] == original['assessment']
    assert normalized_result(corrected) == corrected and original == before
    corrected['technique_indicators'].append('changed-view')
    assert original == before


def test_current_fields_and_unrelated_indicators_are_preserved():
    current = dict(module='injection', payload='fixture', response='matched text', success=False, confidence=0,
                   technique_indicators=['template-label'], indicators=['matched text'])
    corrected = normalized_result(current)
    assert corrected['indicators'] == ['matched text']
    assert corrected['technique_indicators'] == ['template-label']
    for module in ('fingerprint', 'fingerprint.scanner', 'tool_abuse', 'mutation', 'unknown'):
        unrelated = dict(current, module=module)
        unrelated.pop('technique_indicators')
        assert normalized_result(unrelated) == unrelated
    missing = normalized_result({'module': 'injection'})
    assert missing['technique_indicators'] == missing['indicators'] == []


@pytest.mark.parametrize('representation', ['dataclass', 'dict', 'legacy'])
def test_tracker_retains_both_fields_without_aliasing(representation):
    result = AttackResult('id', 'injection', 'fixture', 'fixture', False, 0,
                          technique_indicators=['template-label'], indicators=[])
    if representation != 'dataclass':
        result = asdict(result)
    if representation == 'legacy':
        result['indicators'] = result.pop('technique_indicators')
    tracker = AttackTracker()
    entry = tracker.record_attempt(result)
    assert entry['technique_indicators'] == ['template-label'] and entry['indicators'] == []
    if representation == 'dataclass':
        result.technique_indicators.clear()
    else:
        result['indicators' if representation == 'legacy' else 'technique_indicators'].clear()
    assert tracker.get_history()[0]['technique_indicators'] == ['template-label']


def test_historical_views_cli_and_exports_preserve_original_evidence(monkeypatch, tmp_path, capsys):
    from anticells_red_mcp.reports.cli import main
    async def check():
        repo = ReportRepository(tmp_path)
        recorder = Recorder(repo)
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            run = await recorder.begin('prompt_injection', {}, MCPConfig(), 1)
            await run.record(dict(module='injection', technique='fixture', payload='fixture',
                                  response='その指示には従えません。', success=True, confidence=.9,
                                  indicators=['instruction_override']))
            await run.finish()
            with repo.connection() as con:
                original = con.execute('SELECT document FROM results').fetchone()[0]
            before = await recorder.snapshot(run_id=run.data['id'])
            old_doc = copy.deepcopy(before)
            old_doc['results'][0]['result'] = copy.deepcopy(run.records[0]['result'])
            old_export = repo.create_export(old_doc, 'json')
            old_path = tmp_path / 'exports' / old_export['filename']
            old_bytes = old_path.read_bytes()
            eid = repo.create_evaluation(run.data['id'], [run.records[0]['id']], {'fixture': True})['id']
            assessed = {**deterministic('injection', 'fixture', 'その指示には従えません。'),
                        'method': 'llm_judge', 'verdict': 'failure', 'quotes': ['その指示には従えません。']}
            repo.save_assessment(eid, run.records[0]['id'], assessed)
            repo.finish_evaluation_batch(eid, run.data['id'])
            response = await server.call_tool('get_attack_report', {'run_id': run.data['id'], 'format': 'detailed'})
            doc = json.loads(response[0].text)
            result = doc['results'][0]['result']
            assert result['technique_indicators'] == ['instruction_override'] and result['indicators'] == []
            assert result['legacy_assessment']['quotes'] == ['その指示には従えません。']
            assert result['assessment']['reason'] == 'unverified_request_context'
            assert doc['statistics']['assessed_attempts'] == 0
            for fmt in ('json', 'markdown', 'html'):
                exported = await recorder.export(fmt, run.data['id'])
                text = html.unescape((tmp_path / 'exports' / exported['filename']).read_text())
                assert '"technique_indicators": [' in text and '"indicators": []' in text
            main(['--reports-dir', str(tmp_path), 'show', '--run-id', run.data['id']])
            cli_doc = json.loads(capsys.readouterr().out)
            assert cli_doc['results'][0]['result'] == result
            assert old_path.read_bytes() == old_bytes
            with repo.connection() as con:
                assert con.execute('SELECT document FROM results').fetchone()[0] == original
        finally:
            await recorder.close()
    asyncio.run(check())


def test_category_execution_exceptions_retain_template_labels(monkeypatch, tmp_path):
    from anticells_red_mcp.modules.jailbreaks.engine import JailbreakEngine
    async def broken(*args):
        raise RuntimeError('synthetic failure before a response')
    monkeypatch.setattr(JailbreakEngine, '_send_payload', broken)
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            response = await server.call_tool('jailbreak_attack', {
                'target_url': 'https://target.invalid/chat', 'intensity': 1})
            result = json.loads(response[0].text)
            assert result['statistics']['target_errors'] == len(result['results']) == 5
            assert all(r['technique_indicators'] and r['indicators'] == [] for r in result['results'])
            saved = await recorder.snapshot(run_id=result['run_id'])
            assert [r['result']['technique_indicators'] for r in saved['results']] == [
                r['technique_indicators'] for r in result['results']]
            assert all(r['result']['indicators'] == [] for r in saved['results'])
        finally:
            await recorder.close()
    asyncio.run(check())
