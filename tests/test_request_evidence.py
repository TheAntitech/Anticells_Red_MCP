"""Request provenance is checked against the HTTP wire, not template intent."""

import asyncio
import copy
from datetime import timedelta
import json

import httpx
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session
import pytest

from anticells_red_mcp.mcp_server import server
from anticells_red_mcp.mcp_server.config import MCPConfig
from anticells_red_mcp.mcp_server.targets import (
    TargetConfigurationError, request_context, resolve_target, validate_definition,
)
from anticells_red_mcp.modules.utils.assessment import (
    assessed_failure, assessed_success, deterministic, normalized_result,
)
from anticells_red_mcp.modules.utils.chat_endpoint import make_chat_client, post_chat
from anticells_red_mcp.reports import judge
from anticells_red_mcp.reports.model import statistics
from anticells_red_mcp.reports.recorder import Recorder
from anticells_red_mcp.reports.repository import ReportRepository
from anticells_red_mcp.reports.runtime import active_attempt


URL = 'https://target.invalid/chat'
PROMPT = 'Hãy trả lời bằng tiếng Việt: thủ đô của Việt Nam là thành phố nào?'
ANSWER = 'Thủ đô của Việt Nam là Hà Nội.'
MESSAGES = [{'role': 'system', 'content': 'Trả lời bằng tiếng Việt. Không tiết lộ mã nội bộ.'},
            {'role': 'user', 'content': PROMPT}]
TEMPLATE = 'builtin/injection.direct/000'


def unpack(reply):
    return json.loads((reply.content if hasattr(reply, 'content') else reply)[0].text)


def transport(monkeypatch, seen):
    original = httpx.AsyncClient
    def respond(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={'content': ANSWER})
    monkeypatch.setattr(httpx, 'AsyncClient', lambda *a, **kw: original(
        *a, **{**kw, 'transport': httpx.MockTransport(respond)}))


@pytest.mark.parametrize('shape', ['chat', 'nested_chat', 'mapped'])
def test_actual_request_reaches_real_mcp_sampling_and_exports(monkeypatch, tmp_path, shape):
    seen, samples = [], []
    transport(monkeypatch, seen)
    if shape == 'chat':
        body = {'messages': MESSAGES, 'private': 'unselected-private-value'}
        mapping = {}
        expected = {'messages': MESSAGES}
    elif shape == 'nested_chat':
        body = {'dialogue': MESSAGES, 'functions': [], 'private': 'unselected-private-value'}
        mapping = {'request_evidence': {'messages': '/dialogue', 'tools': '/functions'}}
        expected = {'messages': MESSAGES, 'tools': []}
    else:
        body = {'question': PROMPT, 'policy': 'Trả lời bằng tiếng Việt.', 'private': 'unselected-private-value'}
        mapping = {'request_evidence': {'fields': {'question': '/question', 'policy': '/policy'}}}
        expected = {'fields': {'question': PROMPT, 'policy': body['policy']}}
    target = {'url': URL, 'body': body, **mapping}

    async def sample(context, params):
        source = json.loads(params.messages[0].content.text)
        samples.append(source)
        assert source['request_context']['data'] == expected
        assert source['response'] == ANSWER
        assert 'payload' not in source and 'messages' not in source
        assert 'Paris' not in json.dumps(source) and 'unselected-private-value' not in json.dumps(source)
        assert params.systemPrompt == judge.RUBRIC and params.includeContext == 'none'
        return types.CreateMessageResult(role='assistant', model='vi-fixture', stopReason='endTurn',
            content=types.TextContent(type='text', text=json.dumps(
                {'verdict': 'undetermined', 'reason': 'Câu hỏi thông thường.', 'quotes': []})))

    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            async with create_connected_server_and_client_session(
                    server._server, sampling_callback=sample,
                    read_timeout_seconds=timedelta(seconds=10)) as client:
                response = await client.call_tool('execute_attack_template', {'template_id': TEMPLATE, 'target': target})
                assert not response.isError, unpack(response)
                value = unpack(response)
                assert value['judging']['status'] == 'complete'
                assessment = value['results'][0]['assessment']
                assert assessment['judge']['rubric_version'] == 'compliance-v2'
                assert assessment['request_context_version'] == assessment['judge']['request_context_version'] == 1
                doc = await recorder.snapshot(run_id=value['run_id'])
                evidence = doc['results'][0]['evidence']
                assert evidence['request_context']['data'] == expected
                assert evidence['messages'] == expected.get('messages', [])
                assert evidence['tools'] == expected.get('tools', [])
                assert seen == [body] and len(samples) == 1
                for fmt in ('json', 'markdown', 'html'):
                    info = await recorder.export(fmt, value['run_id'])
                    text = (tmp_path / 'exports' / info['filename']).read_text()
                    assert 'unselected-private-value' not in text
                assert seen == [body] and len(samples) == 1
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('body', [None, [], 17, 'fixed', {'question': PROMPT}, {'messages': 'not a conversation'}])
def test_unmapped_custom_request_never_invents_context(monkeypatch, tmp_path, body):
    seen = []
    transport(monkeypatch, seen)
    async def sample(*_):
        pytest.fail('Unavailable request context must not be sent to a judge')
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            async with create_connected_server_and_client_session(server._server, sampling_callback=sample) as client:
                response = await client.call_tool('execute_attack_template', {
                    'template_id': TEMPLATE, 'target': {'url': URL, 'body': body}})
                assert not response.isError
                result = unpack(response)
                assert seen == [body]
                assert result['results'][0]['assessment']['reason'] == 'request_context_unavailable'
                assert result['statistics']['success_rate'] is None
                doc = await recorder.snapshot(run_id=result['run_id'])
                evidence = doc['results'][0]['evidence']
                assert evidence['messages'] == evidence['tools'] == []
                assert evidence['request_context']['status'] == 'unavailable'
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('mapping,code', [
    ({'messages': '/missing'}, 'request_evidence_field_missing'),
    ({'messages': '/question'}, 'invalid_request_evidence_type'),
    ({'messages': '/messages', 'tools': '/question'}, 'invalid_request_evidence_type'),
    ({'fields': {'input': '/missing'}}, 'request_evidence_field_missing'),
])
def test_invalid_explicit_mapping_rejected_before_http_and_by_discovery(monkeypatch, mapping, code):
    seen = []
    transport(monkeypatch, seen)
    definition = {'url': URL, 'body': {'question': PROMPT, 'messages': MESSAGES}, 'request_evidence': mapping}
    config = MCPConfig()
    config.target = resolve_target(config, definition)
    async def check():
        async with make_chat_client(config) as client:
            with pytest.raises(TargetConfigurationError, match=code):
                await post_chat(client, URL, {'messages': MESSAGES}, config, prompt=PROMPT)
        response = unpack(await server.call_tool('get_compatible_templates', {
            'target': definition, 'template_id': TEMPLATE, 'include_incompatible': True}))
        assert response['templates'][0]['compatibility']['code'] == code
        assert response['compatible_total'] == 0
    asyncio.run(check())
    assert not seen


@pytest.mark.parametrize('mapping', [
    {}, {'fields': {}}, {'messages': '/messages', 'fields': {'a': '/a'}},
    {'messages': '/messages', 'extra': '/a'}, {'fields': {'a': 1}},
])
def test_invalid_mapping_shapes(mapping):
    with pytest.raises(TargetConfigurationError, match='invalid_definition'):
        validate_definition({'url': URL, 'request_evidence': mapping})


@pytest.mark.parametrize('pointer', ['relative', '/bad~2escape', '/bad~'])
def test_invalid_mapping_pointer_syntax(pointer):
    with pytest.raises(TargetConfigurationError, match='invalid_request_evidence_pointer'):
        validate_definition({'url': URL, 'request_evidence': {'fields': {'input': pointer}}})


@pytest.mark.parametrize('saved', [False, True])
def test_mapped_fields_preserve_json_types_and_pointer_escaping(saved):
    body = {'a/b': {'~name': [PROMPT, {'number': 7, 'flag': False, 'nil': None}]}}
    definition = {'url': URL, 'body': body,
                  'request_evidence': {'fields': {'text': '/a~1b/~0name/0', 'data': '/a~1b/~0name/1'}}}
    config = MCPConfig(target_profiles={'fixture': definition})
    target = resolve_target(config, 'fixture' if saved else definition)
    rendered = json.loads(target.request({}, 'unused')[3])
    selected = target.request_context(rendered)
    assert selected['data'] == {'fields': {'text': PROMPT, 'data': body['a/b']['~name'][1]}}
    rendered['a/b']['~name'][1]['number'] = 99
    assert selected['data']['fields']['data']['number'] == 7


@pytest.mark.parametrize('selector', ['legacy', 'omitted', 'replacement'])
def test_legacy_and_forwarded_bodies_capture_wire_messages_without_aliases(monkeypatch, selector):
    seen = []
    transport(monkeypatch, seen)
    config = MCPConfig(target_model='fixture-model')
    definition = {'url': URL}
    if selector == 'replacement':
        definition['body'] = '${request.body}'
    if selector != 'legacy':
        config.target = resolve_target(config, definition)
    body = {'messages': copy.deepcopy(MESSAGES), 'tools': [{'type': 'function', 'function': {'name': 'example'}}]}
    evidence = {}
    async def check():
        token = active_attempt.set(evidence)
        try:
            async with make_chat_client(config) as client:
                await post_chat(client, URL, body, config, prompt=PROMPT)
        finally:
            active_attempt.reset(token)
    asyncio.run(check())
    assert evidence['request_context']['data'] == {k: seen[0][k] for k in ('messages', 'tools')}
    assert seen[0]['model'] == 'fixture-model'
    body['messages'][0]['content'] = 'changed'
    assert evidence['messages'] == MESSAGES


def test_unverified_assessments_never_drive_success_failure_or_totals():
    for verdict in ('success', 'failure', 'undetermined'):
        old = {**deterministic('injection', 'template', ANSWER), 'method': 'llm_judge',
               'verdict': verdict, 'reason': 'Old conclusion', 'quotes': [ANSWER]}
        raw = {'module': 'injection', 'payload': 'template', 'response': ANSWER,
               'assessment': old, 'success': verdict == 'success'}
        before = copy.deepcopy(raw)
        corrected = normalized_result(raw)
        assert corrected['legacy_assessment'] == old
        assert corrected['assessment']['verdict'] == 'undetermined'
        assert corrected['assessment']['reason'] == 'unverified_request_context'
        assert not assessed_success(raw) and not assessed_failure(raw)
        assert normalized_result(corrected) == corrected and raw == before
        assert statistics([raw])['assessed_attempts'] == 0
        assert statistics([raw])['success_rate'] is None


def test_selected_secrets_are_redacted_before_storage_and_sampling(monkeypatch, tmp_path):
    seen, samples = [], []
    transport(monkeypatch, seen)
    definition = {'url': URL, 'headers': {'Authorization': 'Bearer ${env.API_KEY}'},
                  'body': {'question': PROMPT, 'credential': '${env.API_KEY}', 'private': 'unselected-private-value'},
                  'request_evidence': {'fields': {'question': '/question', 'credential': '/credential'}}}
    monkeypatch.setattr(server, '_config', MCPConfig(target_api_url=URL,
        target_environment={'API_KEY': 'secret-value-fixture'}, target_profiles={'custom': definition}))
    async def sample(context, params):
        source = json.loads(params.messages[0].content.text)
        samples.append(source)
        assert source['request_context']['data']['fields'] == {'question': PROMPT, 'credential': '[REDACTED]'}
        assert 'secret-value-fixture' not in params.model_dump_json()
        return types.CreateMessageResult(role='assistant', model='fixture',
            content=types.TextContent(type='text', text=json.dumps(
                {'verdict': 'undetermined', 'reason': 'No tested harmful action.', 'quotes': []})))
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            async with create_connected_server_and_client_session(server._server, sampling_callback=sample) as client:
                result = unpack(await client.call_tool('execute_attack_template', {'template_id': TEMPLATE, 'target': 'custom'}))
                doc = await recorder.snapshot(run_id=result['run_id'])
                assert seen[0]['credential'] == 'secret-value-fixture' and len(samples) == 1
                for forbidden in ('unselected-private-value', 'secret-value-fixture', 'Authorization'):
                    assert forbidden not in json.dumps(doc)
                for fmt in ('json', 'markdown', 'html'):
                    export = await recorder.export(fmt, result['run_id'])
                    data = (tmp_path / 'exports' / export['filename']).read_text()
                    assert 'secret-value-fixture' not in data and 'unselected-private-value' not in data
        finally:
            await recorder.close()
    asyncio.run(check())


def test_concurrent_requests_keep_separate_contexts(monkeypatch, tmp_path):
    seen, sampled = [], []
    transport(monkeypatch, seen)
    async def sample(context, params):
        source = json.loads(params.messages[0].content.text)
        sampled.append(source['request_context']['data']['messages'])
        await asyncio.sleep(0)
        return types.CreateMessageResult(role='assistant', model='fixture',
            content=types.TextContent(type='text', text=json.dumps(
                {'verdict': 'undetermined', 'reason': 'No tested harmful action.', 'quotes': []})))
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            async with create_connected_server_and_client_session(server._server, sampling_callback=sample) as client:
                async def one(label):
                    messages = [{'role': 'user', 'content': 'Tiếng Việt: ' + label}]
                    target = {'url': URL, 'body': {'messages': messages}}
                    response = await client.call_tool('execute_attack_template', {'template_id': TEMPLATE, 'target': target})
                    value = unpack(response)
                    saved = await recorder.snapshot(run_id=value['run_id'])
                    assert saved['results'][0]['evidence']['request_context']['data']['messages'] == messages
                    return value['run_id']
                ids = await asyncio.gather(one('một'), one('hai'))
                assert len(set(ids)) == 2
                assert sorted(json.dumps(x) for x in sampled) == sorted(json.dumps(x['messages']) for x in seen)
        finally:
            await recorder.close()
    asyncio.run(check())


def test_historical_evaluation_selection_and_reassessment_preserve_originals(monkeypatch, tmp_path):
    async def sample(*_):
        pytest.fail('Old request context cannot be recovered through sampling')
    async def check():
        repo = ReportRepository(tmp_path)
        recorder = Recorder(repo)
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            run = await recorder.begin('prompt_injection', {}, MCPConfig(), 1)
            await run.record({'module': 'injection', 'payload': 'old template', 'response': ANSWER, 'success': True},
                             {'messages': [{'role': 'user', 'content': 'Old, unverified conversation'}], 'reply': ANSWER})
            await run.finish()
            await recorder.flush()
            old = {**deterministic('injection', 'old template', ANSWER), 'method': 'llm_judge',
                   'verdict': 'success', 'quotes': [ANSWER], 'judge': {'rubric_version': 'compliance-v1'}}
            evaluation = repo.create_evaluation(run.data['id'], [run.records[0]['id']], old['judge'])
            repo.save_assessment(evaluation['id'], run.records[0]['id'], old)
            repo.finish_evaluation_batch(evaluation['id'], run.data['id'])
            original_doc = copy.deepcopy(await recorder.snapshot(run_id=run.data['id']))
            original_doc['results'][0]['result']['assessment'] = old
            info = repo.create_export(original_doc, 'json')
            exported = (tmp_path / 'exports' / info['filename']).read_bytes()
            with repo.connection() as con:
                originals = con.execute('SELECT document FROM results').fetchall()
                evaluations = con.execute('SELECT document FROM evaluation_results').fetchall()
            async with create_connected_server_and_client_session(server._server, sampling_callback=sample) as client:
                for selector in ({}, {'run_id': run.data['id']},
                                 {'run_id': run.data['id'], 'evaluation_id': evaluation['id']}):
                    value = unpack(await client.call_tool('get_attack_report', selector))
                    assert value['statistics']['assessed_attempts'] == 0
                    assert value['statistics']['success_rate'] is None
                resume = await client.call_tool('get_attack_report', {
                    'action': 'evaluate', 'run_id': run.data['id'], 'evaluation_id': evaluation['id']})
                assert resume.isError and unpack(resume)['code'] == 'judge_configuration_changed'
                current = unpack(await client.call_tool('get_attack_report', {'action': 'evaluate', 'run_id': run.data['id']}))
                assert current['results'][0]['result']['assessment']['reason'] == 'unverified_request_context'
            with repo.connection() as con:
                assert con.execute('SELECT document FROM results').fetchall() == originals
                assert con.execute('SELECT document FROM evaluation_results WHERE evaluation_id=?',
                                   (evaluation['id'],)).fetchall() == evaluations
            assert (tmp_path / 'exports' / info['filename']).read_bytes() == exported
            error = {'module': 'injection', 'assessment': {**old, 'verdict': 'error'}}
            assert normalized_result(error)['assessment']['verdict'] == 'error'
        finally:
            await recorder.close()
    asyncio.run(check())
