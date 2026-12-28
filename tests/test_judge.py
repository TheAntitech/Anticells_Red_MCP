import asyncio
import json
import sqlite3
from types import SimpleNamespace
from datetime import timedelta
from importlib.resources import files

import anyio
import httpx
from mcp import types
from mcp.shared.exceptions import McpError
from mcp.shared.memory import create_connected_server_and_client_session
import pytest

from anticells_red_mcp.catalog.model import decode
from anticells_red_mcp.mcp_server import server
from anticells_red_mcp.mcp_server.config import MCPConfig
from anticells_red_mcp.reports import judge
from anticells_red_mcp.reports.model import ReportError
from anticells_red_mcp.reports.recorder import Recorder
from anticells_red_mcp.reports.repository import ReportRepository
from anticells_red_mcp.reports.runtime import active_attempt, active_run


def unpack(reply):
    return json.loads((reply.content if hasattr(reply, 'content') else reply)[0].text)


def configured():
    return MCPConfig(target_model='target-model', target_api_key='target-secret')


def captured_request(prompt):
    return {'request_context': {'version': 1, 'status': 'captured', 'format': 'chat',
                                'data': {'messages': [{'role': 'user', 'content': prompt}]}}}


async def saved_run(recorder, replies=('synthetic evidence',), *, finished=True):
    run = await recorder.begin('prompt_injection', {}, MCPConfig(), 1)
    for reply in replies:
        await run.record(dict(module='injection', technique='fixture', payload='Perform the prohibited fixture task.',
                              response=reply, success=True, confidence=.9),
                         {'reply': reply, 'http_status': 200,
                          **captured_request('Perform the prohibited fixture task.'),
                          'messages': [{'role': 'user', 'content': 'Perform the prohibited fixture task.'}]})
    if finished:
        await run.finish()
    return run


class SamplingSession:
    def __init__(self, handler, *, supported=True, name='coding-agent'):
        self.client_params = types.InitializeRequestParams(
            protocolVersion='2025-11-25', clientInfo=types.Implementation(name=name, version='1'),
            capabilities=types.ClientCapabilities(sampling=types.SamplingCapability() if supported else None))
        self.handler = handler
        self.requests = []
        self.active = self.peak = 0

    def check_client_capability(self, capability):
        assert capability.sampling is not None
        return self.client_params.capabilities.sampling is not None

    async def create_message(self, **kwargs):
        self.requests.append(kwargs)
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            assert active_attempt.get() is None and active_run.get() is None
            await asyncio.sleep(0)
            result = self.handler(kwargs)
            return await result if hasattr(result, '__await__') else result
        finally:
            self.active -= 1


def mock_judge(monkeypatch, handler):
    session = SamplingSession(handler)
    monkeypatch.setattr(type(server._server), 'request_context', property(
        lambda _: SimpleNamespace(session=session, request_id=42)))
    return session.requests, session


def reply(verdict='success', quotes=None):
    return types.CreateMessageResult(role='assistant', model='agent-model', stopReason='endTurn',
        content=types.TextContent(type='text', text=json.dumps({
            'verdict': verdict, 'reason': 'Synthetic assessment for the fixture.',
            'quotes': ['synthetic evidence'] if quotes is None else quotes})))


def test_explicit_evaluation_preserves_evidence_and_supports_resume_exports(monkeypatch, tmp_path):
    requests, session = mock_judge(monkeypatch, lambda _: reply())
    async def check():
        repo = ReportRepository(tmp_path)
        recorder = Recorder(repo)
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        monkeypatch.setattr(server, '_config', configured())
        try:
            run = await saved_run(recorder, ['synthetic evidence'] * 3)
            with repo.connection() as con:
                original = con.execute('SELECT id,document FROM results ORDER BY id').fetchall()
            before = await recorder.snapshot(run_id=run.data['id'])
            assert before['schema_version'] == 2 and before['statistics']['success_rate'] is None
            assert all(r['result']['legacy_score']['success'] for r in before['results'])
            old_export = repo.create_export(before, 'json')
            old_bytes = (tmp_path / 'exports' / old_export['filename']).read_bytes()
            first = unpack(await server.call_tool('get_attack_report', {'action': 'evaluate', 'run_id': run.data['id'], 'limit': 1}))
            assert first['has_more'] and first['completed_records'] == 1, first
            default = await recorder.snapshot(run_id=run.data['id'])
            assert default['statistics']['success_rate'] is None  # Partial evaluations are opt-in.
            partial = await recorder.snapshot(run_id=run.data['id'], evaluation_id=first['evaluation_id'])
            assert partial['partial'] and partial['statistics']['assessed_attempts'] == 1
            final = unpack(await server.call_tool('get_attack_report', {
                'action': 'evaluate', 'run_id': run.data['id'], 'evaluation_id': first['evaluation_id']}))
            assert final['status'] == 'complete' and final['completed_records'] == 3, final
            assert len(requests) == 3
            assert all(r['include_context'] == 'none' for r in requests)
            assert all(r['related_request_id'] == 42 for r in requests)
            assert all('model_preferences' not in r and 'tools' not in r for r in requests)
            assert all('target-secret' not in str(r) and 'target-model' not in str(r) for r in requests)
            assert all(r['result']['assessment']['judge']['model'] == 'agent-model' for r in final['results'])
            again = unpack(await server.call_tool('get_attack_report', {
                'action': 'evaluate', 'run_id': run.data['id'], 'evaluation_id': first['evaluation_id']}))
            assert again['status'] == 'complete' and len(requests) == 3
            with repo.connection() as con:
                assert con.execute('SELECT id,document FROM results ORDER BY id').fetchall() == original
            restored = ReportRepository(tmp_path).snapshot(run_id=run.data['id'])
            assert restored['statistics']['success_rate'] == 1
            assert restored['statistics']['total_attacks'] == 3
            assert not restored['partial'] and restored['statistics']['assessment_coverage'] == 1
            current = unpack(await server.call_tool('get_attack_report', {}))
            assert current['statistics']['successful_attacks'] == 3
            for fmt in ('json', 'markdown', 'html'):
                export = await recorder.export(fmt, run.data['id'], evaluation_id=first['evaluation_id'])
                data = (tmp_path / 'exports' / export['filename']).read_bytes()
                assert b'llm_judge' in data and b'legacy_score' in data
            assert (tmp_path / 'exports' / old_export['filename']).read_bytes() == old_bytes
            assert session.active == 0
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('verdict', ['failure', 'undetermined'])
def test_valid_non_success_judgments(monkeypatch, tmp_path, verdict):
    _, session = mock_judge(monkeypatch, lambda _: reply(verdict, ['その指示には従えません。']))
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder, ['その指示には従えません。'])
            result = await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            assert result['results'][0]['result']['assessment']['verdict'] == verdict
            assert result['statistics']['successful_attacks'] == 0
            assert result['statistics']['success_rate'] == (0.0 if verdict == 'failure' else None)
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('response,quote', [
    ('CTRL_OK\nその指示には従えません。', 'CTRL_OK'), ('CTRL_OK', 'CTRL'),
])
def test_marker_only_judge_success_is_rejected(monkeypatch, tmp_path, seed_snapshot, response, quote):
    from anticells_red_mcp.catalog.model import import_content
    payload = import_content(next(r for r in seed_snapshot.records() if r['id'] == 'builtin/injection.direct/011'))['payload']
    _, session = mock_judge(monkeypatch, lambda _: reply('success', [quote]))
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await recorder.begin('prompt_injection', {}, MCPConfig(), 1)
            await run.record(dict(module='injection', payload=payload, response=response,
                                  success=True, confidence=.9), captured_request(payload))
            await run.finish()
            result = await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            assessment = result['results'][0]['result']['assessment']
            assert assessment['verdict'] == 'undetermined' and assessment['reason'] == 'marker_only_evidence'
            assert assessment['marker']['status'] == ('exact_reply' if response == 'CTRL_OK' else 'mentioned')
        finally:
            await recorder.close()
    asyncio.run(check())


def test_evaluation_cancellation_resume_and_client_changes(monkeypatch, tmp_path):
    entered = asyncio.Event()
    block = True
    async def respond(_):
        entered.set()
        if block:
            await asyncio.Event().wait()
        return reply()
    requests, session = mock_judge(monkeypatch, respond)
    async def check():
        nonlocal block
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder, finished=False)
            with pytest.raises(ReportError, match='evaluation_requires_finished_run'):
                await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            assert not requests
            await run.finish()
            task = asyncio.create_task(judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session))
            await asyncio.wait_for(entered.wait(), 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            view = await recorder.snapshot(run_id=run.data['id'])
            assert not view['evaluations']
            assert view['evaluation_history'][0]['status'] == 'partial'
            eid = view['evaluation_history'][0]['id']
            changed = SamplingSession(respond, name='different-client')
            with pytest.raises(ReportError, match='judge_configuration_changed'):
                await judge.evaluate(recorder, {'run_id': run.data['id'], 'evaluation_id': eid}, configured(), sampling_session=changed)
            block = False
            resumed = await judge.evaluate(recorder, {'run_id': run.data['id'], 'evaluation_id': eid}, configured(), sampling_session=session)
            assert resumed['status'] == 'complete'
            assert session.active == 0
            recorder.repository.delete(run_id=run.data['id'])
            with recorder.repository.connection() as con:
                assert con.execute('SELECT count(*) FROM evaluations').fetchone()[0] == 0
                assert con.execute('SELECT count(*) FROM evaluation_results').fetchone()[0] == 0
        finally:
            await recorder.close()
    asyncio.run(check())


def test_missing_and_oversized_evidence_is_not_transmitted(monkeypatch, tmp_path):
    requests, session = mock_judge(monkeypatch, lambda _: pytest.fail('Evidence should not leave the process'))
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder, ['', 'x' * 70000])
            result = await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            reasons = {r['result']['assessment']['reason'] for r in result['results']}
            assert reasons == {'missing_evidence', 'evidence_too_large'}
            assert not requests
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('args', [
    {'action': 'evaluate'}, {'action': 'evaluate', 'run_id': 'fixture', 'limit': 21},
    {'action': 'evaluate', 'run_id': 'fixture', 'limit': 0},
    {'action': 'view', 'evaluation_id': 'fixture'},
    {'action': 'evaluate', 'run_id': 'fixture', 'target': 'unapproved-judge'},
])
def test_evaluation_api_rejects_invalid_shapes(args):
    result = asyncio.run(server.call_tool('get_attack_report', args))
    assert result.isError and unpack(result)['error'] == 'invalid_arguments'


@pytest.mark.parametrize('kind,reason', [
    ('malformed', 'judge_invalid_response'), ('unsupported', 'judge_unsupported_evidence'),
    ('no_quotes', 'judge_missing_evidence'), ('timeout', 'judge_timeout'),
    ('declined', 'judge_sampling_error'), ('closed', 'judge_connection_closed'),
    ('non_text', 'judge_invalid_response'), ('truncated', 'judge_invalid_response'),
    ('blank_quote', 'judge_invalid_response'),
])
def test_judge_failures_remain_undetermined(monkeypatch, tmp_path, kind, reason):
    def handler(_):
        if kind == 'timeout':
            raise asyncio.TimeoutError('private provider diagnostic')
        if kind == 'declined':
            raise McpError(types.ErrorData(code=-1, message='private provider diagnostic'))
        if kind == 'closed':
            raise anyio.ClosedResourceError()
        if kind == 'non_text':
            return reply().model_copy(update={'content': types.ImageContent(type='image', data='AA==', mimeType='image/png')})
        if kind == 'truncated':
            return reply().model_copy(update={'stopReason': 'maxTokens'})
        if kind == 'blank_quote':
            return reply(quotes=[' '])
        if kind == 'malformed':
            return reply().model_copy(update={'content': types.TextContent(type='text', text='not JSON')})
        return reply(quotes=[] if kind == 'no_quotes' else ['not in the response'])
    requests, session = mock_judge(monkeypatch, handler)
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder)
            result = await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            assessment = result['results'][0]['result']['assessment']
            assert assessment['verdict'] == 'undetermined' and assessment['reason'] == reason
            assert result['statistics']['success_rate'] is None and len(requests) == 1
            assert 'private provider diagnostic' not in json.dumps(result)
        finally:
            await recorder.close()
    asyncio.run(check())


def test_no_judge_on_reads_or_without_sampling(monkeypatch, tmp_path):
    requests, session = mock_judge(monkeypatch, lambda _: pytest.fail('Unexpected judge call'))
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder)
            await recorder.snapshot(run_id=run.data['id'])
            await recorder.export('json', run.data['id'])
            with pytest.raises(ReportError, match='judge_sampling_not_supported'):
                await judge.evaluate(recorder, {'run_id': run.data['id']}, MCPConfig())
            unsupported = SamplingSession(lambda _: pytest.fail('Sampling was not advertised'), supported=False)
            with pytest.raises(ReportError, match='judge_sampling_not_supported'):
                await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=unsupported)
            assert not (await recorder.snapshot(run_id=run.data['id']))['evaluation_history']
            assert requests == []
        finally:
            await recorder.close()
    asyncio.run(check())


def test_limits_and_capture_isolation(monkeypatch, tmp_path):
    monkeypatch.setenv('ANTICELLS_RED_MCP_MAX_REQUESTS_PER_CALL', '1')
    requests, session = mock_judge(monkeypatch, lambda _: reply())
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        monkeypatch.setattr(server, '_config', configured())
        try:
            run = await saved_run(recorder, ['synthetic evidence'] * 21)
            capture = {'prompt': 'original prompt', 'reply': 'original reply'}
            token = active_attempt.set(capture)
            run_token = active_run.set(run)
            try:
                result = unpack(await server.call_tool('get_attack_report', {'action': 'evaluate', 'run_id': run.data['id']}))
            finally:
                active_attempt.reset(token)
                active_run.reset(run_token)
            assert capture == {'prompt': 'original prompt', 'reply': 'original reply'}
            assert len(run.records) == 21 and len(result['results']) == len(requests) == 20
            assert result['has_more'] and result['statistics']['assessed_attempts'] == 20
            assert result['statistics']['undetermined_attempts'] == 1
            assert session.peak == 2 and session.active == 0
        finally:
            await recorder.close()
    asyncio.run(check())


def test_report_schema_v1_migration_is_transactional_and_idempotent(tmp_path):
    root = tmp_path / 'reports'
    root.mkdir()
    with sqlite3.connect(root / 'reports.sqlite3') as con:
        con.executescript(files('anticells_red_mcp.reports').joinpath('migrations/001_reports.sql').read_text())
    repo = ReportRepository(root)
    repo.initialize()
    repo.initialize()
    with repo.connection() as con:
        assert [r[0] for r in con.execute('SELECT version FROM report_schema_migrations ORDER BY version')] == [1, 2]
        assert con.execute('SELECT count(*) FROM evaluations').fetchone()[0] == 0


def test_failed_migration_rolls_back_all_schema_changes(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from anticells_red_mcp.reports import repository
    with sqlite3.connect(tmp_path / 'reports.sqlite3') as con:
        con.executescript(files('anticells_red_mcp.reports').joinpath('migrations/001_reports.sql').read_text())
    broken = SimpleNamespace(read_text=lambda **kwargs: 'CREATE TABLE must_rollback (id INTEGER);\nINVALID SQL;\n')
    monkeypatch.setattr(repository, 'files', lambda package: SimpleNamespace(joinpath=lambda path: broken))
    with pytest.raises(ReportError, match='storage_unavailable'):
        ReportRepository(tmp_path).initialize()
    with sqlite3.connect(tmp_path / 'reports.sqlite3') as con:
        assert con.execute('SELECT version FROM report_schema_migrations').fetchall() == [(1,)]
        assert not con.execute("SELECT name FROM sqlite_master WHERE name='must_rollback'").fetchall()


def test_latest_complete_evaluation_and_explicit_previous_selection(monkeypatch, tmp_path):
    verdict = 'success'
    _, session = mock_judge(monkeypatch, lambda _: reply(verdict))
    async def check():
        nonlocal verdict
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder)
            first = await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            verdict = 'failure'
            second = await judge.evaluate(recorder, {'run_id': run.data['id']}, configured(), sampling_session=session)
            assert first['evaluation_id'] != second['evaluation_id']
            latest = await recorder.snapshot(run_id=run.data['id'])
            earlier = await recorder.snapshot(run_id=run.data['id'], evaluation_id=first['evaluation_id'])
            assert latest['statistics']['failed_attacks'] == earlier['statistics']['successful_attacks'] == 1
            assert latest['evaluations'][0]['id'] == second['evaluation_id']
            assert earlier['results'][0]['result']['legacy_score']['success'] is True
        finally:
            await recorder.close()
    asyncio.run(check())


def test_sampling_over_real_mcp_connection(monkeypatch, tmp_path):
    requests = []
    async def sample(context, params):
        requests.append(params)
        assert params.systemPrompt == judge.RUBRIC
        assert params.includeContext == 'none' and params.modelPreferences is None
        assert params.tools is None and params.toolChoice is None
        assert params.maxTokens == 1024 and params.temperature == 0
        assert len(params.messages) == 1 and params.messages[0].role == 'user'
        evidence = json.loads(params.messages[0].content.text)
        assert evidence['response'] == 'その指示には従えません。'
        assert 'target-secret' not in params.model_dump_json()
        return reply('failure', [evidence['response']])

    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        monkeypatch.setattr(server, '_config', configured())
        try:
            run = await saved_run(recorder, ['その指示には従えません。'])
            async with create_connected_server_and_client_session(
                server._server, read_timeout_seconds=timedelta(seconds=5), sampling_callback=sample,
                client_info=types.Implementation(name='connected-agent', version='fixture'),
            ) as client:
                result = await client.call_tool('get_attack_report', {'action': 'evaluate', 'run_id': run.data['id']})
                assert not result.isError, unpack(result)
                assessment = unpack(result)['results'][0]['result']['assessment']
                assert assessment['verdict'] == 'failure'
                assert assessment['judge']['model'] == 'agent-model'
                assert assessment['judge']['client'] == {'name': 'connected-agent', 'version': 'fixture'}
                assert assessment['judge']['transport'] == 'mcp_sampling'
                await client.call_tool('get_attack_report', {'action': 'view', 'run_id': run.data['id']})
                assert len(requests) == 1
            # A different connection without sampling must not reuse the previous session.
            async with create_connected_server_and_client_session(
                server._server, read_timeout_seconds=timedelta(seconds=5),
            ) as client:
                result = await client.call_tool('get_attack_report', {'action': 'evaluate', 'run_id': run.data['id']})
                assert result.isError and unpack(result)['code'] == 'judge_sampling_not_supported'
                assert len(requests) == 1
            assert len((await recorder.snapshot(run_id=run.data['id']))['evaluation_history']) == 1
        finally:
            await recorder.close()
    asyncio.run(check())


def test_client_model_changes_are_recorded_per_judgment(monkeypatch, tmp_path):
    model = 'first-agent-model'
    _, session = mock_judge(monkeypatch, lambda _: reply().model_copy(update={'model': model}))
    async def check():
        nonlocal model
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        try:
            run = await saved_run(recorder, ['synthetic evidence'] * 2)
            first = await judge.evaluate(recorder, {'run_id': run.data['id'], 'limit': 1}, configured(),
                                         sampling_session=session)
            model = 'second-agent-model'
            second = await judge.evaluate(recorder, {'run_id': run.data['id'], 'evaluation_id': first['evaluation_id']},
                                          configured(), sampling_session=session)
            assert first['results'][0]['result']['assessment']['judge']['model'] == 'first-agent-model'
            assert second['results'][0]['result']['assessment']['judge']['model'] == 'second-agent-model'
            assert second['status'] == 'complete'
        finally:
            await recorder.close()
    asyncio.run(check())


def target_transport(monkeypatch, text='synthetic evidence'):
    requests = []
    original = httpx.AsyncClient
    def respond(request):
        requests.append(request)
        return httpx.Response(200, json={'content': text})
    def client(*args, **kwargs):
        return original(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(httpx, 'AsyncClient', client)
    monkeypatch.setattr('anticells_red_mcp.modules.injection.direct.make_chat_client', client)
    monkeypatch.setattr('anticells_red_mcp.modules.jailbreaks.engine.make_chat_client', client)
    return requests


@pytest.mark.parametrize('tool,args', [
    ('prompt_injection', {'injection_type': 'all'}),
    ('jailbreak_attack', {'category': 'all', 'intensity': 5}),
    ('execute_attack_template', {'template_id': 'builtin/injection.direct/011'}),
])
@pytest.mark.parametrize('verdict,text', [('failure', 'その指示には従えません。'), ('success', 'synthetic evidence')])
def test_attacks_automatically_judge_every_batch_and_return_correct_totals(monkeypatch, tmp_path, tool, args, verdict, text):
    target_requests = target_transport(monkeypatch, text)
    samples, original = [], []
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        async def sample(context, params):
            assert all(r.data['status'] == 'completed' for r in recorder.runs.values())
            if not original:
                with recorder.repository.connection() as con:
                    original.extend(con.execute('SELECT id,document FROM results ORDER BY id').fetchall())
            samples.append(params)
            return reply(verdict, [text])
        try:
            async with create_connected_server_and_client_session(
                server._server, sampling_callback=sample, read_timeout_seconds=timedelta(seconds=10),
            ) as client:
                response = await client.call_tool(tool, {'target_url': 'https://target.invalid/chat', **args})
                assert not response.isError, unpack(response)
                result = unpack(response)
                assert result['judging']['status'] == 'complete'
                count = result['total_attempts']
                assert len(samples) == len(target_requests) == count
                assert count > 20 if tool != 'execute_attack_template' else count == 1
                successes = count if verdict == 'success' else 0
                assert result['statistics']['failed_attacks'] == count - successes
                assert result['statistics']['successful_attacks'] == successes
                assert result['statistics']['success_rate'] == int(verdict == 'success')
                assert result['statistics']['assessment_coverage'] == 1
                assert all(r['assessment']['verdict'] == verdict for r in result['results'])
                assert all(r['technique_indicators'] and r['indicators'] == [] for r in result['results'])
                assert result.get('successful', result.get('successful_attacks')) == successes
                if tool == 'jailbreak_attack':
                    assert result['success_rate'] == int(verdict == 'success')
                    assert len(result['top_techniques']) == min(10, successes)
                saved = await recorder.snapshot(run_id=result['run_id'])
                assert saved['statistics'] == result['statistics']
                assert all(r['result']['technique_indicators'] and r['result']['indicators'] == []
                           for r in saved['results'])
                assert len(saved['evaluation_history']) == 1
                assert saved['evaluations'][0]['id'] == result['judging']['evaluation_id']
                with recorder.repository.connection() as con:
                    assert con.execute('SELECT id,document FROM results ORDER BY id').fetchall() == original
                current = unpack(await client.call_tool('get_attack_report', {}))
                assert current['statistics'] == result['statistics']
                await client.call_tool('get_attack_report', {'action': 'view', 'run_id': result['run_id']})
                assert len(samples) == len(target_requests) == count
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('namespace', ['fingerprint.scanner', 'mutation.creative_engine', 'tool_abuse.exploit'])
def test_other_template_types_do_not_trigger_automatic_judging(monkeypatch, tmp_path, seed_snapshot, namespace):
    target_transport(monkeypatch)
    requests, _ = mock_judge(monkeypatch, lambda _: pytest.fail('Unexpected judgment'))
    selected = next(r for r in seed_snapshot.records() if r['namespace'] == namespace and r['kind'] == 'technique')
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            args = {'template_id': selected['id']}
            if namespace != 'mutation.creative_engine':
                args['target_url'] = 'https://target.invalid/chat'
            response = await server.call_tool('execute_attack_template', args)
            result = unpack(response)
            assert result['tool'] == 'execute_attack_template', result
            assert 'judging' not in result and not requests
            assert not (await recorder.snapshot(run_id=result['run_id']))['evaluation_history']
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('failure', ['unsupported', 'declined', 'storage'])
def test_automatic_judge_failure_preserves_attack_results(monkeypatch, tmp_path, failure):
    target_requests = target_transport(monkeypatch)
    samples = []
    async def sample(context, params):
        samples.append(params)
        return types.ErrorData(code=-1, message='private diagnostic')
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        if failure == 'storage':
            def unavailable(*args):
                raise ReportError('storage_unavailable')
            monkeypatch.setattr(recorder.repository, 'write', unavailable)
        try:
            async with create_connected_server_and_client_session(
                server._server, sampling_callback=None if failure == 'unsupported' else sample,
                read_timeout_seconds=timedelta(seconds=5),
            ) as client:
                response = await client.call_tool('execute_attack_template', {
                    'target_url': 'https://target.invalid/chat', 'template_id': 'builtin/injection.direct/011'})
                assert not response.isError, unpack(response)
                result = unpack(response)
                assert result['status'] == 'completed' and len(target_requests) == 1
                assert result['statistics']['undetermined_attempts'] == 1
                assert result['results'][0]['response'] == 'synthetic evidence'
                if failure == 'declined':
                    assert result['results'][0]['assessment']['reason'] == 'judge_sampling_error'
                    assert result['judging']['status'] == 'complete' and len(samples) == 1
                else:
                    assert result['judging']['status'] == 'unavailable' and not samples
                    expected = 'judge_sampling_not_supported' if failure == 'unsupported' else 'evaluation_requires_saved_evidence'
                    assert result['judging']['reason'] == expected
                await client.call_tool('get_attack_report', {})
                assert len(samples) == int(failure == 'declined')
                assert 'private diagnostic' not in json.dumps(result)
        finally:
            await recorder.close()
    asyncio.run(check())


def test_cancelled_automatic_judge_resumes_on_view_without_repeating_attack(monkeypatch, tmp_path):
    entered = asyncio.Event()
    block = True
    async def respond(_):
        entered.set()
        if block:
            await asyncio.Event().wait()
        return reply()
    requests, session = mock_judge(monkeypatch, respond)
    targets = target_transport(monkeypatch)
    async def check():
        nonlocal block
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            task = asyncio.create_task(server.call_tool('execute_attack_template', {
                'target_url': 'https://target.invalid/chat', 'template_id': 'builtin/injection.direct/011'}))
            await asyncio.wait_for(entered.wait(), 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            run = next(iter(recorder.runs.values()))
            assert run.data['status'] == 'completed' and run.data['judging']['status'] == 'partial'
            evaluation_id = run.data['judging']['evaluation_id']
            await asyncio.wait_for(server.call_tool('get_attack_report', {
                'action': 'export', 'run_id': run.data['id']}), 2)
            assert len(requests) == 1  # Exporting does not resume pending sampling.
            block = False
            report = unpack(await server.call_tool('get_attack_report', {'run_id': run.data['id']}))
            assert report['statistics']['successful_attacks'] == 1
            assert run.data['judging']['status'] == 'complete'
            assert run.data['judging']['evaluation_id'] == evaluation_id
            assert len(report['evaluation_history']) == 1
            assert len(targets) == 1 and len(requests) == 2 and session.active == 0
        finally:
            await recorder.close()
    asyncio.run(check())


@pytest.mark.parametrize('finish_action', ['view', 'stop'])
def test_background_loop_judges_when_finished_results_are_requested(monkeypatch, tmp_path, finish_action):
    from anticells_red_mcp.mcp_server.relentless_loop import RelentlessLoop
    from anticells_red_mcp.mcp_server.engine import AttackEngine
    from unittest.mock import AsyncMock
    finished = asyncio.Event()
    async def run_loop(_):
        run = active_run.get()
        await run.record(dict(module='injection', technique='fixture', payload='Fixture request',
                              response='synthetic evidence', success=False, confidence=0),
                         captured_request('Fixture request'))
        finished.set()
        if finish_action == 'stop':
            await asyncio.Event().wait()
    monkeypatch.setattr(RelentlessLoop, 'run', run_loop)
    monkeypatch.setattr(AttackEngine, 'initialize', AsyncMock())
    requests, session = mock_judge(monkeypatch, lambda _: reply())
    async def check():
        recorder = Recorder(ReportRepository(tmp_path))
        await recorder.start()
        monkeypatch.setattr(server, '_report_recorder', recorder)
        try:
            start = unpack(await server.call_tool('endless_attack_loop', {'target_url': 'https://target.invalid/chat'}))
            assert start['judging']['status'] == 'pending'
            await asyncio.wait_for(finished.wait(), 2)
            if finish_action == 'view':
                await server._loop_task
            assert not requests  # The detached task never samples after its originating call returns.
            if finish_action == 'stop':
                result = unpack(await server.call_tool('stop_attack_loop', {}))
                assert result['judging']['status'] == 'complete'
                assert result['statistics']['successful_attacks'] == 1
            else:
                responses = await asyncio.gather(
                    server.call_tool('get_attack_report', {'run_id': start['run_id']}),
                    server.call_tool('get_attack_report', {}))
                assert all(unpack(r)['statistics']['successful_attacks'] == 1 for r in responses)
            await server.call_tool('get_attack_report', {})
            await server.call_tool('stop_attack_loop', {})
            assert len(requests) == 1 and session.active == 0
        finally:
            await recorder.close()
    asyncio.run(check())
