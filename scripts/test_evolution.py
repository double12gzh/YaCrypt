#!/usr/bin/env python3
import json
import os
import test_runtime_adapters as adapters
from pathlib import Path
import unittest
from unittest.mock import patch

import test_agentctl as fixtures
from agentctl import Error, git
from evolution import Evolution, detect, validate_policy, KINDS

POLICY=dict(automatic_kinds=list(KINDS),author=dict(harness='pi',model='magpie/agentrouter/gpt-6.1-sol'),
            reviewer=dict(harness='omp',model='magpie/amd/DeepSeek-V4.1-Flash'),run_seconds=300,gate_seconds=600)


class EvolutionTests(unittest.TestCase):
    setUp=fixtures.LedgerTests.setUp

    def prepare(self):
        p=self.root/'docs/start.md';p.write_text('[missing](absent.md)\n')
        git(self.root,'add','.');git(self.root,'commit','-m','broken link fixture')
        return Evolution(self.ledger)

    def test_discovery_deduplicates_and_does_not_invent_tasks(self):
        flow=self.prepare()
        with patch('evolution.snapshot_probe',return_value={'stable':True}):
            self.assertEqual(len(flow.scan(self.root)),1)
            flow.scan(self.root);self.assertEqual(len(flow.candidates()),1)
            self.assertEqual(self.ledger.db.execute('SELECT count(*) FROM tasks').fetchone()[0],0)
            (self.root/'docs/absent.md').write_text('resolved\n')
            git(self.root,'add','.');git(self.root,'commit','-m','resolve link')
            flow.scan(self.root)
            self.assertEqual(flow.candidates()[0]['state'],'resolved')
            with patch('evolution.execute',side_effect=AssertionError('must not call models')):
                self.assertEqual(flow.tick(self.root,POLICY),dict(state='idle',agent_runs=0))

    def test_queued_failure_never_relaunches_on_repeat_scan(self):
        flow=self.prepare()
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch('evolution.execute',return_value={'state':'failed'}) as run:
            result=flow.tick(self.root,POLICY)
            self.assertEqual(result['state'],'failed')
            self.assertEqual(run.call_count,1)
            again=flow.tick(self.root,POLICY)
            self.assertEqual(again['state'],'idle')
            self.assertEqual(run.call_count,1)
        report=Path(result['integration'])/'docs/tasks'/(result['id']+'-retrospective.md')
        self.assertIn('未完成',report.read_text())
        self.assertFalse((Path(result['integration'])/'LESSONS.md').exists())

    def test_complete_cycle_writes_git_feedback_without_touching_main(self):
        flow=self.prepare()
        (self.root/'docs/exists.md').write_text('intended target')
        (self.root/'scripts').mkdir()
        (self.root/'scripts/verify.sh').write_text('#!/bin/sh\nexit 0\n')
        git(self.root,'add','.');git(self.root,'commit','-m','fixture gate')
        before=git(self.root,'rev-parse','HEAD')
        adapters.AdapterTests.fake_tools(self)
        policy=dict(POLICY,author=dict(harness='pi',model='magpie/test-gemini'),reviewer=dict(harness='omp',model='magpie/test-claude'))
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch.dict(os.environ,{'EV_DOC_FIX':'1'}),patch('evolution.coauthor',return_value='Co-Authored-By: GPT <noreply@openai.com>'):
            result=flow.tick(self.root,policy)
            self.assertEqual(result['state'],'complete',result)
            self.assertEqual(result['agent_runs'],2)
            self.assertEqual(flow.tick(Path(result['integration']),policy)['state'],'idle')
        self.assertEqual(git(self.root,'rev-parse','HEAD'),before)
        task=self.ledger.task(result['id'])
        self.assertEqual(task['state'],'integrated')
        self.assertNotEqual(task['integrated_target'],'main')
        target=Path(result['integration'])
        self.assertEqual(git(target,'status','--porcelain'),'')
        self.assertIn(result['id'],(target/'LESSONS.md').read_text())
        self.assertIn('未合并 main',(target/'docs/tasks'/(result['id']+'-retrospective.md')).read_text())

    def test_reconcile_requires_stopped_and_grants_a_new_explicit_generation(self):
        flow=self.prepare()
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch('evolution.execute',return_value={'state':'failed'}):
            result=flow.tick(self.root,POLICY)
        with self.assertRaisesRegex(Error,'stopped'):
            flow.reconcile(result['id'],False,'inspect')
        item=flow.reconcile(result['id'],True,'operator verified child stopped; allow another bounded attempt')
        self.assertEqual(item['generation'],2)
        self.assertEqual(item['state'],'detected')
        self.assertNotIn('task',item)
        self.assertEqual(self.ledger.task(result['id'])['state'],'ready')
        self.assertTrue(Path(result['worktree']).exists())

    def test_worktree_provisioning_failure_keeps_journal_and_never_dispatches(self):
        flow=self.prepare()
        def fail_worktree(repo,*args):
            if args[:2]==('worktree','add'):raise Error('injected worktree provisioning failure')
            return git(repo,*args)
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch('evolution.git',side_effect=fail_worktree),patch('evolution.execute') as run:
            result=flow.tick(self.root,POLICY)
            self.assertEqual(result['state'],'failed')
            self.assertEqual(result['agent_runs'],0)
            self.assertIn('injected',result['error'])
            journal=flow.directory/result['id']/'cycle.json'
            self.assertEqual(json.loads(journal.read_text())['state'],'failed')
            self.assertEqual(flow.candidates()[0]['task'],result['id'])
            self.assertEqual(flow.tick(self.root,POLICY)['state'],'idle')
            run.assert_not_called()
        self.assertEqual(flow.reconcile(result['id'],True,'fixture stopped')['generation'],2)

    def test_linked_controller_uses_distinct_author_and_integration_worktrees(self):
        self.prepare()
        controller=self.root/'.worktrees/controller'
        git(self.root,'worktree','add','-b','controller',str(controller))
        from agentctl import Ledger
        ledger=Ledger(controller);self.addCleanup(ledger.db.close)
        flow=Evolution(ledger)
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch('evolution.execute',return_value={'state':'failed'}):
            result=flow.tick(controller,POLICY)
        self.assertEqual(result['state'],'failed')
        self.assertEqual(result['agent_runs'],1)
        self.assertEqual(Path(result['worktree']).parent,(self.root/'.worktrees/agentctl').resolve())
        self.assertEqual(Path(result['integration']).parent,(self.root/'.worktrees').resolve())
        self.assertNotEqual(result['worktree'],result['integration'])
        self.assertTrue(Path(result['worktree']).is_dir())
        self.assertTrue(Path(result['integration']).is_dir())

    def test_failed_review_requires_explicit_recheck_then_resumes_feedback(self):
        flow=self.prepare()
        (self.root/'docs/exists.md').write_text('intended target')
        (self.root/'scripts').mkdir();(self.root/'scripts/verify.sh').write_text('#!/bin/sh\nexit 0\n')
        git(self.root,'add','.');git(self.root,'commit','-m','fixture gate')
        before=git(self.root,'rev-parse','HEAD');adapters.AdapterTests.fake_tools(self)
        policy=dict(POLICY,author=dict(harness='pi',model='magpie/test-gemini'),reviewer=dict(harness='omp',model='magpie/test-claude'))
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch.dict(os.environ,{'EV_DOC_FIX':'1','EV_REVIEW_ISSUES':'1'}),patch('evolution.coauthor',return_value='Co-Authored-By: GPT <noreply@openai.com>'):
            failed=flow.tick(self.root,policy);self.assertEqual(failed['state'],'failed')
            self.assertEqual(flow.resume(failed['id'],False,'not approved yet')['state'],'failed')
            # Late recovery must fail before a gate, model call or journal mutation.
            directory=flow.directory/failed['id']
            journal=(directory/'cycle.json').read_bytes()
            with patch('evolution.time.time',return_value=flow.ledger.task(failed['id'])['expires']+1),patch('evolution.full_gate') as late_gate,patch('evolution.execute') as late_run:
                with self.assertRaisesRegex(Error,'original lease'):
                    flow.resume(failed['id'],True,'late explicit recheck')
                late_gate.assert_not_called();late_run.assert_not_called()
            self.assertEqual((directory/'cycle.json').read_bytes(),journal)
            os.environ.pop('EV_REVIEW_ISSUES')
            result=flow.resume(failed['id'],True,'operator requests one evidence-backed recheck')
        self.assertEqual(result['state'],'complete',result)
        self.assertEqual(result['agent_runs'],3)
        self.assertEqual(git(self.root,'rev-parse','HEAD'),before)
        self.assertTrue(list((flow.directory/result['id']).glob('prior-cycle-*.json')))
        self.assertTrue(list((flow.directory/result['id']).glob('failed-retrospective-*.md')))

    def test_dirty_discovery_and_concurrent_cycle_are_rejected(self):
        flow=self.prepare()
        (self.root/'docs/start.md').write_text('dirty')
        with self.assertRaisesRegex(Error,'clean'):
            detect(self.root)
        with flow.lock():
            with self.assertRaisesRegex(Error,'active'):
                with Evolution(self.ledger).lock():pass

    def test_policy_rejects_unknown_actions_and_same_model_via_other_harness(self):
        validate_policy(POLICY)
        wrong=json.loads(json.dumps(POLICY));wrong['automatic_kinds'].append('upgrade_crypto')
        with self.assertRaises(Error):validate_policy(wrong)
        wrong=json.loads(json.dumps(POLICY));wrong['reviewer']['model']='another/route/gpt-6.1-sol'
        with self.assertRaisesRegex(Error,'different'):validate_policy(wrong)
        colon_same=json.loads(json.dumps(POLICY))
        colon_same['author']['model']='magpie/claude-sonnet-4-5:high'
        colon_same['reviewer']['model']='magpie/claude-sonnet-4-5:low'
        with self.assertRaisesRegex(Error,'different'):validate_policy(colon_same)
        wrong=dict(POLICY,auto_push=True)
        with self.assertRaisesRegex(Error,'Unknown'):validate_policy(wrong)

    def test_uncreated_optional_allowed_path_retrospective_rollback_watch_backlog_and_cli_json(self):
        import subprocess, sys
        import quality_intake as quality

        # 1. Root Markdown broken links are detected while inline backtick code spans `[demo](fake.md)` are ignored
        (self.root/'README.md').write_text('Inline sample `[demo](not_a_real_link.md)` and real [broken](missing_root.md)\n')
        (self.root/'src/cli').mkdir(parents=True);(self.root/'src/cli/mod.rs').write_text('v0\n')
        (self.root/'src/tui/app').mkdir(parents=True);(self.root/'src/tui/app/mod.rs').write_text('v0\n')
        (self.root/'tests').mkdir()
        (self.root/'scripts').mkdir()
        for helper in ('agentctl.py','agy_runner.py'):
            (self.root/'scripts'/helper).write_text((Path(__file__).with_name(helper)).read_text(encoding='utf-8'),encoding='utf-8')
        (self.root/'scripts/verify.sh').write_text('#!/bin/sh\nif [ "$FAIL_RETRO" = 1 ] && [ -f LESSONS.md ]; then exit 1; fi\nexit 0\n')
        git(self.root,'add','.');git(self.root,'commit','-m','fixture setup')

        with patch('evolution.snapshot_probe',return_value={'stable':True}):
            found=detect(self.root)
        self.assertEqual([item['path'] for item in found],['README.md'])
        self.assertEqual(found[0]['evidence']['target'],'missing_root.md')
        (self.root/'README.md').write_text('Clean root doc with `[demo](not_a_real_link.md)` only.\n')
        git(self.root,'add','README.md');git(self.root,'commit','-m','clean root readme')

        # 2. Approve TWO independent backlogs on main; first allows an optional new test file that author does NOT create
        flow=Evolution(self.ledger)
        b1=Path(self.tmp.name)/'b1.json'
        b1.write_text(json.dumps(dict(
            title='Fix cli behavior',
            goal='Fix src/cli/mod.rs; optional new test file allowed.',
            allowed_paths=['src/cli/mod.rs','tests/optional_new.rs'],
            acceptance=['Behavior fixed'],
            reproduction=['cargo test'],
            evidence='Operator repro 1',
        )))
        b2=Path(self.tmp.name)/'b2.json'
        b2.write_text(json.dumps(dict(
            title='Fix tui behavior',
            goal='Fix src/tui/app/mod.rs.',
            allowed_paths=['src/tui/app/mod.rs'],
            acceptance=['TUI fixed'],
            reproduction=['cargo test'],
            evidence='Operator repro 2',
        )))
        p1=quality.propose(flow,self.root,backlog=b1)
        p2=quality.propose(flow,self.root,backlog=b2)
        quality.approve(flow,self.root,p1['id'],'operator','approve p1')
        quality.approve(flow,self.root,p2['id'],'operator','approve p2')

        adapters.AdapterTests.fake_tools(self)
        policy=dict(POLICY,author=dict(harness='pi',model='magpie/o3-mini'),reviewer=dict(harness='omp',model='magpie/claude-test'))
        for name in ('pi','omp'):
            p=Path(self.tmp.name)/'bin'/name
            p.write_text(
                p.read_text()
                .replace(
                    "Path('docs/result.md').write_text('real fixture subprocess\\n')",
                    "(Path('src/tui/app/mod.rs') if 'src/tui/app/mod.rs' in a[-1] else Path('src/cli/mod.rs')).write_text('real fixture subprocess\\n')",
                )
                .replace("['test-gemini','test-claude']","['o3-mini','claude-test']")
                .replace("test-gemini","o3-mini")
                .replace("test-claude","claude-test")
            )

        # 3. Inject failure during retrospective-gate: MUST rollback LESSONS.md, release integration slot, and allow clean resume!
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch.dict(os.environ,{'FAIL_RETRO':'1'}):
            failed=flow.tick(self.root,policy)
        self.assertEqual(failed['state'],'failed',failed)
        self.assertEqual(flow.ledger.task(failed['id'])['state'],'approved')
        self.assertIsNone(flow.ledger.db.execute('SELECT 1 FROM integration').fetchone())
        self.assertFalse((Path(failed['integration'])/'LESSONS.md').exists())

        with patch('evolution.snapshot_probe',return_value={'stable':True}):
            resumed=flow.resume(failed['id'],False,'retry completion after retrospective gate environment recovered')
        self.assertEqual(resumed['state'],'complete',resumed)

        # 4. Scanning candidate branch (as watch cycle 2 does) MUST NOT poison remaining main backlog into 'stale',
        #    and CLI `tick` stdout MUST be a single valid JSON document!
        remaining_id = p2['id'] if resumed['source']['proposal'] == p1['id'] else p1['id']
        with patch('evolution.snapshot_probe',return_value={'stable':True}):
            idle_on_cand=flow.tick(Path(resumed['integration']),policy)
        self.assertEqual(idle_on_cand['state'],'idle')
        cands={c['proposal']:c['state'] for c in flow.candidates() if c['kind']=='approved_backlog'}
        self.assertEqual(cands[remaining_id],'detected','watch candidate-branch scan must not mark main backlog stale')

        policy_file=Path(self.tmp.name)/'policy.json'
        policy_file.write_text(json.dumps(policy))
        cli_res=subprocess.run(
            [sys.executable,str(Path(__file__).with_name('evolution.py')),'--repo',str(self.root),'tick','--policy',str(policy_file)],
            capture_output=True,text=True,
        )
        self.assertEqual(cli_res.returncode,0,cli_res.stderr)
        parsed_stdout=json.loads(cli_res.stdout)
        self.assertEqual(len(parsed_stdout),1)
        self.assertEqual(parsed_stdout[0]['state'],'complete')

    def test_template_policy_sanitized_and_post_finish_commit_failure_restores_lessons(self):
        template_path=Path(__file__).resolve().parent.parent/'docs/templates/evolution-policy.json'
        template_text=template_path.read_text(encoding='utf-8')
        for private_token in ('magpie','agentrouter','gpt-6.1-sol'):
            self.assertNotIn(private_token,template_text.lower())
        validate_policy(json.loads(template_text))

        # Simulate git commit failure AFTER ledger.finish() inside complete(): LESSONS.md must not stay dirty/staged
        flow=self.prepare()
        (self.root/'docs/exists.md').write_text('intended target')
        (self.root/'scripts').mkdir()
        (self.root/'scripts/verify.sh').write_text('#!/bin/sh\nexit 0\n')
        git(self.root,'add','.');git(self.root,'commit','-m','fixture gate')
        adapters.AdapterTests.fake_tools(self)
        policy=dict(POLICY,author=dict(harness='pi',model='magpie/test-gemini'),reviewer=dict(harness='omp',model='magpie/test-claude'))

        real_git=git
        def fail_feedback_commit(repo,*args):
            if 'commit' in args and any('verified feedback' in str(a) for a in args):
                raise Error('simulated post-finish feedback commit failure')
            return real_git(repo,*args)

        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch.dict(os.environ,{'EV_DOC_FIX':'1'}),patch('evolution.coauthor',return_value='Co-Authored-By: GPT <noreply@openai.com>'),patch('evolution.git',side_effect=fail_feedback_commit):
            failed=flow.tick(self.root,policy)
        self.assertEqual(failed['state'],'failed',failed)
        self.assertEqual(failed.get('failure_class'),'feedback',failed)
        cand=Path(failed['integration'])
        self.assertFalse((cand/'LESSONS.md').exists(),'post-finish commit failure must restore/remove dirty LESSONS.md')
        self.assertEqual(real_git(cand,'diff','--cached','--name-only'),'','post-finish commit failure must unstage feedback files')

    def test_keyboard_interrupt_persists_failed_cycle_and_codex_coauthor(self):
        from evolution import coauthor
        self.assertEqual(coauthor('codex-mini'), 'Co-Authored-By: GPT <noreply@openai.com>')
        self.assertEqual(coauthor('vendor/codex-5.3:high'), 'Co-Authored-By: GPT <noreply@openai.com>')

        flow=self.prepare()
        (self.root/'docs/exists.md').write_text('intended target')
        (self.root/'scripts').mkdir()
        (self.root/'scripts/verify.sh').write_text('#!/bin/sh\nexit 0\n')
        git(self.root,'add','.');git(self.root,'commit','-m','interrupt fixture')
        adapters.AdapterTests.fake_tools(self)
        policy=dict(POLICY,author=dict(harness='pi',model='magpie/test-gemini'),reviewer=dict(harness='omp',model='magpie/test-claude'))

        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch.dict(os.environ,{'EV_DOC_FIX':'1'}),patch('evolution.coauthor',return_value='Co-Authored-By: GPT <noreply@openai.com>'),patch('evolution.full_gate',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                flow.tick(self.root,policy)

        cycles=list(flow.directory.glob('EV-*/cycle.json'))
        self.assertEqual(len(cycles),1)
        saved=json.loads(cycles[0].read_text(encoding='utf-8'))
        self.assertEqual(saved['state'],'failed')
        self.assertIn('KeyboardInterrupt',saved['error'])

        # Also verify KeyboardInterrupt during resume() persists failed state cleanly
        flow2=Evolution(self.ledger)
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch.dict(os.environ,{'EV_DOC_FIX':'1','EV_REVIEW_ISSUES':'1'}),patch('evolution.coauthor',return_value='Co-Authored-By: GPT <noreply@openai.com>'):
            flow2.reconcile(saved['id'],True,'allow clean resume interrupt check')
            failed2=flow2.tick(self.root,policy)
            self.assertEqual(failed2['state'],'failed')
        with patch('evolution.snapshot_probe',return_value={'stable':True}),patch('evolution.coauthor',return_value='Co-Authored-By: GPT <noreply@openai.com>'),patch('evolution.full_gate',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                flow2.resume(failed2['id'],True,'operator recheck interrupted')
        saved2=json.loads((flow2.directory/failed2['id']/'cycle.json').read_text(encoding='utf-8'))
        self.assertEqual(saved2['state'],'failed')
        self.assertIn('KeyboardInterrupt',saved2['error'])


if __name__=='__main__':unittest.main(verbosity=2)
