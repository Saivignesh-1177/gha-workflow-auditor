import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import yaml

from ghaudit.__main__ import audit_file, main, to_sarif

EX = Path(__file__).resolve().parents[1] / "examples"


def rules_for(yaml_text: str) -> set[str]:
    from ghaudit.checks import ALL_CHECKS
    wf = yaml.safe_load(yaml_text)
    return {f.rule for c in ALL_CHECKS for f in c(wf, yaml_text)}


BASE = "permissions: {contents: read}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"


class Examples(unittest.TestCase):
    def test_vulnerable_example_hits_every_rule(self):
        found = {f.rule for f in audit_file(EX / "vulnerable.yml")}
        self.assertEqual(found, {f"GHA00{i}" for i in range(1, 9)})

    def test_hardened_example_is_clean(self):
        self.assertEqual(audit_file(EX / "hardened.yml"), [])

    def test_sarif_shape(self):
        sarif = to_sarif({EX / "vulnerable.yml": audit_file(EX / "vulnerable.yml")})
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])


class Cli(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(a) for a in argv])
        return code, out.getvalue(), err.getvalue()

    def test_missing_target_is_an_error_not_a_clean_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = self.run_cli(Path(tmp) / ".github" / "workfows")
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)
        self.assertEqual(out, "")

    def test_exit_codes_for_the_examples(self):
        root = Path(__file__).resolve().parents[1] / "examples"
        self.assertEqual(self.run_cli(root / "vulnerable.yml")[0], 1)
        self.assertEqual(self.run_cli(root / "hardened.yml")[0], 0)


class Checks(unittest.TestCase):
    def test_on_key_parsed_as_bool(self):
        # YAML 1.1 turns `on:` into True. The trigger detection must still work.
        y = "on: pull_request_target\n" + BASE + \
            "      - uses: actions/checkout@v4\n        with: {ref: '${{ github.head_ref }}', persist-credentials: false}\n"
        self.assertIn("GHA003", rules_for(y))

    def test_checkout_without_ref_under_prt_is_ok(self):
        y = "on: pull_request_target\n" + BASE + \
            "      - uses: actions/checkout@v4\n        with: {persist-credentials: false}\n"
        self.assertNotIn("GHA003", rules_for(y))

    def test_env_indirection_not_flagged(self):
        y = "on: issues\n" + BASE + \
            "      - env: {T: '${{ github.event.issue.title }}'}\n        run: echo \"$T\"\n"
        self.assertNotIn("GHA002", rules_for(y))

    def test_github_script_injection(self):
        y = "on: issues\n" + BASE + \
            "      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.event.issue.body }}')\n"
        self.assertIn("GHA002", rules_for(y))

    def test_safe_contexts_not_flagged(self):
        y = "on: push\n" + BASE + "      - run: echo ${{ github.sha }} ${{ github.event.pull_request.number }}\n"
        self.assertNotIn("GHA002", rules_for(y))

    def test_write_all(self):
        self.assertIn("GHA004", rules_for("on: push\npermissions: write-all\njobs: {}\n"))

    def test_local_action_and_docker_digest_not_pin_checked(self):
        # A docker:// tag is checked now (gap 19); a digest-pinned image and a local action stay unflagged.
        y = "on: push\n" + BASE + "      - uses: ./.github/actions/x\n      - uses: docker://alpine@sha256:" + "a" * 64 + "\n"
        self.assertNotIn("GHA001", rules_for(y))


def B(on, steps):
    return f"on: {on}\npermissions: {{contents: read}}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"


def run(cmd):
    return f"      - run: {cmd}\n"


def checkout(ref):
    return f"      - uses: actions/checkout@v4\n        with: {{ref: '{ref}', persist-credentials: false}}\n"


class Gaps(unittest.TestCase):
    """Each test is one detection gap that the previous version missed."""

    # GHA002: script injection
    def test_gap01_gha002_or_default(self):
        self.assertIn("GHA002", rules_for(B("issues", run("echo \"${{ github.event.issue.title || 'x' }}\""))))

    def test_gap02_gha002_bracket_index(self):
        self.assertIn("GHA002", rules_for(B("issues", run("echo \"${{ github.event['issue']['title'] }}\""))))

    def test_gap03_gha002_case_insensitive(self):
        self.assertIn("GHA002", rules_for(B("issues", run('echo "${{ GitHub.Event.Issue.Title }}"'))))

    def test_gap04_gha002_tojson_of_parent_object(self):
        self.assertIn("GHA002", rules_for(B("issues", run("echo '${{ toJSON(github.event.issue) }}'"))))

    def test_gap05_gha002_format_argument(self):
        self.assertIn("GHA002", rules_for(B("issues", run("echo \"${{ format('{0}', github.event.issue.body) }}\""))))

    def test_gap06_gha002_workflow_run_head_branch(self):
        self.assertIn("GHA002", rules_for(B("workflow_run", run("echo ${{ github.event.workflow_run.head_branch }}"))))

    # GHA003: pwn request
    def test_gap07_gha003_merge_commit_sha(self):
        y = B("pull_request_target", checkout("${{ github.event.pull_request.merge_commit_sha }}"))
        self.assertIn("GHA003", rules_for(y))

    def test_gap08_gha003_workflow_run_head_sha(self):
        self.assertIn("GHA003", rules_for(B("workflow_run", checkout("${{ github.event.workflow_run.head_sha }}"))))

    def test_gap09_gha003_gh_pr_checkout(self):
        y = B("pull_request_target", run("gh pr checkout ${{ github.event.pull_request.number }}"))
        self.assertIn("GHA003", rules_for(y))

    # GHA006: remote script run without a check
    def test_gap10_gha006_sudo_with_flags(self):
        self.assertIn("GHA006", rules_for(B("push", run("curl -fsSL https://x.example/i.sh | sudo -E bash"))))

    def test_gap11_gha006_pipe_to_python(self):
        self.assertIn("GHA006", rules_for(B("push", run("curl -fsSL https://x.example/i.py | python3"))))

    def test_gap12_gha006_process_substitution(self):
        self.assertIn("GHA006", rules_for(B("push", run("bash <(curl -fsSL https://x.example/i.sh)"))))

    # GHA007: secret written out
    def test_gap13_gha007_tojson_secrets(self):
        self.assertIn("GHA007", rules_for(B("push", run("echo '${{ toJSON(secrets) }}'"))))

    def test_gap14_gha007_base64_here_string(self):
        self.assertIn("GHA007", rules_for(B("push", run('base64 <<< "${{ secrets.KEY }}"'))))

    def test_gap15_gha007_via_env_var(self):
        y = B("push", "      - env: {K: '${{ secrets.KEY }}'}\n        run: echo \"$K\"\n")
        self.assertIn("GHA007", rules_for(y))

    # GHA008: self-hosted runner on pull requests
    def test_gap16_gha008_label_case(self):
        y = B("pull_request", run("true")).replace("runs-on: ubuntu-latest", "runs-on: [Self-Hosted, linux]")
        self.assertIn("GHA008", rules_for(y))

    def test_gap17_gha008_runner_group_labels(self):
        y = B("pull_request", run("true")).replace("runs-on: ubuntu-latest", "runs-on: {group: g, labels: [self-hosted]}")
        self.assertIn("GHA008", rules_for(y))

    # GHA004: over-privileged token
    def test_gap18_gha004_job_write_all(self):
        y = B("push", run("true")).replace("    runs-on:", "    permissions: write-all\n    runs-on:")
        self.assertIn("GHA004", rules_for(y))

    # GHA001: mutable refs
    def test_gap19_gha001_docker_tag(self):
        self.assertIn("GHA001", rules_for(B("push", "      - uses: docker://alpine:3\n")))

    def test_gap20_gha001_reusable_workflow_on_branch(self):
        y = "on: push\npermissions: {contents: read}\njobs:\n  call:\n    uses: org/repo/.github/workflows/w.yml@main\n"
        self.assertIn("GHA001", rules_for(y))


class NoOverreach(unittest.TestCase):
    """Cases a broader check could wrongly flag."""

    def test_contains_does_not_leak(self):
        self.assertNotIn("GHA002", rules_for(B("issues", run("echo ${{ contains(github.event.issue.title, 'x') }}"))))

    def test_comparison_does_not_leak(self):
        y = B("issues", run("echo ${{ github.event.issue.title == 'x' && 'yes' || 'no' }}"))
        self.assertNotIn("GHA002", rules_for(y))

    def test_tojson_of_safe_field(self):
        self.assertNotIn("GHA002", rules_for(B("issues", run("echo '${{ toJSON(github.event.issue.number) }}'"))))

    def test_secret_in_auth_header_not_gha007(self):
        y = B("push", '      - run: |\n          curl -H "Authorization: Bearer ${{ secrets.T }}" https://x.example\n')
        self.assertNotIn("GHA007", rules_for(y))

    def test_secret_env_piped_to_stdin_not_gha007(self):
        y = B("push", "      - env: {K: '${{ secrets.KEY }}'}\n        run: echo \"$K\" | docker login -u u --password-stdin\n")
        self.assertNotIn("GHA007", rules_for(y))

    def test_curl_to_file_not_gha006(self):
        self.assertNotIn("GHA006", rules_for(B("push", run("curl -fsSL https://x.example/a.tgz | sha256sum"))))

    def test_reusable_workflow_pinned_to_sha(self):
        y = "on: push\npermissions: {contents: read}\njobs:\n  call:\n    uses: org/repo/.github/workflows/w.yml@" + "b" * 40 + "\n"
        self.assertNotIn("GHA001", rules_for(y))

    def test_local_reusable_workflow(self):
        y = "on: push\npermissions: {contents: read}\njobs:\n  call:\n    uses: ./.github/workflows/w.yml\n"
        self.assertNotIn("GHA001", rules_for(y))

    def test_self_hosted_on_push_only(self):
        y = B("push", run("true")).replace("runs-on: ubuntu-latest", "runs-on: [Self-Hosted, linux]")
        self.assertNotIn("GHA008", rules_for(y))

    def test_pr_number_checkout_under_plain_pull_request(self):
        self.assertNotIn("GHA003", rules_for(B("pull_request", run("gh pr checkout ${{ github.event.pull_request.number }}"))))


if __name__ == "__main__":
    unittest.main()
