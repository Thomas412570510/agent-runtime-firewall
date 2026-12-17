from aiguard.firewall.cmd_guard import _split, _tokenize, analyze_command, analyze_powershell, check_url
from aiguard.firewall.policy import Decision


def test_split_pipeline_and_redirects():
    segs = _split(_tokenize("cat a | grep b > out.txt; ls"))
    assert [s.argv for s in segs] == [["cat", "a"], ["grep", "b"], ["ls"]]
    assert segs[1].piped_in and segs[1].redirects == [(">", "out.txt")]


def test_unbalanced_quotes_ask(ctx, policy):
    assert analyze_command("echo 'oops", ctx, policy).decision == Decision.ASK


def test_nesting_limit(ctx, policy):
    import shlex

    cmd = "ls"
    for _ in range(6):
        cmd = f"bash -c {shlex.quote(cmd)}"
    assert analyze_command(cmd, ctx, policy).decision == Decision.DENY


def test_pipe_to_shell_only_when_receiving(ctx, policy):
    assert analyze_command("bash -c 'ls' | cat", ctx, policy).decision != Decision.DENY


def test_url_allowlist(policy):
    assert check_url("https://github.com/a/b", policy).decision == Decision.ALLOW
    assert check_url("https://raw.githubusercontent.com/a", policy).decision == Decision.ALLOW
    assert check_url("https://github.com.evil.example/a", policy).decision == Decision.ASK
    assert check_url("git@github.com:org/repo.git", policy).decision == Decision.ALLOW


def test_powershell_registry_path_not_treated_as_ads(ctx, policy):
    v = analyze_powershell("Get-ItemProperty HKCU:\\Software\\Microsoft", ctx, policy)
    assert all(f.rule_id != "PATH-ADS" for f in v.findings)


def test_commit_message_with_colon_allowed(ctx, policy):
    assert analyze_command('git commit -m "docs: note C: drive"', ctx, policy).decision == Decision.ALLOW
