"""Narrow static policy for the known trusted release workflow source.
No external service/network, no workflow mutation or actual signing.
"""
from pathlib import Path
import re
import unittest

PATH=Path(__file__).resolve().parents[1]/'.github/workflows/release-candidate.yml'
EXTERNAL_ALLOWED={
    'actions/checkout','actions/upload-artifact',
    'actions/download-artifact','actions/attest',
}
ACTION_LINE=re.compile(r'^(\s*)(?:-\s+)?uses:\s+([a-z0-9-]+/[a-z0-9-]+)@([a-f0-9]{40})(?:\s+#.*)?$')
USE_KEY=re.compile(r'(^|[\s{,])(?:uses|"uses"|\'uses\')\s*:')


def validate(source):
    """The checked workflow uses only simple literal action lines (no reusable
    workflow, expression, anchor, inline map, docker image or quoted key).
    Reject unsupported shapes rather than silently skipping them.
    """
    lines=source.splitlines();uses=[];checkout=0
    for i,line in enumerate(lines):
        if line.lstrip().startswith('#') or not USE_KEY.search(line):continue
        match=ACTION_LINE.fullmatch(line)
        if not match or match.group(2) not in EXTERNAL_ALLOWED:
            raise ValueError('unapproved or mutable release action reference')
        uses.append(match.group(2))
        if match.group(2)=='actions/checkout':
            checkout+=1
            # Each checkout step must explicitly discard credentials. Its
            # simple literal with-block is validated independently of comments.
            require=match.group(1)+'  with:'
            if lines[i+1:i+2]!=[require] or lines[i+2:i+3]!=[match.group(1)+'    persist-credentials: false']:
                raise ValueError('release checkout persists credentials')
    if not uses or set(uses)!=EXTERNAL_ALLOWED or checkout!=6:
        raise ValueError('release action inventory changed; review required')
    if source.count('    permissions:')!=1 or source.count('    permissions:\n      contents: read\n      actions: read\n      attestations: write\n      id-token: write\n')!=1:
        raise ValueError('release job permission boundary changed')
    if source.count('\npermissions:\n  contents: read\n')!=1:
        raise ValueError('release workflow default permissions changed')
    signed=source.split('\n  attest-candidate:\n')
    if len(signed)!=2 or not all(token in signed[1] for token in (
        "github.repository == 'harchuk/bloodk8s'", "github.event.repository.private == false",
        "github.ref == 'refs/heads/main'", "github.event_name == 'push' || github.event_name == 'workflow_dispatch'",
        'needs: [package, supply-chain, systemd-acceptance, ha-api-isolation, root-immutable-acceptance, reproduce-independent]',
        '--source-ref refs/heads/main --source-digest "$GITHUB_SHA"', '--deny-self-hosted-runners')):
        raise ValueError('release attestation trust or verification boundary changed')
    if 'actions/attest@' in signed[0] or 'id-token: write' in signed[0] or 'attestations: write' in signed[0]:
        raise ValueError('signing authority outside attestation job')
    # The two source-identified hosted jobs must remain separate ordinary
    # Ubuntu VM jobs; never reinterpret a duplicate boot as independent.
    package=source.split('\n  package:\n')
    independent=source.split('\n  reproduce-independent:\n')
    if len(package)!=2 or len(independent)!=2:
        raise ValueError('release independent job boundary missing')
    first=package[1].split('\n  reproduce-independent:\n')[0]
    second=independent[1].split('\n  systemd-acceptance:\n')[0]
    if not ('runs-on: ubuntu-24.04' in first and 'runs-on: ubuntu-24.04' in second and
            'needs: package' in second and 'tests/release-runner-proof.py write ' in first and
            'tests/release-runner-proof.py compare ' in second and 'container:' not in first and 'container:' not in second):
        raise ValueError('release independent fresh hosted job contract changed')
    for job,following in (('package','reproduce-independent'),('reproduce-independent','systemd-acceptance'),('supply-chain','attest-candidate')):
        own=source.split('\n  '+job+':\n')[1].split('\n  '+following+':\n')[0]
        if own.count('python3 scripts/install-go-release.py')!=1 or own.count('echo "$PWD/.deps/go-release/go/bin" >> "$GITHUB_PATH"')!=1:
            raise ValueError('trusted release job missing checksum-pinned Go installer')
    return True


class ReleaseWorkflowSecurity(unittest.TestCase):
    def setUp(self):self.source=PATH.read_text()

    def test_trusted_release_exact_boundary(self):
        self.assertTrue(validate(self.source))

    def test_moved_tag_and_unreviewed_action_and_persisted_token_refused(self):
        for bad in (
            re.sub(r'actions/checkout@[a-f0-9]{40}', 'actions/checkout@v4', self.source,count=1),
            re.sub(r'actions/checkout@[a-f0-9]{40}', 'some/actor@'+'a'*40,self.source,count=1),
            self.source.replace('persist-credentials: false','persist-credentials: true',1),
            self.source.replace('uses: actions/checkout@','"uses": actions/checkout@',1),
        ):
            with self.assertRaises(ValueError):validate(bad)

    def test_permission_and_gates_cannot_regress_silently(self):
        for bad in (
            self.source.replace('permissions:\n  contents: read','permissions:\n  contents: write',1),
            self.source.replace('needs: [package, supply-chain, systemd-acceptance, ha-api-isolation, root-immutable-acceptance, reproduce-independent]','needs: [package]'),
            self.source.replace("github.ref == 'refs/heads/main'","github.ref == 'refs/heads/other'"),
            self.source.replace('--deny-self-hosted-runners',''),
            self.source.replace('python3 scripts/install-go-release.py','go version',1),
        ):
            with self.assertRaises(ValueError):validate(bad)


if __name__=='__main__':unittest.main()
