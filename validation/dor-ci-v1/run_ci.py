#!/usr/bin/env python3
"""Local/CI validation only. No Cloudflare, Supabase, deploy or package install.
The caller must independently pin this script, the manifest and the reviewed head.
"""
import argparse, collections, hashlib, json, os, pathlib, platform, re, shutil, sqlite3, stat, subprocess, sys, tempfile, zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
PREFIX = 'validation/dor-ci-v1/'
MANIFEST = PREFIX+'ci-manifest.json'
WORKFLOW = '.github/workflows/dor-independent-offline.yml'
ARCHIVE = PREFIX+'recovery-v1.0.3.zip'
CASES = PREFIX+'expected-cases.json'
RUNNER = PREFIX+'run_ci.py'
BASE = 'd27a8dd15198b9ac19291384604e77a71af58274'
BASE_BRANCH = 'security/scoped-transport-offline-validation'
HEAD_BRANCH = 'security/dor-independent-offline-validation'
REPO = 'adamdenise/worknely-cloudflare-security-lab'
ARCHIVE_PIN = '4f478e61411e4917772971c2b3d97546544e9938a45b482ca565e6d8f61dfdf2'
CANDIDATE_MANIFEST_PIN = '7af1df7d4f00bb483c9ca8114804f3b0db9541cdfba3bca68ba650abea6f9f53'
COUNTS = {'CF':31, 'CT':38, 'DOR_X':69, 'U':42, 'R':39}
RUNTIME = {'python':'3.13.5','sqlite':'3.46.1','node':'v22.16.0','system':'Linux','machine':'x86_64'}
MAX_FILE = 2*1024*1024

def need(ok, code):
    if not ok: raise ValueError(code)
def digest(b): return hashlib.sha256(b).hexdigest()
def blob(b): return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def strict(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
        return d
    def bad(_): raise ValueError('NONFINITE_JSON')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def path_ok(s):
    return type(s) is str and bool(s) and not s.startswith('/') and '\\' not in s and all(q not in ('','.','..','.git') for q in s.split('/')) and not any(ord(c)<32 or ord(c)==127 for c in s)
def file_bytes(p,cap=MAX_FILE):
    st=p.lstat();need(stat.S_ISREG(st.st_mode) and not p.is_symlink() and st.st_size<=cap,'FILE_TYPE_OR_SIZE')
    b=p.read_bytes();need(len(b)==st.st_size,'FILE_SIZE_CHANGED');return b
def inventory(root):
    found=set()
    for p in root.rglob('*'):
        name=p.relative_to(root).as_posix()
        if name=='.git' or name.startswith('.git/'):
            need((root/'.git').is_dir() and not (root/'.git').is_symlink(),'GIT_TYPE');continue
        s=p.lstat();need(not p.is_symlink() and (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)),'TREE_TYPE')
        if p.is_file():found.add(name)
    return found

def verify_entries(entries,root,expected):
    need(type(entries) is list and len(entries)==len(expected),'MANIFEST_COUNT'); seen=set()
    for x in entries:
        need(type(x) is dict and set(x)=={'path','bytes','sha256','gitBlobSha1'},'MANIFEST_SCHEMA');p=x['path']
        need(path_ok(p) and p in expected and p not in seen,'MANIFEST_PATH');seen.add(p)
        b=file_bytes(root/p);need(type(x['bytes']) is int and len(b)==x['bytes'] and digest(b)==x['sha256'] and blob(b)==x['gitBlobSha1'],'MANIFEST_DIGEST')
    need(seen==expected,'MANIFEST_INVENTORY')

def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT,text=True,timeout=30).strip()
def ci_context():
    e=os.environ;need(e.get('GITHUB_EVENT_NAME')=='pull_request' and e.get('GITHUB_REPOSITORY')==REPO and e.get('GITHUB_RUN_ATTEMPT')=='1','CI_CONTEXT')
    p=strict(file_bytes(pathlib.Path(e['GITHUB_EVENT_PATH'])))
    need(p['action'] in ('opened','reopened','synchronize') and p['pull_request']['draft'] is True,'PR_DRAFT_CONTEXT');pr=p['pull_request'];h=pr['head'];b=pr['base']
    need(h['repo']['full_name']==b['repo']['full_name']==REPO and h['ref']==HEAD_BRANCH and b['ref']==BASE_BRANCH and b['sha']==BASE,'PR_SCOPE')
    head=h['sha'];need(re.fullmatch('[a-f0-9]{40}',head) and git('rev-parse','HEAD')==head and git('rev-list','--parents','-n','1','HEAD')==head+' '+BASE,'PR_HEAD_PARENT')
    need(not git('status','--porcelain','--untracked-files=all'),'DIRTY_CHECKOUT');return head

def verify_outer(expected_hash):
    raw=file_bytes(ROOT/MANIFEST);need(digest(raw)==expected_hash,'OUTER_MANIFEST_PIN');m=strict(raw)
    need(set(m)=={'schema','candidate','archiveSha256','caseCount','liveAuthorization','files'} and m['schema']=='worknely.dor.independent-ci.v1' and m['candidate']==BASE and m['archiveSha256']==ARCHIVE_PIN and type(m['caseCount']) is int and m['caseCount']==219 and m['liveAuthorization'] is False,'OUTER_SCHEMA')
    expected={x['path'] for x in m['files']};need(len(expected)==28 and {ARCHIVE,CASES,RUNNER}<=expected,'OUTER_COUNT')
    need(inventory(ROOT)==expected|{WORKFLOW,MANIFEST},'OUTER_INVENTORY');verify_entries(m['files'],ROOT,expected)
    need(digest(file_bytes(ROOT/ARCHIVE))==ARCHIVE_PIN,'ARCHIVE_PIN');return m,expected

def extract_verified(dest):
    # Exact ZIP digest already pinned. Refuse ambiguous paths, special files, excess expansion.
    with zipfile.ZipFile(ROOT/ARCHIVE) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        need(len(infos)==len(set(names))==64 and 'package-manifest.json' in names and sum(i.file_size for i in infos)<=2*1024*1024,'ARCHIVE_INVENTORY')
        for i in infos:
            need(path_ok(i.filename) and not i.is_dir() and not (i.flag_bits&1) and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and i.file_size<=MAX_FILE,'ARCHIVE_TYPE')
        m=strict(z.read('package-manifest.json'));need(m['version']=='1.0.3' and m['liveAuthorization'] is False and len(m['files'])==63,'INNER_MANIFEST')
        pinned={x['path']:x for x in m['files']};need(len(pinned)==63 and set(names)==set(pinned)|{'package-manifest.json'},'INNER_INVENTORY')
        for i in infos:
            b=z.read(i);need(len(b)==i.file_size,'ARCHIVE_SIZE')
            if i.filename in pinned:
                x=pinned[i.filename];need(set(x)=={'path','bytes','sha256'} and type(x['bytes']) is int and x['bytes']==len(b) and x['sha256']==digest(b),'INNER_DIGEST')
            p=dest/i.filename;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    candidate=dest/'candidate';raw=file_bytes(dest/'reference/Worknely_Scoped_Transport_PR_Manifest_V1.0.0.json');need(digest(raw)==CANDIDATE_MANIFEST_PIN,'CANDIDATE_MANIFEST_PIN');m=strict(raw)
    entries=[{k:x[k] for k in ('path','bytes','sha256','gitBlobSha1')} for x in m['files']];expected={x['path'] for x in entries};need(len(expected)==25 and inventory(candidate)==expected,'CANDIDATE_INVENTORY');verify_entries(entries,candidate,expected);verify_entries(entries,ROOT,expected)
    need(sum(x['classification']=='original' for x in m['files'])==9,'ORIGINAL_COUNT')
    return candidate,expected

def verify_cases():
    x=strict(file_bytes(ROOT/CASES));need(set(x)=={'schema','count','suites'} and x['schema']=='worknely.dor.ci-cases.v1' and type(x['count']) is int and x['count']==219 and set(x['suites'])==set(COUNTS),'CASE_SCHEMA')
    ids=[]
    for k,n in COUNTS.items():
        a=x['suites'][k];need(type(a) is list and len(a)==len(set(a))==n and all(type(v) is str for v in a),'CASE_COUNT')
        for name in a:
            match=re.match(r'(CF\d+-\d+|CT\d+) ',name) if k in ('CF','CT') else re.fullmatch(r'__main__\.\w+\.test_((?:DOR|X|U|R)\d+)(?:_\w+)?',name)
            need(match is not None,'CASE_NAME');ids.append(match[1])
    need(len(ids)==len(set(ids))==219,'CASE_ID_DUPLICATE');return x['suites']

def verify_tap(text,expected):
    # Top-level exact case labels plus all TAP counters. No skip, todo or not ok.
    names=re.findall(r'^ok \d+ - (.+)$',text,re.M)
    need(len(names)==len(expected) and collections.Counter(names)==collections.Counter(expected),'TAP_CASES')
    need(not re.search(r'^\s*not ok\b|^ok .*#\s*(?:SKIP|TODO)\b',text,re.M|re.I),'TAP_NEGATIVE')
    need(re.findall(r'^1\.\.(\d+)$',text,re.M)==[str(len(expected))],'TAP_PLAN')
    for k,n in {'tests':len(expected),'pass':len(expected),'fail':0,'skipped':0,'cancelled':0,'todo':0}.items():need(re.findall(r'^# '+k+r' (\d+)$',text,re.M)==[str(n)],'TAP_COUNTER')

def verify_unittest(text,expected):
    names=re.findall(r'^test_\w+ \(([^)]+)\) \.\.\. ok$',text,re.M)
    need(collections.Counter(names)==collections.Counter(expected),'PY_CASES')
    need(re.findall(r'^Ran (\d+) tests in .*$',text,re.M)==[str(len(expected))] and re.findall(r'^OK(?: .*)?$',text,re.M)==['OK'],'PY_SUMMARY')
    need(not re.search(r'\.\.\. (?:FAIL|ERROR|skipped|expected failure|unexpected success)|^FAILED\b',text,re.M),'PY_NEGATIVE')

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--mode',choices=('ci','local'),required=True);ap.add_argument('--manifest-sha256',required=True);ap.add_argument('--out',required=True);a=ap.parse_args()
    need(re.fullmatch('[a-f0-9]{64}',a.manifest_sha256),'PIN_FORMAT');out=pathlib.Path(a.out).absolute();need(not out.is_relative_to(ROOT) and not out.exists(),'OUTPUT_ISOLATION');out.mkdir(mode=0o700,parents=True)
    head=ci_context() if a.mode=='ci' else None
    m,outer=verify_outer(a.manifest_sha256)
    node=shutil.which('node');need(node and platform.python_implementation()=='CPython','RUNTIME')
    runtime={'python':platform.python_version(),'sqlite':sqlite3.sqlite_version,'node':subprocess.check_output([node,'--version'],text=True,timeout=10).strip(),'system':platform.system(),'machine':platform.machine()};need(runtime==RUNTIME,'RUNTIME_DRIFT')
    cases=verify_cases();results={}
    # No secrets inherited into test subprocesses. No network calls in audited tests;
    # this allowlisted environment is not an OS network sandbox.
    env={k:os.environ[k] for k in ('PATH','HOME','TMPDIR','TMP','TEMP','LANG','LC_ALL','TZ') if k in os.environ};env.update(PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1')
    def run(label,cmd,cwd):
        p=subprocess.run(cmd,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=240);b=p.stdout;need(len(b)<MAX_FILE,'LOG_SIZE');(out/(label+'.log')).write_bytes(b);need(p.returncode==0,'CASE_EXIT_'+label);return b.decode('utf-8','strict')
    with tempfile.TemporaryDirectory(prefix='worknely-dor-ci-') as tmp:
        dest=pathlib.Path(tmp);candidate,oldpaths=extract_verified(dest)
        need(outer==oldpaths|{ARCHIVE,CASES,RUNNER},'ROOT_BOUNDARY')
        if a.mode=='ci':
            tree=git('ls-tree','-r','HEAD').splitlines();need(len(tree)==30 and all(x.startswith('100644 blob ') for x in tree),'GIT_INVENTORY_MODE')
        pkg=candidate/'validation/scoped-transport-v1';base=pkg/'baseline'
        run('preflight-candidate',[node,'validation/verify-scoped-pr.mjs','--local-rehearsal'],candidate)
        run('preflight-package',[node,'verify-package.mjs'],pkg)
        run('preflight-baseline',[node,'security/verify-integrity.mjs'],base)
        for k,cmd,cwd,parser in [('CF',[node,'--test','--test-reporter=tap','tests/cf-security.test.mjs'],base,verify_tap),('CT',[node,'--test','--test-reporter=tap','transport/scoped-transport.test.mjs'],pkg,verify_tap),('DOR_X',[sys.executable,'-B','test_remediation.py'],dest/'dor',verify_unittest),('U',[sys.executable,'-B','test_unified.py'],dest/'dor',verify_unittest),('R',[sys.executable,'-B','test_recovery.py'],dest/'dor',verify_unittest)]:
            text=run(k,cmd,cwd);parser(text,cases[k]);results[k]={'passed':COUNTS[k],'failed':0,'skipped':0,'logSha256':digest(file_bytes(out/(k+'.log')))}
            for name in cases[k]:print('DOR_CI_CASE_PASS',k,name,flush=True)
            print('DOR_CI_SUITE_PASS',k,COUNTS[k],flush=True)
        # Revalidate exact archive and checked-out boundary after execution.
        verify_outer(a.manifest_sha256);need(inventory(candidate)==oldpaths,'BASELINE_MUTATED')
        # Exact byte equality of the whole extracted input after the tests.
        with zipfile.ZipFile(ROOT/ARCHIVE) as z:
            need(inventory(dest)==set(z.namelist()),'EXTRACTED_INVENTORY_CHANGED')
            for name in z.namelist():need(file_bytes(dest/name)==z.read(name),'EXTRACTED_BYTES_CHANGED')
        if a.mode=='ci':need(ci_context()==head,'CI_HEAD_CHANGED')
    summary={'schema':'worknely.dor.independent-ci.result.v1','mode':a.mode,'head':head,'candidate':BASE,'manifestSha256':a.manifest_sha256,'runtime':runtime,'suites':results,'passed':sum(v['passed'] for v in results.values()),'ciContextValidated':a.mode=='ci','independentAcceptance':'EXTERNAL_REVIEW_REQUIRED','liveAuthorization':False,'mergeAuthorization':False}
    need(summary['passed']==219,'TOTAL');(out/'result.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n');print(json.dumps(summary,sort_keys=True),flush=True);print('DOR_CI_VALIDATION_PASS 219/219',flush=True)
if __name__=='__main__':
    try:main()
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
        print('DOR_CI_VALIDATION_DENIED: '+(str(e) if isinstance(e,ValueError) and re.fullmatch('[A-Z0-9_]+',str(e)) else type(e).__name__),file=sys.stderr);sys.exit(1)
