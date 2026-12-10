from pathlib import Path
from utils.pe_dumpbin_validation import selected_pe_rows, PeDumpbinJobs
import utils.pe_dumpbin_validation as pe

def rows(n):
    return [{'id':f'PE-{i:04}', 'path':f'file-{i}.dll','cfg':'False','aslr':'True','dep':'True'} for i in range(n)]

def test_large_scope():
    assert len(selected_pe_rows(rows(554),'all')) == 554
    assert len(selected_pe_rows(rows(554),'flagged')) == 554
    assert len(selected_pe_rows(rows(554),'single','PE-0003')) == 1

def test_batched_processing_and_partial_stop(tmp_path, monkeypatch):
    manager=PeDumpbinJobs()
    root=tmp_path/'case'; root.mkdir()
    folder=tmp_path/'evidence'; folder.mkdir()
    calls=[]
    def fake(tool,row,directory):
        calls.append(row['id'])
        if len(calls)==151:
            manager.cancel('run',root)
        return {'id':row['id'],'name':row['path'],'guard':True,'instrumented':True,'fid':True,
                'raw_file':'','result':'VERIFIED_METADATA','reason':'fixture'}
    monkeypatch.setattr(pe,'_run_one',fake)
    manager.jobs['run']={'id':'run','assessment':str(root),'state':'RUNNING','rows':[],
                         'total':554,'done':0,'cancel_requested':False,'folder':str(folder)}
    manager._process('run',Path('dumpbin.exe'),rows(554),folder)
    job=manager.inspect('run',root)
    assert job['state']=='CANCELLED'
    assert job['done']==151
    assert 'Processed: 151/554' in Path(job['summary']).read_text(encoding='utf-8')

def test_batched_run_processes_and_packages_all_files(tmp_path, monkeypatch):
    import zipfile
    manager=PeDumpbinJobs()
    root=tmp_path/'case'; root.mkdir()
    folder=pe._evidence_root(root)/'Run-test'; folder.mkdir()
    def fake(tool,row,directory):
        target=directory/(row['id']+'_dump.txt')
        target.write_text('PE signature found',encoding='utf-8')
        return {'id':row['id'],'name':row['path'],'guard':True,'instrumented':True,'fid':True,
                'raw_file':str(target),'result':'VERIFIED_METADATA','reason':'fixture'}
    monkeypatch.setattr(pe,'_run_one',fake)
    manager.jobs['run']={'id':'run','assessment':str(root),'state':'RUNNING','rows':[],
                         'total':554,'done':0,'cancel_requested':False,'folder':str(folder)}
    manager._process('run',Path('dumpbin.exe'),rows(554),folder)
    job=manager.inspect('run',root)
    assert job['state']=='COMPLETED' and job['done']==554
    stream,size,name=manager.package_stream('run',root)
    with stream,zipfile.ZipFile(stream) as z:
        assert len(z.namelist())==555
        assert z.testzip() is None
