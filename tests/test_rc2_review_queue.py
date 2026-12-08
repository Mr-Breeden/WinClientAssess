"""Exercise the actual browser request queue with a delayed fake backend."""
import shutil
import subprocess
from pathlib import Path
import pytest

def test_review_queue_serializes_writes_and_read():
    node=shutil.which('node')
    if not node:
        pytest.skip('Node.js unavailable')
    source=(Path(__file__).resolve().parents[1]/'gui/app.js').read_text(encoding='utf-8')
    source=source[source.index('const reviewWriteQueues='):source.index('async function requestDirect')]
    fixture=r"""
const assert=require('node:assert/strict');
let active=0,max=0;const events=[];
async function requestDirect(route,options){
  active++;max=Math.max(active,max);events.push('start:'+route);
  await new Promise(r=>setTimeout(r,10));
  active--;events.push('end:'+route);return {ok:true};
}
(async()=>{
 const assessment='C:/case';
 const first=request('/api/manual-tests',{method:'POST',body:{assessment,status:'COMPLETED'}});
 const second=request('/api/mutate',{method:'POST',body:{assessment,action:'save_review'}});
 const third=request('/api/manual-tests?assessment=C%3A%2Fcase');
 await Promise.all([first,second,third]);
 assert.equal(max,1);
 assert.deepEqual(events,['start:/api/manual-tests','end:/api/manual-tests','start:/api/mutate','end:/api/mutate','start:/api/manual-tests?assessment=C%3A%2Fcase','end:/api/manual-tests?assessment=C%3A%2Fcase']);
 assert.equal(reviewWriteQueues.size,0);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
    result=subprocess.run([node,'-e',source+fixture],capture_output=True,text=True,encoding='utf-8',timeout=15)
    assert result.returncode==0,result.stderr
