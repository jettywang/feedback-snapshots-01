import sys
sys.path.insert(0, 'examples/redis_cutover')
from redis_cutover.respclient import FakeServer, FakeClient
from redis_cutover.storage import SplitStorage
from huey.api import Huey

old = FakeClient(FakeServer())
new = FakeClient(FakeServer())
st = SplitStorage('t', old, new)
h = Huey(storage_class=lambda name, **kw: st, name='t', utc=False, results=True)
seen=[]
@h.task()
def report(n):
    seen.append(n); return n
r1,r2,r3 = report(1), report(2), report(3)
print('queued', len(h))
t = h.dequeue(); print('dequeued', t.id == r1.task.id)
print('execute', h.execute(t), 'seen', seen)
print('result', r1.get())
print('keys', st.result_items())
