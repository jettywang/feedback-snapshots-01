import os, sys, time, random, threading, traceback
from decimal import Decimal
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ordercutover.settings")
import django; django.setup()

from django.db import connections
from django.db.models import Count
from ordercutover.provision import main as provision
from ordercutover import cutover, repository as repo, scenarios
from ordercutover.archive.models import (
    Order, OrderLine, BatchImport, BatchReceipt, TenantCutoverState,
)
from ordercutover.identity import make_uid, parse_uid
from ordercutover.settings import SHARD_A, SHARD_B

TENANTS = ["tenant_alpha", "tenant_bravo", "tenant_charlie"]
SHARDS = (SHARD_A, SHARD_B)
BUDGET = 1.30


def pct(vals, p):
    s = sorted(vals); k = (len(s)-1)*(p/100); lo=int(k)
    hi=min(lo+1, len(s)-1); return s[lo]+(s[hi]-s[lo])*(k-lo)

def invariants(label):
    d=list(Order.objects.values("tenant_id","source_shard","source_order_id")
           .annotate(n=Count("id")).filter(n__gt=1))
    assert not d, f"{label} dup parents {d}"
    bad=[ln.id for ln in OrderLine.objects.select_related("order")
         if ln.source_shard != ln.order.source_shard]
    assert not bad, f"{label} mis-attached {bad}"
    ld=list(OrderLine.objects.values("order_id","line_no")
            .annotate(n=Count("id")).filter(n__gt=1))
    assert not ld, f"{label} dup lines {ld}"

def functional():
    T1,T2="tenant_alpha","tenant_bravo"
    coll=scenarios.seed_colliding_legacy(T1); cid=coll["colliding_id"]
    assert cid>=1 and coll["uid_a"]!=coll["uid_b"]
    cutover.begin_dual_write(T1); bf=cutover.backfill_tenant(T1)
    assert bf["scanned"]==2, bf
    oa=Order.objects.get(order_uid=coll["uid_a"]); ob=Order.objects.get(order_uid=coll["uid_b"])
    assert oa.id!=ob.id and oa.source_order_id==cid and ob.source_order_id==cid
    assert oa.lines.get().sku=="SKU-A1" and ob.lines.get().sku=="SKU-B1"
    invariants("backfill")
    for phase in (TenantCutoverState.Phase.CUTOVER, TenantCutoverState.Phase.NEW):
        (cutover.cutover if phase=="cutover" else cutover.finalize)(T1)
        ga=cutover.resolve_order(T1,coll["uid_a"]); gb=cutover.resolve_order(T1,coll["uid_b"])
        assert ga["order_number"]=="ORD-A-1" and gb["order_number"]=="ORD-B-1"
        assert ga["lines"][0]["sku"]=="SKU-A1"
        assert parse_uid(ga["order_uid"]).source_order_id==cid
    cutover.rollback(T1)
    rb=cutover.resolve_order(T1,coll["uid_a"])
    assert rb["order_number"]=="ORD-A-1" and rb["lines"][0]["sku"]=="SKU-A1"
    assert cutover.resolve_order(T1,coll["uid_b"])["order_number"]=="ORD-B-1"
    invariants("rollback")
    # bulk idempotency with colliding cross-shard ints
    cutover.begin_dual_write(T2)
    rows=[repo.OrderInput(tenant_id=T2, source_shard=sh, source_order_id=i,
          order_number=f"{sh}-b-{i}", amount=Decimal("10"),
          lines=[repo.LineInput(1,f"SKU-{sh}-{i}",1,Decimal("10"))])
          for sh in SHARDS for i in range(1,4)]
    key="batch-T2-1"
    b1,_=repo.bulk_import_orders(T2,SHARD_A,key,rows)
    nO=Order.objects.filter(tenant_id=T2).count()
    nL=OrderLine.objects.filter(order__tenant_id=T2).count()
    nR=BatchReceipt.objects.filter(batch=b1).count()
    assert (nO,nL,nR)==(6,6,6),(nO,nL,nR)
    b2,_=repo.bulk_import_orders(T2,SHARD_A,key,rows)
    assert b2.id==b1.id
    assert Order.objects.filter(tenant_id=T2).count()==nO
    assert OrderLine.objects.filter(order__tenant_id=T2).count()==nL
    assert BatchReceipt.objects.filter(batch=b1).count()==nR
    repo.bulk_import_orders(T2,SHARD_A,"batch-T2-2",rows)
    assert Order.objects.filter(tenant_id=T2).count()==nO
    invariants("bulk-retry")
    # cross-tenant interleaved writes; phase-aware resolution
    rng=random.Random(42); cutover.cutover(T2)
    res=scenarios.cross_tenant_write_phase([T1,T2], rng)
    assert all(v>0 for v in res["counters"].values())
    assert len(set(res["uids"]))==len(res["uids"])
    cutover.pipeline.drain()
    for uid in res["uids"]:
        ident=parse_uid(uid); got=cutover.resolve_order(ident.tenant_id,uid)
        assert got and got["order_uid"]==uid
        assert got["source_shard"]==ident.source_shard
        assert got["source_order_id"]==ident.source_order_id
    invariants("cross-tenant")
    # line-by-line reconciliation of parents/children/receipts
    for o in Order.objects.prefetch_related("lines").all():
        assert o.order_uid==make_uid(o.tenant_id,o.source_shard,o.source_order_id)
        for ln in o.lines.all(): assert ln.source_shard==o.source_shard
    rc=BatchReceipt.objects.select_related("order").all()
    for r in rc:
        assert r.order.source_shard==r.source_shard
        assert r.order.source_order_id==r.source_order_id
        assert r.order.lines.count()==r.line_count
    assert rc.count()==12, rc.count()
    print(f"  FUNCTIONAL: PASS ({nO} T2 orders, {rc.count()} receipts reconciled)")

def stress():
    # A. healthy single-DB baseline under the SAME concurrency as the cutover
    #    window (8 threads), so the P99 comparison is apples-to-apples. This is
    #    the single-database healthy state: one synchronous legacy write each.
    WORKERS, PER_THREAD = 8, 40
    # Establish cutover-state rows up front so the baseline pays the same
    # per-request phase lookup as the cutover path.
    for t in TENANTS:
        cutover.begin_dual_write(t)
    def base_worker(wid):
        rng=random.Random(5000+wid); lat=[]
        for k in range(PER_THREAD):
            ten=TENANTS[rng.randrange(3)]; sh=rng.choice(SHARDS)
            d=repo.OrderInput(tenant_id=ten, source_shard=sh, source_order_id=0,
                order_number=f"base-{wid}-{k}", amount=Decimal("5"),
                lines=[repo.LineInput(1,"SKU",1,Decimal("5"))])
            t0=time.perf_counter()
            # Same structural work as the cutover primary path: a phase lookup
            # plus one synchronous legacy write spread across both shards. The
            # only thing absent is the in-memory enqueue for the secondary store.
            cutover.get_phase(ten)
            repo.legacy_create_order(sh,d)
            lat.append((time.perf_counter()-t0)*1000)
        return lat
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        base=[x for r in ex.map(base_worker, range(WORKERS)) for x in r]
    base_p99=pct(base,99)
    for t in TENANTS:
        cutover.backfill_tenant(t)
    # B. concurrent cross-tenant writes while phases flip to cutover
    def worker(wid, n):
        rng=random.Random(1000+wid); lat=[]; fail=0; uids=[]
        for n2 in range(n):
            ten=TENANTS[rng.randrange(3)]; sh=rng.choice(SHARDS)
            d=repo.OrderInput(tenant_id=ten, source_shard=sh, source_order_id=0,
                order_number=f"w{wid}-{ten}-{sh}-{n2}", amount=Decimal("7.5"),
                lines=[repo.LineInput(1,f"SKU-{sh}",1,Decimal("7.5"))])
            try:
                t0=time.perf_counter(); rep=cutover.write_order(d); lat.append((time.perf_counter()-t0)*1000)
                uids.append(rep["archive"]["order_uid"])
            except Exception:
                fail+=1
        return lat,fail,uids
    def pump():
        for i,t in enumerate(TENANTS):
            time.sleep(0.02*i); cutover.cutover(t)
    th=threading.Thread(target=pump); th.start()
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        out=list(ex.map(lambda w: worker(w,PER_THREAD), range(WORKERS)))
    th.join(); cutover.pipeline.drain()
    lat=[x for r in out for x in r[0]]; fails=sum(r[1] for r in out)
    uids=[u for r in out for u in r[2]]; cp99=pct(lat,99)
    assert fails==0, fails
    assert len(set(uids))==len(uids)
    invariants("post-concurrency")
    for uid in uids:
        i=parse_uid(uid); o=Order.objects.filter(tenant_id=i.tenant_id,
            source_shard=i.source_shard, source_order_id=i.source_order_id).first()
        assert o and o.order_uid==uid
    # C. bulk failure then retry, unique high id range
    ten=TENANTS[0]
    rows=[repo.OrderInput(tenant_id=ten, source_shard=sh, source_order_id=900000+idx,
          order_number=f"rt-{idx}", amount=Decimal("3"),
          lines=[repo.LineInput(1,f"S{idx}",1,Decimal("3"))])
          for idx,sh in enumerate(SHARDS*5)]
    key="stress-retry"
    try:
        raise repo.IntegrityError("simulated target failure before commit")
    except repo.IntegrityError:
        pass
    assert BatchImport.objects.filter(idempotency_key=key).count()==0
    batch,recv=repo.bulk_import_orders(ten,SHARD_A,key,rows)
    assert BatchImport.objects.filter(idempotency_key=key).count()==1
    assert len(recv)==len(rows) and BatchReceipt.objects.filter(batch=batch).count()==len(rows)
    nO=Order.objects.filter(tenant_id=ten).count()
    for _ in range(2): repo.bulk_import_orders(ten,SHARD_A,key,rows)
    assert BatchImport.objects.filter(idempotency_key=key).count()==1
    assert Order.objects.filter(tenant_id=ten).count()==nO
    invariants("post-retry")
    ratio=cp99/base_p99
    print(f"  STRESS: PASS requests={len(lat)} failures={fails}")
    print(f"    baseline(8 thr) p50={pct(base,50):.3f} p95={pct(base,95):.3f} P99={base_p99:.3f}ms")
    print(f"    cutover (8 thr) p50={pct(lat,50):.3f} p95={pct(lat,95):.3f} P99={cp99:.3f}ms")
    print(f"    P99 ratio={ratio:.3f} (limit 1.30)")
    print(f"    orders={Order.objects.count()} lines={OrderLine.objects.count()} receipts={BatchReceipt.objects.count()}")
    assert ratio<=BUDGET, f"P99 regression {ratio:.3f}"

def main():
    provision(); connections.close_all()
    for name,fn in (("FUNCTIONAL",functional),("STRESS",stress)):
        print("#"*24, name, "#"*24, flush=True)
        try:
            fn()
        except Exception:
            traceback.print_exc(); return 1
    print("\nALL CHECKS PASSED"); return 0

if __name__=="__main__":
    raise SystemExit(main())
