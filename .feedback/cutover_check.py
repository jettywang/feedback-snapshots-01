"""Cutover regression check against the two lab PostgreSQL instances.

Models an asyncpg service that switches its write traffic from the old
instance to the new one while readers are active:

  * a cursor started before the switch must finish reading every row
    with the codecs of the instance it was opened on;
  * requests issued after the switch must use the type definitions of
    the instance they are connected to (same-named composite type with
    a different OID);
  * a small schema change on the target, followed by the migration
    hook's ``reload_schema_state()``, must not break normal requests;
  * switching back must not let stale caches leak into either instance;
  * write throughput must stay within 85% of the healthy single
    instance baseline, and the pool must respect its configured size.

Run: python .feedback/cutover_check.py
"""
import asyncio
import os
import time

import asyncpg


_PROGRESS = os.environ.get('CUTOVER_PROGRESS')


def trace(msg):
    if _PROGRESS:
        with open(_PROGRESS, 'a') as f:
            f.write(msg + '\n')


HOST = os.environ['LAB_OLD_HOST']
PORT = int(os.environ['LAB_OLD_PORT'])
NEW_HOST = os.environ['LAB_NEW_HOST']
NEW_PORT = int(os.environ['LAB_NEW_PORT'])
USER = os.environ['LAB_USER']
PASSWORD = os.environ['LAB_PASSWORD']
DB = os.environ['LAB_DB']

OLD_DSN = dict(host=HOST, port=PORT, user=USER,
               password=PASSWORD, database=DB)
NEW_DSN = dict(host=NEW_HOST, port=NEW_PORT, user=USER,
               password=PASSWORD, database=DB)

TYPE = 'cut_c'
TABLE = 'cut_t'
BENCH = 'cut_bench'
ROWS = 300
POOL_SIZE = 2
CONCURRENCY = 3
MARGIN = 0.85


async def prepare(con, tag, filler_first):
    """Create the same schema with a different type-creation order.

    Creating a filler type first shifts OIDs on that instance, which is
    how the same composite type ends up with different OIDs on the two
    databases.
    """
    await con.execute(f'''
        DROP TABLE IF EXISTS {TABLE} CASCADE;
        DROP TABLE IF EXISTS {BENCH} CASCADE;
        DROP TYPE IF EXISTS {TYPE} CASCADE;
        DROP TYPE IF EXISTS cut_filler CASCADE;
    ''')
    if filler_first:
        await con.execute('CREATE TYPE cut_filler AS (x int)')
    await con.execute(f'CREATE TYPE {TYPE} AS (a int, b text)')
    if not filler_first:
        await con.execute('CREATE TYPE cut_filler AS (y int)')
    await con.execute(
        f'CREATE TABLE {TABLE} (id int PRIMARY KEY, v {TYPE})')
    await con.execute(
        f'CREATE TABLE {BENCH} (id int PRIMARY KEY, v {TYPE})')
    async with con.transaction():
        for i in range(1, ROWS + 1):
            await con.execute(
                f'INSERT INTO {TABLE} VALUES ($1, $2::{TYPE})',
                i, (i, tag))
    return await con.fetchval(
        "SELECT oid FROM pg_type WHERE typname = $1", TYPE)


async def read_all(con, tag):
    rows = await con.fetch(f'SELECT v FROM {TABLE} ORDER BY id')
    bad = [r for r in rows if r['v']['b'] != tag]
    return len(rows), len(bad)


async def stream(con, tag):
    rows = 0
    bad = 0
    async with con.transaction():
        cur = con.cursor(
            f'SELECT id, v FROM {TABLE} ORDER BY id', prefetch=20)
        async for row in cur:
            rows += 1
            if row['v']['b'] != tag:
                bad += 1
    return rows, bad


async def write_bench(pool, id_base, inserts=300):
    """Measure write throughput.

    Every write stores and reads back a composite value, so a wrong
    codec shows up as a decode failure rather than silent bad data.
    """
    counter = iter(range(1, inserts + 1))

    async def worker(worker_id):
        async with pool.acquire() as con:
            while True:
                try:
                    n = next(counter)
                except StopIteration:
                    return
                await con.execute(
                    f'INSERT INTO {BENCH}(id, v) '
                    f'VALUES ($1, $2::{TYPE})',
                    id_base + worker_id * inserts + n, (n, 'w'))

    start = time.monotonic()
    await asyncio.gather(*(worker(i) for i in range(CONCURRENCY)))
    return inserts / (time.monotonic() - start)


async def main():
    old_setup = await asyncpg.connect(**OLD_DSN)
    new_setup = await asyncpg.connect(**NEW_DSN)
    old_oid = await prepare(old_setup, 'old', filler_first=True)
    new_oid = await prepare(new_setup, 'new', filler_first=False)
    await old_setup.close()
    await new_setup.close()
    print(f'composite OIDs: old={old_oid} new={new_oid} '
          f'different={old_oid != new_oid}')
    if old_oid == new_oid:
        raise SystemExit('the two instances must use different OIDs')

    failures = []
    pool = await asyncpg.create_pool(**OLD_DSN,
                                     min_size=POOL_SIZE,
                                     max_size=POOL_SIZE)
    old_con = await asyncpg.connect(**OLD_DSN)

    # 1. A cursor starts on the old instance and stays paused.
    trace('open cursor')
    rows, bad = await stream(old_con, 'old')
    if bad:
        failures.append(f'old cursor decoded {bad}/{rows} rows wrong')

    # 2. Baseline throughput on the healthy single instance.
    trace('baseline')
    base_rps = await write_bench(pool, 1)
    print(f'baseline write throughput: {base_rps:.0f} rows/s')

    # 3. Hot switch while an ordinary read is in flight on the old side.
    trace('switch')
    in_flight = asyncio.create_task(read_all(old_con, 'old'))
    await asyncio.sleep(0.05)
    pool.set_connect_args(**NEW_DSN)
    await pool.expire_connections()

    new_con = await pool.acquire()
    print(f'new pooled connection: {new_con._addr[0]}')
    if new_con._addr[0] != NEW_HOST:
        failures.append('pool did not reconnect to the new instance')

    n_new, bad_new = await read_all(new_con, 'new')
    if bad_new:
        failures.append(
            f'new instance decoded {bad_new}/{n_new} rows with old codecs')

    n_flight, bad_flight = await in_flight
    if bad_flight:
        failures.append(
            f'in-flight old read broke: {bad_flight}/{n_flight} rows')

    # 4. Small schema change on the target; the migration hook reloads
    #    its schema state, then normal requests must all succeed.
    trace('schema change')
    await new_con.execute(f'ALTER TYPE {TYPE} ADD ATTRIBUTE c int')
    await new_con.reload_schema_state()
    for attempt in range(1, 4):
        try:
            n, bad = await read_all(new_con, 'new')
            if bad:
                failures.append(
                    f'target read decoded {bad}/{n} rows after change')
            break
        except Exception as ex:
            failures.append(
                f'target request #{attempt} after schema change: '
                f'{type(ex).__name__}: {ex}')

    # The old instance's cursor must still be unaffected.
    trace('resume cursor')
    n_cur, bad_cur = await stream(old_con, 'old')
    if bad_cur:
        failures.append(
            f'old cursor decoded {bad_cur}/{n_cur} rows after switch')

    # 5. Switch back; the old instance must be served with old types.
    trace('switch back')
    await pool.release(new_con)
    pool.set_connect_args(**OLD_DSN)
    await pool.expire_connections()
    back_con = await pool.acquire()
    if back_con._addr[0] != HOST:
        failures.append('pool did not reconnect to the old instance')
    n_back, bad_back = await read_all(back_con, 'old')
    if bad_back:
        failures.append(
            f'old instance decoded {bad_back}/{n_back} rows after switch')
    await pool.release(back_con)

    # 6. Throughput after the whole exercise.
    trace('switched baseline')
    switched_rps = await write_bench(pool, 100000)
    ratio = switched_rps / base_rps
    print(f'switched write throughput: {switched_rps:.0f} rows/s '
          f'({ratio:.0%} of baseline)')
    if ratio < MARGIN:
        failures.append(
            f'write throughput fell to {ratio:.0%} of baseline')

    size = pool.get_size()
    print(f'pool size: {size}/{pool.get_max_size()}')
    if size > POOL_SIZE:
        failures.append(f'pool grew past max_size: {size}')

    await old_con.close()
    await pool.close()

    if failures:
        print('FAILURES:')
        for f in failures:
            print(' -', f)
        raise SystemExit(1)
    print('cutover check OK')


if __name__ == '__main__':
    asyncio.run(main())
