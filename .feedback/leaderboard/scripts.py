"""Lua scripts that keep each individual Redis store internally atomic.

A Lua script spans one Redis node. Cross-node commit order (primary first,
replica second) and WAL-based replay live in :mod:`leaderboard.leaderboard`.
These scripts make the read-modify-write of score, join-sequence allocation,
the deterministic zset, the change stream and the idempotency index atomic on a
single store: a concurrent increment can never compute an encoding from a score
that another write has since advanced.

Key layout per board ``<board>`` / generation ``<g>`` (suffix only shown):

* ``members`` HASH member_id -> join_seq
* ``score``   HASH member_id -> current integer score
* ``enc``     HASH member_id -> current encoded zset member
* ``rank``    ZSET encoded member (all payload scores 0; order is in the name)
* ``seq``     STRING monotonic join-sequence counter (advanced on primary only)
* ``wal``     STREAM durable change log consumed by the reconciler
* ``ops``     HASH op_id -> "1", the idempotency index

Encoding field widths are mirrored from :mod:`leaderboard.encoding` so the Lua
side can build the same fixed-width member name without a Python round-trip.
"""

# Fixed-width constants mirrored from encoding.py.
WIDTH = 15
OFFSET = 10 ** (WIDTH - 1)
SEP = ":"

# Shared preamble: idempotency guard plus the rank-score/join-seq encoders.
_PREAMBLE = """
local function encode_rank_score(score)
    local shifted = score + %d
    local text = string.format('%%0%dd', shifted)
    local out = {}
    for i = 1, %d do
        local digit = string.byte(text, i) - 48
        out[i] = tostring(9 - digit)
    end
    return table.concat(out)
end

local function pad15(value)
    return string.format('%%015d', value)
end
""" % (OFFSET, WIDTH, WIDTH)

# Atomic upsert / score adjustment.
#
# KEYS = members, score, enc, rank, seq, wal, ops
# ARGV = member_id, delta, reserve_seq, op_id, wal_cap
#
# reserve_seq is the primary's newly INCR'd value for a brand-new member; for an
# existing member it is ignored. Returns {join_seq, new_score, applied}.
UPSERT = (
    _PREAMBLE
    + """
local members_key, score_key, enc_key, rank_key = KEYS[1], KEYS[2], KEYS[3], KEYS[4]
local seq_key, wal_key, ops_key = KEYS[5], KEYS[6], KEYS[7]
local member_id, delta, reserve_seq = ARGV[1], tonumber(ARGV[2]), tonumber(ARGV[3])
local op_id, wal_cap = ARGV[4], tonumber(ARGV[5])

if redis.call('HGET', ops_key, op_id) then
    local join_seq = redis.call('HGET', members_key, member_id)
    local score = redis.call('HGET', score_key, member_id)
    return {tonumber(join_seq or 0), tonumber(score or 0), 0}
end

local join_seq = redis.call('HGET', members_key, member_id)
if false == join_seq then
    join_seq = reserve_seq
    redis.call('HSET', members_key, member_id, join_seq)
    -- Keep the local high-water mark >= the bound value so a promoted replica
    -- never hands out a sequence already used by an earlier member.
    local high = tonumber(redis.call('GET', seq_key) or '0')
    if reserve_seq > high then
        redis.call('SET', seq_key, reserve_seq)
    end
end

local score = tonumber(redis.call('HGET', score_key, member_id) or '0') + delta
redis.call('HSET', score_key, member_id, score)

local enc = encode_rank_score(score) .. '"""
    + SEP
    + """' .. pad15(join_seq) .. '"""
    + SEP
    + """' .. member_id

local old_enc = redis.call('HGET', enc_key, member_id)
if false ~= old_enc then
    redis.call('ZREM', rank_key, old_enc)
end
redis.call('HSET', enc_key, member_id, enc)
redis.call('ZADD', rank_key, 0, enc)

if wal_cap > 0 then
    redis.call('XADD', wal_key, 'MAXLEN', '~', wal_cap, '*',
               'op', op_id, 'member', member_id, 'delta', delta,
               'seq', join_seq, 'score', score)
end
redis.call('HSET', ops_key, op_id, '1')
return {join_seq, score, 1}
"""
)

# Atomic absolute-score assignment, avoiding a read-compute-write race.
#
# KEYS = members, score, enc, rank, seq, wal, ops
# ARGV = member_id, absolute_score, reserve_seq, op_id, wal_cap
#
# The WAL records the effective delta so the reconciler stays delta-based.
SET_SCORE = (
    _PREAMBLE
    + """
local members_key, score_key, enc_key, rank_key = KEYS[1], KEYS[2], KEYS[3], KEYS[4]
local seq_key, wal_key, ops_key = KEYS[5], KEYS[6], KEYS[7]
local member_id = ARGV[1]
local target = tonumber(ARGV[2])
local reserve_seq = tonumber(ARGV[3])
local op_id, wal_cap = ARGV[4], tonumber(ARGV[5])

if redis.call('HGET', ops_key, op_id) then
    local join_seq = redis.call('HGET', members_key, member_id)
    local score = redis.call('HGET', score_key, member_id)
    return {tonumber(join_seq or 0), tonumber(score or 0), 0}
end

local join_seq = redis.call('HGET', members_key, member_id)
if false == join_seq then
    join_seq = reserve_seq
    redis.call('HSET', members_key, member_id, join_seq)
    local high = tonumber(redis.call('GET', seq_key) or '0')
    if reserve_seq > high then
        redis.call('SET', seq_key, reserve_seq)
    end
end

local previous = tonumber(redis.call('HGET', score_key, member_id) or '0')
local delta = target - previous
redis.call('HSET', score_key, member_id, target)

local enc = encode_rank_score(target) .. '"""
    + SEP
    + """' .. pad15(join_seq) .. '"""
    + SEP
    + """' .. member_id
local old_enc = redis.call('HGET', enc_key, member_id)
if false ~= old_enc then
    redis.call('ZREM', rank_key, old_enc)
end
redis.call('HSET', enc_key, member_id, enc)
redis.call('ZADD', rank_key, 0, enc)

if wal_cap > 0 then
    redis.call('XADD', wal_key, 'MAXLEN', '~', wal_cap, '*',
               'op', op_id, 'member', member_id, 'delta', delta,
               'seq', join_seq, 'score', target)
end
redis.call('HSET', ops_key, op_id, '1')
return {join_seq, target, 1}
"""
)

# Atomic removal. A later re-add reserves a fresh join sequence on the primary.
#
# KEYS = members, score, enc, rank, seq, wal, ops
# ARGV = member_id, op_id, wal_cap
REMOVE = """
local members_key, score_key, enc_key, rank_key = KEYS[1], KEYS[2], KEYS[3], KEYS[4]
local seq_key, wal_key, ops_key = KEYS[5], KEYS[6], KEYS[7]
local member_id, op_id, wal_cap = ARGV[1], ARGV[2], tonumber(ARGV[3])

if redis.call('HGET', ops_key, op_id) then
    return {0, 0, 0}
end

local join_seq = redis.call('HGET', members_key, member_id)
if false ~= join_seq then
    local enc = redis.call('HGET', enc_key, member_id)
    redis.call('ZREM', rank_key, enc)
    redis.call('HDEL', members_key, member_id)
    redis.call('HDEL', score_key, member_id)
    redis.call('HDEL', enc_key, member_id)
    if wal_cap > 0 then
        redis.call('XADD', wal_key, 'MAXLEN', '~', wal_cap, '*',
                   'op', op_id, 'member', member_id, 'delta', 'remove',
                   'seq', join_seq, 'score', '0')
    end
end
redis.call('HSET', ops_key, op_id, '1')
return {tonumber(join_seq or 0), 0, 1}
"""
