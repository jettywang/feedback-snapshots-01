# frozen-string-literal: true
# Live two-shard optimistic locking generation drill.
#
# Run inside the Linux fixture (system ruby + pg gem):
#
#   python3 .feedback/lab.py --peers 1 -- bash -lc \
#     'cd /work && ruby -I lib .feedback/cutover_drill.rb'
#
# Both PostgreSQL shards are configured as :old and :new servers of one
# Sequel::Database.  The model uses the sharding plugin and generation-aware
# optimistic locking, exactly as an application doing a live shard cutover
# would.  The drill checks:
#
#   * an object read from the old shard cannot write back over the new shard
#     when the new row has the same lock version but a different generation,
#   * a bare same-number row from the independent database cannot overwrite
#     the current modification,
#   * healthy independent writes have zero failures,
#   * write-back P99 adds no more than 40 ms over a single-shard baseline,
#   * switchback leaves no row with an unknown (NULL/empty) generation.
#
# Exit status 0 means every check passed.

require 'sequel'
require 'securerandom'
require 'json'

EXPECTED_P99_OVERHEAD_MS = 40.0
HEALTHY_WRITES = 200
PARALLEL_THREADS = 4
TABLE = :feedback_cutover_items

def p99(samples)
  return 0.0 if samples.empty?
  sorted = samples.sort
  sorted[[(sorted.length * 0.99).ceil - 1, 0].max]
end

def timed
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  yield
  (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0
end

def parallel_writes(model, server, count, threads, errors, samples)
  workers = threads.times.map do
    Thread.new do
      (count / threads).times do
        begin
          obj = model.server(server).first(id: 1)
          samples << timed{obj.update(payload: "w-#{SecureRandom.hex(4)}")}
        rescue => e
          errors << e
        end
      end
    end
  end
  workers.each(&:join)
end

def ensure_schema(db, server)
  db.transaction(server: server) do
    unless db.table_exists?(TABLE)
      db.create_table(TABLE) do
        primary_key :id
        String :payload
        Integer :lock_version, default: 0, null: false
        String :lock_generation, null: false
        index :lock_version
        index :lock_generation
      end
    end
  end
end

def seed(db, server, id, payload, version, generation)
  ensure_schema(db, server)
  db[TABLE].server(server).where(id: id).delete
  db[TABLE].server(server).insert(id: id, payload: payload, lock_version: version, lock_generation: generation)
end

servers = {
  old: {host: ENV.fetch('LAB_OLD_HOST'), port: ENV.fetch('LAB_OLD_PORT').to_i},
  new: {host: ENV.fetch('LAB_NEW_HOST'), port: ENV.fetch('LAB_NEW_PORT').to_i},
}
db = Sequel.connect(
  adapter: 'postgres',
  host: servers[:old][:host], port: servers[:old][:port],
  user: ENV['LAB_USER'], password: ENV['LAB_PASSWORD'], database: ENV['LAB_DB'],
  servers: {old: {}, new: {host: servers[:new][:host], port: servers[:new][:port]}},
  max_connections: 8
)
db.test_connection(server: :old)
db.test_connection(server: :new)
puts "connected old=#{servers[:old][:host]}:#{servers[:old][:port]} new=#{servers[:new][:host]}:#{servers[:new][:port]}"

Model = Class.new(Sequel::Model(db[TABLE])) do
  plugin :sharding
  plugin :optimistic_locking, lock_column: :lock_version, lock_generation_column: :lock_generation
end
Model.columns :id, :payload, :lock_version, :lock_generation

failures = []
checks = {}

old_gen = "gen-old-#{SecureRandom.uuid}"
new_gen = "gen-new-#{SecureRandom.uuid}"
seed(db, :old, 1, 'old-state', 7, old_gen)
seed(db, :new, 1, 'new-state', 7, new_gen)
checks['copy_gen_distinct'] = old_gen != new_gen

# Copy helper: same version, fresh generation, single generation column.
copied = Model.dataset_with_new_lock_generation(db[TABLE].server(:old).where(id: 1)).all.first
checks['copy_helper_keeps_version'] = copied[:lock_version] == 7
checks['copy_helper_new_generation'] = copied[:lock_generation] != old_gen

# An object read from the old shard before cutover.
stale = Model.server(:old).first(id: 1)

# The new authority advances its own generation first.
Model.server(:new).first(id: 1).update(payload: 'newer-state')
checks['new_value_advanced'] = db[TABLE].server(:new).where(id: 1).get(:lock_version) == 8

# The old object's write-back is routed to the new shard, as after cutover.
begin
  stale.set_server(:new)
  stale.update(payload: 'stale-writeback')
  checks['stale_writeback_rejected'] = false
  failures << 'stale write-back unexpectedly succeeded over the new generation'
rescue Sequel::NoExistingObject
  checks['stale_writeback_rejected'] = true
end
checks['new_value_preserved'] = db[TABLE].server(:new).where(id: 1).get(:payload) == 'newer-state'

# A bare same-number row from the independent database carries the old
# generation and the same lock version; it must not overwrite the new row.
bare = Model.load(id: 1, payload: 'old-state', lock_version: 8, lock_generation: old_gen).set_server(:new)
begin
  bare.update(payload: 'bare-same-number')
  checks['bare_same_number_rejected'] = false
  failures << 'bare same-number row overwrote the new generation'
rescue Sequel::NoExistingObject
  checks['bare_same_number_rejected'] = true
end

# Clean state for the throughput phase.
seed(db, :old, 1, 'old-state', 0, old_gen)
seed(db, :new, 1, 'new-state', 0, new_gen)

old_errors = Queue.new
old_samples = Queue.new
new_errors = Queue.new
new_samples = Queue.new
parallel_writes(Model, :old, HEALTHY_WRITES, PARALLEL_THREADS, old_errors, old_samples)
parallel_writes(Model, :new, HEALTHY_WRITES, PARALLEL_THREADS, new_errors, new_samples)

checks['healthy_writes_zero_failures'] = old_errors.size.zero? && new_errors.size.zero?
unless checks['healthy_writes_zero_failures']
  failures << "healthy write errors: #{(old_errors.size + new_errors.size)}"
end

old_samples = Array.new(old_samples.size){old_samples.pop}
new_samples = Array.new(new_samples.size){new_samples.pop}
old_p99 = p99(old_samples)
new_p99 = p99(new_samples)
overhead = new_p99 - old_p99
puts "write-back P99 old-shard=#{old_p99.round(2)}ms new-shard=#{new_p99.round(2)}ms overhead=#{overhead.round(2)}ms"

checks['writeback_p99_within_budget'] = overhead.clamp(0.0, Float::INFINITY) <= EXPECTED_P99_OVERHEAD_MS
unless checks['writeback_p99_within_budget']
  failures << "write-back P99 overhead #{overhead.round(2)}ms exceeds #{EXPECTED_P99_OVERHEAD_MS}ms"
end

# Switchback: no row may be left with an unknown generation on either shard.
[[:old, db[TABLE].server(:old)], [:new, db[TABLE].server(:new)]].each do |name, ds|
  count = ds.where(Sequel.lit('lock_generation IS NULL OR lock_generation = ?', '')).count
  checks["no_unknown_generation_#{name}"] = count.zero?
  failures << "unknown generation rows on #{name}: #{count}" unless count.zero?
end

puts JSON.pretty_generate(checks.merge(
  'old_p99_ms' => old_p99.round(3),
  'new_p99_ms' => new_p99.round(3),
  'p99_overhead_ms' => overhead.round(3),
  'failures' => failures
))

if failures.empty? && checks.all?{|_k, v| v == true}
  puts 'CUTOVER_DRILL_OK'
  exit 0
else
  puts 'CUTOVER_DRILL_FAILED'
  exit 1
end
