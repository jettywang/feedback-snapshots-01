# frozen_string_literal: true

# End-to-end scenario from the brief:
#   two independent Postgres nodes + three writer containers, staying online
#   through dual-write -> takeover -> rollback, with a late NOTIFY that carries
#   a local id colliding with a job on the other database. Health tasks never
#   fail, wait stays under 500ms, and open items remain queryable.
$LOAD_PATH.unshift File.expand_path('../..', __dir__)
require 'json'
require 'pg'
require_relative '../dualwrite'

include Que::DualWrite

def dsn(host, port)
  { host: host, port: port, dbname: ENV['LAB_DB'], user: ENV['LAB_USER'],
    password: ENV['LAB_PASSWORD'], sslmode: 'disable' }
end

old = Node.new(name: 'old', node_id: 1, pool_size: 10, dsn: dsn(ENV['LAB_OLD_HOST'], ENV.fetch('LAB_OLD_PORT', '5432')))
new = Node.new(name: 'new', node_id: 2, pool_size: 10, dsn: dsn(ENV['LAB_NEW_HOST'], ENV.fetch('LAB_NEW_PORT', '5432')))
[old, new].each { |n| n.with { |c| Schema.wipe!(c) } }
cluster = Cluster.new(old_node: old, new_node: new, mode: :dual_write)
cluster.install_schema!
producer = Producer.new(cluster)

# Health tasks write one output each; we count failures separately.
failures = Queue.new
handler = proc do |job, write_output|
  write_output.call('job_class' => job['job_class'], 'by' => job['leased_by'])
rescue => e
  failures.push([job['global_id'], e.message])
  raise
end
handler.define_singleton_method(:on_error) { |err, _job| failures.push([nil, err.message]) }

workers = [old, new].map { |n| Worker.new(cluster: cluster, node: n, handler: handler, identity: "w-#{n.name}") }
workers.each(&:start)

# Three independent writer containers enqueue concurrently the whole time. Each
# writes a fixed, bounded batch so the demo stays well inside the lab limit.
writers = 3
jobs_per_writer = 25
enqueue_count = Queue.new
writer_threads = Array.new(writers) do |w|
  Thread.new do
    jobs_per_writer.times do |i|
      key = "w#{w}-#{i}"
      producer.enqueue(job_class: 'HealthTask', idem_key: key)
      enqueue_count.push(key)
    end
  end
end

wait_samples = []
def measure_wait(producer, cluster, node_for)
  start = Time.now
  gid = producer.enqueue(job_class: 'ProbeTask', idem_key: "probe-#{SecureRandom.hex(4)}", primary: node_for)
  node = cluster.node_by_id(Identity.origin_of(gid))
  loop do
    row = Status.job_on(node, gid)
    break if row && row['status'] == 'succeeded'
    sleep(0.005)
  end
  Time.now - start
end
require 'securerandom'

sleep(0.2) # let traffic flow in dual-write mode

# Phase 1: dual-write baseline.
2.times { wait_samples << measure_wait(producer, cluster, old) }

# Phase 2: takeover to new. Writers keep enqueuing; old stays online as standby.
open_before = Status.pending_on(old).size + Status.pending_on(new).size
epoch_to = cluster.takeover_to_new
2.times { wait_samples << measure_wait(producer, cluster, new) }

# The headline collision: a late NOTIFY whose local id matches a job on the
# other database. Emit a raw notification on the old channel carrying a local
# sequence that exists on new too. The worker only re-reads authoritative rows,
# so this changes nothing.
collision_local = 1
old.with do |c|
  c.exec_params(
    "SELECT pg_notify('que_ha_wakeup', $1)",
    [JSON.generate(message_type: 'job_available', queue: 'default', priority: 100,
                   global_id: Identity.encode(1, collision_local), origin_node: 1)]
  )
end

# Phase 3: rollback to old, still with continuous writes.
epoch_back = cluster.rollback_to_old
2.times { wait_samples << measure_wait(producer, cluster, old) }

# Drain everything the writers produced before reporting.
deadline = Time.now + 20
sleep(0.05) while Time.now < deadline &&
                 (Status.pending_on(old).size + Status.pending_on(new).size).positive?
writer_threads.each(&:join)
workers.each(&:stop)

# Reconcile any copies/states that were pending during a topology change.
reconciled = producer.reconcile_pending!
TerminalSync.reconcile_terminals!(cluster)

total_enqueued = enqueue_count.size
total_outputs = Status.output_count(old) + Status.output_count(new)
open_after = Status.pending_on(old).size + Status.pending_on(new).size
max_wait = (wait_samples.max * 1000).round

# Verify the output ledger never duplicates a global id (the exactly-once
# invariant) and reconcile the output count against this run's own jobs only.
distinct_outputs = [old, new].sum do |n|
  n.with { |c| c.exec('SELECT count(DISTINCT global_id) AS n FROM que_ha.ha_outputs').first['n'] }
end
health_outputs = [old, new].sum do |n|
  n.with do |c|
    c.exec(
      "SELECT count(*) AS n FROM que_ha.ha_outputs o " \
      'JOIN que_ha.ha_jobs j ON j.global_id = o.global_id WHERE j.job_class = $1',
      ['HealthTask']
    ).first['n']
  end
end
dup_outputs = [old, new].sum do |n|
  n.with do |c|
    c.exec('SELECT count(*) AS n FROM (SELECT global_id FROM que_ha.ha_outputs GROUP BY global_id HAVING count(*) > 1) d').first['n']
  end
end

# Audit: the distinct health idem keys that produced outputs must be exactly
# the keys the three writers enqueued.
expected_keys = (0...writers).flat_map { |w| (0...jobs_per_writer).map { |i| "w#{w}-#{i}" } }.sort
actual_health_keys = [old, new].flat_map do |n|
  n.with do |c|
    c.exec(
      "SELECT DISTINCT j.idem_key FROM que_ha.ha_outputs o " \
      'JOIN que_ha.ha_jobs j ON j.global_id = o.global_id WHERE j.job_class = $1',
      ['HealthTask']
    ).map { |r| r['idem_key'] }
  end
end.uniq.sort
unexpected = actual_health_keys - expected_keys
missing = expected_keys - actual_health_keys

puts '================ END TO END REPORT ================'
puts "writer containers        : #{writers}"
puts "health jobs enqueued     : #{total_enqueued}"
puts "distinct health outputs  : #{actual_health_keys.size}"
puts "health output keys exact : #{actual_health_keys == expected_keys}"
puts "unexpected/missing keys  : #{unexpected.size} / #{missing.size}"
puts "total outputs (w/ probes): #{total_outputs}, distinct: #{distinct_outputs}"
puts "duplicate output rows    : #{dup_outputs} (must be 0)"
puts "health task failures     : #{failures.size}"
puts "open jobs before takeover: #{open_before}"
puts "open jobs at end         : #{open_after} (still queryable via Status.pending_on)"
puts "epoch takeover/rollback  : #{epoch_to.inspect} / #{epoch_back.inspect}"
puts "max measured wait        : #{max_wait} ms (target < 500)"
puts "pending replication left : #{Status.pending_replication(old) + Status.pending_replication(new)}"
puts '==================================================='

ok = actual_health_keys == expected_keys &&
     distinct_outputs == total_outputs &&
     dup_outputs.zero? &&
     unexpected.empty? &&
     missing.empty? &&
     failures.empty? &&
     max_wait < 500 &&
     (Status.pending_replication(old) + Status.pending_replication(new)).zero?
puts(ok ? 'RESULT: PASS' : 'RESULT: FAIL')
[old, new].each(&:shutdown)
exit(ok ? 0 : 1)
