# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path('../..', __dir__)
require 'pg'
require 'json'
require_relative '../dualwrite'

include Que::DualWrite

def dsn(host)
  {
    host: host, port: ENV.fetch('LAB_OLD_PORT', '5432'),
    dbname: ENV['LAB_DB'], user: ENV['LAB_USER'],
    password: ENV['LAB_PASSWORD'], sslmode: 'disable'
  }
end

old = Node.new(name: 'old', node_id: 1, dsn: dsn(ENV['LAB_OLD_HOST']))
new = Node.new(name: 'new', node_id: 2, dsn: dsn(ENV['LAB_NEW_HOST']))
[old, new].each { |n| n.with { |c| Schema.wipe!(c) } }
cluster = Cluster.new(old_node: old, new_node: new, mode: :dual_write)
cluster.install_schema!

producer = Producer.new(cluster)
gids = 5.times.map { |i| producer.enqueue(job_class: 'DemoJob', idem_key: "job-#{i}") }
puts "enqueued global ids: #{gids.inspect}"
gids.each { |g| puts "  #{g} -> origin=#{Identity.origin_of(g)} local=#{Identity.local_of(g)}" }

# Idempotency: re-enqueue the same key, must return same gid.
same = producer.enqueue(job_class: 'DemoJob', idem_key: 'job-0')
puts "idem re-enqueue matches: #{same == gids.first} (#{same})"

handler = proc do |job, write_output|
  write_output.call('squared' => job['args'])
end
workers = [old, new].map do |node|
  Worker.new(cluster: cluster, node: node, handler: handler, identity: "w-#{node.name}")
end
workers.each(&:start)
sleep 2
workers.each(&:stop)

puts '--- summary ---'
puts JSON.pretty_generate(Status.summary(cluster))
puts "total outputs old+new: #{Status.output_count(old) + Status.output_count(new)}"
[old, new].each(&:shutdown)
