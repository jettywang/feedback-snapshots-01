# frozen_string_literal: true
# Standalone logic checks for Sequel::Postgres::CutoverSubscription that need
# no live database and no minitest global expectations.  Run with the repo
# Ruby environment, e.g.:
#   ruby -Ilib cutover_lab/unit_check.rb
$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))
require 'sequel'
Sequel.extension :pg_cutover_subscription

$failures = 0
$checks = 0

def check(name, condition)
  $checks += 1
  if condition
    puts "[ok] #{name}"
  else
    $failures += 1
    puts "[FAIL] #{name}"
  end
end

def raises?(name, klass)
  yield
  $checks += 1
  $failures += 1
  puts "[FAIL] #{name}: expected #{klass}"
rescue klass
  puts "[ok] #{name}"
end

P = Sequel::Postgres::CutoverProtocol
json = P.encode(source: 'old', seq: 42, key: 'evt-1', channel: 'state_events', t0: 12.5, extra: { 'note' => 'x', 'k' => 'keep' })
data = P.decode(json)
check('protocol round-trip fields', data['v'] == 1 && data['s'] == 'old' && data['q'] == 42 &&
      data['k'] == 'evt-1' && data['c'] == 'state_events' && data['t0'] == 12.5 && data['note'] == 'x' && data['k'] == 'evt-1')
raises?('malformed payload rejected', ArgumentError) { P.decode('nope') }
raises?('unknown protocol version rejected', ArgumentError) { P.decode('{"v":99}') }

db = Sequel.connect('mock://postgres')
db.extend_datasets { def quote_identifiers?; false end }
db.extension(:pg_cutover_subscription)
check('database helpers registered', [:create_cutover_tables, :insert_cutover_event,
      :notify_cutover_event, :publish_notification_event, :cutover_subscription].all? { |m| db.respond_to?(m) })
db.create_cutover_tables
sql = db.sqls.map { |s| s.gsub(/\s+/, ' ') }
log_ddl = sql.find { |s| s.start_with?('CREATE TABLE IF NOT EXISTS state_events') }
rec_ddl = sql.find { |s| s.start_with?('CREATE TABLE IF NOT EXISTS notification_receipts') }
check('log DDL has identity bigint PK and unique key', log_ddl && log_ddl.include?('seq bigint') &&
      log_ddl.include?('PRIMARY KEY') && log_ddl.include?('event_key text NOT NULL UNIQUE') &&
      log_ddl.include?('clock_timestamp()'))
check('receipt DDL has composite PK', rec_ddl && rec_ddl.include?('PRIMARY KEY (subscriber_id, source, event_key)'))
db.create_cutover_tables(log_table: :my_events, receipt_table: :my_receipts)
sql = db.sqls.map { |s| s.gsub(/\s+/, ' ') }
check('custom table names', sql.any? { |s| s.include?('my_events') } && sql.any? { |s| s.include?('my_receipts') })

raises?('empty sources rejected', Sequel::Error) { Sequel::Postgres::CutoverSubscription.new(sources: {}) }
raises?('bad source spec rejected', Sequel::Error) { Sequel::Postgres::CutoverSubscription.new(sources: { old: 123 }) }

State = Sequel::Postgres::CutoverSubscription::SourceState
state = State.new(:old, db, false)
clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
deliver = lambda do |seq, key|
  state.synchronize do
    return :duplicate if state.delivered_seqs.include?(seq)
    state.delivered_seqs.add(seq)
    state.delivered_keys.add(key)
    event = Sequel::Postgres::CutoverEvent.new(source: :old, seq: seq, key: key, channel: 'c',
      payload: nil, row: { seq: seq, event_key: key }, origin: :notify, received_at: clock.call)
    state.order << key
    state.events << event
  end
  state.broadcast
  :new
end
check('first delivery new', deliver.call(1, 'a') == :new)
check('second delivery new', deliver.call(2, 'b') == :new)
check('duplicate seq suppressed', deliver.call(1, 'a') == :duplicate)
check('delivery order preserved', state.order == %w[a b])
check('event recorded once', state.events.size == 2)
check('wait_for_key finds event', state.wait_for_key('b', 1, clock)&.key == 'b')
check('wait_for_key times out', state.wait_for_key('missing', 0.01, clock).nil?)

event = Sequel::Postgres::CutoverEvent.new(source: :new, seq: 9, key: 'k', channel: 'c',
  payload: json, row: {}, origin: :notify, received_at: 2000.0)
check('event payload_data parsed', event.payload_data['q'] == 42)

puts "\nunit checks: #{$checks - $failures}/#{$checks} passed"
if $failures.positive?
  puts 'UNIT_CHECK_FAIL'
  exit 1
end
puts 'UNIT_CHECK_PASS'
