# End-to-end verification of the devices.events migration fix.
#
# Timeline (both brokers and all publishers keep traffic throughout):
#   phase 1  broken cutover state: passthrough relay + catch-all compat
#            binding -> expect observable cross-region leak (the incident)
#   phase 2  fix: translate relay + compat binding removed
#   phase 3  crash recovery: relay is SIGKILLed and restarted
#   phase 4  rollback drill: relay is withdrawn, traffic accumulates in
#            bridge.staging, then the relay is rolled forward again
#   phase 5  drain and assertions
#
# Assertions:
#   A1 the broken state leaks across regions (repro of the incident)
#   A2 after the fix, every delivery lands only in its promised region
#   A3 no published business message is lost
#   A4 no business message is delivered more than once, including across
#      relay crash recovery and rollback/roll-forward
#   A5 untranslatable keys are parked, never routed
#   A6 steady-state subscription latency P99 < 300 ms (messages held
#      during the outage/withdrawal drills are delayed, not lost, and
#      are reported separately)

require_relative "topology"
require_relative "explain_routes"
require "json"
require "rbconfig"
require "fileutils"

BROKEN_S   = 12
FIXED_S    = 15
RECOVERY_S = 12
ROLLBACK_S = 10
DRAIN_S    = 40
RATE       = 8 # messages per second per publisher
P99_BUDGET_MS = 300

ROGUE_KEYS = ["legacy.eu.reading", "device.eu", "device.xx.reading"].freeze

STATE = {
  published: [],   # {id:, region:, key:, rogue:, relay_up:}
  received: [],    # {id:, queue_region:, payload_region:, latency_ms:, phase:}
  suppressed: [],  # duplicate deliveries absorbed by consumer-side idempotency
  phase: 1,
  relay_up: false,
}
LOCK = Mutex.new

def record(kind, entry) = LOCK.synchronize { STATE[kind] << entry }
def snapshot(kind) = LOCK.synchronize { STATE[kind].dup }
def phase = LOCK.synchronize { STATE[:phase] }
def set_phase(value) = LOCK.synchronize { STATE[:phase] = value }
def relay_up? = LOCK.synchronize { STATE[:relay_up] }
def set_relay_up(value) = LOCK.synchronize { STATE[:relay_up] = value }

def start_publisher(name, broker, region, key_fn, rate, rogue, stop)
  Thread.new do
    conn = Topology.connection(broker)
    ch = conn.create_channel
    x = ch.topic(Topology::EXCHANGE, durable: true)
    seq = 0
    until stop.call
      seq += 1
      id = "#{name}-#{seq}"
      key = key_fn.call(seq)
      payload = JSON.generate("device_id" => "#{region}-dev-#{seq % 5}",
                              "region" => region, "seq" => seq, "sent_at" => Time.now.to_f)
      x.publish(payload, routing_key: key, persistent: true,
                message_id: id, content_type: "application/json", timestamp: Time.now.to_i)
      record(:published, { id: id, region: region, key: key, rogue: rogue, relay_up: relay_up? })
      sleep(1.0 / rate)
    end
    conn.close
  end
end

def start_subscriber(region, stop)
  Thread.new do
    conn = Topology.connection("new")
    ch = conn.create_channel
    q = ch.queue(Topology::INBOX.call(region), durable: true)
    seen = {}
    q.subscribe(manual_ack: true, block: false) do |info, props, payload|
      begin
        data = JSON.parse(payload)
        id = props.message_id
        if seen[id]
          record(:suppressed, { id: id, queue_region: region })
        else
          seen[id] = true
          record(:received, {
            id: id, queue_region: region, payload_region: data["region"],
            latency_ms: (Time.now.to_f - data["sent_at"]) * 1000.0, phase: phase,
          })
        end
        ch.ack(info.delivery_tag)
      rescue StandardError => e
        warn "subscriber #{region} error: #{e.message}"
        ch.nack(info.delivery_tag, false, false)
      end
    end
    sleep 0.1 until stop.call
    conn.close
  end
end

def start_relay(mode, log_name)
  log = File.open(File.join(__dir__, "var", log_name), "a")
  pid = Process.spawn(RbConfig.ruby, File.join(__dir__, "relay.rb"), mode, out: log, err: log)
  log.close
  sleep 2 # let the relay declare and subscribe
  set_relay_up true
  pid
end

def stop_relay(pid, signal = "TERM")
  set_relay_up false
  Process.kill(signal, pid)
  Process.wait(pid)
rescue Errno::ESRCH, Errno::ECHILD
  nil
end

def banner(text) = puts "\n=== #{text} ==="

failures = []
assert = lambda do |name, ok, detail|
  puts(format("%-70s %s", name, ok ? "PASS" : "FAIL"))
  puts "    #{detail}" if detail
  failures << name unless ok
end

var_dir = File.join(__dir__, "var")
FileUtils.mkdir_p(var_dir)
FileUtils.rm_f(File.join(var_dir, "relay-dedupe.log"))

banner "reset both brokers and build the broken cutover state"
Topology.reset!
Topology.setup_broken!

banner "diagnosis: where does an old-convention key actually land?"
ExplainRoutes.explain("old", Topology.old_key("eu", "reading"))
ExplainRoutes.explain("new", Topology.old_key("eu", "reading"))

stop_pubs = false
stop_subs = false
threads = []
threads << start_subscriber("eu", -> { stop_subs })
threads << start_subscriber("us", -> { stop_subs })
threads << start_publisher("old-eu", "old", "eu", ->(_s) { Topology.old_key("eu", %w[reading alert].sample) }, RATE, false, -> { stop_pubs })
threads << start_publisher("old-us", "old", "us", ->(_s) { Topology.old_key("us", %w[reading alert].sample) }, RATE, false, -> { stop_pubs })
threads << start_publisher("new-eu", "new", "eu", ->(_s) { Topology.new_key("eu", %w[reading alert].sample) }, RATE, false, -> { stop_pubs })
threads << start_publisher("new-us", "new", "us", ->(_s) { Topology.new_key("us", %w[reading alert].sample) }, RATE, false, -> { stop_pubs })

banner "phase 1 (#{BROKEN_S}s): broken state, passthrough relay + compat binding"
relay = start_relay("passthrough", "relay-passthrough.log")
sleep BROKEN_S
stop_relay(relay)

banner "phase 2 (#{FIXED_S}s): fix live - translate relay in, compat binding out"
set_phase 2
relay = start_relay("translate", "relay-translate.log")
Topology.remove_compat_binding!
ExplainRoutes.explain("new", Topology.old_key("eu", "reading"))
rogue_seq = 0
threads << start_publisher("rogue", "old", "eu", ->(_s) { rogue_seq += 1; ROGUE_KEYS[rogue_seq % ROGUE_KEYS.size] }, 1, true, -> { stop_pubs })
sleep FIXED_S

banner "phase 3 (#{RECOVERY_S}s): crash recovery - SIGKILL the relay mid-traffic"
set_phase 3
stop_relay(relay, "KILL")
sleep 2
relay = start_relay("translate", "relay-translate.log")
sleep RECOVERY_S

banner "phase 4 (#{ROLLBACK_S}s): rollback drill - withdraw the bridge, then roll forward"
set_phase 4
stop_relay(relay)
sleep 4
relay = start_relay("translate", "relay-translate.log")
sleep ROLLBACK_S

banner "phase 5: drain"
set_phase 5
stop_pubs = true
deadline = Time.now + DRAIN_S
loop do
  pub = snapshot(:published)
  business_ids = pub.reject { |p| p[:rogue] }.map { |p| p[:id] }
  rogue_count = pub.count { |p| p[:rogue] }
  received_ids = snapshot(:received).map { |r| r[:id] }
  missing = business_ids - received_ids
  staging = Topology.queue_depth("old", Topology::STAGING_QUEUE).to_i
  parked = Topology.queue_depth("old", Topology::PARKED_QUEUE).to_i
  break if missing.empty? && staging.zero? && parked >= rogue_count
  break if Time.now > deadline
  sleep 0.5
end
stop_relay(relay)
stop_subs = true
threads.each(&:join)

published = snapshot(:published)
received = snapshot(:received)
suppressed = snapshot(:suppressed)
business = published.reject { |p| p[:rogue] }
rogue = published.select { |p| p[:rogue] }

leaks_broken = received.select { |r| r[:phase] == 1 && r[:queue_region] != r[:payload_region] }
leaks_fixed = received.select { |r| r[:phase] >= 2 && r[:queue_region] != r[:payload_region] }
by_id = received.group_by { |r| r[:id] }
missing = business.map { |p| p[:id] } - by_id.keys
duplicated = by_id.select { |_id, rs| rs.size > 1 }
pub_by_id = published.to_h { |p| [p[:id], p] }
post_fix = received.select { |r| r[:phase] >= 2 }
steady, held = post_fix.partition { |r| pub_by_id.dig(r[:id], :relay_up) }
latencies = steady.map { |r| r[:latency_ms] }.sort
p99 = latencies.empty? ? 0.0 : latencies[[(latencies.size * 0.99).ceil - 1, 0].max]
parked = Topology.queue_depth("old", Topology::PARKED_QUEUE).to_i
staging_left = Topology.queue_depth("old", Topology::STAGING_QUEUE).to_i

banner "report"
puts "published: #{business.size} business + #{rogue.size} rogue; received: #{received.size}; suppressed dup deliveries: #{suppressed.size}"
puts "broken-phase cross-region deliveries: #{leaks_broken.size} (sample: #{leaks_broken.first(3).map { |r| "#{r[:id]}->#{r[:queue_region]}" }.join(', ')})"
puts "post-fix cross-region deliveries: #{leaks_fixed.size}"
puts "missing: #{missing.size}, duplicated: #{duplicated.size}, parked: #{parked}/#{rogue.size}, staging leftover: #{staging_left}"
puts format("steady-state latency ms: p50=%.1f p99=%.1f max=%.1f (n=#{latencies.size})",
            latencies[latencies.size / 2].to_f, p99, latencies.last.to_f)
held_max = held.map { |r| r[:latency_ms] }.max
puts "held during relay outage/withdrawal drills: #{held.size} (max #{held_max ? format('%.0f', held_max) : 0} ms, delayed not lost)"

assert.call("A1 broken state leaks across regions (incident reproduced)", leaks_broken.any?,
            "#{leaks_broken.size} eu messages landed in the us inbox during phase 1")
assert.call("A2 post-fix deliveries only reach the promised region", leaks_fixed.empty?,
            leaks_fixed.first(5).map { |r| "#{r[:id]}:#{r[:payload_region]}->#{r[:queue_region]}" }.join(", "))
assert.call("A3 no business message lost", missing.empty?,
            "#{missing.size} missing, e.g. #{missing.first(5).join(', ')}")
assert.call("A4 exactly-once incl. crash recovery and rollback", duplicated.empty? && suppressed.empty?,
            "duplicated=#{duplicated.keys.first(5).join(', ')} suppressed=#{suppressed.first(5).map { |s| s[:id] }.join(', ')}")
assert.call("A5 untranslatable keys parked, never routed",
            parked == rogue.size && rogue.none? { |p| by_id.key?(p[:id]) },
            "parked=#{parked} rogue=#{rogue.size}")
assert.call("A6 steady-state subscription P99 < #{P99_BUDGET_MS} ms", p99 < P99_BUDGET_MS,
            format("p99=%.1f ms over messages published while the relay was up", p99))

banner(failures.empty? ? "ALL CHECKS PASSED" : "FAILURES: #{failures.join('; ')}")
exit(failures.empty? ? 0 : 1)
