#!/usr/bin/env ruby
# frozen_string_literal: true

# Reviewable end-to-end demonstration of the Semantic Logger appender handover protocol.
#
# Run from the repository root with the pinned feedback bundle:
#
#   .feedback/bundle-env exec ruby -Ilib examples/handover_switch_demo.rb
#
# It runs the exact acceptance scenario from the task:
#   1. two in-memory exits with the same name ("alerts") registered before and after the switch;
#   2. the old exit delays the receipt of the last alert;
#   3. the old exit's close callback writes one new event, which must reach the new exit;
#   4. every committed event, receipt, stray late result, unacked ticket, and each exit's
#      independent sequence is checked and printed;
#   5. a candidate whose preparation fails leaves the old exit receiving.
#
# The script exits 0 only when every check passes, so the transcript is a re-runnable review
# artifact. The automated regression is test/handover_switch_test.rb.

require "semantic_logger"

SemanticLogger.default_level = :trace

$failures = []
$checks   = 0

def check(condition, label)
  $checks += 1
  if condition
    puts "  CHECK  OK   #{label}"
  else
    $failures << label
    puts "  CHECK  FAIL #{label}"
  end
end

def line(title)
  puts
  puts "== #{title}"
  puts "=" * [title.length + 3, 12].max
end

def token_sequence(exit)
  exit.tokens
end

logger = SemanticLogger["HandoverDemo"]

# ---------------------------------------------------------------------------
# Scenario A: successful handover with a delayed old receipt and a close callback
# ---------------------------------------------------------------------------
line("Scenario A: same-named exits, delayed last receipt, close-callback log")

switch = SemanticLogger.handover("alerts")
puts "route=alerts switch=#{switch.object_id} ledger=#{switch.ledger.object_id}"

old_exit = SemanticLogger::Handover::MemoryExit.new(name: "alerts", level: :warn, delay_ack: ["alert-last"])
old_gen  = switch.register(old_exit, async: true)
puts "registered OLD generation #{old_gen.id} name=#{old_gen.name.inspect} class=#{old_exit.class} proxy=#{old_gen.proxy.class}"

# An independent other appender that must keep receiving the whole stream.
witness = SemanticLogger::Handover::MemoryExit.new(name: "other-witness")
witness_proxy = SemanticLogger.add_appender(appender: witness)
puts "registered independent appender name=#{witness.name.inspect} (plain, on the chain worker)"

%w[alert-1 alert-2 alert-3].each do |token|
  logger.warn("pre-handover #{token}", event_id: token)
end
logger.warn("pre-handover last alert", event_id: "alert-last")

check(old_exit.wait_for_writes(4), "old exit committed all four pre-handover alerts")
SemanticLogger.flush

puts "old sequence (committed writes): #{token_sequence(old_exit).inspect}"
puts "old receipts so far:           #{old_exit.receipt_tokens.inspect}"
puts "ledger unacked tokens:         #{switch.unacked_tokens.inspect}"
check(token_sequence(old_exit) == %w[alert-1 alert-2 alert-3 alert-last], "old sequence is exactly the four pre-boundary alerts")
check(switch.unacked_tokens == ["alert-last"], "the delayed last alert is queryable as unacked before its receipt")
check(old_exit.write_records.map(&:entry_seq).each_cons(2).all? { |a, b| a < b }, "chain-entry sequences are ordered on the old sequence")

# The close callback logs a new event while the old exit is closing.
old_exit.on_close = lambda do |_exit|
  logger.warn("old close callback writes a new event", event_id: "close-callback")
end

new_exit = SemanticLogger::Handover::MemoryExit.new(name: "alerts", level: :warn)
puts "prepared NEW candidate #{new_exit.class} name=#{new_exit.name.inspect} (same logical name)"

outcome = switch.replace!(new_exit)
check(outcome.ok?, "switch committed and old close confirmed: #{outcome.error&.class}: #{outcome.error&.message}")
check(outcome.old_generation.close_confirmed == true, "old generation close confirmation is true")
puts "boundary: #{outcome.boundary.to_h.inspect}"
puts "audit trail:"
switch.trail.each do |event|
  details = event.reject { |key, _| %i[n at monotonic].include?(key) }
  puts "  #{'%02d' % event[:n]} #{event[:type].to_s.ljust(22)} #{details.inspect}"
end

SemanticLogger.flush
check(new_exit.wait_for_token("close-callback"), "new exit received the close-callback event")

logger.warn("post-handover event", event_id: "after-1")
SemanticLogger.flush
check(new_exit.wait_for_token("after-1"), "new exit received the post-handover event")

puts
puts "-- independent exit sequences after the switch --"
puts "OLD (#{old_gen.id}, #{old_exit.object_id}): writes=#{token_sequence(old_exit).inspect} kinds=#{old_exit.records.map(&:kind).inspect}"
puts "NEW (#{outcome.current_generation.id}, #{new_exit.object_id}): writes=#{token_sequence(new_exit).inspect}"
puts "WITNESS (#{witness.object_id}): scenario order=#{witness.tokens.select { |t| %w[alert-1 alert-2 alert-3 alert-last close-callback after-1].include?(t) }.inspect}"

check(token_sequence(old_exit) == %w[alert-1 alert-2 alert-3 alert-last], "old sequence still holds only pre-boundary alerts (callback did not return to old)")
check(old_exit.records.map(&:kind) == %i[write write write write close], "old sequence ends with its close record")
check(token_sequence(new_exit) == %w[close-callback after-1], "new sequence holds exactly the post-boundary events including the close callback")
check(witness.tokens.select { |t| %w[alert-1 alert-2 alert-3 alert-last close-callback after-1].include?(t) } ==
       %w[alert-1 alert-2 alert-3 alert-last close-callback after-1], "the other appender received the full ordered stream")
check(old_exit.name == new_exit.name && old_exit.object_id != new_exit.object_id, "two same-named exits are distinct instance generations")

# The old exit's delayed receipt now arrives: it may settle only its own historical ticket.
old_exit.deliver_delayed!("alert-last")
last_ticket = switch.ledger.ticket("alert-last")
check(last_ticket.acknowledged? && last_ticket.late && last_ticket.generation.id == "G1",
      "old late receipt settles the G1 ticket alert-last and is marked late")
check(switch.unacked_tokens == [], "no route event remains unacked after the delayed receipt")
puts "alert-last ticket: state=#{last_ticket.state} late=#{last_ticket.late} generation=#{last_ticket.generation.id} ack_at=#{last_ticket.ack_at}"

# A late result from the old instance for an event it never received must be rejected.
stray = switch.ledger.acknowledge("close-callback", from: old_exit, receipt: {simulated: true})
check(stray == :stray, "old late receipt for the new-owned close-callback is rejected as stray")
stray_record = switch.ledger.stray_receipts.last
check(stray_record.kind == :wrong_generation && stray_record.expected_generation_id == "G2" && stray_record.reported_by == "G1",
      "stray record binds the rejected result to G1 reporting against G2 ownership")
callback_ticket = switch.ledger.ticket("close-callback")
check(callback_ticket.acknowledged? && callback_ticket.generation.id == "G2", "close-callback ticket stays owned and acknowledged by G2")

# Retrying an already confirmed event is idempotent.
duplicate = switch.ledger.acknowledge("alert-1", from: old_exit)
check(duplicate == :duplicate, "repeated receipt for alert-1 is reported duplicate")
check(switch.ledger.receipts.count { |r| r.token == "alert-1" && !r.duplicate } == 1, "alert-1 keeps exactly one confirmation")
unknown = switch.ledger.acknowledge("never-seen", from: old_exit)
check(unknown == :stray, "receipt for an unknown event is retained as stray")

puts "ledger summary: #{switch.ledger.summary.inspect}"

# ---------------------------------------------------------------------------
# Scenario B: candidate preparation failure -> old exit keeps receiving
# ---------------------------------------------------------------------------
line("Scenario B: candidate preparation fails, old exit keeps receiving")

fail_switch = SemanticLogger.handover("alerts-prep-fail")
old_b = SemanticLogger::Handover::MemoryExit.new(name: "alerts-prep-fail", level: :warn)
gen_b = fail_switch.register(old_b, async: true)

logger.warn("before failed preparation", event_id: "bf-1")
check(old_b.wait_for_token("bf-1"), "old exit B received bf-1 before the failed preparation")
SemanticLogger.flush

bad_candidate = SemanticLogger::Handover::MemoryExit.new(
  name: "alerts-prep-fail", level: :warn,
  prepare_error: RuntimeError.new("candidate endpoint refused connection")
)
failed_outcome = fail_switch.replace!(bad_candidate)
check(failed_outcome.failed? && failed_outcome.stage == :prepare, "replace! reports preparation failure at stage :prepare")
check(fail_switch.active_generation.id == gen_b.id, "the old generation remains active")
check(failed_outcome.current_generation.status == :prepare_failed && failed_outcome.current_generation.proxy.nil?,
      "the failed candidate has no proxy and was never registered")
check(!SemanticLogger.appenders.include?(bad_candidate), "the failed candidate is absent from the appender list")
check(bad_candidate.tokens.empty?, "the failed candidate received no events")

logger.warn("after failed preparation", event_id: "bf-2")
SemanticLogger.flush
check(old_b.wait_for_token("bf-2"), "old exit B received bf-2 after the failed preparation")
check(token_sequence(old_b) == %w[bf-1 bf-2], "old exit B sequence is uninterrupted: #{token_sequence(old_b).inspect}")
check(fail_switch.trail.map { |event| event[:type] }.include?(:prepare_failed), "audit trail records prepare_failed")
check(!fail_switch.trail.map { |event| event[:type] }.include?(:boundary_committed), "no boundary was committed after preparation failure")
check(fail_switch.unacked_tokens == [], "old exit B confirmed both events")

# ---------------------------------------------------------------------------
# Cleanup and verdict
# ---------------------------------------------------------------------------
line("Cleanup")
[switch, fail_switch].each do |s|
  s.generations.map(&:proxy).compact.each { |appender| SemanticLogger.remove_appender(appender) rescue nil }
end
SemanticLogger.remove_appender(witness_proxy) rescue nil
SemanticLogger.flush
SemanticLogger.close rescue nil

puts
puts "checks run: #{$checks}, failures: #{$failures.size}"
if $failures.empty?
  puts "RESULT: ALL HANDOVER CHECKS PASSED"
  exit 0
else
  puts "RESULT: HANDOVER CHECKS FAILED: #{$failures.map { |f| " - #{f}" }.join}"
  exit 1
end
