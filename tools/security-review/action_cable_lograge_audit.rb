#!/usr/bin/env ruby
# frozen_string_literal: true

# Security-review aid: explain why a Lograge line for an Action Cable
# notification can be missing, using in-memory subscriptions and synthetic
# events only. No Rails boot, no socket, no external service.
#
# Three reproducible notification histories are produced:
#   A. ignored            - Lograge.ignore? matches, Lograge emits nothing,
#                           but other in-process subscriptions still receive it
#   B. another subscriber - Lograge is not the only listener and does emit a
#                           line; its absence can never mean "not processed"
#   C. unconfirmable      - the event name has no Lograge handler method, so
#                           Lograge can neither confirm nor deny processing
#
# Run with the gem set vendored in this repo:
#   GEM_HOME=.feedback/vendor/ruby/4.0.0 \
#   GEM_PATH=.feedback/vendor/ruby/4.0.0 \
#     ruby tools/security-review/action_cable_lograge_audit.rb

require 'stringio'
require 'logger'
require 'active_support'
require 'active_support/notifications'
require 'active_support/log_subscriber'

$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)
require 'lograge'

# ---------------------------------------------------------------------------
# Wiring: mirror what Lograge.setup does for Action Cable (lib/lograge.rb:187)
# ---------------------------------------------------------------------------
log_io = StringIO.new
Lograge.logger = Logger.new(log_io).tap do |logger|
  logger.formatter = ->(_severity, _time, _prog, message) { "#{message}\n" }
end
Lograge.formatter = Lograge::Formatters::KeyValue.new
Lograge.ignore_nothing

Lograge::LogSubscribers::ActionCable.attach_to(:action_cable)

# A second, independent in-memory subscription standing in for an ops-owned
# audit/monitoring listener. It is not a Lograge object and never touches the
# Lograge logger.
audit_events = []
ActiveSupport::Notifications.subscribe(/action_cable/) do |name, started, finished, id, payload|
  audit_events << { name: name, started: started, finished: finished, id: id, payload: payload }
end

# Ignore configuration equivalent to:
#   config.lograge.ignore_actions = ['ChatChannel#speak']
#   config.lograge.ignore_custom  = ->(event) { event.payload[:channel_class] == 'HeartbeatChannel' }
Lograge.ignore_actions('ChatChannel#speak')
Lograge.ignore(->(event) { event.payload[:channel_class] == 'HeartbeatChannel' })

def listeners_for(event_name)
  ActiveSupport::Notifications.notifier.all_listeners_for(event_name).map do |listener|
    listener.instance_variable_get(:@delegate).class.name
  end
end

# Synthetic events: deterministic payloads dispatched through the real
# ActiveSupport::Notifications fanout (instrument + block) so every attached
# subscriber runs exactly as it would for a framework-emitted event.
def fire(event_name, payload)
  ActiveSupport::Notifications.instrument(event_name, payload) { :processed }
  ActiveSupport::Notifications::Event.new(event_name, 0.0, 0.0123, nil, payload)
end

def rule(label, text)
  puts
  puts "=" * 78
  puts "#{label} #{text}"
  puts "=" * 78
end

# Returns and removes whatever the Lograge logger buffered since the last call,
# so each history shows only the lines its own event produced.
def drain(io)
  io.rewind
  io.read
ensure
  io.truncate(0)
  io.rewind
end

handlers = Lograge::LogSubscribers::ActionCable
             .instance_methods(false).sort
puts 'Lograge Action Cable event handler instance methods ' \
     '(lib/lograge/log_subscribers/action_cable.rb:6):'
puts "  #{handlers.inspect}"

# ---------------------------------------------------------------------------
# History A: ignored
# ---------------------------------------------------------------------------
ignored_event = fire('perform_action.action_cable',
                     channel_class: 'ChatChannel',
                     action: 'speak',
                     data: { 'text' => 'secret' })
rule('HISTORY A', 'ignored event - filtered before the Lograge line is built')
puts "event          : #{ignored_event.name}"
puts "payload        : #{ignored_event.payload.inspect}"
puts "ignore?        : #{Lograge.ignore?(ignored_event)}"
puts 'matching rules : ignore_actions ChatChannel#speak (lib/lograge.rb:72);'
puts '                 custom lambda via Lograge.ignore (lib/lograge.rb:87)'
puts 'fanout listeners still attached to this event name:'
listeners_for(ignored_event.name).each { |name| puts "  - #{name}" }
puts "audit listener received it: #{audit_events.any? { |e| e[:name] == ignored_event.name }}"
puts 'Lograge output captured     :'
a_lines = drain(log_io).lines
puts(a_lines.empty? ? '  (none - process_main_event returns early at ' \
                     'lib/lograge/log_subscribers/base.rb:20)' : a_lines.join)

# ---------------------------------------------------------------------------
# History B: handled by another subscription (and by Lograge)
# ---------------------------------------------------------------------------
audited_event = fire('perform_action.action_cable',
                     channel_class: 'ChatChannel',
                     action: 'typing',
                     data: {})
rule('HISTORY B', 'event handled by another subscription - Lograge is one listener among several')
puts "event          : #{audited_event.name}"
puts "payload        : #{audited_event.payload.inspect}"
puts "ignore?        : #{Lograge.ignore?(audited_event)}"
puts 'fanout listeners attached to this event name:'
listeners_for(audited_event.name).each { |name| puts "  - #{name}" }
puts "audit listener received it: #{audit_events.any? { |e| e[:name] == audited_event.name }}"
puts 'Lograge output captured     :'
b_lines = drain(log_io).lines
puts(b_lines.empty? ? '  (none)' : b_lines.map { |line| "  #{line}" }.join)

# ---------------------------------------------------------------------------
# History C: unconfirmable
# ---------------------------------------------------------------------------
unconfirmed_event = fire('transmit.action_cable',
                         channel_class: 'ChatChannel',
                         action: 'typing',
                         data: { 'room' => 42 })
rule('HISTORY C', 'unconfirmable event - no Lograge handler exists for this name')
puts "event          : #{unconfirmed_event.name}"
puts "payload        : #{unconfirmed_event.payload.inspect}"
puts "ignore?        : #{Lograge.ignore?(unconfirmed_event)} (never reached:"
puts '                 the subscriber defines no method for this event)'
puts 'Lograge Action Cable handles only: perform_action, subscribe, unsubscribe,'
puts '                                   connect, disconnect'
puts 'fanout listeners attached to this event name:'
c_listeners = listeners_for(unconfirmed_event.name)
c_listeners.each { |name| puts "  - #{name}" }
puts "Lograge subscriber present on this name: #{c_listeners.include?('Lograge::LogSubscribers::ActionCable')}"
puts "audit listener received it: #{audit_events.any? { |e| e[:name] == unconfirmed_event.name }}"
puts 'Lograge output captured     :'
c_lines = drain(log_io).lines
if c_lines.empty?
  puts '  (none - ActiveSupport::Subscriber dispatches by method name;'
  puts '         an event with no matching method never reaches the subscriber)'
else
  print c_lines.join
end

# ---------------------------------------------------------------------------
# Cross-check summary: where operations should verify each claim
# ---------------------------------------------------------------------------
rule('CROSS-CHECK', 'where to verify (never infer backend behaviour from a missing line)')
puts 'A ignored      : deployed config.lograge.ignore_actions / ignore_custom,'
puts '                 or Lograge.ignore_tests in a production console. The event'
puts '                 still reached every other AS::Notifications subscriber -'
puts '                 check their sinks (audit queue, metrics, traces).'
puts 'B other sub    : ActiveSupport::Notifications.notifier.all_listeners_for'
puts '                 ("<event>.action_cable") in a production console; inspect'
puts '                 each delegate class and its own output destination.'
puts 'C unconfirmable: handler list in action_cable.rb:6 and the monkey patches'
puts '                 in lib/lograge/rails_ext/action_cable/. The native'
puts '                 ActionCable logger is also replaced by SilentLogger'
puts '                 (rails_ext/action_cable/server/base.rb), so framework'
puts '                 log lines are suppressed whether or not processing happened.'
puts '                 Confirm delivery upstream: Redis pub/sub, adapter logs or'
puts '                 socket-level connection traces - not the Lograge log.'

# ---------------------------------------------------------------------------
# Assertions: make the three histories machine-verifiable and repeatable
# ---------------------------------------------------------------------------
rule('ASSERTIONS', 'exit status is non-zero if any piece of evidence changes')
audit_names = audit_events.map { |event| event[:name] }
checks = {
  'A ignored: Lograge.ignore? matches' => Lograge.ignore?(ignored_event) == true,
  'A ignored: no Lograge line' => a_lines.empty?,
  'A ignored: audit subscription still saw it' =>
    audit_names.include?('perform_action.action_cable'),
  'B other subscriber: Lograge line emitted' =>
    b_lines.any? { |line| line.include?('controller=ChatChannel action=typing') },
  'B other subscriber: two listeners on the event' =>
    listeners_for(audited_event.name).sort ==
      ['Lograge::LogSubscribers::ActionCable', 'Proc'],
  'C unconfirmable: no Lograge handler for transmit' =>
    !handlers.include?(:transmit),
  'C unconfirmable: Lograge absent from transmit listeners' =>
    !c_listeners.include?('Lograge::LogSubscribers::ActionCable'),
  'C unconfirmable: audit subscription still saw it' =>
    audit_names.include?('transmit.action_cable')
}
checks.each do |name, passed|
  puts "#{passed ? 'PASS' : 'FAIL'}  #{name}"
end
exit(checks.values.all? ? 0 : 1)
