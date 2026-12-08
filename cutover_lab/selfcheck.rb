# frozen_string_literal: true
# Fast real-database validation of Sequel::Postgres::CutoverSubscription
# against the two disposable PostgreSQL instances provided by the lab.
#
#   python3 .feedback/lab.py --seconds 120 -- ruby -I/work/lib cutover_lab/selfcheck.rb

require_relative 'common'

include CutoverLab

report = CutoverReport.new('cutover-subscription selfcheck')
begin
  old_writer = client_db('OLD', 'selfcheck-writer')
  new_writer = client_db('NEW', 'selfcheck-writer')
  old_audit = client_db('OLD', 'selfcheck-verify')
  new_audit = client_db('NEW', 'selfcheck-verify')

  old_spec = source_spec('OLD', 'selfcheck-bus-old')
  new_spec = source_spec('NEW', 'selfcheck-bus-new')

  delivered = []
  delivered_mutex = Mutex.new
  sub = Sequel::Postgres::CutoverSubscription.new(
    :sources => { :old => old_spec, :new => new_spec },
    :subscriber_id => 't18-selfcheck',
    :reconcile_interval => 0.2,
    :listener_timeout => 0.1,
    :ready_timeout => 20,
    :handler => lambda { |event|
      delivered_mutex.synchronize { delivered << event }
      log "handler #{event.source}/#{event.seq}/#{event.key} origin=#{event.origin} lat=#{event.latency_ms}ms"
    }
  )
  sub.start!
  report.check('both LISTEN sessions ready', ready = sub.ready?(:old) && sub.ready?(:new),
               "old_pid=#{sub.listener_pid(:old)} new_pid=#{sub.listener_pid(:new)}")

  po = old_writer.publish_notification_event('self-old-1', :source => 'old', :t0 => mono)
  pn = new_writer.publish_notification_event('self-new-1', :source => 'new', :t0 => mono)
  report.check('old publish returns unique seq', po[:seq].is_a?(Integer) && po[:seq] > 0, po.inspect)
  report.check('new publish returns unique seq', pn[:seq].is_a?(Integer) && pn[:seq] > 0, pn.inspect)

  ev_old = sub.wait_for_event(:old, 'self-old-1', :timeout => 15)
  ev_new = sub.wait_for_event(:new, 'self-new-1', :timeout => 15)
  report.check('old event delivered via NOTIFY', ev_old&.origin == :notify && ev_old.seq == po[:seq],
               "origin=#{ev_old&.origin} seq=#{ev_old&.seq}")
  report.check('new event delivered via NOTIFY', ev_new&.origin == :notify && ev_new.seq == pn[:seq],
               "origin=#{ev_new&.origin} seq=#{ev_new&.seq}")
  report.check('arrival latency measured', ev_old&.latency_ms && ev_old.latency_ms >= 0 && ev_old.latency_ms < 2000,
               "latency_ms=#{ev_old&.latency_ms}")

  ro = wait_receipt(old_writer, 'self-old-1', :subscriber_id => 't18-selfcheck', :timeout => 10)
  rn = wait_receipt(new_writer, 'self-new-1', :subscriber_id => 't18-selfcheck', :timeout => 10)
  report.check('ack receipt written on OLD', !ro.nil? && ro[:status] == 'acked', ro&.inspect)
  report.check('ack receipt written on NEW', !rn.nil? && rn[:status] == 'acked', rn&.inspect)

  # Rolled-back transaction: insert + NOTIFY then Sequel::Rollback.
  begin
    old_writer.transaction do
      seq = old_writer.insert_cutover_event('self-rollback-1', :source => 'old')
      old_writer.notify_cutover_event(seq, 'self-rollback-1', :source => 'old')
      log "rolled-back tx assigned seq=#{seq} (must never appear)"
      raise Sequel::Rollback
    end
  rescue Sequel::Rollback
    # expected
  end
  sleep 0.8
  report.check('rolled-back event never delivered', sub.find_event(:old, 'self-rollback-1', :timeout => 1).nil?)
  rb_row = old_writer[:state_events].where(:event_key => 'self-rollback-1').first
  report.check('rolled-back row absent from durable log', rb_row.nil?)

  # Lost-notification recovery via durable-log reconciliation.
  recon_seq = old_writer.insert_cutover_event('self-reconcile-1', :source => 'old')
  missing = sub.reconcile_full!(:old)
  ev_recon = sub.find_event(:old, 'self-reconcile-1', :timeout => 5)
  report.check('reconciliation delivers log-only row', !ev_recon.nil? && ev_recon.seq == recon_seq,
               "missing_at_call=#{missing} origin=#{ev_recon&.origin}")
  sleep 0.5
  report.check('no duplicate delivery after reconcile', sub.order(:old).count { |k| k == 'self-reconcile-1' } == 1,
               sub.order(:old).inspect)

  # Dedupe across notify + reconcile for a normal event.
  report.check('old delivery order is exactly the two committed keys once',
               sub.order(:old) == %w[self-old-1 self-reconcile-1],
               sub.order(:old).inspect)

  drain = sub.drain_source!(:old, :timeout => 15)
  report.check('old drain reconciles every committed row', drain[:missing] == 0 && drain[:committed] >= 3, drain.inspect)

  sub.stop_source!(:old)
  sub.stop_source!(:new)
  report.check('listener threads joined', sub.report[:old][:thread_alive] == false && sub.report[:new][:thread_alive] == false)

  def listener_backends(db, prefix)
    db.fetch(
      "SELECT pid, application_name, state FROM pg_stat_activity " \
      "WHERE application_name LIKE ?",
      prefix + '%'
    ).all
  end

  gone = false
  40.times do
    old_left = listener_backends(old_audit, 't18-listener-selfcheck-bus-old')
    new_left = listener_backends(new_audit, 't18-listener-selfcheck-bus-new')
    if old_left.empty? && new_left.empty?
      gone = true
      break
    end
    sleep 0.25
  end
  report.check('all selfcheck listener backends gone from pg_stat_activity', gone,
               "old=#{listener_backends(old_audit, 't18-listener-selfcheck-bus-old').inspect} " \
               "new=#{listener_backends(new_audit, 't18-listener-selfcheck-bus-new').inspect}")

  old_writer.disconnect; new_writer.disconnect; old_audit.disconnect; new_audit.disconnect
  report.write_artifact('selfcheck-report.json')
  puts "\nSELFCHECK_#{report.passed? ? 'PASS' : 'FAIL'}"
  exit(report.passed? ? 0 : 1)
rescue => e
  puts "SELFCHECK_ERROR #{e.class}: #{e.message}"
  puts e.backtrace.first(12).join("\n")
  report.check('selfcheck executed without exception', false, "#{e.class}: #{e.message}")
  report.write_artifact('selfcheck-report.json')
  puts 'SELFCHECK_FAIL'
  exit 1
end
