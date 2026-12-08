# frozen_string_literal: true
# Peer 3: a fully independent observer built only on stock
# Sequel::Database#listen sessions (one per instance), plus periodic and
# final reconciliation against the durable event logs.  Its notify-order
# log is used by the coordinator to prove every subscription lines up with
# the actual commit order and unique numbers.

require 'set'
require_relative 'stock_listener'

module RoleObserver
  extend CutoverLab
  TAG = CutoverLab::TAG
  TABLE = :state_events

  def self.run
    log 'observer (peer3) starting'
    coord_wait('subs_ready', :timeout => 120)

    old_db = Sequel.connect(source_spec('OLD', 'observer-old'))
    new_db = Sequel.connect(source_spec('NEW', 'observer-new'))

    old_state = { :scan => nil, :last => 0.0, :reconciled => [] }
    new_state = { :scan => nil, :last => 0.0, :reconciled => [] }

    old_listener = StockListener.new(
      old_db, 'state_events', 'observer-old',
      :on_tick => ->(listener) { reconcile_tick(old_db, old_listener, old_state) }
    )
    new_listener = StockListener.new(
      new_db, 'state_events', 'observer-new',
      :on_tick => ->(listener) { reconcile_tick(new_db, new_listener, new_state) }
    )

    unless old_listener.wait_ready(20) && new_listener.wait_ready(20)
      raise "observer listeners failed to become ready old=#{old_listener.error.inspect} new=#{new_listener.error.inspect}"
    end
    log "observer listeners ready old_pid=#{old_listener.backend_pid} new_pid=#{new_listener.backend_pid}"
    coord_set('observer_ready', '1')

    coord_wait('drain_old', :timeout => 160)
    log 'observer draining OLD'
    full_reconcile(old_db, old_listener, old_state)
    old_listener.stop!
    log "observer OLD stopped; notify=#{old_listener.records.size} reconciled=#{old_state[:reconciled].size}"
    coord_set('observer_old_stopped', JSON.generate({
      :notify => old_listener.records.size, :reconciled => old_state[:reconciled].size
    }))

    coord_wait('stop_all', :timeout => 90)
    log 'observer draining NEW and stopping'
    full_reconcile(new_db, new_listener, new_state)
    new_listener.stop!
    log "observer NEW stopped; notify=#{new_listener.records.size} reconciled=#{new_state[:reconciled].size}"

    artifact = {
      :role => 'observer', :tag => TAG,
      :old => old_listener.records.map { |r| { :key => r[:key], :seq => r[:seq], :latency_ms => r[:latency_ms], :recv_mono => r[:recv_mono] } },
      :new => new_listener.records.map { |r| { :key => r[:key], :seq => r[:seq], :latency_ms => r[:latency_ms], :recv_mono => r[:recv_mono] } },
      :reconciled_old => old_state[:reconciled],
      :reconciled_new => new_state[:reconciled]
    }
    write_artifact('observer-log.json', artifact)
    coord_set('observer_done', JSON.generate({
      :old_notify => artifact[:old].size, :new_notify => artifact[:new].size,
      :reconciled_old => artifact[:reconciled_old].size, :reconciled_new => artifact[:reconciled_new].size
    }))

    begin
      coord_wait('coordinator_finished', :timeout => 60)
    rescue => e
      log "waiting coordinator finish: #{e.message}"
    end
    log 'observer finished cleanly'
    0
  rescue => e
    puts "OBSERVER_ERROR #{e.class}: #{e.message}"
    puts e.backtrace.first(15).join("\n")
    begin
      CutoverLab.write_artifact('observer-error.json', {
        :error => "#{e.class}: #{e.message}", :backtrace => e.backtrace.first(20)
      })
      CutoverLab.coord_set('observer-failed', JSON.generate({ :error => e.message }))
    rescue StandardError
      nil
    end
    exit 1
  end

  def self.reconcile_tick(db, listener, state)
    now = CutoverLab.mono
    return if now - state[:last] < 0.4
    state[:last] = now
    if state[:scan].nil?
      state[:scan] = db[TABLE].max(:seq) || 0
      return
    end
    rows = db[TABLE].where(Sequel[:seq] > state[:scan]).order(:seq).all
    notified = listener.notified_keys.to_set
    rows.each do |row|
      key = row[:event_key].to_s
      next if notified.include?(key) || state[:reconciled].include?(key)
      state[:reconciled] << key
      CutoverLab.log "observer incremental reconcile caught #{key} seq=#{row[:seq]}"
    end
    state[:scan] = rows.map { |row| row[:seq].to_i }.max || state[:scan]
  rescue => e
    CutoverLab.log "observer reconcile tick error: #{e.class}: #{e.message}"
  end

  def self.full_reconcile(db, listener, state)
    rows = db[TABLE].order(:seq).all
    notified = listener.notified_keys.to_set
    rows.each do |row|
      key = row[:event_key].to_s
      next if notified.include?(key) || state[:reconciled].include?(key)
      state[:reconciled] << key
    end
  rescue => e
    CutoverLab.log "observer full reconcile error: #{e.class}: #{e.message}"
  end
end
