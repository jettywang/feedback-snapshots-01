# frozen_string_literal: true
# Deterministic write workloads for the two database sides.  Every state
# change inserts a durable log row and emits NOTIFY in the same transaction
# (the correct publishing pattern); rollback attempts use Sequel::Rollback
# and must therefore leave neither row nor notification.

require_relative 'common'

module CutoverWorkload
  CHANNEL = 'state_events'
  module_function

  # Insert + NOTIFY in one transaction.  +t0+ is sampled after the insert and
  # immediately before the NOTIFY/commit so the subscriber can measure
  # commit-to-handler arrival latency on a shared kernel clock.
  def emit_timed(db, key, source)
    t0 = nil
    seq = nil
    db.transaction do
      seq = db.insert_cutover_event(key, :source => source, :channel => CHANNEL)
      t0 = CutoverLab.mono
      db.notify_cutover_event(seq, key, :source => source, :channel => CHANNEL, :t0 => t0)
    end
    { :key => key, :seq => seq, :t0 => t0, :committed_mono => CutoverLab.mono }
  end

  def emit_plain(db, key, source)
    db.publish_notification_event(key, :source => source, :channel => CHANNEL)
  end

  def emit_rollback(db, key, source)
    db.transaction do
      seq = db.insert_cutover_event(key, :source => source, :channel => CHANNEL)
      db.notify_cutover_event(seq, key, :source => source, :channel => CHANNEL)
      CutoverLab.log "rollback #{key} consumed seq=#{seq} but transaction is discarded"
      raise Sequel::Rollback
    end
    true
  rescue Sequel::Rollback
    true
  end

  # Emit +count+ uniquely-keyed events using +threads+ worker threads with
  # bounded pacing.  Returns the sorted list of committed keys.
  def load_wave(db, prefix, count, source, threads: 3, pace_ms: [0, 6])
    keys = []
    keys_mutex = Mutex.new
    per = (count.to_f / threads).ceil
    workers = threads.times.map do |thread_index|
      Thread.new do
        start = thread_index * per
        n = [per, count - start].min
        n.times do |i|
          index = start + i
          key = format('%s-%04d', prefix, index)
          emit_plain(db, key, source)
          keys_mutex.synchronize { keys << key }
          if pace_ms && pace_ms[1].to_i > 0
            sleep(rand(pace_ms[0]..pace_ms[1]) / 1000.0)
          end
        end
      end
    end
    workers.each(&:join)
    keys.sort
  end

  def rollback_burst(db, prefix, count, source)
    count.times do |i|
      emit_rollback(db, format('%s-%02d', prefix, i), source)
      sleep(0.02)
    end
  end

  def latency_stream(db, prefix, count, source, interval: 0.015)
    samples = []
    count.times do |i|
      key = format('%s-%03d', prefix, i)
      samples << emit_timed(db, key, source)
      sleep(interval)
    end
    samples
  end
end
