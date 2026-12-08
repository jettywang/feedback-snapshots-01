# frozen_string_literal: true
# Peer 1: the OLD-instance write container.  Runs the normal baseline latency
# stream and sustained load, injects rolled-back transactions, then opens the
# special old tail transaction and keeps it open until the coordinator has
# completed the reload barrier (reload_done).  It commits the tail only after
# that signal and waits for the durable acknowledgement receipt.

require_relative 'workload'

module RoleOldWriter
  extend CutoverLab
  extend CutoverWorkload
  TAG = CutoverLab::TAG
  CHANNEL = CutoverWorkload::CHANNEL

  def self.run
    log 'old writer (peer1) starting'
    coord_wait('subs_ready', :timeout => 120)
    coord_wait('observer_ready', :timeout => 120)
    log 'subscriptions ready; old-side workload begins'

    old_db = client_db('OLD', 'old-writer')

    base_samples = latency_stream(old_db, 'lat-base', 120, 'old', :interval => 0.015)
    log "baseline latency stream committed: #{base_samples.size} samples"

    roll_thread = Thread.new { rollback_burst(old_db, 'old-rollback', 8, 'old') }
    old_keys = load_wave(old_db, 'old-load', 80, 'old', :threads => 3, :pace_ms => [0, 5])
    roll_thread.join
    log "old load committed=#{old_keys.size}; rollback attempts=8"

    tail_db = client_db('OLD', 'old-tail')
    tail_key = 'old-tail-boundary'
    tail_seq = nil
    reload_value = nil

    tail_db.transaction do
      tail_seq = tail_db.insert_cutover_event(tail_key, :source => 'old', :channel => CHANNEL)
      tail_t0 = mono
      tail_db.notify_cutover_event(tail_seq, tail_key, :source => 'old', :channel => CHANNEL, :t0 => tail_t0)
      log "held old tail transaction open key=#{tail_key} seq=#{tail_seq}; signaling prepared"
      coord_set('old_tail_prepared', JSON.generate({
        :key => tail_key, :seq => tail_seq, :prepared_mono => mono
      }))

      deadline = mono + 90
      loop do
        reload_value = coord_get('reload_done')
        break if reload_value && !reload_value.empty?
        raise 'old tail timed out waiting for reload_done' if mono > deadline
        sleep(0.025)
      end
      log 'reload_done observed inside open tail transaction; committing now'
    end
    commit_mono = mono
    log "old tail committed key=#{tail_key} seq=#{tail_seq} commit_mono=#{commit_mono}"

    coord_set('old_tail_committed', JSON.generate({
      :key => tail_key, :seq => tail_seq, :commit_mono => commit_mono, :reload => reload_value
    }))

    receipt = wait_receipt(old_db, tail_key, :timeout => 25)
    log "old tail acknowledgement receipt: #{receipt ? receipt[:status] : 'MISSING'}"

    status = {
      :role => 'old-writer', :tag => TAG,
      :base_samples => base_samples.size, :old_load => old_keys.size,
      :rollback_attempts => 8, :tail_key => tail_key, :tail_seq => tail_seq,
      :tail_receipt => !receipt.nil?, :receipt_status => receipt && receipt[:status]
    }
    coord_set('old_writers_done', JSON.generate(status))
    write_artifact('old-writer-status.json', status)

    old_db.disconnect
    tail_db.disconnect

    begin
      coord_wait('coordinator_finished', :timeout => 120)
    rescue => e
      log "waiting for coordinator finish ended: #{e.message}"
    end
    log 'old writer finished cleanly'
    0
  rescue => e
    puts "OLD_WRITER_ERROR #{e.class}: #{e.message}"
    puts e.backtrace.first(15).join("\n")
    begin
      CutoverLab.write_artifact('old-writer-error.json', {
        :error => "#{e.class}: #{e.message}", :backtrace => e.backtrace.first(20)
      })
      CutoverLab.coord_set('old-writer-failed', JSON.generate({ :error => e.message }))
    rescue StandardError
      nil
    end
    exit 1
  end
end
