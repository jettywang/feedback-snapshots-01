# frozen_string_literal: true
# Peer 2: the NEW-instance write container.  It starts a parallel load wave
# as soon as subscriptions are ready (the new instance is already accepting
# writes), waits for the reload barrier, emits and receipts the first
# post-switch boundary change (new-head-boundary), runs the post-switch P99
# latency stream and a second load wave while the old side drains.

require_relative 'workload'

module RoleNewWriter
  extend CutoverLab
  extend CutoverWorkload
  TAG = CutoverLab::TAG
  CHANNEL = CutoverWorkload::CHANNEL

  def self.run
    log 'new writer (peer2) starting'
    coord_wait('subs_ready', :timeout => 120)
    coord_wait('observer_ready', :timeout => 120)
    log 'subscriptions ready; new-side wave A begins (parallel with old)'

    new_db = client_db('NEW', 'new-writer')

    roll_a = Thread.new { rollback_burst(new_db, 'new-rollback-a', 6, 'new') }
    wave_a = load_wave(new_db, 'new-load-a', 60, 'new', :threads => 3, :pace_ms => [0, 5])
    roll_a.join
    log "new wave A committed=#{wave_a.size}; rollback attempts=6"

    log 'waiting for reload_done before the cutover boundary'
    coord_wait('reload_done', :timeout => 120)

    head = emit_timed(new_db, 'new-head-boundary', 'new')
    log "new cutover head committed key=new-head-boundary seq=#{head[:seq]}"
    receipt = wait_receipt(new_db, 'new-head-boundary', :timeout => 25)
    log "new head acknowledgement receipt: #{receipt ? receipt[:status] : 'MISSING'}"
    coord_set('new_head_done', JSON.generate({
      :key => 'new-head-boundary', :seq => head[:seq],
      :receipt => !receipt.nil?, :status => receipt && receipt[:status]
    }))

    lat_samples = latency_stream(new_db, 'lat-new', 120, 'new', :interval => 0.015)
    log "post-switch latency stream committed: #{lat_samples.size} samples"

    roll_b = Thread.new { rollback_burst(new_db, 'new-rollback-b', 4, 'new') }
    wave_b = load_wave(new_db, 'new-load-b', 60, 'new', :threads => 3, :pace_ms => [0, 5])
    roll_b.join
    log "new wave B committed=#{wave_b.size}; rollback attempts=4"

    status = {
      :role => 'new-writer', :tag => TAG,
      :wave_a => wave_a.size, :wave_b => wave_b.size,
      :rollback_attempts => 10, :lat_samples => lat_samples.size,
      :head_seq => head[:seq], :head_receipt => !receipt.nil?,
      :receipt_status => receipt && receipt[:status]
    }
    coord_set('new_writers_done', JSON.generate(status))
    write_artifact('new-writer-status.json', status)

    new_db.disconnect

    begin
      coord_wait('coordinator_finished', :timeout => 120)
    rescue => e
      log "waiting for coordinator finish ended: #{e.message}"
    end
    log 'new writer finished cleanly'
    0
  rescue => e
    puts "NEW_WRITER_ERROR #{e.class}: #{e.message}"
    puts e.backtrace.first(15).join("\n")
    begin
      CutoverLab.write_artifact('new-writer-error.json', {
        :error => "#{e.class}: #{e.message}", :backtrace => e.backtrace.first(20)
      })
      CutoverLab.coord_set('new-writer-failed', JSON.generate({ :error => e.message }))
    rescue StandardError
      nil
    end
    exit 1
  end
end
