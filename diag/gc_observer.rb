# Loaded inside the Puma process (-r): low-overhead thread recording every GC
# cycle's reason and timing, to distinguish control-forced vs natural GC.
require 'json'
$diag_t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
File.binwrite('diag/art/gc_observer.ready', Process.pid.to_s)
log = File.open('diag/art/gc_events.log', 'w')
log.sync = true
Thread.new do
  prev_count = GC.count
  loop do
    sleep 0.02
    c = GC.count
    if c != prev_count
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      info = GC.latest_gc_info
      st = GC.stat
      log.puts(JSON.generate(
        t: (now - $diag_t0).round(4),
        count: c,
        gc_by: info[:gc_by],
        major_by: info[:major_by],
        state: info[:state],
        major_count: st[:major_gc_count],
        minor_count: st[:minor_gc_count],
        live: st[:heap_live_slots]))
      prev_count = c
    end
  end
end
