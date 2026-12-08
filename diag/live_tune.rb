# Applied INSIDE the live Puma process through a normal app request, so the
# process is never restarted and traffic is never drained. Idempotent.
#
# Core fix: guard the control surface so /gc cannot run a synchronous
# GC.start (which held the GVL and parked every worker thread). Read-only
# diagnostics (/gc-stats, /stats, /thread-backtraces) are untouched.
# Optional GC pacer kept off by default because on a tuned live process the
# natural incremental minor GCs already stay well under the latency budget.
require 'json'

unless defined?($DIAG_GUARD_INSTALLED) && $DIAG_GUARD_INSTALLED
  module Puma
    module App
      class Status
        alias_method :__diag_orig_call, :call
        def call(env)
          command = env['PATH_INFO'][/\/([^\/]+)$/, 1]
          if command == 'gc'
            return rack_response(409,
              '{"error":"runtime guard: synchronous /gc disabled; use /gc-stats (GC.start stalls all worker threads)"}',
              'application/json')
          end
          __diag_orig_call(env)
        end
      end
    end
  end
  $DIAG_GUARD_INSTALLED = true

  if ENV['DIAG_GC_PACER'] == '1'
    @diag_gc_pacer = Thread.new do
      loop do
        sleep 1.0
        begin
          GC.start(full_mark: false, immediate_sweep: false)
        rescue RuntimeError
          # GC already in progress; retry next tick
        end
      end
    end
    @diag_gc_pacer.abort_on_exception = false
  end
end

$DIAG_TUNE_RESULT = {
  status: 'tuned',
  guard_installed: $DIAG_GUARD_INSTALLED == true,
  pacer_enabled: ENV['DIAG_GC_PACER'] == '1',
  guard: 'control /gc -> 409 (no GC.start); read-only diagnostics unchanged',
  major_gc_count: GC.stat[:major_gc_count],
  minor_gc_count: GC.stat[:minor_gc_count],
  heap_live_slots: GC.stat[:heap_live_slots]
}
