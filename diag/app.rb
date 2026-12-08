require 'json'
# Test Rack app: fast allocating requests, long-lived streaming, and a
# production-like heap (many long-lived objects + churn).
$app_hits = 0
$heap_warm = []

def warm_heap(target_mb, object_count)
  bytes = 0
  per = (target_mb * 1024 * 1024 / object_count).clamp(40, 200_000)
  object_count.times do
    # many distinct long-lived objects -> large old-gen object set
    $heap_warm << { id: rand, tags: Array.new(3) { ('a'..'z').to_a.sample(6).join },
                    payload: 'x' * per, ts: Time.now.to_f, meta: { src: :warm } }
    bytes += per
  end
  # churn to build fragmented old generation before compaction settles
  junk = []
  200_000.times { junk << ('g' * 200); junk.pop if rand < 0.75 }
  GC.start; GC.compact; GC.start
end

APP = lambda do |env|
  case env['PATH_INFO']
  when '/fast'
    $app_hits += 1
    # realistic per-request allocation churn (hashes, strings, arrays)
    payload = 8.times.map { |i| { "field#{i}" => "value-#{$app_hits}-#{rand}-" + ('y' * 40) } }
    body = JSON.generate(payload)
    [200, { 'content-type' => 'application/json' }, [body]]
  when '/warm'
    mb = (env['QUERY_STRING'][/-?\d+\z/] || '80').to_i
    warm_heap(mb, 500_000)
    st = GC.stat
    [200, {}, ["warmed objects=#{$heap_warm.size} live=#{st[:heap_live_slots]} " \
               "eden=#{st[:heap_eden_pages]}\n"]]
  when '/tune'
    require_relative 'live_tune'
    [200, { 'content-type' => 'application/json' }, [$DIAG_TUNE_RESULT.to_json]]
  when '/gcinfo'
    st = GC.stat
    [200, { 'content-type' => 'application/json' },
      [st.slice(:heap_live_slots, :heap_free_slots, :total_allocated_objects,
                :total_freed_objects, :major_gc_count, :minor_gc_count,
                :count, :heap_allocatable_pages, :heap_eden_pages).to_json]]
  when '/stream'
    body = lambda do |out|
      i = 0
      loop do
        out << "tick #{i} at #{Process.clock_gettime(Process::CLOCK_MONOTONIC)}\n"
        i += 1
        sleep 0.2
      end
    rescue IOError, Errno::EPIPE
      # client disconnected
    ensure
      out.close rescue nil
    end
    [200, { 'content-type' => 'text/plain', 'transfer-encoding' => 'chunked' }, body]
  else
    [404, {}, ['nope']]
  end
end
