a = []
[150, 150].each do |mb|
  start_bytes = a.sum { |s| s.bytesize }
  until a.sum { |s| s.bytesize } >= start_bytes + mb * 1024 * 1024
    a << ('x' * 60_000)
  end
  GC.start; GC.compact; GC.start
  st = GC.stat
  times = 5.times.map do
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    GC.start
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
  end
  rss = File.read("/proc/#{Process.pid}/status")[/VmRSS:\s+(\d+)/, 1].to_i
  puts "retained=#{a.sum { |s| s.bytesize } / 1024 / 1024}MB " \
       "live=#{st[:heap_live_slots]} eden=#{st[:heap_eden_pages]} " \
       "GC.start ms: #{times.map { |x| (x * 1000).round(2) }.join(',')} rss=#{rss / 1024}MB"
end
# fragmented heap: interleave garbage
garbage = []
200_000.times { garbage << ('g' * 1000); garbage.pop if rand < 0.7 }
GC.start
st = GC.stat
times = 5.times.map do
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC); GC.start
  Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
end
puts "after churn live=#{st[:heap_live_slots]} eden=#{st[:heap_eden_pages]} " \
     "GC.start ms: #{times.map { |x| (x * 1000).round(2) }.join(',')}"
