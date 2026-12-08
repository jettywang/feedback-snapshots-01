$heap_warm = []
mb = (ARGV[0] || 120).to_i
n = (ARGV[1] || 600_000).to_i
per = (mb * 1024 * 1024 / n).clamp(40, 200_000)
n.times do
  $heap_warm << { id: rand, tags: Array.new(3) { ('a'..'z').to_a.sample(6).join },
                  payload: 'x' * per, ts: Time.now.to_f, meta: { src: :warm } }
end
junk = []
200_000.times { junk << ('g' * 200); junk.pop if rand < 0.75 }
GC.start; GC.compact; GC.start
st = GC.stat
rss = File.read("/proc/#{Process.pid}/status")[/VmRSS:\s+(\d+)/, 1].to_i
times = 5.times.map do
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC); GC.start
  Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
end
puts "objects=#{$heap_warm.size} live=#{st[:heap_live_slots]} eden=#{st[:heap_eden_pages]} rss=#{rss/1024}MB"
puts "GC.start ms: #{times.map { |x| (x * 1000).round(2) }.join(',')}"
