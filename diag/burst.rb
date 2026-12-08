# Fires N control requests at exactly the same instant (barrier). Prints
# status, latency and body size of each -> trustworthy answers under burst.
require 'net/http'
require 'json'
endpoint = ARGV[0] || '/gc-stats'
n = (ARGV[1] || '5').to_i
barrier = Queue.new
results = n.times.map do
  Thread.new do
    barrier.pop
    http = Net::HTTP.new('127.0.0.1', 9293)
    http.open_timeout = 3; http.read_timeout = 15
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    begin
      resp = http.get(endpoint)
      d = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
      verdict = if resp.code == '200' && resp.body.bytesize > 2 then 'VALID'
                elsif resp.code == '409' && endpoint == '/gc' then 'GUARDED(409 ok)'
                else 'SUSPECT' end
      [resp.code, (d * 1000).round(2), resp.body.bytesize, verdict]
    rescue => e
      ["ERR:#{e.class}", (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000, 0, 'FAILED']
    ensure
      http.finish rescue nil
    end
  end
end
n.times { barrier << :go }
rows = results.map(&:value)
rows.each_with_index { |r, i| puts "req#{i}: status=#{r[0]} latency=#{r[1]}ms bytes=#{r[2]} #{r[3]}" }
valid = rows.count { |r| r[3] == 'VALID' || r[3].start_with?('GUARDED') }
puts "BURST endpoint=#{endpoint} n=#{n} valid=#{valid}/#{n} " \
     "max_latency=#{rows.map { |r| r[1] }.max.round(2)}ms"
