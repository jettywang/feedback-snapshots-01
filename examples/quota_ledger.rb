# frozen_string_literal: true

# A usage-quota debit that stays correct when two independent Redis instances
# (the old and new side of a hot cutover) both receive traffic while their
# script caches are being flushed.
#
# Run against two servers started however you like, e.g.:
#
#   redis-server --port 6379 &
#   redis-server --port 6380 &
#   ruby examples/quota_ledger.rb
#
# Every business receipt ("acceptance number") is charged at most once per
# authoritative side, even if the same receipt is retried or replayed, and the
# returned state says whether this call moved the quota (:executed) or found it
# already applied (:deduplicated).
require "redis"

old = Redis.new(port: 6379)
new = Redis.new(port: 6380)

ledger = Redis::QuotaLedger.new(old_redis: old, new_redis: new)

# The scheduled job that wipes the script cache on both servers. SCRIPT FLUSH
# makes the next EVALSHA answer NOSCRIPT; Redis::Script repairs it from the
# locally stored body instead of the caller guessing.
[old, new].each { |redis| redis.script(:flush) }

%i[old new].each do |side|
  result = ledger.debit(side: side, receipt: "acceptance-42", account: "acct-42", amount: 1)
  puts "#{side}: state=#{result.state.inspect} remaining=#{result.value.inspect}"
end

# A retry of the same receipt on the same side is not a second charge.
result = ledger.debit(side: :new, receipt: "acceptance-42", account: "acct-42", amount: 1)
puts "retry: state=#{result.state.inspect} remaining=#{result.value.inspect}"

puts "old used=#{old.hget("quota:acct-42", "used").inspect} " \
     "new used=#{new.hget("quota:acct-42", "used").inspect}"
