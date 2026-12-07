# Run from the repository root:
#   ruby -Ilib examples/log_bus_shared_excerpt.rb

require 'json'
require 'request_store'

def check(label, condition)
  raise "FAIL: #{label}" unless condition
  puts "PASS #{label}"
end

source = {
  'account' => { 'id' => 7, 'plan' => 'pro', 'tags' => [] },
  'request' => { 'trace' => 'trace-1', 'amount' => 0, 'labels' => [] }
}
RequestStore.clear!
RequestStore.write(:audit_log, source)
RequestStore.write(:request_log, source)

receiver = Object.new
bus = RequestStore::LogBus.new(markers: {
  audit: :audit_log,
  request: :request_log
})
bus.set_approvals(receiver, [%w[account id], %w[request amount], %w[request labels]])

first = bus.enqueue(:audit, receiver: receiver)
bus.approve(receiver, [%w[request trace]])
second = bus.enqueue(:request, receiver: receiver)

first_delivery = first.deliver_to(receiver)
expected_first = {
  'account' => { 'id' => 7 },
  'request' => { 'amount' => 0, 'labels' => [] }
}
first_delivery['account']['id'] = 999
first_delivery['request']['amount'] = 999
first_delivery['request']['labels'] << 'injected'

source['account']['id'] = 88
source['account']['plan'] = 'enterprise'
source['request']['trace'] = 'trace-2'
source['request']['labels'] << 'late'

second_delivery = bus.deliver(receiver).last

check('first excerpt was the approved enqueue-time view',
      expected_first == {
        'account' => { 'id' => 7 },
        'request' => { 'amount' => 0, 'labels' => [] }
      })
check('second excerpt adds the newly approved trace but no later source values',
      second_delivery == {
        'account' => { 'id' => 7 },
        'request' => { 'amount' => 0, 'labels' => [], 'trace' => 'trace-1' }
      })
check('mutating the first delivered excerpt did not change the second',
      second_delivery['account']['id'] == 7 &&
        second_delivery['request']['amount'] == 0 &&
        second_delivery['request']['labels'] == [])
check('redelivery of the first entry is still frozen', first.deliver_to(receiver) == {
  'account' => { 'id' => 7 },
  'request' => { 'amount' => 0, 'labels' => [] }
})
check('both RequestStore keys still reference the source object',
      RequestStore.read(:audit_log).equal?(source) &&
        RequestStore.read(:request_log).equal?(source))
check('the source itself still has the later mutations',
      source['account']['id'] == 88 &&
        source['account']['plan'] == 'enterprise' &&
        source['request']['trace'] == 'trace-2' &&
        source['request']['labels'] == ['late'])

puts JSON.pretty_generate(
  first: expected_first,
  second: second_delivery,
  audit_key: RequestStore.read(:audit_log),
  request_key: RequestStore.read(:request_log)
)
