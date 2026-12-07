require 'minitest/autorun'

require 'request_store'

class LogBusTest < Minitest::Test
  def setup
    RequestStore.clear!
  end

  def teardown
    RequestStore.clear!
  end

  def nested_source
    {
      'account' => {
        'id' => 7,
        'tier' => 'gold',
        'preferences' => {
          'theme' => 'dark',
          'list' => []
        }
      },
      'request' => {
        'trace' => 'trace-one',
        'retries' => 0,
        'tags' => []
      }
    }
  end

  def test_empty_source_is_a_hash_when_no_paths_are_approved
    bus = RequestStore::LogBus.new(markers: [:entry])
    entry = bus.enqueue(:entry, nested_source)

    assert_equal({}, entry.deliver_to(Object.new))
  end

  def test_approvals_select_nested_paths_and_keep_zero_and_empty_lists
    receiver = Object.new
    bus = RequestStore::LogBus.new(markers: [:entry])
    bus.set_approvals(receiver, [
      %w[request retries],
      %w[request tags],
      %w[account preferences list]
    ])

    entry = bus.enqueue(:entry, nested_source, receiver: receiver)

    assert_equal(
      {
        'request' => { 'retries' => 0, 'tags' => [] },
        'account' => { 'preferences' => { 'list' => [] } }
      },
      entry.deliver_to(receiver)
    )
  end

  def test_same_nested_hash_two_entries_and_approval_change_between_them
    source = nested_source
    RequestStore.write(:audit_snapshot_a, source)
    RequestStore.write(:audit_snapshot_b, source)

    receiver = Object.new
    bus = RequestStore::LogBus.new(
      markers: { first: :audit_snapshot_a, second: :audit_snapshot_b }
    )
    bus.set_approvals(receiver, [%w[account id]])

    first_entry = bus.enqueue(:first, receiver: receiver)
    bus.approve(receiver, [%w[account tier]])

    second_entry = bus.enqueue(:second, receiver: receiver)

    first_delivery = first_entry.deliver_to(receiver)
    assert_equal({ 'account' => { 'id' => 7 } }, first_delivery)

    first_delivery['account']['id'] = 500
    first_delivery['account']['tier'] = 'injected-in-log'

    source['account']['id'] = 88
    source['account']['tier'] = 'platinum'
    source['account']['secret'] = 'must-not-appear'
    source['request']['retries'] = 9
    source['request']['tags'] << 'late-tag'

    second_delivery = second_entry.deliver_to(receiver)
    assert_equal({ 'account' => { 'id' => 7, 'tier' => 'gold' } }, second_delivery)
    assert_equal({ 'account' => { 'id' => 7 } }, first_entry.deliver_to(receiver))

    bus.approve(receiver, [%w[account secret], %w[request retries]])
    assert_equal({ 'account' => { 'id' => 7 } }, first_entry.deliver_to(receiver),
                 'a later grant must not backfill an older log entry')
    assert_equal({ 'account' => { 'id' => 7 } }, first_entry.deliver_to(receiver))

    assert_same source, RequestStore.read(:audit_snapshot_a)
    assert_same source, RequestStore.read(:audit_snapshot_b)
    assert_equal 88, RequestStore.read(:audit_snapshot_a)['account']['id']
    assert_equal 88, RequestStore.read(:audit_snapshot_b)['account']['id']
    assert_equal 'must-not-appear', RequestStore.read(:audit_snapshot_a)['account']['secret']
    assert_equal ['late-tag'], RequestStore.read(:audit_snapshot_b)['request']['tags']
  end

  def test_delivery_intersects_with_current_approvals_and_cannot_widen_the_snapshot
    receiver = Object.new
    source = nested_source
    bus = RequestStore::LogBus.new(markers: [:entry])
    bus.set_approvals(receiver, [%w[account id], %w[account tier]])
    entry = bus.enqueue(:entry, source, receiver: receiver)

    bus.revoke(receiver, [%w[account tier]])
    source['account']['tier'] = 'changed-after-enqueue'

    assert_equal({ 'account' => { 'id' => 7 } }, entry.deliver_to(receiver))

    bus.approve(receiver, [%w[account secret]])
    assert_equal({ 'account' => { 'id' => 7 } }, entry.deliver_to(receiver))
  end

  def test_false_nil_zero_and_empty_values_are_preserved
    receiver = Object.new
    source = {
      'flags' => { 'enabled' => false, 'missing' => nil },
      'counts' => { 'zero' => 0 },
      'lists' => { 'empty' => [], 'nil' => nil }
    }
    bus = RequestStore::LogBus.new(markers: [:entry])
    bus.set_approvals(receiver, [
      %w[flags enabled],
      %w[flags missing],
      %w[counts zero],
      %w[lists empty],
      %w[lists nil]
    ])

    entry = bus.enqueue(:entry, source, receiver: receiver)
    assert_equal source, entry.deliver_to(receiver)
  end

  def test_revoking_a_narrow_path_under_a_broad_grant_removes_it
    receiver = Object.new
    bus = RequestStore::LogBus.new(markers: [:entry])
    bus.set_approvals(receiver, [['account']])
    entry = bus.enqueue(:entry, nested_source, receiver: receiver)

    bus.revoke(receiver, [%w[account tier]])
    assert_equal({ 'account' => { 'id' => 7, 'preferences' => nested_source['account']['preferences'] } },
                 entry.deliver_to(receiver))
  end

  def test_deliveries_are_independent_deep_copies
    receiver = Object.new
    bus = RequestStore::LogBus.new(markers: [:entry])
    bus.set_approvals(receiver, [[]])
    entry = bus.enqueue(:entry, nested_source, receiver: receiver)

    first = entry.deliver_to(receiver)
    second = entry.deliver_to(receiver)

    first['account']['id'] = 1
    first['account']['preferences']['list'] << 'changed'
    assert_equal 7, second['account']['id']
    assert_equal [], second['account']['preferences']['list']

    second['request']['tags'] << 'changed-again'
    third = entry.deliver_to(receiver)
    assert_equal [], third['request']['tags']
  end

  def test_receiver_can_supply_its_own_current_approvals
    receiver = Struct.new(:approved_paths).new([%w[account id]])
    bus = RequestStore::LogBus.new(markers: [:entry])
    entry = bus.enqueue(:entry, nested_source, receiver: receiver)

    assert_equal({ 'account' => { 'id' => 7 } }, entry.deliver_to(receiver))

    receiver.approved_paths = [%w[account tier]]
    assert_equal({}, entry.deliver_to(receiver),
                 'a new receiver grant cannot expose a field missing from the snapshot')
  end

  def test_approval_resolver_is_called_at_enqueue_and_delivery
    receiver = Object.new
    calls = []
    approvals = [%w[account id]]
    bus = RequestStore::LogBus.new(
      markers: [:entry],
      approval_resolver: lambda do |current|
        calls << current.equal?(receiver)
        approvals
      end
    )

    entry = bus.enqueue(:entry, nested_source, receiver: receiver)
    approvals = [%w[account id], %w[account tier]]
    delivered = entry.deliver_to(receiver)

    assert_equal [true, true], calls
    assert_equal({ 'account' => { 'id' => 7 } }, delivered)
  end

  def test_mutating_the_live_approval_hash_is_visible_at_delivery
    receiver = Object.new
    approved = { receiver => [%w[account id], %w[account tier]] }
    bus = RequestStore::LogBus.new(markers: [:entry], approvals: approved)
    entry = bus.enqueue(:entry, nested_source, receiver: receiver)

    approved[receiver] = [%w[account id]]
    assert_equal({ 'account' => { 'id' => 7 } }, entry.deliver_to(receiver))

    approved[receiver] = [%w[account id], %w[account plan]]
    assert_equal({ 'account' => { 'id' => 7 } }, entry.deliver_to(receiver),
                 'a newly added path still cannot appear because it was not in the snapshot')
  end

  def test_bus_queue_and_request_store_log_helpers
    RequestStore.write(:payload, nested_source)
    bus = RequestStore::LogBus.new(markers: [:payload])
    receiver = Object.new
    bus.set_approvals(receiver, [%w[account id]])

    entry = bus.enqueue(:payload, receiver: receiver)
    assert_equal 1, bus.size
    refute bus.empty?
    assert_equal [entry], bus.pending(receiver)

    assert_equal [{ 'account' => { 'id' => 7 } }], bus.deliver(receiver)
    assert_equal 0, bus.size
  end

  def test_receiver_receives_queue_contents_in_order_after_mutations
    source = nested_source
    receiver = Object.new
    RequestStore.write(:first, source)
    RequestStore.write(:second, source)

    bus = RequestStore::LogBus.new(markers: [:first, :second])
    bus.set_approvals(receiver, [%w[account id]])

    first_entry = bus.enqueue(:first, receiver: receiver)
    bus.approve(receiver, [%w[request trace]])
    bus.enqueue(:second, receiver: receiver)

    first_delivery = first_entry.deliver_to(receiver)
    assert_equal({ 'account' => { 'id' => 7 } }, first_delivery)

    first_delivery['account']['id'] = 999
    source['account']['id'] = 42
    source['request']['trace'] = 'changed-before-flush'

    deliveries = bus.deliver(receiver)
    assert_equal 2, deliveries.size
    assert_equal({ 'account' => { 'id' => 7 } },
                 deliveries[0])
    assert_equal(
      { 'account' => { 'id' => 7 }, 'request' => { 'trace' => 'trace-one' } },
      deliveries[1],
      'the second entry keeps its enqueue-time values and gains only the newly approved path'
    )

    assert_same source, RequestStore.read(:first)
    assert_same source, RequestStore.read(:second)
    assert_equal 42, RequestStore.read(:first)['account']['id']
    assert_equal 'changed-before-flush', RequestStore.read(:second)['request']['trace']
  end

  def test_module_level_log_bus_is_request_local
    receiver = Object.new
    RequestStore.log_bus = RequestStore::LogBus.new(markers: [:payload])
    RequestStore.log_bus.set_approvals(receiver, [%w[account id]])
    RequestStore.write(:payload, nested_source)

    entry = RequestStore.log(:payload, receiver: receiver)
    assert_equal({ 'account' => { 'id' => 7 } }, entry.deliver_to(receiver))

    RequestStore.clear!
    refute_same entry, RequestStore.log_bus
    assert_equal 0, RequestStore.log_bus.size
  end
end
