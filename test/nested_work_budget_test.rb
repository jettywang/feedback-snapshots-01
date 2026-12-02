# frozen_string_literal: true

require_relative 'test_helper'

require 'json'
require 'tmpdir'
require 'digest'

class NestedWorkBudgetTest < Minitest::Test
  FIXED_TIME = Time.utc(2026, 12, 3, 9, 30, 0)
  INNER_LAYER = 'attachments/inner-ticket.zip'

  COVER = "工单 WO-58346 外层封面：附件核对包。\n"
  MANIFEST = "manifest\n- ticket-cover.txt\n- attachments/inner-ticket.zip\n"
  INNER_NOTE = "inner note for WO-58346\n"
  INNER_SLIP = "inner slip for WO-58346\n"

  def build_nested_package(dir)
    inner_path = ::File.join(dir, 'inner-ticket.zip')
    Zip::File.open(inner_path, create: true) do |zip|
      zip.get_output_stream('inner-note.txt', time: FIXED_TIME) do |io|
        io.write(INNER_NOTE)
      end
      zip.get_output_stream('inner-slip.txt', time: FIXED_TIME) do |io|
        io.write(INNER_SLIP)
      end
    end

    package_path = ::File.join(dir, 'ticket-package.zip')
    Zip::File.open(package_path, create: true) do |zip|
      zip.get_output_stream('ticket-cover.txt', time: FIXED_TIME) do |io|
        io.write(COVER)
      end
      zip.get_output_stream(INNER_LAYER, time: FIXED_TIME) do |io|
        io.write(::File.binread(inner_path))
      end
      zip.get_output_stream('manifest.txt', time: FIXED_TIME) do |io|
        io.write(MANIFEST)
      end
    end

    { package: package_path, inner_zip: inner_path }
  end

  def run_processor(package, record_path, order:, budget: nil, **options)
    record = Zip::NestedWorkBudget::ProcessingRecord.new(
      path: record_path, order: order)
    Zip::NestedWorkBudget::Processor.new(
      input_path: package, record: record,
      budget: budget || Zip::NestedWorkBudget::Budget.new,
      order: order, **options).run
  end

  def member_by_name(record, name, layer: nil)
    record.member_records.find do |member|
      member['name'] == name && (layer.nil? || member['layer_id'] == layer)
    end
  end

  def test_legitimate_inner_archive_is_viewed_with_dual_layer_accounting
    Dir.mktmpdir do |dir|
      fixture = build_nested_package(dir)
      record_path = ::File.join(dir, 'record.json')
      deliverables = ::File.join(dir, 'deliverables')

      result = run_processor(
        fixture[:package], record_path, order: :archive, output_dir: deliverables)

      assert result.completed?, result.view_h['stop_receipt'].inspect
      record = result.record

      assert_equal 5, record.member_records.size
      assert_equal %w[outer attachments/inner-ticket.zip], record.layers.keys

      outer = record.layers['outer']
      inner = record.layers[INNER_LAYER]

      # Parent/layer work is metered separately from ordinary delivery work.
      assert_equal 5, outer['parent_work']   # open + 3 scans + container read
      assert_equal 2, outer['file_work']     # cover + manifest
      assert_equal 3, outer['entries_seen']
      assert_equal 2, outer['ordinary_completed']
      assert_equal 1, outer['containers_completed']

      assert_equal 3, inner['parent_work']    # child open + 2 scans
      assert_equal 2, inner['file_work']      # note + slip
      assert_equal 2, inner['entries_seen']
      assert_equal 2, inner['ordinary_completed']

      cover = member_by_name(record, 'ticket-cover.txt')
      manifest = member_by_name(record, 'manifest.txt')
      note = member_by_name(record, 'inner-note.txt', layer: INNER_LAYER)
      slip = member_by_name(record, 'inner-slip.txt', layer: INNER_LAYER)
      container = member_by_name(record, INNER_LAYER)

      assert_equal 'file', cover['kind']
      assert_equal Digest::SHA256.hexdigest(COVER), cover['content_sha256']
      assert_equal Digest::SHA256.hexdigest(MANIFEST), manifest['content_sha256']
      assert_equal Digest::SHA256.hexdigest(INNER_NOTE), note['content_sha256']
      assert_equal Digest::SHA256.hexdigest(INNER_SLIP), slip['content_sha256']
      assert_equal 'archive', container['kind']
      assert_equal INNER_LAYER, container['child_layer_id']
      assert_equal 'completed', container['descent']

      # Delivered files are written through a safe layer-mirrored layout.
      assert_equal COVER.b, ::File.binread(::File.join(deliverables, cover['deliverable_path']))
      assert_equal INNER_SLIP.b, ::File.binread(::File.join(deliverables, slip['deliverable_path']))
      refute_nil cover['deliverable_path']
      assert_includes cover['deliverable_path'], 'outer/ticket-cover.txt'
      assert_includes slip['deliverable_path'], "#{INNER_LAYER}/inner-slip.txt"

      # The same contents are independently reachable through the streaming
      # read boundary (Zip::InputStream + get_next_entry).
      streamed = {}
      Zip::InputStream.open(fixture[:package]) do |stream|
        while (entry = stream.get_next_entry)
          streamed[entry.name] = stream.read
        end
      end
      assert_equal COVER.b, streamed['ticket-cover.txt'].b
      assert_equal MANIFEST.b, streamed['manifest.txt'].b

      inner_streamed = {}
      Zip::InputStream.open(StringIO.new(streamed[INNER_LAYER])) do |stream|
        while (entry = stream.get_next_entry)
          inner_streamed[entry.name] = stream.read
        end
      end
      assert_equal INNER_NOTE.b, inner_streamed['inner-note.txt'].b
      assert_equal INNER_SLIP.b, inner_streamed['inner-slip.txt'].b
    end
  end

  def test_tight_inner_share_stops_at_the_named_layer_with_receipt
    Dir.mktmpdir do |dir|
      fixture = build_nested_package(dir)
      record_path = ::File.join(dir, 'stop-record.json')
      receipt_path = ::File.join(dir, 'receipts', 'stop-receipt.json')

      tight = Zip::NestedWorkBudget::Budget.new(
        layer_shares: {
          INNER_LAYER => Zip::NestedWorkBudget::SharePolicy.new(parent: 100, file: 1)
        })

      result = run_processor(
        fixture[:package], record_path, order: :archive,
        budget: tight, receipt_path: receipt_path)

      assert result.stopped?
      receipt = result.receipt

      assert_equal 'layer_work_share_exhausted', receipt.reason
      assert_equal INNER_LAYER, receipt.layer[:id]
      assert_equal 1, receipt.layer[:depth]
      assert_equal INNER_LAYER, receipt.layer[:path]
      assert_equal 'file', receipt.quota[:role]
      assert_equal 'file_member', receipt.quota[:kind]
      assert_equal 1, receipt.quota[:limit]
      assert_equal 1, receipt.quota[:used]
      assert_equal 1, receipt.quota[:requested]
      assert_equal 'inner-slip.txt', receipt.pending_member
      assert_includes receipt.message, INNER_LAYER
      assert_includes receipt.message, 'inner-slip.txt'

      # The receipt is a real JSON artifact on disk.
      assert ::File.file?(receipt_path)
      receipt_json = JSON.parse(::File.read(receipt_path))
      assert_equal 'stopped', receipt_json['status']
      assert_equal INNER_LAYER, receipt_json['layer']['id']
      assert_equal 'inner-slip.txt', receipt_json['pending_member']

      record = Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
      assert_equal 'stopped', record.status
      completed_names = record.member_records.map { |m| m['name'] }.sort
      assert_equal %w[inner-note.txt ticket-cover.txt], completed_names
      assert_nil member_by_name(record, 'inner-slip.txt', layer: INNER_LAYER)
      assert_equal 1, record.layers[INNER_LAYER]['file_work']
      assert_equal 'stopped', record.stop['status']
    end
  end

  def test_resume_continues_without_recounting_completed_members
    Dir.mktmpdir do |dir|
      fixture = build_nested_package(dir)
      record_path = ::File.join(dir, 'processing-record.json')
      receipt_path = ::File.join(dir, 'stop-receipt.json')
      deliverables = ::File.join(dir, 'deliverables')

      tight = Zip::NestedWorkBudget::Budget.new(
        layer_shares: {
          INNER_LAYER => Zip::NestedWorkBudget::SharePolicy.new(parent: 100, file: 1)
        })

      stopped = run_processor(
        fixture[:package], record_path, order: :archive,
        budget: tight, receipt_path: receipt_path, output_dir: deliverables)
      assert stopped.stopped?

      checkpoint = Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
      completed_before = checkpoint.member_records.map { |m| m['id'] }.sort
      assert_equal 2, completed_before.length

      resumed = Zip::NestedWorkBudget::Processor.new(
        input_path: fixture[:package], record: checkpoint,
        budget: Zip::NestedWorkBudget::Budget.new,
        order: :archive, output_dir: deliverables).run

      assert resumed.completed?
      assert_equal 3, resumed.new_member_ids.length
      assert_equal 2, resumed.reused_member_ids.length
      assert_equal completed_before.sort, resumed.reused_member_ids.sort
      # The two members finished before the stop are never new outputs again.
      resumed.new_member_ids.each do |new_id|
        refute_includes completed_before, new_id
      end

      record = Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
      assert_equal 'completed', record.status
      assert_equal 5, record.member_records.size
      ids = record.member_records.map { |m| m['id'] }
      assert_equal ids.uniq, ids  # no duplicate outputs
      assert_equal 2, record.attempts.length
      assert_equal 'stopped', record.attempts.first['status']
      assert_equal %w[ticket-cover.txt inner-note.txt].sort,
                   record.attempts.first['new_member_ids']
                   .map { |id| id.split('|')[2] }.sort
      assert_equal 2, record.attempts.last['reused_member_ids'].length
      assert_equal 3, record.attempts.last['new_member_ids'].length

      # Each attempt records the actual layer work it performed; the stopped
      # attempt spent its inner file share on inner-note.txt only, while the
      # continuation spent its inner file share on inner-slip.txt only and
      # charged no file work for the reused inner-note.txt.
      first_work = record.attempts.first['layer_work']
      last_work = record.attempts.last['layer_work']
      assert_equal 1, first_work[INNER_LAYER]['file_work']
      assert_equal 3, first_work[INNER_LAYER]['parent_work']
      assert_equal 1, last_work[INNER_LAYER]['file_work']
      assert_equal 1, last_work['outer']['file_work']

      # All four ordinary attachments are delivered after continuation.
      %w[ticket-cover.txt manifest.txt].each do |name|
        assert ::File.file?(::File.join(deliverables, 'outer', name))
      end
      %w[inner-note.txt inner-slip.txt].each do |name|
        assert ::File.file?(::File.join(deliverables, INNER_LAYER, name))
      end

      # A further identical run is fully idempotent: every outer member is
      # reused (the completed inner subtree is covered by its archive member),
      # and no member is emitted as a new output.
      final_record = Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
      again = Zip::NestedWorkBudget::Processor.new(
        input_path: fixture[:package], record: final_record,
        budget: Zip::NestedWorkBudget::Budget.new, order: :archive).run
      assert again.completed?
      assert_empty again.new_member_ids
      assert_equal 3, again.reused_member_ids.length
      assert_equal 5, Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
                       .member_records.size
      third_attempt = Zip::NestedWorkBudget::ProcessingRecord.load(record_path).attempts.last
      assert_equal 'completed', third_attempt['status']
      assert_empty third_attempt['new_member_ids']
      assert_equal 3, third_attempt['reused_member_ids'].length
    end
  end

  def test_two_orders_show_same_layers_and_work_but_different_sequence
    Dir.mktmpdir do |dir|
      fixture = build_nested_package(dir)

      archive_result = run_processor(
        fixture[:package], ::File.join(dir, 'archive.json'), order: :archive)
      name_result = run_processor(
        fixture[:package], ::File.join(dir, 'name.json'), order: :name)

      archive_ids = archive_result.record.member_records.map { |m| m['id'] }.sort
      name_ids = name_result.record.member_records.map { |m| m['id'] }.sort
      assert_equal archive_ids, name_ids

      %w[outer attachments/inner-ticket.zip].each do |layer_id|
        a = archive_result.record.layers[layer_id]
        n = name_result.record.layers[layer_id]
        assert_equal a['parent_work'], n['parent_work']
        assert_equal a['file_work'], n['file_work']
        assert_equal a['entries_seen'], n['entries_seen']
        assert_equal a['bytes_read'], n['bytes_read']
      end

      outer_archive_seq = archive_result.trace
        .select { |t| t['status'] == 'completed' && t['layer_id'] == 'outer' }
        .map { |t| t['member'] }
      outer_name_seq = name_result.trace
        .select { |t| t['status'] == 'completed' && t['layer_id'] == 'outer' }
        .map { |t| t['member'] }

      assert_equal %w[ticket-cover.txt attachments/inner-ticket.zip manifest.txt],
                   outer_archive_seq
      assert_equal %w[attachments/inner-ticket.zip manifest.txt ticket-cover.txt],
                   outer_name_seq
      refute_equal outer_archive_seq, outer_name_seq

      # Both orders surface the inner ordinary entries.
      [archive_result, name_result].each do |result|
        inner_names = result.trace
          .select { |t| t['layer_id'] == INNER_LAYER && t['status'] == 'completed' }
          .map { |t| t['member'] }
        assert_equal %w[inner-note.txt inner-slip.txt], inner_names
      end
    end
  end

  def test_skip_layer_policy_isolates_inner_exhaustion_from_adjacent_members
    Dir.mktmpdir do |dir|
      fixture = build_nested_package(dir)
      record_path = ::File.join(dir, 'skip.json')

      tight = Zip::NestedWorkBudget::Budget.new(
        layer_shares: {
          INNER_LAYER => Zip::NestedWorkBudget::SharePolicy.new(parent: 100, file: 1)
        })

      result = run_processor(
        fixture[:package], record_path, order: :archive,
        budget: tight, stop_policy: :skip_layer)

      assert_equal 'completed_with_skips', result.status
      assert_equal 1, result.skipped_layers.length
      skipped = result.skipped_layers.first
      assert_equal INNER_LAYER, skipped.layer[:id]
      assert_equal 'layer_work_share_exhausted', skipped.reason

      record = result.record
      assert_equal 'budget_exhausted', record.layers[INNER_LAYER]['status']
      # Adjacent outer members before and after the nested entry are still done.
      assert member_by_name(record, 'ticket-cover.txt')
      assert member_by_name(record, 'manifest.txt')
      assert member_by_name(record, 'inner-note.txt', layer: INNER_LAYER)
      refute member_by_name(record, 'inner-slip.txt', layer: INNER_LAYER)
      # The incomplete container is not marked as a completed archive output.
      refute member_by_name(record, INNER_LAYER)
    end
  end

  def test_zip_named_plain_file_is_classified_by_content_and_kept_as_file
    Dir.mktmpdir do |dir|
      package = ::File.join(dir, 'plain.zip')
      Zip::File.open(package, create: true) do |zip|
        zip.get_output_stream('fake-inner.zip') { |io| io.write('this is plain text, not a zip') }
        zip.get_output_stream('real.txt') { |io| io.write('ordinary attachment') }
      end

      result = run_processor(package, ::File.join(dir, 'record.json'), order: :archive)

      assert result.completed?
      record = result.record
      assert_equal %w[outer], record.layers.keys
      fake = member_by_name(record, 'fake-inner.zip')
      real = member_by_name(record, 'real.txt')
      assert_equal 'file', fake['kind']
      assert_equal 'file', real['kind']
      assert_equal Digest::SHA256.hexdigest('this is plain text, not a zip'),
                   fake['content_sha256']
    end
  end

  def test_checkpoint_rejects_a_different_input_package
    Dir.mktmpdir do |dir|
      first = build_nested_package(dir)
      second_package = ::File.join(dir, 'other.zip')
      Zip::File.open(second_package, create: true) do |zip|
        zip.get_output_stream('other.txt') { |io| io.write('different input') }
      end

      record_path = ::File.join(dir, 'shared-record.json')
      run_processor(first[:package], record_path, order: :archive)

      loaded = Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
      assert_raises(Zip::NestedWorkBudget::InputIdentityMismatch) do
        Zip::NestedWorkBudget::Processor.new(
          input_path: second_package, record: loaded,
          budget: Zip::NestedWorkBudget::Budget.new).run
      end
    end
  end

  def test_share_policy_rejects_negative_limits
    assert_raises(ArgumentError) do
      Zip::NestedWorkBudget::SharePolicy.new(parent: -1)
    end
  end
end
