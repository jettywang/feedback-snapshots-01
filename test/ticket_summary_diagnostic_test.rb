require_relative 'helper'

# Loads the shared diagnostic without triggering its CLI (guarded by
# __FILE__ == $PROGRAM_NAME inside the script). The executable has no .rb
# extension, so it is loaded by explicit path.
load File.expand_path('../bin/ticket-summary-diag', __dir__)

# Verifies the blank `ticket.summary` diagnosis from the actual context the
# compiled tags access. The default (normal-mode) rendering behavior is never
# changed; these tests only observe renders and strict-mode exceptions.
class TicketSummaryDiagnosticTest < Minitest::Test
  def records
    TicketSummaryDiagnostic.new(security_level: 2).run
  end

  def slot(scenario, key)
    records.find { |r| r.scenario == scenario }.slots.find { |s| s.template_key == key }
  end

  def test_first_section_reads_parent_value_via_dot_form
    s = slot(:parent_value, :loop_dot)
    refute s.blank?
    assert_equal 'PARENT-SUMMARY', s.normal_body
    assert_equal 'L2', s.level_read[:ticket]
    assert_equal Code::TICKET[:present], s.ticket_state
    assert_equal Code::SUMMARY[:value], s.summary_state
    assert_equal Code::STRICT[:ok], s.strict_outcome
    assert_equal REASON[:walk_to_parent], s.reason
  end

  def test_root_dot_reads_the_ticket_from_its_own_frame
    s = slot(:parent_value, :root_dot)
    refute s.blank?
    assert_equal 'L1', s.level_read[:ticket]
    assert_equal REASON[:none], s.reason
  end

  def test_partial_dot_form_matches_loop_dot_form
    [:parent_value, :inner_empty, :inner_incomplete].each do |scenario|
      loop_slot = slot(scenario, :loop_dot)
      part_slot = slot(scenario, :part_dot)
      assert_equal loop_slot.blank?, part_slot.blank?
      assert_equal loop_slot.ticket_state, part_slot.ticket_state
      assert_equal loop_slot.summary_state, part_slot.summary_state
      assert_equal loop_slot.strict_outcome, part_slot.strict_outcome
    end
  end

  def test_inner_explicit_empty_is_distinguished_and_does_not_raise
    s = slot(:inner_empty, :loop_dot)
    assert s.blank?
    assert_equal 'L0', s.level_read[:ticket]
    assert_equal Code::TICKET[:present], s.ticket_state
    assert_equal Code::SUMMARY[:empty], s.summary_state
    assert_equal Code::STRICT[:ok], s.strict_outcome
    assert_equal REASON[:explicit_empty], s.reason
  end

  def test_inner_incomplete_object_raises_context_miss_in_strict_mode
    s = slot(:inner_incomplete, :loop_dot)
    assert s.blank?
    assert_equal Code::TICKET[:present], s.ticket_state
    assert_equal Code::SUMMARY[:missing], s.summary_state
    assert_equal Code::STRICT[:miss], s.strict_outcome
    assert_equal 'Mustache::ContextMiss', s.strict_error_class
    assert_equal REASON[:missing_inner], s.reason
  end

  def test_two_distinct_causes_produce_identical_blank_in_normal_mode
    empty = slot(:inner_empty, :loop_dot)
    incomplete = slot(:inner_incomplete, :loop_dot)
    assert empty.blank? && incomplete.blank?
    assert_equal empty.normal_body, incomplete.normal_body
    refute_equal empty.summary_state, incomplete.summary_state
    refute_equal empty.strict_outcome, incomplete.strict_outcome
  end

  def test_bare_form_misses_summary_and_raises_even_when_parent_has_value
    s = slot(:parent_value, :loop_bare)
    assert s.blank?
    assert_equal 'K-NA', s.ticket_state
    assert_equal Code::SUMMARY[:missing], s.summary_state
    assert_equal Code::STRICT[:miss], s.strict_outcome
    assert_equal REASON[:bare_no_key], s.reason
  end

  def test_missing_ticket_is_reported_as_absent
    s = slot(:no_ticket, :loop_dot)
    assert s.blank?
    assert_equal Code::TICKET[:absent], s.ticket_state
    assert_equal Code::STRICT[:miss], s.strict_outcome
    assert_equal REASON[:ticket_absent], s.reason
  end

  def test_maintenance_record_keeps_full_exception_text_off_shareable_codes
    record = records.find { |r| r.scenario == :inner_incomplete }
    error = record.strict_errors[:loop_dot]
    assert_equal 'Mustache::ContextMiss', error[:class]
    assert_match(/Can't find summary/, error[:full_text])
    assert_kind_of Hash, record.input
  end

  def test_level_five_non_hash_access_is_a_level_violation
    ticket_object = Object.new
    def ticket_object.summary; 'X'; end
    view_class = Class.new(Mustache)
    view_class.context_access_security_level = 5
    view = view_class.new
    view.raise_on_context_miss = true
    view.template = '[{{ticket.summary}}]'
    view[:ticket] = ticket_object

    outcome, klass = TicketSummaryDiagnostic
                      .new(security_level: 5)
                      .send(:render_strict, view)
    assert_equal Code::STRICT[:level], outcome
    assert_equal 'Mustache::ContextLevelViolation', klass
  end
end
