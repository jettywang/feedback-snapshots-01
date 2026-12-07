# frozen_string_literal: true

require 'stringio'

# Generative round-trip regression for SmarterCSV's write path.
#
# A downstream business system writes a complex manifest and then reads it back through the
# real Reader. Expectations come from an independent model of the writer's egress contract:
# for every original field the model states the "egress state" from the *original data* and
# the requested column order, never from the bytes the writer produced:
#
#   explicit nil / absent tail -> the nil token
#   literal empty string       -> the empty token
#   anything else              -> the value (prefixed by the value converter)
#
# From that state the reader's retained projection is derived directly, so the test checks
# column positions (keys must return in the order the writer was given, minus only the
# columns the reader is configured to drop) as well as the retention state of every business
# field. Logical record identity is matched on the business key, never on a physical line.
#
# Rows are written one-by-one (:stream) and as one whole batch (:batch), each with and
# without a custom value transformation, so all write paths share one oracle.
#
# Everything is seeded, so a failure is reproducible. A divergence is shrunk to the fewest
# records (and therefore lines) that still reproduce it, and reported against the first
# inconsistent business field.
describe 'SmarterCSV Writer/Reader generative round-trip' do
  NIL_TOKEN = '__SMT_NIL__'
  EMPTY_TOKEN = '__SMT_EMPTY__'
  TRANSFORM_MARK = 'TX:'
  SEED = 20_261_208

  # Multi-character keys, deliberately sharing prefixes with each other.
  FIELDS = %i[record_ref item_title handling_note customer_region pledge_amount fulfillment_code].freeze
  BUSINESS_KEY = :record_ref

  def materialize(record, order)
    order.each_with_object({}) do |field, row|
      row[field] = record.key?(field) ? record[field] : nil
    end
  end

  def egress_state(record, field, value_transform)
    raw = record.key?(field) ? record[field] : nil
    if raw.nil?
      [:nil, NIL_TOKEN]
    elsif raw == ''
      [:empty, EMPTY_TOKEN]
    else
      [:value, value_transform ? "#{TRANSFORM_MARK}#{raw}" : raw]
    end
  end

  # Independent model of the reader's retained projection for one record. `keep` preserves
  # all three states; `drop` removes every blank field (the reader nils the sentinel tokens
  # before blank removal, so both sentinel states disappear), leaving only real values.
  def expected_projection(record, order, profile, value_transform)
    order.each_with_object({}) do |field, out|
      state, token = egress_state(record, field, value_transform)
      out[field] = token if profile == :keep || state == :value
    end
  end

  def write_csv(records, order, write_style, value_transform, stand_in: nil)
    options = { headers: order, row_sep: "\n" }

    if stand_in == :conflate_tail
      # Faulty stand-in: an absent tail is written as the empty token, not the nil token.
      options[:write_empty_value] = EMPTY_TOKEN
    else
      options[:write_nil_value] = NIL_TOKEN
      options[:write_empty_value] = EMPTY_TOKEN
    end

    if value_transform
      options[:value_converters] = {
        _all: ->(_key, value) {
          case value
          when nil then NIL_TOKEN
          when '' then ''
          else "#{TRANSFORM_MARK}#{value}"
          end
        },
      }
    end

    SmarterCSV.generate(options) do |writer|
      if stand_in == :conflate_tail
        # Also faulty: absent keys are left for the Writer to default to "".
        records.each do |record|
          writer << record.select { |field, _value| order.include?(field) }
        end
      elsif write_style == :stream
        records.each { |record| writer << materialize(record, order) }
      else
        writer << records.map { |record| materialize(record, order) }
      end
    end
  end

  def read_csv(csv, profile, acceleration: true)
    options = {
      col_sep: ',',
      row_sep: "\n",
      quote_char: '"',
      quote_escaping: :double_quotes,
      strip_whitespace: false,
      convert_values_to_numeric: false,
      remove_empty_values: profile == :drop_empty,
      acceleration: acceleration,
      verbose: :quiet,
    }
    options[:nil_values_matching] = /\A(?:#{NIL_TOKEN}|#{EMPTY_TOKEN})\z/ if profile == :drop_empty
    SmarterCSV.process(StringIO.new(csv), options)
  end

  def generate_records(rng)
    Array.new(12) do |index|
      record = { record_ref: format('R-%04d', index + 1) }
      FIELDS.drop(1).each_with_index do |field, field_index|
        record[field] = case rng.rand(12)
                        when 0 then nil
                        when 1 then ''
                        when 2 then "quoted \"fragment\" and\na second physical line ##{index}"
                        when 3 then "comma, \"quote\", and a\nline break"
                        when 4 then "  padded value #{index}-#{field_index}  "
                        when 5 then "line without any quote\nand a second line ##{index}"
                        else "plain-#{field}-#{index}"
                        end
      end
      record.delete(:fulfillment_code) if index % 4 == 3
      record.delete(:pledge_amount) if index == 7
      record
    end
  end

  # Physical line on which each record starts (1-based; the header line is line 1), from the
  # writer's quoting rules: one line per record plus one for every embedded newline.
  # Used only by the control that substitutes physical line numbers for logical identity.
  def physical_line_starts(records, order, value_transform)
    line = 2
    records.map do |record|
      start = line
      order.each do |field|
        _state, token = egress_state(record, field, value_transform)
        line += token.count("\n")
      end
      line += 1
      start
    end
  end

  def describe_divergence(record, order, expected, actual)
    identity = record[BUSINESS_KEY]
    return "record #{identity}: no logical record read back" if actual.nil?

    order.each do |field|
      want = expected.key?(field) ? expected[field] : :dropped
      got = actual.key?(field) ? actual[field] : :dropped
      next if want == got

      return "record #{identity}: first inconsistent business field #{field} " \
             "(expected #{want.inspect}, got #{got.inspect})"
    end

    return "record #{identity}: column position/retention mismatch " \
           "(expected keys #{expected.keys.inspect}, got #{actual.keys.inspect})" unless actual.keys == expected.keys

    nil
  end

  # Returns nil when the round-trip is faithful, otherwise the report for the first record
  # whose fields or column positions differ. `stand_in` / `identify_by` drive the controls.
  def first_divergence(records, order, write_style, profile, value_transform: false,
                       stand_in: nil, identify_by: :logical)
    csv = write_csv(records, order, write_style, value_transform, stand_in: stand_in)
    rows = read_csv(csv, profile)
    starts = physical_line_starts(records, order, value_transform)

    records.each_with_index do |record, index|
      # Physical-line identity maps a record's starting line onto the logical row array; it
      # is only correct while no record spans more than one physical line.
      row_index = identify_by == :physical_line ? starts[index] - 2 : index
      expected = expected_projection(record, order, profile, value_transform)
      report = describe_divergence(record, order, expected, rows[row_index])
      return report if report
    end
    nil
  end

  # Deterministic delta-debugging: keep removing records while the divergence survives, so a
  # failure is reported with the fewest records (and therefore the fewest lines).
  def minimize(records, order, write_style, profile, value_transform: false,
               stand_in: nil, identify_by: :logical)
    current = records.dup
    index = 0
    while index < current.size
      candidate = current[0...index] + current[(index + 1)..]
      if first_divergence(candidate, order, write_style, profile,
                          value_transform: value_transform, stand_in: stand_in,
                          identify_by: identify_by)
        current = candidate
      else
        index += 1
      end
    end
    current
  end

  def data_line_count(records, order, value_transform)
    records.sum do |record|
      order.sum { |field| egress_state(record, field, value_transform).last.count("\n") } + 1
    end
  end

  # Asserts a faithful round-trip for the whole manifest. On a regression it shrinks the
  # failing records to the smallest reproducing set before reporting the first inconsistency.
  def assert_round_trip(records, order, write_style, profile, value_transform: false)
    report = first_divergence(records, order, write_style, profile, value_transform: value_transform)
    return if report.nil?

    minimal = minimize(records, order, write_style, profile, value_transform: value_transform)
    minimal_report = first_divergence(minimal, order, write_style, profile,
                                      value_transform: value_transform) || report
    raise "round-trip divergence minimized to #{minimal.size} record(s) / " \
          "#{data_line_count(minimal, order, value_transform)} data line(s): #{minimal_report}"
  end

  describe 'faithful writer, seeded manifest' do
    let(:records) { generate_records(Random.new(SEED)) }

    it 'covers every required egress state, a ragged tail, and multi-character keys' do
      states = records.flat_map do |record|
        FIELDS.drop(1).map { |field| egress_state(record, field, false).first }
      end
      expect(states).to include(:nil, :empty, :value)
      expect(records.any? { |record| FIELDS.any? { |field| !record.key?(field) } }).to be true
      expect(records.any? { |record| FIELDS.any? { |field| record[field].is_a?(String) && record[field].include?("\n") } }).to be true
      expect(records.any? { |record| FIELDS.any? { |field| record[field].is_a?(String) && record[field].include?('"') } }).to be true
      expect(FIELDS.all? { |field| field.to_s.length > 1 }).to be true
    end

    [:stream, :batch].product([false, true], [:keep, :drop_empty]).each do |write_style, value_transform, profile|
      label = "#{write_style} write, #{value_transform ? 'with' : 'without'} value transform, #{profile} read"
      it "recovers every field by identity with #{label}" do
        assert_round_trip(records, FIELDS, write_style, profile, value_transform: value_transform)
      end
    end

    it 'recovers field identity when the columns are reordered' do
      [FIELDS.rotate(2), FIELDS.rotate(4), FIELDS.reverse, FIELDS.values_at(5, 0, 3, 1, 4, 2)].each do |order|
        assert_round_trip(records, order, :stream, :keep)
        assert_round_trip(records, order, :batch, :drop_empty, value_transform: true)
        assert_round_trip(records, order, :stream, :keep, value_transform: true)
      end
    end

    it 'keeps the value converter prefix per field when columns are reordered' do
      order = FIELDS.rotate(3)
      rows = read_csv(write_csv(records, order, :stream, true), :keep)
      records.each_with_index do |record, index|
        order.each do |field|
          token = rows[index][field]
          next if token == NIL_TOKEN || token == EMPTY_TOKEN

          expect(token).to eq("#{TRANSFORM_MARK}#{record[field]}")
        end
      end
    end

    it 'reads the manifest identically with and without C acceleration' do
      [false, true].product([:keep, :drop_empty]).each do |value_transform, profile|
        csv = write_csv(records, FIELDS, :stream, value_transform)
        accelerated = read_csv(csv, profile, acceleration: true)
        pure_ruby = read_csv(csv, profile, acceleration: false)
        expect(pure_ruby).to eq accelerated
      end
    end
  end

  describe 'negative controls (the report names the first inconsistent business field)' do
    let(:control_order) { FIELDS.first(5) }

    let(:records) do
      [
        { record_ref: 'R-0001', item_title: "first\nsecond", handling_note: 'note-1',
          customer_region: 'EU', pledge_amount: '10.00' },
        { record_ref: 'R-0002', item_title: '', handling_note: 'note-2' },
        { record_ref: 'R-0003', item_title: 'third', handling_note: 'note-3',
          customer_region: 'US', pledge_amount: '3.00' },
      ]
    end

    it 'detects a stand-in that writes an absent tail as the literal empty string' do
      report = first_divergence(records, control_order, :stream, :keep, stand_in: :conflate_tail)
      expect(report).to eq(
        'record R-0002: first inconsistent business field customer_region ' \
        '(expected "__SMT_NIL__", got "__SMT_EMPTY__")'
      )
    end

    it 'shrinks that failure to the fewest records' do
      minimal = minimize(records, control_order, :stream, :keep, stand_in: :conflate_tail)
      expect(minimal.map { |record| record[BUSINESS_KEY] }).to eq ['R-0002']
    end

    it 'detects a stand-in that keys rows by physical line instead of logical identity' do
      report = first_divergence(records, control_order, :stream, :keep, identify_by: :physical_line)
      expect(report).to eq(
        'record R-0002: first inconsistent business field record_ref ' \
        '(expected "R-0002", got "R-0003")'
      )
    end

    it 'shrinks the physical-line failure until the multi-line record remains' do
      minimal = minimize(records, control_order, :stream, :keep, identify_by: :physical_line)
      expect(minimal.size).to eq 2
      expect(minimal.any? { |record| record[:item_title].to_s.include?("\n") }).to be true
      expect(first_divergence(minimal, control_order, :stream, :keep, identify_by: :physical_line)).not_to be_nil
    end

    it 'only exposes the physical-line substitution because a record spans several lines' do
      single_line_records = records.map { |record| record.merge(item_title: 'single line') }
      expect(first_divergence(single_line_records, control_order, :stream, :keep, identify_by: :physical_line)).to be_nil
    end
  end
end
