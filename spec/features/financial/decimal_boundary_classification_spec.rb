# frozen_string_literal: true

require 'spec_helper'
require 'bigdecimal'
require 'stringio'

# End-to-end regression for a financial summary that classifies raw CSV decimals into
# two business buckets ("minor" / "major") at a fixed policy boundary.
#
# The bug this guards against:
#   Display rounding and business classification are different concerns. Two archives can
#   *print* the same number while disagreeing about which bucket it belongs to. The
#   classification therefore has to be driven by an independent BigDecimal computation on
#   the exact imported value — never by a Float, and never by a rounded display string.
#
# The fixture is laid out so chunked reading sees three different numeric shapes in order:
#   chunk 0 -> whole-number amounts parsed as Integer
#   chunk 1 -> ordinary decimals parsed as Float (16 significant digits or fewer)
#   chunk 2 -> boundary decimals with > 16 significant digits, parsed as BigDecimal
# No matter which shape a chunk starts with, every row must still be interpreted under the
# same decimal policy (this is what a column-inference / "first value wins" approach breaks).
#
# A deliberately-broken twin pipeline ("the double") coerces every amount to Float before
# classifying. It must misbucket exactly the near-boundary rows, proving the test can tell a
# real Float-induced crossing from correct BigDecimal behavior. Leading-zero business codes
# and the plain integer column must be byte-identical in both pipelines throughout.
module FinancialPipeline
  THRESHOLD = BigDecimal('1000')
  DECIMAL_COLUMNS = %i[amount_a amount_b].freeze
  HEADERS = %i[code amount_a amount_b units].freeze

  # Independent decimal decision. Integers, Floats and BigDecimals are normalized through
  # BigDecimal so the comparison happens on the exact value, not a binary approximation.
  def self.decimal_classify(value)
    BigDecimal(value.to_s) >= THRESHOLD ? :major : :minor
  end

  # The broken "double": collapse everything to Float first. Correctly-rounded values far
  # from the boundary survive, but a value whose decimal expansion rounds onto THRESHOLD
  # gets misbucketed. This is the failure the regression is required to expose.
  def self.float_classify(value)
    value.to_f >= THRESHOLD.to_f ? :major : :minor
  end

  # Serialize BigDecimal without engineering/exponent notation. BigDecimal#to_s defaults to
  # "0.99999999999999999e3", which a numeric CSV reader then keeps as a String and which can
  # no longer be classified — plain "F" format keeps the exact digits round-trippable.
  PLAIN_DECIMAL = ->(value) { value.is_a?(BigDecimal) ? value.to_s('F') : value }

  def self.reader_options(decimal_precision:, acceleration:)
    {
      chunk_size: 3,
      acceleration: acceleration,
      decimal_precision: decimal_precision,
      # `code` carries leading zeros (e.g. "0001") and must stay a String identifier;
      # numeric conversion would turn it into 1 and destroy the business key.
      convert_values_to_numeric: { except: [:code] },
      verbose: :quiet,
    }
  end

  # Stream the fixture chunk by chunk, classify each decimal column with the supplied
  # classifier, and return the rows plus per-column bucket groups.
  def self.run(fixture, classifier, decimal_precision:, acceleration:)
    rows = []
    groups = DECIMAL_COLUMNS.map { |col| [col, { minor: [], major: [] }] }.to_h

    options = reader_options(decimal_precision: decimal_precision, acceleration: acceleration)
    SmarterCSV.process(fixture, options) do |chunk, _chunk_index|
      chunk.each do |row|
        classified = row.dup
        DECIMAL_COLUMNS.each do |col|
          bucket = classifier.call(row[col])
          classified[:"#{col}_bucket"] = bucket
          groups[col][bucket] << row[:code]
        end
        rows << classified
      end
    end

    [rows, groups]
  end

  # Emit the classified rows and re-parse the produced CSV with the matching precision
  # policy, so the outbound file is checked against real Ruby types rather than text.
  def self.export_and_reparse(rows, decimal_precision:)
    io = StringIO.new
    writer = SmarterCSV::Writer.new(
      io,
      headers: HEADERS + DECIMAL_COLUMNS.map { |col| :"#{col}_bucket" },
      value_converters: DECIMAL_COLUMNS.map { |col| [col, PLAIN_DECIMAL] }.to_h,
    )
    writer << rows
    writer.finalize

    io.rewind
    exported_text = io.string
    reparsed = SmarterCSV.parse(
      exported_text,
      decimal_precision: decimal_precision,
      convert_values_to_numeric: { except: %i[code amount_a_bucket amount_b_bucket] },
      verbose: :quiet,
    )
    [exported_text, reparsed]
  end
end

FIXTURE = 'spec/fixtures/financial_decimal_boundary.csv'

# Exact decimal expectations derived independently of the parser (BigDecimal literals).
EXPECTED_AMOUNTS = {
  '0001' => %w[500 250],
  '0002' => %w[800 999],
  '0010' => %w[1200 1500],
  '0011' => %w[12.34 999.5],
  '0100' => %w[2500.75 1000.5],
  '0101' => %w[999.95 1000.05],
  '1001' => %w[999.99999999999999 999.999999999999999],
  '1002' => %w[1000.0000000000001 1000.00000000000001],
  '1003' => %w[999.99999999999999 1000.00000000000001],
}.freeze

# The correct, decimal-driven answer for every (code, column).
EXPECTED_BUCKETS = {
  '0001' => %i[minor minor],
  '0002' => %i[minor minor],
  '0010' => %i[major major],
  '0011' => %i[minor minor],
  '0100' => %i[major major],
  '0101' => %i[minor major],
  '1001' => %i[minor minor], # 999.99... stays strictly below 1000 in exact decimal terms
  '1002' => %i[major major],
  '1003' => %i[minor major],
}.freeze

# Values the broken Float double pushes across the line: [code, column].
FLOAT_CROSSINGS = [
  ['1001', :amount_a],
  ['1001', :amount_b],
  ['1003', :amount_a],
].freeze

[:auto, :bigdecimal].each do |precision|
  [true, false].each do |acceleration|
    RSpec.describe "financial decimal boundary (precision: #{precision}, acceleration: #{acceleration})" do
      let(:rows) do
        result, = FinancialPipeline.run(
          FIXTURE,
          FinancialPipeline.method(:decimal_classify),
          decimal_precision: precision,
          acceleration: acceleration,
        )
        result
      end
      let(:groups) do
        _, grouped = FinancialPipeline.run(
          FIXTURE,
          FinancialPipeline.method(:decimal_classify),
          decimal_precision: precision,
          acceleration: acceleration,
        )
        grouped
      end

      it 'imports every row and keeps leading-zero business codes as Strings' do
        expect(rows.size).to eq(9)
        rows.each do |row|
          expect(row[:code]).to be_a(String)
          expect(row[:code]).to match(/\A0*\d+\z/)
          expect(EXPECTED_AMOUNTS).to have_key(row[:code])
        end
        expect(rows.map { |r| r[:code] }).to eq(EXPECTED_AMOUNTS.keys)
      end

      it 'keeps the plain integer column as Integer in every chunk' do
        expect(rows.map { |r| r[:units] }).to all(be_a(Integer))
        expect(rows.map { |r| r[:units] }).to eq([10, 4, 7, 3, 9, 5, 2, 8, 6])
      end

      it 'interprets each value per the precision policy regardless of which chunk it arrived in' do
        rows.each do |row|
          FinancialPipeline::DECIMAL_COLUMNS.each_with_index do |col, i|
            expected = BigDecimal(EXPECTED_AMOUNTS[row[:code]][i])
            actual = row[col]
            expect(actual).to be_a(Numeric)
            expect(BigDecimal(actual.to_s)).to eq(expected)
          end
        end
      end

      it 'parses high-precision boundary values without loss (BigDecimal), ordinary ones as Float/Integer' do
        by_code = rows.to_h { |r| [r[:code], r] }
        # Whole-number rows in the first chunk stay Integer.
        %w[0001 0002 0010].each do |code|
          expect(by_code[code][:amount_a]).to be_a(Integer)
          expect(by_code[code][:amount_b]).to be_a(Integer)
        end
        # The >16-significant-digit boundary rows are exact BigDecimals under both policies.
        %w[1001 1002 1003].each do |code|
          FinancialPipeline::DECIMAL_COLUMNS.each do |col|
            expect(by_code[code][col]).to be_a(BigDecimal)
          end
        end
      end

      it 'classifies every cell correctly using the independent BigDecimal boundary' do
        rows.each do |row|
          expected = EXPECTED_BUCKETS[row[:code]]
          expect(row[:amount_a_bucket]).to eq(expected[0])
          expect(row[:amount_b_bucket]).to eq(expected[1])
        end
      end

      it 'groups rows into the correct business buckets for both decimal columns' do
        expected_a = EXPECTED_BUCKETS.group_by { |_c, b| b[0] }.transform_values { |pairs| pairs.map(&:first) }
        expected_b = EXPECTED_BUCKETS.group_by { |_c, b| b[1] }.transform_values { |pairs| pairs.map(&:first) }

        expect(groups[:amount_a][:minor]).to match_array(expected_a[:minor])
        expect(groups[:amount_a][:major]).to match_array(expected_a[:major])
        expect(groups[:amount_b][:minor]).to match_array(expected_b[:minor])
        expect(groups[:amount_b][:major]).to match_array(expected_b[:major])
      end

      it 'keeps business classification independent of display rounding' do
        # The bucket is decided once from the exact imported value, never from a rounded
        # display. This is the exact confusion the regression guards against: row 1001 is
        # genuinely below the boundary in decimal terms (minor), yet rounding it for a
        # statement prints "1000.0", which *looks* major. The stored decision must stay minor.
        row_1001 = rows.find { |r| r[:code] == '1001' }
        exact_a = BigDecimal(row_1001[:amount_a].to_s)
        expect(exact_a).to be < FinancialPipeline::THRESHOLD
        expect(row_1001[:amount_a_bucket]).to eq(:minor)

        [1, 2, 4].each do |digits|
          displayed = exact_a.round(digits)
          expect(displayed.to_s('F')).to eq('1000.0')
          # The rounded view would imply major on its own...
          expect(FinancialPipeline.decimal_classify(displayed)).to eq(:major)
          # ...but the business record, driven by the exact value, remains minor.
          expect(row_1001[:amount_a_bucket]).to eq(:minor)
          expect(FinancialPipeline.decimal_classify(exact_a)).to eq(:minor)
        end

        # The same independence holds for every other cell: exact value -> stored bucket,
        # regardless of how aggressively the value is later formatted for presentation.
        rows.each do |row|
          FinancialPipeline::DECIMAL_COLUMNS.each do |col|
            exact = BigDecimal(row[col].to_s)
            stored_bucket = row[:"#{col}_bucket"]
            [1, 2, 4].each do |digits|
              expect(FinancialPipeline.decimal_classify(exact)).to eq(stored_bucket)
              expect(exact.round(digits).to_s('F')).to be_a(String)
            end
          end
        end
      end

      context 'export and re-parse round trip' do
        let(:exported_text) { FinancialPipeline.export_and_reparse(rows, decimal_precision: precision)[0] }
        let(:reparsed) { FinancialPipeline.export_and_reparse(rows, decimal_precision: precision)[1] }

        it 'writes plain decimal text (no exponent notation) so values stay numeric on re-import' do
          expect(exported_text).not_to match(/[0-9]e[0-9]/i)
          expect(exported_text).to include('999.99999999999999')
        end

        it 're-parses to the same exact Ruby values and buckets as the in-memory rows' do
          expect(reparsed.size).to eq(rows.size)
          reparsed.each do |out|
            source = rows.find { |r| r[:code] == out[:code] }
            expect(out[:code]).to eq(source[:code]).and be_a(String)
            expect(out[:units]).to eq(source[:units]).and be_a(Integer)
            FinancialPipeline::DECIMAL_COLUMNS.each do |col|
              expect(BigDecimal(out[col].to_s)).to eq(BigDecimal(source[col].to_s))
              # Bucket labels are exported as text; compare against the symbol's string form.
              expect(out[:"#{col}_bucket"]).to eq(source[:"#{col}_bucket"].to_s)
            end
          end
        end

        it 'classifies the re-parsed outbound file identically to the source import' do
          reparsed.each do |out|
            expected = EXPECTED_BUCKETS[out[:code]]
            expect(FinancialPipeline.decimal_classify(out[:amount_a])).to eq(expected[0])
            expect(FinancialPipeline.decimal_classify(out[:amount_b])).to eq(expected[1])
          end
        end
      end
    end
  end
end

# The broken twin pipeline: Float-first classification. Run once per acceleration so the
# failure is shown to be precision-logic, not a C-vs-Ruby parsing difference.
[true, false].each do |acceleration|
  RSpec.describe "Float-first double (acceleration: #{acceleration})" do
    let(:decimal_rows) do
      result, = FinancialPipeline.run(
        FIXTURE,
        FinancialPipeline.method(:decimal_classify),
        decimal_precision: :bigdecimal,
        acceleration: acceleration,
      )
      result
    end
    let(:float_rows) do
      result, = FinancialPipeline.run(
        FIXTURE,
        FinancialPipeline.method(:float_classify),
        decimal_precision: :bigdecimal,
        acceleration: acceleration,
      )
      result
    end

    it 'flags precisely the cells that Float rounding pushes across the boundary' do
      crossings = []
      float_rows.each do |row|
        FinancialPipeline::DECIMAL_COLUMNS.each do |col|
          source = decimal_rows.find { |r| r[:code] == row[:code] }
          crossings << [row[:code], col] if row[:"#{col}_bucket"] != source[:"#{col}_bucket"]
        end
      end
      expect(crossings).to match_array(FLOAT_CROSSINGS)
    end

    it 'names the offending rows so the regression points at the crossed line' do
      offending_codes = FLOAT_CROSSINGS.map(&:first).uniq
      expect(offending_codes).to match_array(%w[1001 1003])

      row_1001 = float_rows.find { |r| r[:code] == '1001' }
      # Exact decimal 999.99... is below the line, but Float rounds it up to 1000.0.
      expect(BigDecimal('999.99999999999999')).to be < FinancialPipeline::THRESHOLD
      expect('999.99999999999999'.to_f).to eq(1000.0)
      expect(row_1001[:amount_a_bucket]).to eq(:major)
      expect(decimal_rows.find { |r| r[:code] == '1001' }[:amount_a_bucket]).to eq(:minor)
    end

    it 'leaves leading-zero codes and the integer column completely untouched' do
      expect(float_rows.map { |r| r[:code] }).to eq(decimal_rows.map { |r| r[:code] })
      float_rows.each do |row|
        expect(row[:code]).to be_a(String)
        expect(EXPECTED_AMOUNTS).to have_key(row[:code])
        expect(row[:units]).to be_a(Integer)
        source = decimal_rows.find { |r| r[:code] == row[:code] }
        expect(row[:units]).to eq(source[:units])
        # The double only changes bucket labels; the imported numeric values are identical.
        FinancialPipeline::DECIMAL_COLUMNS.each do |col|
          expect(row[col]).to eq(source[col])
        end
      end
    end

    it 'keeps every non-boundary row correctly bucketed (no collateral misclassification)' do
      safe_codes = EXPECTED_BUCKETS.keys - FLOAT_CROSSINGS.map(&:first).uniq
      float_rows.each do |row|
        next unless safe_codes.include?(row[:code])

        expected = EXPECTED_BUCKETS[row[:code]]
        expect(row[:amount_a_bucket]).to eq(expected[0])
        expect(row[:amount_b_bucket]).to eq(expected[1])
      end
    end
  end
end
