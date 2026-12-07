# frozen_string_literal: true

module SmarterCSV
  # Public, privacy-safe view of import warnings.
  #
  # Some roles (e.g. operations dashboards) may see which alert categories an
  # import raised and how often, but must not see customer data. This report
  # therefore contains ONLY allowlisted warning codes and their real occurrence
  # counts — never messages, field values, row content, or the internal warning
  # records themselves. The full internal records remain available via
  # `reader.warnings` / `SmarterCSV.warnings` for authorized review.
  class WarningReport
    # Codes cleared for public reporting. Anything not listed here (e.g.
    # internal deprecation notices) never appears in a public summary.
    PUBLIC_CODES = %i[
      chunk_size_default
      utf8_missing_binary_mode
      no_clear_row_sep
      no_row_sep_found
    ].freeze

    # Builds { code => real_occurrence_count } for allowlisted codes.
    #
    # `source` is anything responding to #warnings with an Array of
    # { code:, count:, ... } records — a SmarterCSV::Reader, the SmarterCSV
    # module itself (class-level run), or a stand-in with the same shape.
    #
    # Counts are taken from each record's `count` field and summed per code, so
    # display-side dedup/merging of identical warnings never changes the total:
    # one merged record with count: 3 and three single records with count: 1
    # both report 3.
    def self.summarize(source)
      counts = Hash.new(0)
      source.warnings.each do |record|
        code = record[:code]
        next unless PUBLIC_CODES.include?(code)

        counts[code] += record[:count]
      end
      counts
    end
  end
end
