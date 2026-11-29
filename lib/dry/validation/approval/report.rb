# frozen_string_literal: true

require "json"

module Dry
  module Validation
    module Approval
      # Comparison between an approved manifest and a contract's live rules
      #
      # Each entry represents one usage point: a rule body or a macro usage.
      # Entries are marked as published when they match the approved manifest,
      # pending when they changed or were added, and withdrawn when they are no
      # longer effective.
      #
      # @api public
      class Report
        # @return [Manifest, nil]
        attr_reader :baseline

        # @return [Manifest]
        attr_reader :current

        # @return [Dry::Validation::Contract, Class]
        attr_reader :contract

        # @param [Manifest, nil] baseline
        # @param [Dry::Validation::Contract, Class] contract
        #
        # @api private
        def initialize(baseline, contract)
          @baseline = Manifest.load(baseline)
          @contract = contract
          @current = Manifest.build(contract)
        end

        # Return whether the contract schema changed since approval
        #
        # @return [Boolean]
        #
        # @api public
        def schema_changed?
          return false if baseline.nil?

          baseline.schema_fingerprint != current.schema_fingerprint
        end

        # Return whether any usage point needs to be approved again
        #
        # @return [Boolean]
        #
        # @api public
        def requires_reapproval?
          schema_changed? || entries.any? { |entry| entry["status"] != "unchanged" }
        end
        alias_method :needs_reapproval?, :requires_reapproval?

        # Return usage points that are not covered by the approved manifest
        #
        # @return [Array<Hash>]
        #
        # @api public
        def reapproval_points
          entries.select { |entry| entry["status"] != "unchanged" }
        end

        # Return entries that are published (matching the approved manifest)
        #
        # @return [Array<Hash>]
        #
        # @api public
        def published_points
          entries.select { |entry| entry["status"] == "unchanged" }
        end

        # Return comparison entries
        #
        # @return [Array<Hash>]
        #
        # @api public
        def entries
          @entries ||= build_entries.freeze
        end

        # Return counts per status
        #
        # @return [Hash]
        #
        # @api public
        def counts
          entries.each_with_object(
            "published" => 0, "pending" => 0, "withdrawn" => 0
          ) { |entry, result| result[entry["approval"]] += 1 }
        end

        # Return the report as a hash
        #
        # @return [Hash]
        #
        # @api public
        def to_h
          {
            "contract" => current.contract_name,
            "baseline_contract" => baseline&.contract_name,
            "schema_changed" => schema_changed?,
            "requires_reapproval" => requires_reapproval?,
            "counts" => counts,
            "entries" => entries
          }
        end

        # Return the report as JSON
        #
        # @return [String]
        #
        # @api public
        def to_json(*args)
          ::JSON.generate(to_h, *args)
        end

        # Return a human-readable report
        #
        # @return [String]
        #
        # @api public
        def to_s
          lines = []
          lines << "Approval report for #{current.contract_name}"
          lines << "Baseline: #{baseline ? baseline.contract_name : '(none)'}"
          lines << "Schema changed: #{schema_changed? ? 'yes' : 'no'}"
          lines << format_counts
          lines << "REAPPROVAL REQUIRED" if requires_reapproval?
          lines << "All entries match the approved manifest" unless requires_reapproval?

          reapproval_points.each do |entry|
            lines << "  [#{entry['approval']}] #{entry['id']} - #{entry['reason']}"
          end

          lines.join("\n")
        end

        # @api public
        def inspect
          %(#<#{self.class} contract=#{current.contract_name.inspect} ) +
            %(pending=#{counts["pending"]} withdrawn=#{counts["withdrawn"]}>)
        end

        private

        # @api private
        def format_counts
          counts.map { |status, count| "#{count} #{status}" }.join(", ")
        end

        # @api private
        def build_entries
          baseline_checks = baseline ? baseline.checks : []
          baseline_by_id = baseline_checks.to_h { |check| [check["id"], check] }
          checks = current.checks
          current_by_id = checks.to_h { |check| [check["id"], check] }

          entries = checks.map { |check|
            build_entry(check, baseline_by_id[check["id"]])
          }

          removed = baseline_checks.filter_map { |check|
            next if current_by_id.key?(check["id"])

            build_removed_entry(check)
          }

          entries + removed
        end

        # @api private
        def build_entry(check, approved)
          return build_added_entry(check) if approved.nil?

          changes = changed_fields(approved, check)

          if changes.empty?
            entry_for(check, status: "unchanged", approval: "published", reason: "matches approval")
          else
            entry_for(
              check,
              status: "changed",
              approval: "pending",
              reason: "#{changes.join(', ')} changed; re-approval required",
              baseline: approved
            )
          end
        end

        # @api private
        def build_added_entry(check)
          entry_for(
            check,
            status: "added",
            approval: "pending",
            reason: "not covered by the approved manifest; approval required"
          )
        end

        # @api private
        def build_removed_entry(check)
          entry = entry_for(
            check,
            status: "removed",
            approval: "withdrawn",
            reason: "no longer effective; review removal"
          )
          entry["current"] = nil
          entry
        end

        # @api private
        def entry_for(check, status:, approval:, reason:, baseline: nil)
          {
            "id" => check["id"],
            "rule_owner" => check["rule_owner"],
            "rule" => check["rule"],
            "rule_index" => check["rule_index"],
            "component" => check["component"],
            "macro" => check["macro"],
            "origin" => check["origin"],
            "overridden" => check["overridden"],
            "overridden_owner" => check["overridden_owner"],
            "args" => check["args"],
            "status" => status,
            "approval" => approval,
            "reason" => reason,
            "baseline" => baseline,
            "current" => check
          }
        end

        # @api private
        def changed_fields(approved, current)
          fields = []

          fields << "definition" if approved["fingerprint"] != current["fingerprint"]
          fields << "arguments" if approved["args"] != current["args"]
          fields << "origin" if approved["origin"] != current["origin"]
          fields << "override" if approved["overridden_owner"] != current["overridden_owner"]
          fields << "owner" if approved["macro_owner"] != current["macro_owner"]

          fields
        end
      end
    end
  end
end
