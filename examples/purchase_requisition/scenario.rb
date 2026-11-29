# frozen_string_literal: true

# Runs the full draft → review → resubmit sequence, interleaving a
# stale-version review and a type-error change, and checks every contract
# outcome, the actually-saved versions, and the validity scope of receipts.
#
#   .feedback/bundle-env exec ruby -Ilib examples/purchase_requisition/scenario.rb

require_relative "workflow"

module PurchaseRequisition
  class Scenario
    def initialize
      @workflow = Workflow.new
      @failures = []
      @drafter = Actor.new(name: "alice", role: :drafter)
      @reviewer = Actor.new(name: "bob", role: :reviewer)
    end

    def run
      step("1. 拟定 v1 (valid draft)") do
        outcome = @workflow.draft(base_attributes, actor: @drafter)
        report(outcome)
        check("draft passes", outcome.ok?)
        check("decision hands action/version to save",
              outcome.action == :draft && outcome.version == 1)
        check("v1 saved", saved_versions == [1])
        check("nothing approved yet", !@workflow.fully_approved?)
      end

      step("2. 复核 v1: two receipts with disjoint field scopes") do
        first = @workflow.review(version: 1, fields: %i[amount currency],
                                 actor: @reviewer)
        second = @workflow.review(version: 1, fields: %i[budget_code department],
                                  actor: @reviewer)
        report(first)
        report(second)
        check("both reviews pass", first.ok? && second.ok?)
        check("approved scope is the union of both receipts",
              second.approved_fields == %i[amount budget_code currency department])
        check("all permission fields covered", @workflow.fully_approved?)
        check("reviews saved at v1", saved_versions == [1, 1, 1])
      end

      step("3. 合法重提: note-only change bumps to v2") do
        outcome = @workflow.draft(base_attributes(note: "urgent"), actor: @drafter)
        report(outcome)
        check("resubmit passes", outcome.ok? && outcome.version == 2)
        check("unrelated change keeps both receipts",
              outcome.approved_fields == %i[amount budget_code currency department])
        check("still fully approved at v2", @workflow.fully_approved?)
        check("v2 saved", saved_versions.last == 2)
      end

      step("4. 交错: stale review for v1 is rejected") do
        outcome = @workflow.review(version: 1, fields: %i[amount], actor: @reviewer)
        report(outcome)
        check("stale receipt rejected", !outcome.ok? &&
              outcome.failure[:reason] == :stale_version)
        check("current version untouched", @workflow.current_version == 2)
        check("no extra save happened", saved_versions.count(2) == 1)
      end

      step("5. 交错: type-error change returns form errors, saves nothing") do
        outcome = @workflow.draft(base_attributes(amount: "很多"), actor: @drafter)
        report(outcome)
        check("invalid submission rejected", !outcome.ok?)
        check("form errors provided", outcome.form_errors[:amount]&.any?)
        check("confirmed material intact",
              @workflow.current_version == 2 && @workflow.fully_approved?)
        check("nothing saved", saved_versions.count(2) == 1)
      end

      step("6. 相关变更: amount change invalidates only the affected receipt") do
        outcome = @workflow.draft(base_attributes(amount: 25_000), actor: @drafter)
        report(outcome)
        check("resubmit passes as v3", outcome.ok? && outcome.version == 3)
        check("only the amount/currency receipt dropped",
              outcome.approved_fields == %i[budget_code department])
        check("no longer fully approved", !@workflow.fully_approved?)
      end

      step("7. 交错: stale v2 receipt cannot fill the v3 gap") do
        outcome = @workflow.review(version: 2, fields: %i[amount currency],
                                   actor: @reviewer)
        report(outcome)
        check("old-version receipt rejected", !outcome.ok? &&
              outcome.failure[:reason] == :stale_version)
        check("gap not filled", @workflow.approved_fields == %i[budget_code department])
      end

      step("8. 重新复核 v3 restores full approval") do
        outcome = @workflow.review(version: 3, fields: %i[amount currency],
                                   actor: @reviewer)
        report(outcome)
        check("fresh receipt passes", outcome.ok? && outcome.version == 3)
        check("fully approved again", @workflow.fully_approved?)
      end

      finish
    end

    private

    def base_attributes(overrides = {})
      {title: "办公设备采购", amount: 12_000, currency: "CNY",
       department: "engineering", budget_code: "BG-2026", note: nil}.merge(overrides)
    end

    def saved_versions
      @workflow.store.saved_versions
    end

    def step(title)
      puts "\n== #{title}"
      yield
    end

    def report(outcome)
      if outcome.ok?
        puts "   contract: pass  action=#{outcome.action} " \
             "version=#{outcome.version} approved=#{outcome.approved_fields.inspect}"
      elsif outcome.form_errors.any?
        puts "   contract: fail  form_errors=#{outcome.form_errors.inspect}"
      else
        puts "   contract: fail  reason=#{outcome.failure.inspect}"
      end
    end

    def check(label, condition)
      if condition
        puts "   ok - #{label}"
      else
        @failures << label
        puts "   FAIL - #{label}"
      end
    end

    def finish
      puts "\n== saved versions journal: #{saved_versions.inspect}"
      if @failures.empty?
        puts "ALL CHECKS PASSED"
        true
      else
        puts "#{@failures.size} CHECK(S) FAILED"
        false
      end
    end
  end
end

exit(PurchaseRequisition::Scenario.new.run ? 0 : 1) if __FILE__ == $PROGRAM_NAME
