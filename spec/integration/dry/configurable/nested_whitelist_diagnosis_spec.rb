# frozen_string_literal: true

require "tmpdir"
require "fileutils"
require "json"

require_relative "../../../../diagnosis/lib/edge_service"
require_relative "../../../../diagnosis/lib/runner"

RSpec.describe "FB-20261205-WORK-58445 nested same-name whitelist diagnosis" do
  let(:tmp_records) { Dir.mktmpdir("58445-records-") }
  let(:runner) { Feedback58445::ScenarioRunner.new(records_dir: tmp_records) }

  after { FileUtils.remove_entry(tmp_records) }

  def json_record(name)
    JSON.parse(File.read(File.join(tmp_records, name), encoding: "UTF-8"))
  end

  describe "the two real construction call sites" do
    it "attributes the default/lazy path to Setting#to_value at setting.rb:76" do
      record = runner.run_normal

      phases = record[:construction_order].map { |event| event[:phase] }
      expect(phases).to all(eq("default_construction"))
      expect(record[:construction_order].map { |event| [event[:site_file], event[:site_line]] }.uniq)
        .to eq([["lib/dry/configurable/setting.rb", 76]])
    end

    it "attributes an explicit write to Config#[]= at config.rb:78" do
      record = runner.run_update_failure
      update_event = record[:construction_order].last

      expect(update_event[:phase]).to eq("explicit_update")
      expect(update_event[:site_file]).to eq("lib/dry/configurable/config.rb")
      expect(update_event[:site_line]).to eq(78)
      expect(record[:error][:localization][:file]).to eq("lib/dry/configurable/config.rb")
      expect(record[:error][:localization][:observed_line]).to eq(78)
      expect(record[:error][:localization][:line_matches_canonical]).to be true
    end
  end

  describe "R1 normal startup record" do
    it "captures two distinct serving objects for the two same-name sections" do
      record = runner.run_normal

      expect(record[:outcome]).to eq("healthy")
      ingress = record[:serving_objects][:ingress]
      egress = record[:serving_objects][:egress]

      expect(ingress[:section]).to eq("ingress")
      expect(egress[:section]).to eq("egress")
      expect(ingress[:setting]).to eq("whitelist")
      expect(egress[:setting]).to eq("whitelist")
      expect(ingress[:object_id]).not_to eq(egress[:object_id])
      expect(ingress[:fingerprint]).to eq("e032e9997173")
      expect(egress[:fingerprint]).to eq("dedde032de4b")
      expect(ingress[:live_check][:allows_known_good_entry]).to be true
      expect(egress[:live_check][:allows_known_good_entry]).to be true
      expect(record[:cross_check][:two_distinct_setting_declarations]).to be true
    end
  end

  describe "R2 default construction failure record" do
    it "localizes the failure to the ingress default phase while egress keeps serving" do
      record = runner.run_default_failure

      expect(record[:outcome]).to eq("constructor_raised")
      expect(record[:section_observed]).to eq("ingress")
      expect(record[:phase_observed]).to eq("default_construction")
      expect(record[:error][:class]).to eq("Feedback58445::WhitelistBuilder::ConstructionError")
      expect(record[:error][:localization][:file]).to eq("lib/dry/configurable/setting.rb")
      expect(record[:error][:localization][:observed_line]).to eq(76)
      expect(record[:error][:raw_message_carries_fault_value]).to be true
      expect(record[:retry][:same_localization_as_first]).to be true

      expect(record[:serving_objects][:ingress]).to be_nil
      egress = record[:serving_objects][:egress]
      expect(egress[:section]).to eq("egress")
      expect(egress[:fingerprint]).to eq("dedde032de4b")
      expect(egress[:read_after_failure]).to be true
      expect(egress[:live_check][:allows_known_good_entry]).to be true
      expect(record[:conclusion][:healthy_peer_still_serving]).to be true

      # 工单文本已脱敏：不含原始故障值，只含脱敏占位与指纹
      ticket_text = record[:ticket][:short_record]
      expect(ticket_text).not_to include(Feedback58445::SYNTHETIC_BAD_DEFAULT_ENTRY)
      expect(record[:error][:message_ticket]).not_to include(Feedback58445::SYNTHETIC_BAD_DEFAULT_ENTRY)
      expect(record[:error][:message_ticket]).to include("[REDACTED:fault-value:7128ca62]")
    end

    it "keeps the same localization when the healthy section is read first (order swap)" do
      Feedback58445::ConstructionTrace.reset!
      service = Feedback58445::EdgeService.build(fault: :ingress_default)

      healthy_egress = service.config.egress.whitelist
      expect(healthy_egress.fingerprint).to eq("dedde032de4b")

      captured = nil
      begin
        service.config.ingress.whitelist
      rescue StandardError => error
        captured = Feedback58445::Localization.from_exception(error)
      end

      expect(captured[:phase]).to eq("default_construction")
      expect(captured[:file]).to eq("lib/dry/configurable/setting.rb")
      expect(captured[:observed_line]).to eq(76)
    end
  end

  describe "R3 explicit update failure record" do
    it "localizes to the egress update phase and preserves the previous serving object" do
      record = runner.run_update_failure

      expect(record[:outcome]).to eq("constructor_raised_during_update")
      expect(record[:section_observed]).to eq("egress")
      expect(record[:phase_observed]).to eq("explicit_update")
      expect(record[:error][:localization][:file]).to eq("lib/dry/configurable/config.rb")
      expect(record[:error][:localization][:observed_line]).to eq(78)
      expect(record[:error][:message_ticket]).not_to include(Feedback58445::SYNTHETIC_BAD_UPDATE_ENTRY)
      expect(record[:error][:message_ticket]).to include("[REDACTED:fault-value:308c6796]")

      before_egress = record[:before_update][:egress]
      after_egress = record[:serving_objects][:egress]
      before_ingress = record[:before_update][:ingress]
      after_ingress = record[:serving_objects][:ingress]

      expect(after_egress[:object_id]).to eq(before_egress[:object_id])
      expect(after_egress[:identity_preserved]).to be true
      expect(after_egress[:fingerprint_preserved]).to be true
      expect(after_ingress[:object_id]).to eq(before_ingress[:object_id])
      expect(after_ingress[:identity_preserved]).to be true
      expect(record[:conclusion][:failed_assignment_landed]).to be false
      expect(record[:conclusion][:previous_egress_object_still_serving]).to be true
    end
  end

  describe "generated record files" do
    it "writes one short record per scenario with ticket-ready redacted payloads" do
      runner.run_all

      r1 = json_record(Feedback58445::RECORD_FILES[:normal])
      r2 = json_record(Feedback58445::RECORD_FILES[:default_failure])
      r3 = json_record(Feedback58445::RECORD_FILES[:update_failure])

      expect(r1["record_id"]).to end_with("R1")
      expect(r2["record_id"]).to end_with("R2")
      expect(r3["record_id"]).to end_with("R3")
      expect(r1["ticket"]["shared_ticket_ready"]).to be true
      expect(r2["redaction"]["ticket_safe"]).to be true
      expect(r3["redaction"]["ticket_safe"]).to be true
    end
  end

  describe "committed deliverables in diagnosis/" do
    let(:diagnosis_root) { Feedback58445::REPO_ROOT.join("diagnosis") }

    it "ships the three records, roster and runbook citing both sections and both real sites" do
      %w[
        records/01-normal-startup.json
        records/02-default-construction-failure.json
        records/03-explicit-update-failure.json
        records/RECORDS.md
        duty_roster.json
        DUTY-ROSTER.md
        RUNBOOK.md
        README.md
      ].each do |relative|
        expect(diagnosis_root.join(relative)).to exist, "missing diagnosis/#{relative}"
      end

      roster = JSON.parse(diagnosis_root.join("duty_roster.json").read(encoding: "UTF-8"))
      expect(roster["same_name_setting"]).to eq("whitelist")
      expect(roster["sections"].map { |section| section["section"] }).to eq(%w[ingress egress])
      expect(roster["construction_sites"]["default_construction"]["file"]).to eq("lib/dry/configurable/setting.rb")
      expect(roster["construction_sites"]["default_construction"]["line"]).to eq(76)
      expect(roster["construction_sites"]["explicit_update"]["file"]).to eq("lib/dry/configurable/config.rb")
      expect(roster["construction_sites"]["explicit_update"]["line"]).to eq(78)

      roster_md = diagnosis_root.join("DUTY-ROSTER.md").read(encoding: "UTF-8")
      expect(roster_md).to include("ingress", "egress", "whitelist",
                                   "lib/dry/configurable/setting.rb:76",
                                   "lib/dry/configurable/config.rb:78")

      runbook = diagnosis_root.join("RUNBOOK.md").read(encoding: "UTF-8")
      expect(runbook).to include("setting.rb:76", "config.rb:78", "default-failure", "update-failure",
                                 "TicketRedactor", "ingress", "egress")
    end

    it "never leaks the fault values into any ticket-facing artifact" do
      ticket_facing = Dir.glob(diagnosis_root.join("records/**/*")).map(&:to_s) +
        [diagnosis_root.join("duty_roster.json").to_s,
         diagnosis_root.join("DUTY-ROSTER.md").to_s,
         diagnosis_root.join("RUNBOOK.md").to_s,
         diagnosis_root.join("README.md").to_s]

      ticket_facing.each do |path|
        content = File.read(path, encoding: "UTF-8")
        expect(content).not_to include(Feedback58445::SYNTHETIC_BAD_DEFAULT_ENTRY),
          "fault value leaked into #{path}"
        expect(content).not_to include(Feedback58445::SYNTHETIC_BAD_UPDATE_ENTRY),
          "fault value leaked into #{path}"
      end
    end
  end

  describe "TicketRedactor" do
    it "masks fault markers and generic secrets while keeping a correlation fingerprint" do
      raw = 'constructor failed for entry "wl-entry-9f3c1a7e-secret-marker" token=abcd1234efgh5678'
      redacted = Feedback58445::TicketRedactor.redact(raw)

      expect(redacted).not_to include("wl-entry-9f3c1a7e-secret-marker")
      expect(redacted).to include("[REDACTED:fault-value:7128ca62]")
      expect(Feedback58445::TicketRedactor.safe_ticket_text?(redacted)).to be true
    end
  end
end
