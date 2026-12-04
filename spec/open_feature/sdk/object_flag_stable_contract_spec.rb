# frozen_string_literal: true

require "spec_helper"

# Approval contract for stable object-flag snapshots (opt-in `stable: true`).
#
# A quota flag is read twice from an in-memory provider whose returned config reuses one array in two
# places. The first read is kept as a safety snapshot. Normal business code then edits the array through
# the ordinary Hash API. The second read evaluates a missing flag and falls back to a default object
# that looks the same as the snapshot. Every position of the snapshot, the live business value, and the
# default the SDK actually adopted are compared afterwards.
RSpec.describe "Stable object-flag snapshot contract" do
  let(:shared_windows) { ["01:00", "02:00"] }
  let(:quota_config) { {"quota" => {"windows" => shared_windows, "burst" => 5}, "mirror" => {"windows" => shared_windows}} }
  let(:flags) { {"quota" => quota_config} }
  let(:provider) { OpenFeature::SDK::Provider::InMemoryProvider.new(flags) }
  let(:client) { OpenFeature::SDK::Client.new(provider: provider) }

  def same_shaped_default
    {"quota" => {"windows" => ["01:00", "02:00"], "burst" => 5}, "mirror" => {"windows" => ["01:00", "02:00"]}}
  end

  def snapshot_facts(details)
    {
      frozen: details.frozen?,
      value_frozen: details.value.frozen?,
      quota_frozen: details.value["quota"].frozen?,
      windows_frozen: details.value["quota"]["windows"].frozen?,
      mirror_frozen: details.value["mirror"].frozen?,
      windows: details.value["quota"]["windows"],
      mirror_windows: details.value["mirror"]["windows"],
      aliased: details.value["quota"]["windows"].equal?(details.value["mirror"]["windows"])
    }
  end

  it "holds the safety snapshot while business edits the live provider object, and adopts a same-shaped fallback" do
    caller_default = same_shaped_default
    safety = client.fetch_object_details(flag_key: "quota", default_value: caller_default, stable: true)

    live = client.fetch_object_value(flag_key: "quota", default_value: {})
    expect(live["quota"]["windows"]).to equal(shared_windows)
    live["quota"]["windows"] << "03:00"
    live["mirror"]["windows"] << "04:00"
    live["quota"]["burst"] = 25

    expect(snapshot_facts(safety)).to include(
      frozen: true,
      value_frozen: true,
      quota_frozen: true,
      windows_frozen: true,
      mirror_frozen: true,
      windows: ["01:00", "02:00"],
      mirror_windows: ["01:00", "02:00"],
      aliased: true
    )

    fallback = client.fetch_object_details(flag_key: "missing-quota", default_value: caller_default, stable: true)

    expect(fallback.error_code).to eq(OpenFeature::SDK::Provider::ErrorCode::FLAG_NOT_FOUND)
    expect(fallback.reason).to eq(OpenFeature::SDK::Provider::Reason::ERROR)
    expect(fallback.used_default?).to be(true)
    expect(fallback.value).to equal(fallback.default_value)
    expect(fallback.value).to eq(same_shaped_default)
    expect(fallback.value["quota"]["windows"]).to be_frozen
    expect(fallback.value["mirror"]["windows"]).to be_frozen
    expect(fallback.value["quota"]["windows"].equal?(fallback.value["mirror"]["windows"]))
      .to be(false)

    expect(live["quota"]["windows"]).to eq(["01:00", "02:00", "03:00", "04:00"])
    expect(live["mirror"]["windows"]).to equal(live["quota"]["windows"])
    expect(live["quota"]["burst"]).to eq(25)

    expect(safety.value["quota"]["windows"]).to eq(["01:00", "02:00"])
    expect(safety.value["mirror"]["windows"]).to eq(["01:00", "02:00"])
    expect(safety.value["quota"]["burst"]).to eq(5)

    expect(shared_windows).not_to be_frozen
    expect(quota_config).not_to be_frozen
    expect(quota_config["quota"]).not_to be_frozen
    expect(caller_default).not_to be_frozen
    expect(caller_default["quota"]["windows"]).not_to be_frozen
  end

  it "keeps the default non-stable Hash API live across the same sequence" do
    live = client.fetch_object_value(flag_key: "quota", default_value: {})
    live["quota"]["windows"] << "05:00"
    missing = client.fetch_object_details(flag_key: "missing-quota", default_value: same_shaped_default)

    expect(missing.value).not_to be_frozen
    expect(missing.value["quota"]["windows"]).not_to be_frozen
    expect(missing.default_value).to be_nil
    expect(missing.value["quota"]["windows"]).to eq(["01:00", "02:00"])
  end
end
